<?php
/**
 * File-backed throttle for the public CSP report endpoint.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Csp;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Support\Filesystem;

/**
 * Keeps the CSP report endpoint cheap on a busy site without touching the database.
 *
 * A browser sends one POST per violation per page view, and a policy still being learned
 * violates on almost every page, so the endpoint would otherwise run one database write per
 * violation per view. {@see decide()} answers, for one report, how many hits to write (0 = answer
 * 204 and touch nothing else). State lives in FIXED sets of small JSON files under
 * `<private storage>/throttle/csp/` (like {@see \LoyalSecurity\Waf\EventThrottle}, and for the same
 * reason: a transient costs a wp_options read and write on sites without a persistent object cache,
 * which is the cost being avoided).
 *
 * Guarantees, in order of importance:
 *  1. A violation's FIRST report in an interval is always written, whatever the state holds. A
 *     full bucket evicts its oldest entry instead of refusing or pooling new keys, so an attacker
 *     cannot fill the table with fake keys and blind the log; the worst a churned table does is
 *     write a repeat that it would have suppressed.
 *  2. An address over its limit is refused BEFORE anything about the violation is changed, so a
 *     flooding address cannot use up a real violation's admission, and each address may start only
 *     {@see NEW_KEYS} new keys per {@see IP_WINDOW} (one address cannot churn the table). An IPv6 address
 *     counts as its /64 (one subscriber is handed a whole /64, so the exact address would give a flooder
 *     as many fresh addresses as it likes).
 *  3. Repeats inside the interval are only counted and the count is carried into the next write of
 *     that key (the caller multiplies by the sampling rate), so `hits` estimate the truth. The
 *     count of a key that never recurs, or is evicted, is dropped on purpose: only the trailing
 *     partial interval of a violation that has stopped is lost.
 *
 * To keep the cost per report to a read: the common case (a repeat of a live key from an address
 * under its limit) reads two small files without locking and writes a counter back only one
 * time in {@see $step}, adding {@see $step} (an unbiased estimate; a small count is therefore
 * noisy). The counts are approximate, and the per-address limit is fuzzy by design.
 * Any state that cannot be read or written fails open: the report is written as before.
 */
class CspReportThrottle {

	/** Default of the reports per client IP per window (approximate, see the class docblock); the owner's value is {@see CspLimits}. */
	public const IP_LIMIT = 120;

	/** IP window in seconds. */
	public const IP_WINDOW = 60;

	/** Default of the new (not currently tracked) violation keys one address may start per window. */
	public const NEW_KEYS = 40;

	/** Default of the new pending domains (never seen before) one address may add to the review list per {@see DOMAIN_WINDOW}. */
	public const NEW_DOMAINS = 25;

	/** Window, in seconds, of the {@see NEW_DOMAINS} budget. */
	public const DOMAIN_WINDOW = 3600;

	/**
	 * The pseudo address of every report that came from an unresolved address or from behind a proxy the plugin is not
	 * configured to trust: all such visitors share one address, so one client's limit would hide everyone's reports
	 * (KAN-126 item 5). They share this bucket instead, with {@see SHARED_SCALE} times the allowance of one address, the
	 * same idea as the firewall's larger shared allowance for kept reports.
	 */
	public const SHARED = 'shared-proxy';

	/** Default of the times the per-address allowances ({@see IP_LIMIT}, {@see NEW_KEYS}, {@see NEW_DOMAINS}) the {@see SHARED} bucket gets. */
	public const SHARED_SCALE = 10;

	/** Default per-violation interval in seconds. */
	public const INTERVAL = 300;

	/** Sampled-counting step: a counter past its exact phase is written back 1 time in this many. */
	public const STEP = 8;

	/** State files per kind (fixed). */
	public const BUCKETS = 32;

	/** Keys kept in one bucket; a new key beyond this evicts the oldest entry. */
	public const BUCKET_ENTRIES = 64;

	/** Entries older than this are dropped whenever a bucket is rewritten. */
	private const MAX_AGE = 3600;

	private string $dir;

	private int $step;

	/** @var array{reports:int, keys:int, domains:int, scale:int} The limits in force for this instance (read once). */
	private array $limits;

	/**
	 * @param string $storage_dir The plugin's private storage directory ('' disables the throttle).
	 * @param int    $step        Sampled-counting step ({@see STEP}); 1 counts every report exactly (tests).
	 */
	public function __construct( string $storage_dir, int $step = self::STEP ) {
		$this->dir  = '' === $storage_dir ? '' : rtrim( $storage_dir, '/\\' ) . '/throttle/csp';
		$this->step = max( 1, $step );
		// The owner's limits (CspLimits): saved value, then the filter, always inside the allowed range.
		$this->limits = array(
			'reports' => CspLimits::get( 'limit_reports_per_minute' ),
			'keys'    => CspLimits::get( 'limit_new_keys_per_minute' ),
			'domains' => CspLimits::get( 'limit_new_domains_per_hour' ),
			'scale'   => CspLimits::get( 'limit_shared_scale' ),
		);
	}

	/**
	 * Decide what to do with one report.
	 *
	 * @param string   $ip       Client IP ('' or 0.0.0.0, an unresolved address, is never limited here: the endpoint maps such an address and an untrusted proxy's to {@see SHARED} before calling, so
	 *                           that unrelated visitors are not pooled).
	 * @param string   $key      Hash of directive, blocked URI and document path.
	 * @param int      $interval Interval in seconds.
	 * @param int|null $now      Clock override (tests).
	 * @return int 0 to drop the report (a repeat inside the interval, or an address over its
	 *             limit); otherwise the hits to record: this report plus the repeats counted since
	 *             the last write of this key.
	 */
	public function decide( string $ip, string $key, int $interval = self::INTERVAL, ?int $now = null ): int {
		if ( '' === $this->dir ) {
			return 1;
		}
		$now      = $now ?? time();
		$interval = max( 1, $interval );
		$ip       = self::ip_group( $ip );
		$vfile    = $this->file( 'v', $key );
		$vid      = sha1( 'v|' . $key );
		$ve       = $this->peek( $vfile )[ $vid ] ?? null;
		$live     = is_array( $ve ) && self::fresh( (int) $ve[0], $now, $interval );

		if ( '' !== $ip && '0.0.0.0' !== $ip && ! $this->ip_pass( $ip, $now, ! $live ) ) {
			$this->note_drop( $ip, $now );
			return 0; // Nothing about the violation has been touched.
		}

		if ( $live ) {
			if ( 1 !== random_int( 1, $this->step ) ) {
				return 0; // Counted one time in $step, by $step.
			}
		}
		return (int) $this->mutate( $vfile, function ( array &$entries ) use ( $vid, $interval, $now ): int {
			$e = $entries[ $vid ] ?? null;
			if ( is_array( $e ) && self::fresh( (int) $e[0], $now, $interval ) ) {
				$entries[ $vid ][1] = (int) $e[1] + $this->step;
				return 0;
			}
			$carried = is_array( $e ) ? (int) ( $e[1] ?? 0 ) : 0;
			if ( ! isset( $entries[ $vid ] ) ) {
				self::make_room( $entries, $now );
			}
			$entries[ $vid ] = array( $now, 0 );
			return 1 + $carried;
		}, 1 );
	}

	/**
	 * The per-address limit and new-key budget. Reports are counted by sampling (1 in {@see $step}, by $step); creating a window and starting a new key are counted exactly.
	 *
	 * @param string $ip      Client IP.
	 * @param int    $now     Current time.
	 * @param bool   $new_key Whether the report would start a new violation key.
	 */
	private function ip_pass( string $ip, int $now, bool $new_key ): bool {
		$file  = $this->file( 'i', $ip );
		$id    = sha1( 'i|' . $ip );
		$scale = self::SHARED === $ip ? $this->limits['scale'] : 1;
		$e     = $this->peek( $file )[ $id ] ?? null;
		if ( is_array( $e ) && self::fresh( (int) $e[0], $now, self::IP_WINDOW ) ) {
			if ( (int) $e[1] >= $this->limits['reports'] * $scale || ( $new_key && (int) $e[2] >= $this->limits['keys'] * $scale ) ) {
				return false; // Refused on a read alone.
			}
			if ( ! $new_key && 1 !== random_int( 1, $this->step ) ) {
				return true; // Not counted this time.
			}
		}
		return (bool) $this->mutate( $file, function ( array &$entries ) use ( $id, $now, $new_key, $scale ): bool {
			$e       = $entries[ $id ] ?? null;
			$created = false;
			if ( ! is_array( $e ) || ! self::fresh( (int) $e[0], $now, self::IP_WINDOW ) ) {
				if ( ! isset( $entries[ $id ] ) ) {
					self::make_room( $entries, $now );
				}
				$e       = array( $now, 0, 0 );
				$created = true;
			}
			if ( (int) $e[1] >= $this->limits['reports'] * $scale || ( $new_key && (int) $e[2] >= $this->limits['keys'] * $scale ) ) {
				$entries[ $id ] = $e;
				return false;
			}
			$e[1]          += ( $created || $new_key ) ? 1 : $this->step;
			$e[2]          += $new_key ? 1 : 0;
			$entries[ $id ] = $e;
			return true;
		}, true );
	}

	/**
	 * Remember, cheaply, that an address was held to its report limit: per day, how many different MINUTES had a
	 * dropped report, for the shared bucket (visitors the plugin cannot tell apart) and for single addresses. At most one
	 * small write a minute however hard the endpoint is hit, and no write at all while nothing is dropped. Sentinel's
	 * suggestions read it ({@see drop_days()}): a shared bucket held back on several days is a proxy or office relaying
	 * real visitors, while one address flooding is not a reason to loosen anything.
	 *
	 * @param string $ip  Client IP or {@see SHARED}.
	 * @param int    $now Current time.
	 */
	private function note_drop( string $ip, int $now ): void {
		if ( '' === $this->dir ) {
			return;
		}
		$file = $this->dir . '/drops.json';
		$day  = gmdate( 'Y-m-d', $now );
		$col  = self::SHARED === $ip ? 0 : 1;
		$e    = $this->peek( $file )[ $day ] ?? null;
		if ( is_array( $e ) && $now - (int) ( $e[ 2 + $col ] ?? 0 ) < 60 && $now >= (int) ( $e[ 2 + $col ] ?? 0 ) ) {
			return; // Counted this minute already.
		}
		$this->mutate( $file, static function ( array &$entries ) use ( $day, $col, $now ): bool {
			// Of several workers that passed the unlocked check above together, only the first counts the minute.
			$seen = isset( $entries[ $day ][ 2 + $col ] ) ? (int) $entries[ $day ][ 2 + $col ] : 0;
			if ( $seen > 0 && $now >= $seen && $now - $seen < 60 ) {
				return false;
			}
			foreach ( array_keys( $entries ) as $d ) {
				if ( strcmp( (string) $d, gmdate( 'Y-m-d', $now - 14 * DAY_IN_SECONDS ) ) < 0 ) {
					unset( $entries[ $d ] );
				}
			}
			$e                = isset( $entries[ $day ] ) && is_array( $entries[ $day ] ) ? $entries[ $day ] : array( 0, 0, 0, 0 );
			$e[ $col ]        = (int) ( $e[ $col ] ?? 0 ) + 1;
			$e[ 2 + $col ]    = $now;
			$entries[ $day ]  = $e;
			return true;
		}, true );
	}

	/**
	 * Days with held-back reports: day => minutes in which the shared bucket, and minutes in which a single address,
	 * had a report dropped, for the last days.
	 *
	 * @param int      $days Days to look back (at most 14).
	 * @param int|null $now  Clock override (tests).
	 * @return array<string, array{shared:int, other:int}>
	 */
	public function drop_days( int $days = 7, ?int $now = null ): array {
		if ( '' === $this->dir ) {
			return array();
		}
		$now  = $now ?? time();
		$from = gmdate( 'Y-m-d', $now - ( max( 1, min( 14, $days ) ) - 1 ) * DAY_IN_SECONDS ); // Today and the days before it: exactly $days UTC days.
		$out  = array();
		foreach ( $this->peek( $this->dir . '/drops.json' ) as $day => $e ) {
			if ( is_array( $e ) && strcmp( (string) $day, $from ) >= 0 ) {
				$out[ (string) $day ] = array( 'shared' => (int) ( $e[0] ?? 0 ), 'other' => (int) ( $e[1] ?? 0 ) );
			}
		}
		ksort( $out );
		return $out;
	}

	/**
	 * Whether an address may add one more NEW domain to the pending-review list now (KAN-120).
	 *
	 * The report endpoint is public, so anyone can post reports naming thousands of invented domains and fill the
	 * list. Each address (an IPv6 address counts as its /64) may add {@see NEW_DOMAINS} previously unseen domains
	 * per {@see DOMAIN_WINDOW}; real visitors add a handful at most, and a domain the list already holds is not
	 * counted (the caller asks only for a new one). Fails open like the rest of the throttle, and an unresolved
	 * address ('' or 0.0.0.0, or a spooled report whose address the firewall already limited) is not limited.
	 *
	 * @param string   $ip  Client IP.
	 * @param int|null $now Clock override (tests).
	 */
	public function new_domain_allowed( string $ip, ?int $now = null ): bool {
		$ip = self::ip_group( $ip );
		if ( '' === $this->dir || '' === $ip || '0.0.0.0' === $ip ) {
			return true;
		}
		$now   = $now ?? time();
		$file  = $this->file( 'd', $ip );
		$id    = sha1( 'd|' . $ip );
		$limit = $this->limits['domains'] * ( self::SHARED === $ip ? $this->limits['scale'] : 1 );
		return (bool) $this->mutate( $file, function ( array &$entries ) use ( $id, $now, $limit ): bool {
			$e = $entries[ $id ] ?? null;
			if ( ! is_array( $e ) || ! self::fresh( (int) $e[0], $now, self::DOMAIN_WINDOW ) ) {
				if ( ! isset( $entries[ $id ] ) ) {
					self::make_room( $entries, $now );
				}
				$e = array( $now, 0 );
			}
			if ( (int) $e[1] >= $limit ) {
				$entries[ $id ] = $e;
				return false;
			}
			++$e[1];
			$entries[ $id ] = $e;
			return true;
		}, true );
	}

	/**
	 * Whether a stored timestamp still counts as inside a window. A stamp in the future (the clock was set back, or
	 * the file came from a machine with a faster clock) is not fresh: it would otherwise keep a key live, or an
	 * address limited, until the clock caught up.
	 *
	 * @param int $stamp  Stored time.
	 * @param int $now    Current time.
	 * @param int $window Window in seconds.
	 */
	private static function fresh( int $stamp, int $now, int $window ): bool {
		$age = $now - $stamp;
		return $age >= 0 && $age < $window;
	}

	/**
	 * The key an address is limited under: IPv4 as it is, an IPv6 address as its /64 prefix (the first 8 bytes), so
	 * one subscriber cannot take a fresh address for every report. An address that is not valid is returned as it is.
	 *
	 * @param string $ip Client IP.
	 */
	public static function ip_group( string $ip ): string {
		if ( false === strpos( $ip, ':' ) ) {
			return $ip;
		}
		$bin = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- an invalid address is simply kept as it is.
		if ( false === $bin || 16 !== strlen( $bin ) ) {
			return $ip;
		}
		if ( 0 === strncmp( $bin, str_repeat( "\0", 10 ) . "\xff\xff", 12 ) ) {
			return (string) inet_ntop( substr( $bin, 12 ) ); // IPv4-mapped: the same visitor as the IPv4 form.
		}
		return (string) inet_ntop( substr( $bin, 0, 8 ) . str_repeat( "\0", 8 ) ) . '/64';
	}

	/**
	 * Make room for one more entry: drop what is long over, then the oldest entry.
	 *
	 * @param array<string, array<int, int>> $entries Bucket contents (modified).
	 * @param int                            $now     Current time.
	 */
	private static function make_room( array &$entries, int $now ): void {
		foreach ( $entries as $id => $e ) {
			if ( ! is_array( $e ) || ( $now - (int) $e[0] ) >= self::MAX_AGE * 2 ) {
				unset( $entries[ $id ] );
			}
		}
		if ( count( $entries ) < self::BUCKET_ENTRIES ) {
			return;
		}
		$oldest = null;
		foreach ( $entries as $id => $e ) {
			if ( null === $oldest || (int) $e[0] < (int) $entries[ $oldest ][0] ) {
				$oldest = $id;
			}
		}
		unset( $entries[ $oldest ] );
	}

	/**
	 * Path of the bucket file for a key.
	 *
	 * @param string $kind 'v' (violations) or 'i' (addresses).
	 * @param string $key  Entry key.
	 */
	private function file( string $kind, string $key ): string {
		return $this->dir . '/' . $kind . ( hexdec( substr( sha1( $kind . '|' . $key ), 0, 4 ) ) % self::BUCKETS ) . '.json';
	}

	/**
	 * Read a bucket without locking. A file caught mid-write reads as empty, which only sends the
	 * caller down the locked path, where the state is read again properly.
	 *
	 * @param string $file Bucket path.
	 * @return array<string, array<int, int>>
	 */
	private function peek( string $file ): array {
		$raw = Filesystem::read( $file );
		$d   = null === $raw ? null : json_decode( $raw, true );
		return is_array( $d ) ? $d : array();
	}

	/**
	 * Run a change on a bucket under an exclusive lock and write it back.
	 *
	 * @param string   $file     Bucket path.
	 * @param callable $fn       `fn( array &$entries )`, returns the result.
	 * @param mixed    $fallback Result when the file cannot be used (fail open).
	 * @return mixed
	 */
	private function mutate( string $file, callable $fn, $fallback ) {
		if ( ! is_dir( $this->dir ) ) {
			$this->make_dir();
		}
		$fh = @fopen( $file, 'c+' ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors
		if ( ! $fh ) {
			return $fallback;
		}
		@flock( $fh, LOCK_EX ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		$entries = json_decode( (string) stream_get_contents( $fh ), true );
		$entries = is_array( $entries ) ? $entries : array();
		$result  = $fn( $entries );
		ftruncate( $fh, 0 );
		rewind( $fh );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.json_encode_json_encode -- small private state file updated under flock on every counted report; WP_Filesystem cannot lock.
		fwrite( $fh, (string) json_encode( $entries ) );
		@flock( $fh, LOCK_UN ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- see above.
		fclose( $fh );
		return $result;
	}

	/**
	 * Create the state directory with an index.php stub (the private folder's own protections
	 * already deny web access).
	 */
	private function make_dir(): void {
		Filesystem::mkdir( $this->dir );
		if ( is_dir( $this->dir ) && ! is_file( $this->dir . '/index.php' ) ) {
			Filesystem::write( $this->dir . '/index.php', "<?php // Silence is golden.\n" );
		}
	}
}
