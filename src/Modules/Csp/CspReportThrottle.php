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
 *     {@see NEW_KEYS} new keys per {@see IP_WINDOW} (one address cannot churn the table).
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

	/** Reports per client IP per window (approximate, see the class docblock). */
	public const IP_LIMIT = 120;

	/** IP window in seconds. */
	public const IP_WINDOW = 60;

	/** New (not currently tracked) violation keys one address may start per window. */
	public const NEW_KEYS = 40;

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

	/**
	 * @param string $storage_dir The plugin's private storage directory ('' disables the throttle).
	 * @param int    $step        Sampled-counting step ({@see STEP}); 1 counts every report exactly (tests).
	 */
	public function __construct( string $storage_dir, int $step = self::STEP ) {
		$this->dir  = '' === $storage_dir ? '' : rtrim( $storage_dir, '/\\' ) . '/throttle/csp';
		$this->step = max( 1, $step );
	}

	/**
	 * Decide what to do with one report.
	 *
	 * @param string   $ip       Client IP ('' or 0.0.0.0, an unresolved address, is never limited so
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
		$vfile    = $this->file( 'v', $key );
		$vid      = sha1( 'v|' . $key );
		$ve       = $this->peek( $vfile )[ $vid ] ?? null;
		$live     = is_array( $ve ) && ( $now - (int) $ve[0] ) < $interval;

		if ( '' !== $ip && '0.0.0.0' !== $ip && ! $this->ip_pass( $ip, $now, ! $live ) ) {
			return 0; // Nothing about the violation has been touched.
		}

		if ( $live ) {
			if ( 1 !== random_int( 1, $this->step ) ) {
				return 0; // Counted one time in $step, by $step.
			}
		}
		return (int) $this->mutate( $vfile, function ( array &$entries ) use ( $vid, $interval, $now ): int {
			$e = $entries[ $vid ] ?? null;
			if ( is_array( $e ) && ( $now - (int) $e[0] ) < $interval ) {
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
		$file = $this->file( 'i', $ip );
		$id   = sha1( 'i|' . $ip );
		$e    = $this->peek( $file )[ $id ] ?? null;
		if ( is_array( $e ) && ( $now - (int) $e[0] ) < self::IP_WINDOW ) {
			if ( (int) $e[1] >= self::IP_LIMIT || ( $new_key && (int) $e[2] >= self::NEW_KEYS ) ) {
				return false; // Refused on a read alone.
			}
			if ( ! $new_key && 1 !== random_int( 1, $this->step ) ) {
				return true; // Not counted this time.
			}
		}
		return (bool) $this->mutate( $file, function ( array &$entries ) use ( $id, $now, $new_key ): bool {
			$e       = $entries[ $id ] ?? null;
			$created = false;
			if ( ! is_array( $e ) || ( $now - (int) $e[0] ) >= self::IP_WINDOW ) {
				if ( ! isset( $entries[ $id ] ) ) {
					self::make_room( $entries, $now );
				}
				$e       = array( $now, 0, 0 );
				$created = true;
			}
			if ( (int) $e[1] >= self::IP_LIMIT || ( $new_key && (int) $e[2] >= self::NEW_KEYS ) ) {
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
