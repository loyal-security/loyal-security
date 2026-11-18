<?php
/**
 * Flat-file ban + rate-limit state for the pre-WordPress WAF layer.
 *
 * The standalone prepend runs before WordPress (and thus before $wpdb is available), so
 * ban and rate state are kept in small files under the plugin's private storage dir. The
 * in-plugin BanStore (DB) syncs the authoritative ban list into `bans.json` here.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Waf;

use LoyalSecurity\Support\Ip;

defined( 'ABSPATH' ) || exit;

class FileStore {

	private string $dir;

	/** @var array<string, int>|null Cached ban map (ip => expiry epoch, 0 = permanent). */
	private ?array $bans = null;

	/** @var string[]|null Cached CIDR ban ranges. */
	private ?array $ban_ranges = null;

	/** @var array|null Sorted index of the ranges ({@see Ip::build_range_index()}), when the file has one. */
	private ?array $ban_index = null;

	/**
	 * @param string $dir Storage directory (created if missing).
	 */
	public function __construct( string $dir ) {
		$this->dir = rtrim( $dir, '/\\' );
		if ( ! is_dir( $this->dir ) ) {
			// phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- this WAF kernel class is shared with the pre-WordPress prepend bootstrapper; WP_Filesystem is unavailable there.
			@mkdir( $this->dir, 0750, true );
		}
		if ( ! is_dir( $this->dir . '/rate' ) ) {
			// phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- this WAF kernel class is shared with the pre-WordPress prepend bootstrapper; WP_Filesystem is unavailable there.
			@mkdir( $this->dir . '/rate', 0750, true );
		}
	}

	/* --------------------------------- Bans -------------------------------- */

	private function load_bans(): void {
		if ( null !== $this->bans ) {
			return;
		}
		$this->bans       = array();
		$this->ban_ranges = array();
		$this->ban_index  = null;
		$file             = $this->dir . '/bans.json';
		if ( ! is_file( $file ) ) {
			return;
		}
		$data = json_decode( (string) file_get_contents( $file ), true ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		if ( ! is_array( $data ) ) {
			return;
		}
		if ( isset( $data['ips'] ) && is_array( $data['ips'] ) ) {
			$this->bans = $data['ips'];
		}
		if ( isset( $data['ranges'] ) && is_array( $data['ranges'] ) ) {
			$this->ban_ranges = $data['ranges'];
		}
		if ( isset( $data['index']['v4'], $data['index']['v6'] ) && is_array( $data['index']['v4'] ) && is_array( $data['index']['v6'] ) ) {
			$this->ban_index = $data['index'];
		}
	}

	/**
	 * Is the IP currently banned (exact or CIDR, honouring expiry)? The ban file is keyed by the
	 * canonical spelling ({@see Ip::canonical()}), so the address is looked up in that spelling.
	 */
	public function is_banned( string $ip ): bool {
		$this->load_bans();
		$ip  = Ip::canonical( $ip );
		$now = time();

		if ( isset( $this->bans[ $ip ] ) ) {
			$exp = (int) $this->bans[ $ip ];
			if ( 0 === $exp || $exp > $now ) {
				return true;
			}
		}
		return $this->in_banned_range( $ip );
	}

	/**
	 * Is the IP inside a banned CIDR range? Binary search over the index written with the ban
	 * file; a file written by an older version (no index) falls back to checking each range.
	 */
	public function in_banned_range( string $ip ): bool {
		$this->load_bans();
		if ( ! $this->ban_ranges ) {
			return false;
		}
		// An IPv4-mapped address is matched as IPv4, against the IPv4 ranges.
		$ip = Ip::canonical( $ip );
		if ( null !== $this->ban_index ) {
			return Ip::in_range_index( $ip, $this->ban_index );
		}
		return Ip::in_ranges( $ip, $this->ban_ranges );
	}

	/**
	 * Persist the authoritative ban list (called by the WP-side BanStore on change).
	 *
	 * @param array<string, int> $ips    Map of ip => expiry epoch (0 = permanent).
	 * @param string[]           $ranges CIDR ranges (permanent).
	 */
	public function write_bans( array $ips, array $ranges = array() ): bool {
		$this->bans       = $ips;
		$this->ban_ranges = $ranges;
		$this->ban_index  = Ip::build_range_index( $ranges );
		return false !== file_put_contents( // phpcs:ignore WordPress.WP.AlternativeFunctions
			$this->dir . '/bans.json',
			json_encode( array( 'ips' => $ips, 'ranges' => $ranges, 'index' => $this->ban_index ) ),
			LOCK_EX
		);
	}

	/**
	 * Add (or extend) a temporary ban for a single IP, merged into `bans.json` under an exclusive
	 * lock so a concurrent reader/writer never loses it. Only the ip => expiry map is touched; the
	 * CIDR ranges and their index are read back and written out unchanged (a single IP never
	 * affects them), so this is cheap enough to run on the request path. A later expiry wins — an
	 * escalated ban never shortens one already in place, and a permanent ban (0) is left alone.
	 *
	 * Unlike {@see write_bans()} (the authoritative DB -> file sync), this is the pre-WordPress
	 * prepend adding a ban it detected itself; the WP side imports the matching event into the
	 * BanStore (DB) shortly after, so the ban survives the next authoritative re-sync.
	 *
	 * @param string $ip  Address to ban.
	 * @param int    $ttl Seconds to ban for (<= 0 is a no-op).
	 * @return bool True when the ban was written (or already covered by a longer/permanent one).
	 */
	public function add_ban( string $ip, int $ttl ): bool {
		$ip = Ip::canonical( $ip );
		if ( '' === $ip || $ttl <= 0 ) {
			return false;
		}
		$now  = $this->clock ?? time();
		$exp  = $now + $ttl;
		$file = $this->dir . '/bans.json';
		// phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors -- shared WAF kernel class; WP_Filesystem is unavailable in the pre-WordPress prepend.
		$fh = @fopen( $file, 'c+' );
		if ( ! $fh ) {
			return false;
		}
		@flock( $fh, LOCK_EX ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		$data = json_decode( (string) stream_get_contents( $fh ), true );
		$data = is_array( $data ) ? $data : array();
		$ips  = isset( $data['ips'] ) && is_array( $data['ips'] ) ? $data['ips'] : array();

		$cur = isset( $ips[ $ip ] ) ? (int) $ips[ $ip ] : null;
		// Already banned longer, or permanently: nothing to do.
		if ( 0 === $cur || ( null !== $cur && $cur >= $exp ) ) {
			@flock( $fh, LOCK_UN ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- shared WAF kernel class; WP_Filesystem is unavailable in the pre-WordPress prepend.
			fclose( $fh );
			return true;
		}

		$ips[ $ip ]     = $exp;
		$data['ips']    = $ips;
		$data['ranges'] = isset( $data['ranges'] ) && is_array( $data['ranges'] ) ? $data['ranges'] : array();
		if ( ! isset( $data['index'] ) ) {
			$data['index'] = Ip::build_range_index( $data['ranges'] );
		}

		ftruncate( $fh, 0 );
		rewind( $fh );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.json_encode_json_encode -- shared WAF kernel class; WP_Filesystem and wp_json_encode() are unavailable in the pre-WordPress prepend.
		$ok = false !== fwrite( $fh, (string) json_encode( $data ) );
		@flock( $fh, LOCK_UN ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- shared WAF kernel class; WP_Filesystem is unavailable in the pre-WordPress prepend.
		fclose( $fh );

		// Drop the cached ban map so a same-request is_banned() reflects this write.
		$this->bans      = null;
		$this->ban_index = null;
		return $ok;
	}

	/* ------------------------------ Rate limit ----------------------------- */

	/*
	 * Storage layout. Per-IP state lives in a FIXED set of bucket files, `rate/r<N>.json` for the
	 * request counters and `rate/q<N>.json` for the query-cardinality sets (N chosen by hash of
	 * the key), each holding at most a fixed number of per-IP entries (kept to roughly 16 KB per
	 * file so decoding one stays cheap). So one
	 * request costs one fopen + flock, and a flood from rotating addresses (IPv6) cannot create
	 * a file per address. Every IP still has its own entry and its own count. When a bucket is
	 * full, expired entries go first, then the entry with the smallest count (ties: the one
	 * expiring soonest): a new address is always counted (never let through uncounted), and an
	 * address near its limit is the last to be forgotten. Bans are kept elsewhere and are never
	 * evicted.
	 */

	/** Request-counter bucket files (`rate/r<N>.json`). */
	public const RATE_BUCKETS = 384;

	/** Per-IP request counters per bucket file (384 x 48 = 18,432 addresses tracked at once). */
	public const RATE_BUCKET_ENTRIES = 48;

	/** Query-cardinality bucket files (`rate/q<N>.json`). */
	public const QC_BUCKETS = 512;

	/** Byte budget for one query-cardinality bucket file; sets how many IPs one file holds. */
	public const QC_FILE_BUDGET = 14336;

	/** Time slots per rate window: a 60 s window counts in 3 s slots. */
	public const RATE_SLOTS = 20;

	/** Clock override for tests (null = time()). */
	private ?int $clock = null;

	/**
	 * Fix the clock (tests only; null restores time()).
	 */
	public function set_clock( ?int $now ): void {
		$this->clock = $now;
	}

	/**
	 * Record a hit for an IP and report whether it now exceeds the limit within the window.
	 *
	 * Sliding window counted in RATE_SLOTS slots of window/RATE_SLOTS seconds (at least 1 s).
	 * A slot is counted while any second of it is still inside the window, so the count can only
	 * be too high, by the requests of part of one slot at the window's far edge, never too low:
	 * a burst of $limit + 1 requests is always caught. Each entry stores its slot size; when the
	 * configured window changes, that entry starts over instead of mixing two slot sizes.
	 *
	 * @param string $ip     Client IP (or any key, e.g. 'ddos:<ip>').
	 * @param int    $limit  Max requests within the window.
	 * @param int    $window Window length in seconds.
	 * @return array{exceeded:bool,count:int}
	 */
	public function hit_rate( string $ip, int $limit, int $window ): array {
		// One counter per address whatever its spelling (a namespaced key is left as it is).
		$count = $this->count_window( Ip::canonical( $ip ), $window );
		if ( null === $count ) {
			return array( 'exceeded' => false, 'count' => 0 );
		}
		return array( 'exceeded' => $count > $limit, 'count' => $count );
	}

	/**
	 * Burst-shield counter. Identical sliding-window counting to {@see hit_rate()} but on its
	 * own key namespace, so a short burst window (e.g. 60 requests in 10 s) is tracked wholly
	 * independently of the steady-state request rate (e.g. 240 in 60 s) for the same IP — one
	 * never consumes or resets the other. Used by the Optimized-Mode prepend's DDoS shield, the
	 * pre-WordPress mirror of Standard Mode's {@see \LoyalSecurity\Modules\Firewall\DdosShield}.
	 *
	 * @param string $ip     Client IP.
	 * @param int    $burst  Max requests within the window.
	 * @param int    $window Window length in seconds.
	 * @return array{exceeded:bool,count:int}
	 */
	public function hit_burst( string $ip, int $burst, int $window ): array {
		$count = $this->count_window( 'burst|' . Ip::canonical( $ip ), $window );
		if ( null === $count ) {
			return array( 'exceeded' => false, 'count' => 0 );
		}
		return array( 'exceeded' => $count > $burst, 'count' => $count );
	}

	/**
	 * Record one DDoS offence (a ban moment) for an IP and report how many it has had within
	 * $window seconds, this one included. Drives the escalating ban length: a repeat offender
	 * inside the window is banned for longer (base x multiplier^(offences-1), capped) with no
	 * growth in stored state beyond the shared rate buckets. Called once per ban, never per
	 * request. Returns at least 1.
	 *
	 * @param string $ip     Client IP.
	 * @param int    $window Memory window in seconds (how long repeat offences compound).
	 * @return int Offence count within the window (>= 1).
	 */
	public function record_ddos_offense( string $ip, int $window ): int {
		$count = $this->count_window( 'ddosesc|' . Ip::canonical( $ip ), max( 1, $window ) );
		return null === $count ? 1 : max( 1, $count );
	}

	/**
	 * Sliding-window request counter shared by {@see hit_rate()} and {@see hit_burst()}: records
	 * one hit for $key and returns the number of hits still inside $window, or null when the
	 * bucket file cannot be opened (fail open). See the storage-layout note above.
	 *
	 * @param string $key    Bucket key (an IP, or a namespaced key such as 'burst|<ip>').
	 * @param int    $window Window length in seconds.
	 * @return int|null
	 */
	private function count_window( string $key, int $window ): ?int {
		$window = max( 1, $window );
		$res    = max( 1, (int) ceil( $window / self::RATE_SLOTS ) );
		return $this->with_bucket(
			'r',
			$key,
			self::RATE_BUCKETS,
			self::RATE_BUCKET_ENTRIES,
			static function ( array $entry, int $now ) use ( $window, $res ): array {
				$cur    = intdiv( $now, $res );
				$cutoff = $now - $window;
				$slots  = array();
				// Slots are stored as offsets back from the newest slot ('b'), keeping keys short.
				if ( $res === (int) ( $entry['r'] ?? 0 ) ) {
					$base = (int) ( $entry['b'] ?? $cur );
					foreach ( (array) ( $entry['d'] ?? array() ) as $off => $n ) {
						$slot = $base - (int) $off;
						if ( ( $slot + 1 ) * $res - 1 > $cutoff ) {
							$slots[ $cur - $slot ] = (int) $n;
						}
					}
				}
				$slots[0] = ( $slots[0] ?? 0 ) + 1;
				return array(
					array( 'e' => $now + $window, 'r' => $res, 'b' => $cur, 'd' => (object) $slots ),
					(int) array_sum( $slots ),
				);
			}
		);
	}

	/**
	 * Open, lock and update one key's entry in its bucket file.
	 *
	 * @param string   $kind        'r' (rate) or 'q' (query cardinality).
	 * @param string   $key         IP or other key.
	 * @param int      $buckets     Number of bucket files of this kind.
	 * @param int      $max_entries Entries per bucket.
	 * @param callable $fn          fn( array $entry, int $now ): array{0: array, 1: int} — the
	 *                              new entry (with 'e' = when it expires) and the current count.
	 * @return int|null The count, or null when the file cannot be opened (fail open, as before).
	 */
	private function with_bucket( string $kind, string $key, int $buckets, int $max_entries, callable $fn ) {
		$hash = sha1( $kind . '|' . $key );
		$file = $this->dir . '/rate/' . $kind . ( hexdec( substr( $hash, 0, 5 ) ) % max( 1, $buckets ) ) . '.json';
		$fh   = @fopen( $file, 'c+' ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors
		if ( ! $fh ) {
			return null;
		}
		@flock( $fh, LOCK_EX ); // phpcs:ignore WordPress.PHP.NoSilencedErrors

		$entries = json_decode( (string) stream_get_contents( $fh ), true );
		$entries = is_array( $entries ) ? $entries : array();
		$now     = $this->clock ?? time();
		$id      = substr( $hash, 5, 16 );

		if ( ! isset( $entries[ $id ] ) && count( $entries ) >= $max_entries ) {
			foreach ( $entries as $k => $e ) {
				if ( (int) ( $e['e'] ?? 0 ) < $now ) {
					unset( $entries[ $k ] );
				}
			}
			while ( count( $entries ) >= $max_entries ) {
				// The entry with the smallest count goes (ties: the one expiring soonest), so a
				// swarm of one-request addresses evicts each other, never an address that is
				// close to or over its limit.
				$victim = null;
				$best   = array( PHP_INT_MAX, PHP_INT_MAX );
				foreach ( $entries as $k => $e ) {
					$rank = array( (int) ( $e['n'] ?? 0 ), (int) ( $e['e'] ?? 0 ) );
					if ( $rank < $best ) {
						$best   = $rank;
						$victim = $k;
					}
				}
				unset( $entries[ $victim ] );
			}
		}

		$entry = isset( $entries[ $id ] ) && is_array( $entries[ $id ] ) ? $entries[ $id ] : array( 'e' => 0, 'd' => array() );
		list( $entry, $result ) = $fn( $entry, $now );
		$entry['n']             = (int) $result;
		$entries[ $id ]         = $entry;

		ftruncate( $fh, 0 );
		rewind( $fh );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.json_encode_json_encode -- this WAF kernel class is shared with the pre-WordPress prepend bootstrapper; WP_Filesystem and wp_json_encode() are unavailable there.
		fwrite( $fh, (string) json_encode( $entries ) );
		@flock( $fh, LOCK_UN ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- this WAF kernel class is shared with the pre-WordPress prepend bootstrapper; WP_Filesystem is unavailable there.
		fclose( $fh );

		return $result;
	}

	/**
	 * Record a distinct signature for an IP within a window and report whether the IP has now
	 * accumulated more than $max DISTINCT signatures — not a request count like hit_rate(), a
	 * count of how many different combinations it's tried. Built for faceted-search/archive-page
	 * abuse: a bot walking every filter combination on a shop page looks nothing like a volume
	 * spike (each individual combination might be requested only once), so a plain rate limit
	 * misses it entirely; tracking the SET of distinct combinations catches it directly.
	 *
	 * Stored in the `rate/q<N>.json` bucket files (see the storage layout above), one entry per
	 * IP holding a short signature-hash => last-seen map.
	 *
	 * @return array{exceeded:bool,count:int}
	 */
	public function hit_distinct( string $ip, string $signature, int $max, int $window ): array {
		if ( '' === $signature ) {
			return array( 'exceeded' => false, 'count' => 0 );
		}
		$window = max( 1, $window );
		$max    = max( 1, $max );
		$keep   = $max + 10;
		// 8 hex characters of the signature's hash; stored as "hash": age-in-seconds.
		$sig = 's' . substr( sha1( $signature ), 0, 8 );
		// About 16 bytes per stored signature: as many IPs per file as fit the byte budget.
		$per_file = max( 2, intdiv( self::QC_FILE_BUDGET, 16 * $keep + 60 ) );
		$retry    = 0;
		$count    = $this->with_bucket(
			'q',
			Ip::canonical( $ip ),
			self::QC_BUCKETS,
			$per_file,
			static function ( array $entry, int $now ) use ( $sig, $keep, $max, $window, &$retry ): array {
				// Ages are stored relative to the last write ('b'); rebuild last-seen times,
				// prune anything outside the window, then record/refresh this signature.
				$base = (int) ( $entry['b'] ?? $now );
				$seen = array();
				foreach ( (array) ( $entry['d'] ?? array() ) as $s => $age ) {
					$ts = $base - (int) $age;
					if ( $ts > $now - $window ) {
						$seen[ (string) $s ] = $ts;
					}
				}
				// Buckets written before this rule (or with a higher limit) may hold more than $max: keep
				// the newest $max, so such an IP can drain instead of staying over the limit for good.
				if ( count( $seen ) > $max ) {
					arsort( $seen );
					$seen = array_slice( $seen, 0, $max, true );
				}
				// A request that would take the IP over the limit is reported but NOT recorded:
				// a blocked client that keeps retrying must not keep its own block alive, so the
				// window drains from the last request that was let through.
				if ( ! isset( $seen[ $sig ] ) && count( $seen ) >= $max ) {
					$ages = array();
					$last = 0;
					foreach ( $seen as $s => $ts ) {
						$ages[ $s ] = $base - $ts;
						$last       = max( $last, $ts );
					}
					// Seconds until enough of the oldest counted requests leave the window for one more to fit.
					$oldest_first = array_values( $seen );
					sort( $oldest_first );
					$retry = max( 1, $oldest_first[ count( $oldest_first ) - $max ] + $window - $now );
					return array( array( 'e' => $last + $window, 'b' => $base, 'd' => $ages ), count( $seen ) + 1 );
				}
				$seen[ $sig ] = $now;

				// Only the crossing of $max matters, so a few more than $max are kept, newest
				// first; the count then stays above $max while the IP keeps going.
				if ( count( $seen ) > $keep ) {
					arsort( $seen );
					$seen = array_slice( $seen, 0, $keep, true );
				}
				$ages = array();
				foreach ( $seen as $s => $ts ) {
					$ages[ $s ] = $now - $ts;
				}
				return array( array( 'e' => $now + $window, 'b' => $now, 'd' => $ages ), count( $seen ) );
			}
		);
		if ( null === $count ) {
			return array( 'exceeded' => false, 'count' => 0 );
		}
		return array( 'exceeded' => $count > $max, 'count' => $count, 'retry' => $retry );
	}

	/**
	 * Garbage-collect rate state (hourly WP-Cron): drop expired entries from the bucket files,
	 * and delete per-IP files left by versions before 1.5.4 once they are $max_age old (their
	 * counts simply restart in the buckets).
	 */
	public function gc_rate( int $max_age = 3600 ): void {
		$now   = $this->clock ?? time();
		$files = glob( $this->dir . '/rate/*.json' );
		if ( ! $files ) {
			return;
		}
		foreach ( $files as $f ) {
			if ( ! preg_match( '/^[rq]\d+\.json$/', basename( $f ) ) ) {
				if ( ( $now - (int) @filemtime( $f ) ) > $max_age ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors
					// phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.unlink_unlink -- this WAF kernel class is shared with the pre-WordPress prepend bootstrapper; WP_Filesystem is unavailable there.
					@unlink( $f );
				}
				continue;
			}
			$fh = @fopen( $f, 'c+' ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors
			if ( ! $fh ) {
				continue;
			}
			@flock( $fh, LOCK_EX ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			$entries = json_decode( (string) stream_get_contents( $fh ), true );
			$entries = is_array( $entries ) ? $entries : array();
			$live    = array_filter( $entries, static fn( $e ) => is_array( $e ) && (int) ( $e['e'] ?? 0 ) >= $now );
			if ( count( $live ) !== count( $entries ) ) {
				ftruncate( $fh, 0 );
				rewind( $fh );
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.json_encode_json_encode -- this WAF kernel class is shared with the pre-WordPress prepend bootstrapper; WP_Filesystem and wp_json_encode() are unavailable there.
				fwrite( $fh, (string) json_encode( $live ) );
			}
			@flock( $fh, LOCK_UN ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- this WAF kernel class is shared with the pre-WordPress prepend bootstrapper; WP_Filesystem is unavailable there.
			fclose( $fh );
		}
	}

	/**
	 * Garbage-collect bot-verification verdicts: drop those past their TTL (they would be
	 * re-checked anyway), then the oldest beyond $max_files. Each IP that claims a crawler's
	 * user agent leaves one small file, so spoofed claims from many addresses must not pile up.
	 *
	 * @param int $ttl       Seconds a verdict stays valid.
	 * @param int $max_files Most verdict files kept.
	 * @return int Files deleted.
	 */
	public function gc_bot_verdicts( int $ttl, int $max_files = 5000 ): int {
		$files = glob( $this->dir . '/verified-bots/*.json' );
		if ( ! $files ) {
			return 0;
		}
		$now   = time();
		$ages  = array();
		$gone  = 0;
		foreach ( $files as $f ) {
			if ( 'pending.json' === basename( $f ) ) {
				continue;
			}
			$mtime = (int) @filemtime( $f ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			if ( ( $now - $mtime ) > $ttl ) {
				// phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.unlink_unlink -- this WAF kernel class is shared with the pre-WordPress prepend bootstrapper; WP_Filesystem is unavailable there.
				$gone += @unlink( $f ) ? 1 : 0;
			} else {
				$ages[ $f ] = $mtime;
			}
		}
		if ( count( $ages ) > $max_files ) {
			asort( $ages );
			foreach ( array_slice( array_keys( $ages ), 0, count( $ages ) - $max_files ) as $f ) {
				// phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.unlink_unlink -- this WAF kernel class is shared with the pre-WordPress prepend bootstrapper; WP_Filesystem is unavailable there.
				$gone += @unlink( $f ) ? 1 : 0;
			}
		}
		return $gone;
	}

	/* --------------------------- Bot verification --------------------------- */

	/**
	 * Cached forward-confirmed-DNS verdict for an IP claiming to be a known good bot, or null if
	 * never checked, checked for another bot, or the cache entry has aged past $ttl. Pure read, no
	 * I/O beyond one file — the actual DNS lookup never happens here or anywhere in either mode's
	 * per-request inspection path; only a periodic WP-Cron job (Standard Mode only, registered
	 * unconditionally regardless of WAF mode) ever calls {@see store_bot_verdict()}.
	 *
	 * A verdict belongs to the bot GROUP it was made for (KAN-141): an address that proved to be
	 * Google's must not verify a User-Agent that claims Bing, so a lookup names the group and only a
	 * verdict stored for that group counts. A verdict stored without a group (cache files written
	 * before KAN-141) answers no group lookup at all, so it verifies nothing new: the address is
	 * simply asked again.
	 *
	 * @param string $ip    Client address.
	 * @param int    $ttl   Seconds a verdict stays valid.
	 * @param string $group Group the claim is for (see BotSignatures::verdict_group()). Empty asks "is this
	 *                      address verified for ANY bot" (no bot claimed, an exemption by address only: Pro's
	 *                      Under Attack challenge), where a verdict without a group still counts as before.
	 */
	public function bot_verdict( string $ip, int $ttl, string $group = '' ): ?bool {
		$file = $this->dir . '/verified-bots/' . sha1( $ip ) . '.json';
		if ( ! is_file( $file ) ) {
			return null;
		}
		$data = json_decode( (string) file_get_contents( $file ), true ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		if ( ! is_array( $data ) ) {
			return null;
		}
		$now    = time();
		$fresh  = static function ( $one ) use ( $now, $ttl ): bool {
			return is_array( $one ) && isset( $one['checked_at'], $one['verified'] ) && ( $now - (int) $one['checked_at'] ) <= $ttl;
		};
		$groups = isset( $data['groups'] ) && is_array( $data['groups'] ) ? $data['groups'] : array();
		if ( '' !== $group ) {
			$one = $groups[ $group ] ?? null;
			return $fresh( $one ) ? (bool) $one['verified'] : null;
		}
		$seen = null;
		foreach ( array_merge( array( $data ), array_values( $groups ) ) as $one ) {
			if ( $fresh( $one ) ) {
				if ( $one['verified'] ) {
					return true;
				}
				$seen = false;
			}
		}
		return $seen;
	}

	/**
	 * Persist a bot-verification verdict for one bot group. Called only from the periodic verification
	 * cron — never from request-inspection code in either mode. Verdicts of other groups for the same
	 * address are kept (at most 8, the newest); a file written before KAN-141 (a verdict with no group)
	 * is replaced, not carried over.
	 *
	 * @param string $ip       Client address.
	 * @param bool   $verified Whether the forward-confirmed check passed.
	 * @param string $group    Group it was made for. Empty writes the old group-less form (kept for callers
	 *                         that predate KAN-141: it answers only the any-bot lookup).
	 */
	public function store_bot_verdict( string $ip, bool $verified, string $group = '' ): void {
		$dir = $this->dir . '/verified-bots';
		if ( ! is_dir( $dir ) ) {
			// phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- shared with the pre-WordPress prepend; WP_Filesystem is unavailable there.
			@mkdir( $dir, 0750, true );
		}
		$file = $dir . '/' . sha1( $ip ) . '.json';
		if ( '' === $group ) {
			$record = array( 'verified' => $verified, 'checked_at' => time() );
		} else {
			$groups = array();
			if ( is_file( $file ) ) {
				$old = json_decode( (string) file_get_contents( $file ), true ); // phpcs:ignore WordPress.WP.AlternativeFunctions
				if ( is_array( $old ) && isset( $old['groups'] ) && is_array( $old['groups'] ) ) {
					$groups = $old['groups'];
				}
			}
			$groups[ $group ] = array( 'verified' => $verified, 'checked_at' => time() );
			if ( count( $groups ) > 8 ) {
				uasort( $groups, static fn( $a, $b ) => (int) ( $b['checked_at'] ?? 0 ) <=> (int) ( $a['checked_at'] ?? 0 ) );
				$groups = array_slice( $groups, 0, 8, true );
			}
			$record = array( 'groups' => $groups );
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- shared with the pre-WordPress prepend; WP_Filesystem is unavailable there.
		file_put_contents( $file, (string) json_encode( $record ), LOCK_EX );
	}

	/**
	 * Queue an IP + matched-signature pair for background verification, deduped and bounded.
	 * Cheap and synchronous (one small locked file) — safe to call from the request path in
	 * both modes. The actual DNS lookup happens later, off the request path.
	 */
	/**
	 * @param string        $ip        Claimant IP.
	 * @param string        $signature UA signature that matched (for logging/display only).
	 * @param array<string> $suffixes  Trusted PTR-hostname suffixes to verify against — resolved
	 *                                 by the caller (builtin {@see BotSignatures::suffixes_for()}
	 *                                 or an admin-provided custom suffix), snapshotted here rather
	 *                                 than re-resolved by the verification cron, so a rule edited
	 *                                 or deleted between queuing and verification can't change
	 *                                 what an already-queued claim gets checked against.
	 * @param string        $group     Group the verdict will be stored for (see BotSignatures::verdict_group());
	 *                                 empty lets the cron derive it from $signature, as for an entry queued
	 *                                 before KAN-141.
	 */
	public function queue_bot_verification( string $ip, string $signature, array $suffixes = array(), string $group = '' ): void {
		$dir = $this->dir . '/verified-bots';
		if ( ! is_dir( $dir ) ) {
			// phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- shared with the pre-WordPress prepend; WP_Filesystem is unavailable there.
			@mkdir( $dir, 0750, true );
		}
		$file = $dir . '/pending.json';
		$fh   = @fopen( $file, 'c+' ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors
		if ( ! $fh ) {
			return;
		}
		@flock( $fh, LOCK_EX ); // phpcs:ignore WordPress.PHP.NoSilencedErrors

		$raw   = stream_get_contents( $fh );
		$queue = json_decode( (string) $raw, true );
		if ( ! is_array( $queue ) ) {
			$queue = array();
		}
		// Bound the queue so a burst of spoofed "good bot" UAs can't grow this file unbounded —
		// worst case some claims wait for the next cron run's next-200 batch to be queued.
		if ( ! isset( $queue[ $ip ] ) && count( $queue ) < 200 ) {
			$queue[ $ip ] = array( 'signature' => $signature, 'suffixes' => array_values( $suffixes ), 'queued_at' => time() );
			if ( '' !== $group ) {
				$queue[ $ip ]['group'] = $group;
			}
		}

		ftruncate( $fh, 0 );
		rewind( $fh );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- shared with the pre-WordPress prepend; WP_Filesystem is unavailable there.
		fwrite( $fh, (string) json_encode( $queue ) );
		@flock( $fh, LOCK_UN ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- shared with the pre-WordPress prepend; WP_Filesystem is unavailable there.
		fclose( $fh );
	}

	/**
	 * Pop up to $max queued IPs pending bot verification (removes them from the queue as
	 * returned — the caller verifies each and stores its own verdict). Standard-Mode-cron-only.
	 *
	 * @return array<string, array{signature:string,suffixes:array<string>,queued_at:int,group?:string}>
	 */
	public function pop_pending_bot_verifications( int $max = 20 ): array {
		$file = $this->dir . '/verified-bots/pending.json';
		$fh   = @fopen( $file, 'c+' ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors
		if ( ! $fh ) {
			return array();
		}
		@flock( $fh, LOCK_EX ); // phpcs:ignore WordPress.PHP.NoSilencedErrors

		$raw   = stream_get_contents( $fh );
		$queue = json_decode( (string) $raw, true );
		if ( ! is_array( $queue ) ) {
			$queue = array();
		}
		$batch = array_slice( $queue, 0, $max, true );
		$rest  = array_diff_key( $queue, $batch );

		ftruncate( $fh, 0 );
		rewind( $fh );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- shared with the pre-WordPress prepend; WP_Filesystem is unavailable there.
		fwrite( $fh, (string) json_encode( $rest ) );
		@flock( $fh, LOCK_UN ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- shared with the pre-WordPress prepend; WP_Filesystem is unavailable there.
		fclose( $fh );

		return $batch;
	}

	/**
	 * Put entries popped by {@see pop_pending_bot_verifications()} back at the FRONT of the queue, in their
	 * order (the cron stopped before reaching them: its time budget ran out). An address queued again in
	 * the meantime keeps its newer entry; the queue stays bounded at 200.
	 *
	 * @param array<string, array> $entries As popped.
	 */
	public function requeue_bot_verifications( array $entries ): void {
		if ( ! $entries ) {
			return;
		}
		$dir = $this->dir . '/verified-bots';
		if ( ! is_dir( $dir ) ) {
			// phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- shared with the pre-WordPress prepend; WP_Filesystem is unavailable there.
			@mkdir( $dir, 0750, true );
		}
		$fh = @fopen( $dir . '/pending.json', 'c+' ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors
		if ( ! $fh ) {
			return;
		}
		@flock( $fh, LOCK_EX ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		$queue = json_decode( (string) stream_get_contents( $fh ), true );
		if ( ! is_array( $queue ) ) {
			$queue = array();
		}
		$queue = array_slice( array_merge( $entries, $queue ), 0, 200, true );
		ftruncate( $fh, 0 );
		rewind( $fh );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- shared with the pre-WordPress prepend; WP_Filesystem is unavailable there.
		fwrite( $fh, (string) json_encode( $queue ) );
		@flock( $fh, LOCK_UN ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- shared with the pre-WordPress prepend; WP_Filesystem is unavailable there.
		fclose( $fh );
	}
}
