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

	/** @var array<string, int>|null Cached throttle map (ip => expiry epoch), read with the ban file. */
	private ?array $throttled = null;

	/** Throttles that were NOT earned at high impact (ip => expiry): see {@see add_throttle()}. */
	private ?array $throttled_soft = null;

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

	/**
	 * The files of one directory whose names start with $prefix and end with $suffix, as full paths in
	 * name order. Replaces glob(), which reads `[`, `]`, `*`, `?` and `{` in the directory part as pattern
	 * characters, so an uploads path containing one gave an empty or a wrong list (KAN-142). Like
	 * glob( '*' ), names starting with a dot are left out. The same rules as Support\Filesystem::children(),
	 * which this class cannot use: it also runs in the copy loaded before WordPress.
	 *
	 * @param string $dir    Directory.
	 * @param string $prefix Required start of the name.
	 * @param string $suffix Required end of the name.
	 * @return string[]
	 */
	public static function files_in( string $dir, string $prefix = '', string $suffix = '' ): array {
		$dir = rtrim( $dir, '/\\' );
		$out = array();
		if ( '' === $dir || ! is_dir( $dir ) ) {
			return $out;
		}
		try {
			foreach ( new \DirectoryIterator( $dir ) as $entry ) {
				$name = $entry->getFilename();
				if ( $entry->isDot() || '.' === $name[0] || ! $entry->isFile() ) {
					continue;
				}
				if ( ( '' !== $prefix && 0 !== strpos( $name, $prefix ) )
					|| ( '' !== $suffix && ( strlen( $name ) < strlen( $prefix ) + strlen( $suffix ) || 0 !== substr_compare( $name, $suffix, -strlen( $suffix ) ) ) ) ) {
					continue;
				}
				$out[] = $dir . '/' . $name;
			}
		} catch ( \Throwable $e ) {
			unset( $e );
			return array();
		}
		sort( $out, SORT_STRING );
		return $out;
	}

	/* --------------------------------- Bans -------------------------------- */

	private function load_bans(): void {
		if ( null !== $this->bans ) {
			return;
		}
		$this->bans       = array();
		$this->ban_ranges = array();
		$this->ban_index  = null;
		$this->throttled      = array();
		$this->throttled_soft = array();
		$file                 = $this->dir . '/bans.json';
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
		if ( isset( $data['thr'] ) && is_array( $data['thr'] ) ) {
			$this->throttled = $data['thr'];
		}
		if ( isset( $data['thl'] ) && is_array( $data['thl'] ) ) {
			$this->throttled_soft = $data['thl'];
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
		// The throttle list shares this file (one read per request covers both) and is not part of the authoritative ban
		// list, so a re-sync from the database must carry it over, minus what has ended. Read and written under ONE lock, so
		// a throttle added meanwhile is not lost.
		$file = $this->dir . '/bans.json';
		// phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors -- shared WAF kernel class; WP_Filesystem is unavailable in the pre-WordPress prepend.
		$fh = @fopen( $file, 'c+' );
		if ( ! $fh ) {
			return false;
		}
		@flock( $fh, LOCK_EX ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		$thr = array();
		$thl = array();
		$old = json_decode( (string) stream_get_contents( $fh ), true );
		if ( is_array( $old ) && isset( $old['thr'] ) && is_array( $old['thr'] ) ) {
			$now = time();
			foreach ( $old['thr'] as $ip => $exp ) {
				if ( (int) $exp > $now ) {
					$thr[ (string) $ip ] = (int) $exp;
					if ( isset( $old['thl'][ $ip ] ) && (int) $old['thl'][ $ip ] > $now ) {
						$thl[ (string) $ip ] = (int) $old['thl'][ $ip ];
					}
				}
			}
		}
		$out = array( 'ips' => $ips, 'ranges' => $ranges, 'index' => $this->ban_index );
		if ( $thr ) {
			$out['thr'] = $thr;
		}
		if ( $thl ) {
			$out['thl'] = $thl;
		}
		$this->throttled      = $thr;
		$this->throttled_soft = $thl;
		ftruncate( $fh, 0 );
		rewind( $fh );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.json_encode_json_encode -- shared WAF kernel class; WP_Filesystem and wp_json_encode() are unavailable in the pre-WordPress prepend.
		$ok = false !== fwrite( $fh, (string) json_encode( $out ) );
		@flock( $fh, LOCK_UN ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- shared WAF kernel class; WP_Filesystem is unavailable in the pre-WordPress prepend.
		fclose( $fh );
		return $ok;
	}

	/**
	 * Is the address throttled right now? A throttle is the answer to a burst from an address that real customers are
	 * probably behind: instead of a ban it gets a much tighter request rate for a while (see {@see Impact}). Read from the
	 * same file, and in the same read, as the ban check, so it costs nothing extra on a request.
	 *
	 * @param string $ip Client address.
	 */
	public function is_throttled( string $ip ): bool {
		$this->load_bans();
		$ip = Ip::canonical( $ip );
		return isset( $this->throttled[ $ip ] ) && (int) $this->throttled[ $ip ] > ( $this->clock ?? time() );
	}

	/**
	 * Whether the address is throttled but was NOT put there for high impact (a visitor who answered the browser check, or
	 * an API call from a medium-impact address): such an address is not treated as one real customers are behind, so a bot
	 * sharing it is not spared by it. A throttle written by an older kernel has no such mark, so it counts as high.
	 *
	 * @param string $ip Client address.
	 */
	public function is_soft_throttle( string $ip ): bool {
		$this->load_bans();
		$ip = Ip::canonical( $ip );
		return $this->is_throttled( $ip ) && isset( $this->throttled_soft[ $ip ] ) && (int) $this->throttled_soft[ $ip ] > ( $this->clock ?? time() );
	}

	/**
	 * Throttle an address for a while, merged into `bans.json` under the same lock as a ban. A later end wins; an
	 * address that is already banned is left alone (a ban is stronger). At most a few thousand entries are kept: when the
	 * list is full the ones ending soonest go first.
	 *
	 * A SOFT throttle (`$soft`) is the tight rate without the claim that real customers are behind the address: it never
	 * downgrades a throttle earned at high impact, and a later high-impact throttle upgrades it.
	 *
	 * @param string $ip   Address.
	 * @param int    $ttl  Seconds (<= 0 is a no-op).
	 * @param bool   $soft Not earned at high impact.
	 * @return bool True when the throttle is in place.
	 */
	public function add_throttle( string $ip, int $ttl, bool $soft = false ): bool {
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
		$thr  = isset( $data['thr'] ) && is_array( $data['thr'] ) ? $data['thr'] : array();
		$thl  = isset( $data['thl'] ) && is_array( $data['thl'] ) ? $data['thl'] : array();
		foreach ( $thr as $k => $e ) {
			if ( (int) $e <= $now ) {
				unset( $thr[ $k ] );
			}
		}
		foreach ( $thl as $k => $e ) {
			if ( ! isset( $thr[ $k ] ) || (int) $e <= $now ) {
				unset( $thl[ $k ] );
			}
		}
		$ok = true;
		// A throttle is renewed only when less than half of it is left: while a flood lasts the same address trips the
		// burst limit every few seconds, and rewriting the ban file each time would cost more than the flood it answers
		// (and every reader of that file would meet it half-written).
		$was_high = isset( $thr[ $ip ] ) && ! isset( $thl[ $ip ] );
		// Already throttled for high impact: a soft throttle leaves that exactly as it is.
		$need = ! ( $soft && $was_high ) && ( ! isset( $thr[ $ip ] ) || (int) $thr[ $ip ] < $now + intdiv( $ttl, 2 ) || ( ! $soft && isset( $thl[ $ip ] ) ) );
		if ( $need ) {
			$thr[ $ip ] = max( $exp, isset( $thr[ $ip ] ) ? (int) $thr[ $ip ] : 0 );
			if ( $soft ) {
				$thl[ $ip ] = $thr[ $ip ];
			} else {
				unset( $thl[ $ip ] );
			}
			if ( count( $thr ) > self::THROTTLE_MAX ) {
				asort( $thr );
				$thr = array_slice( $thr, -self::THROTTLE_MAX, null, true );
				$thl = array_intersect_key( $thl, $thr );
			}
			$data['thr'] = $thr;
			if ( $thl ) {
				$data['thl'] = $thl;
			} else {
				unset( $data['thl'] );
			}
			$data['ips']    = isset( $data['ips'] ) && is_array( $data['ips'] ) ? $data['ips'] : array();
			$data['ranges'] = isset( $data['ranges'] ) && is_array( $data['ranges'] ) ? $data['ranges'] : array();
			if ( ! isset( $data['index'] ) ) {
				$data['index'] = Ip::build_range_index( $data['ranges'] );
			}
			ftruncate( $fh, 0 );
			rewind( $fh );
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.json_encode_json_encode -- shared WAF kernel class; WP_Filesystem and wp_json_encode() are unavailable in the pre-WordPress prepend.
			$ok = false !== fwrite( $fh, (string) json_encode( $data ) );
		}
		@flock( $fh, LOCK_UN ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- shared WAF kernel class; WP_Filesystem is unavailable in the pre-WordPress prepend.
		fclose( $fh );
		$this->bans           = null;
		$this->ban_index      = null;
		$this->throttled      = null;
		$this->throttled_soft = null;
		return $ok;
	}

	/** Most addresses throttled at once. */
	public const THROTTLE_MAX = 2000;

	/**
	 * Lift a throttle (the owner turned down the ban that came with it).
	 *
	 * @param string $ip Address.
	 * @return bool True when the address is not throttled afterwards.
	 */
	public function remove_throttle( string $ip ): bool {
		$ip   = Ip::canonical( $ip );
		$file = $this->dir . '/bans.json';
		if ( '' === $ip || ! is_file( $file ) ) {
			return true;
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors -- shared WAF kernel class; WP_Filesystem is unavailable in the pre-WordPress prepend.
		$fh = @fopen( $file, 'c+' );
		if ( ! $fh ) {
			return false;
		}
		@flock( $fh, LOCK_EX ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		$data = json_decode( (string) stream_get_contents( $fh ), true );
		if ( is_array( $data ) && isset( $data['thr'][ $ip ] ) ) {
			unset( $data['thr'][ $ip ], $data['thl'][ $ip ] );
			if ( ! $data['thr'] ) {
				unset( $data['thr'] );
			}
			if ( isset( $data['thl'] ) && ! $data['thl'] ) {
				unset( $data['thl'] );
			}
			ftruncate( $fh, 0 );
			rewind( $fh );
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.json_encode_json_encode -- shared WAF kernel class; WP_Filesystem and wp_json_encode() are unavailable in the pre-WordPress prepend.
			fwrite( $fh, (string) json_encode( $data ) );
		}
		@flock( $fh, LOCK_UN ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- shared WAF kernel class; WP_Filesystem is unavailable in the pre-WordPress prepend.
		fclose( $fh );
		$this->bans           = null;
		$this->ban_index      = null;
		$this->throttled      = null;
		$this->throttled_soft = null;
		return true;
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

	/* ----------------------------- Impact sets ----------------------------- */

	/** Most addresses one impact set keeps. */
	public const IMPACT_MAX = 5000;

	/** Most different users kept per address in the seen-users set. */
	public const IMPACT_USERS_PER_ADDRESS = 8;

	/**
	 * Remember a fact about an address for a while, under a keyed hash of it (never the address): that an order was placed
	 * from it (`cust`) or that a signed-in user was seen from it (`seen`, with the user). Written by the WordPress side at
	 * most when a pass is renewed or a checkout completes, never on an ordinary request. A locked read-modify-write of one
	 * small file; when the set is full the entries ending soonest go first.
	 *
	 * @param string $kind `cust` or `seen`.
	 * @param string $ip   Client address.
	 * @param string $key  Site key the address is hashed with.
	 * @param int    $ttl  Seconds to remember it.
	 * @param int    $user User id for `seen` (0 for `cust`).
	 * @return bool
	 */
	public function impact_note( string $kind, string $ip, string $key, int $ttl, int $user = 0 ): bool {
		if ( '' === $key || '' === Ip::canonical( $ip ) ) {
			return false;
		}
		return $this->impact_note_id( $kind, Impact::address_key( $ip, $key ), $ttl, $user > 0 ? substr( hash_hmac( 'sha256', 'u' . $user, $key ), 0, 8 ) : '' );
	}

	/**
	 * The same as {@see impact_note()} for an address that is ALREADY a keyed hash (see {@see Impact::address_key()}): a
	 * WooCommerce order carries only that hash from checkout to payment, never the address.
	 *
	 * @param string $kind `cust` or `seen`.
	 * @param string $id   The keyed hash of the address (12 hex characters).
	 * @param int    $ttl  Seconds to remember it.
	 * @param string $uid  The keyed hash of the user (8 hex characters) for `seen`, else ''.
	 * @return bool
	 */
	public function impact_note_id( string $kind, string $id, int $ttl, string $uid = '' ): bool {
		if ( ! in_array( $kind, array( 'cust', 'seen' ), true ) || $ttl <= 0 || 1 !== preg_match( '/^[a-f0-9]{12}$/', $id ) || ( '' !== $uid && 1 !== preg_match( '/^[a-f0-9]{8}$/', $uid ) ) ) {
			return false;
		}
		$dir = $this->dir . '/impact';
		if ( ! is_dir( $dir ) ) {
			// phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- shared WAF kernel class; WP_Filesystem is unavailable in the pre-WordPress prepend.
			@mkdir( $dir, 0750, true );
		}
		$now = $this->clock ?? time();
		$exp = $now + $ttl;
		// phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors -- shared WAF kernel class; WP_Filesystem is unavailable in the pre-WordPress prepend.
		$fh = @fopen( $dir . '/' . $kind . '.json', 'c+' );
		if ( ! $fh ) {
			return false;
		}
		@flock( $fh, LOCK_EX ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		$data = json_decode( (string) stream_get_contents( $fh ), true );
		$data = is_array( $data ) ? $data : array();
		foreach ( $data as $k => $e ) {
			if ( ! is_array( $e ) || (int) ( $e[0] ?? 0 ) <= $now ) {
				unset( $data[ $k ] );
			}
		}
		$e    = isset( $data[ $id ] ) && is_array( $data[ $id ] ) ? $data[ $id ] : array( 0, array() );
		$e[0] = max( (int) $e[0], $exp );
		if ( '' !== $uid ) {
			$users = array();
			foreach ( (array) $e[1] as $u => $until ) {
				if ( (int) $until > $now ) {
					$users[ (string) $u ] = (int) $until;
				}
			}
			$users[ $uid ] = $exp;
			arsort( $users );
			$e[1] = array_slice( $users, 0, self::IMPACT_USERS_PER_ADDRESS, true );
		}
		$data[ $id ] = $e;
		if ( count( $data ) > self::IMPACT_MAX ) {
			uasort( $data, static fn( $a, $b ) => (int) $a[0] <=> (int) $b[0] );
			$data = array_slice( $data, -self::IMPACT_MAX, null, true );
		}
		ftruncate( $fh, 0 );
		rewind( $fh );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.json_encode_json_encode -- shared WAF kernel class; WP_Filesystem and wp_json_encode() are unavailable in the pre-WordPress prepend.
		$ok = false !== fwrite( $fh, (string) json_encode( $data ) );
		@flock( $fh, LOCK_UN ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- shared WAF kernel class; WP_Filesystem is unavailable in the pre-WordPress prepend.
		fclose( $fh );
		return $ok;
	}

	/**
	 * What an impact set holds for an address: whether it is there, and how many different users it names. One small file
	 * read, only ever made when a limit has just tripped.
	 *
	 * @param string $kind `cust` or `seen`.
	 * @param string $ip   Client address.
	 * @param string $key  Site key the address is hashed with ('' gives nothing).
	 * @return array{has:bool, users:int}
	 */
	public function impact_lookup( string $kind, string $ip, string $key ): array {
		$none = array( 'has' => false, 'users' => 0 );
		if ( ! in_array( $kind, array( 'cust', 'seen' ), true ) || '' === $key ) {
			return $none;
		}
		$file = $this->dir . '/impact/' . $kind . '.json';
		if ( ! is_file( $file ) ) {
			return $none;
		}
		$raw = (string) file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		$id  = Impact::address_key( $ip, $key );
		// Most addresses that trip a limit are not in the set (an attacker's is not): a plain text search settles that without
		// decoding a file that can hold thousands of entries, which is what a flood from many addresses would otherwise pay for
		// on every first trip. The key of an entry is the quoted hash, and a hash appears nowhere else in the file.
		if ( false === strpos( $raw, '"' . $id . '"' ) ) {
			return $none;
		}
		$data = json_decode( $raw, true );
		$e    = is_array( $data ) ? ( $data[ $id ] ?? null ) : null;
		$now  = $this->clock ?? time();
		if ( ! is_array( $e ) || (int) ( $e[0] ?? 0 ) <= $now ) {
			return $none;
		}
		$users = 0;
		foreach ( (array) ( $e[1] ?? array() ) as $until ) {
			if ( (int) $until > $now ) {
				++$users;
			}
		}
		return array( 'has' => true, 'users' => $users );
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
	 * Counter of one rate-limit rule for one address (virtual-patch rules with a `rate`). Same
	 * sliding-window counting as {@see hit_rate()}, on a key of its own per rule, so a rule's budget
	 * never mixes with the site-wide rate limit or with another rule.
	 *
	 * @param string $rule_id Rule id.
	 * @param string $ip      Client IP.
	 * @param int    $limit   Max requests within the window.
	 * @param int    $window  Window length in seconds.
	 * @return array{exceeded:bool,count:int}
	 */
	public function hit_rule_rate( string $rule_id, string $ip, int $limit, int $window ): array {
		$count = $this->count_window( 'vpr|' . substr( $rule_id, 0, 64 ) . '|' . Ip::canonical( $ip ), $window );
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

	/* --------------------------- Filter-term usage -------------------------- */

	/** Shard files for the filter-term histogram, so busy shop pages do not queue on one lock. */
	public const FT_SHARDS = 8;

	/** Days of filter-term history kept. */
	public const FT_DAYS = 15;

	/** Largest filter-term count kept as its own bucket; anything above lands in FT_TOP + 1. */
	public const FT_TOP = 64;

	/**
	 * Count one filtered page view in the per-day histogram of how many filter terms page views ask
	 * for (KAN-206). The firewall settings show it so the owner can see what visitors really use
	 * before choosing a filter cap. One small locked write in one of FT_SHARDS files; never throws.
	 *
	 * Kept under `stats/`, not `rate/`: {@see gc_rate()} deletes unknown files in `rate/` that have
	 * been quiet for an hour, and this history must outlive a quiet night.
	 *
	 * @param int $terms Filter terms the page view asked for (0 = not a filtered page view).
	 */
	public function record_filter_terms( int $terms ): void {
		if ( $terms <= 0 ) {
			return;
		}
		$dir = $this->dir . '/stats';
		if ( ! is_dir( $dir ) ) {
			// phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- this WAF kernel class is shared with the pre-WordPress prepend bootstrapper; WP_Filesystem is unavailable there.
			@mkdir( $dir, 0750, true );
		}
		$fh = @fopen( $dir . '/ft' . mt_rand( 0, self::FT_SHARDS - 1 ) . '.json', 'c+' ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.rand_mt_rand
		if ( ! $fh ) {
			return;
		}
		@flock( $fh, LOCK_EX ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		$data = json_decode( (string) stream_get_contents( $fh ), true );
		$data = is_array( $data ) ? $data : array();
		$day  = gmdate( 'Ymd', $this->clock ?? time() );
		$key  = (string) min( $terms, self::FT_TOP + 1 );
		if ( ! isset( $data[ $day ] ) || ! is_array( $data[ $day ] ) ) {
			$data[ $day ] = array();
			// Day keys are numeric strings, which PHP stores as integers: keep them (preserve_keys),
			// array_shift() would renumber them from 0.
			ksort( $data );
			$data = array_slice( $data, -self::FT_DAYS, null, true );
		}
		$data[ $day ][ $key ] = (int) ( $data[ $day ][ $key ] ?? 0 ) + 1;
		ftruncate( $fh, 0 );
		rewind( $fh );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.json_encode_json_encode -- this WAF kernel class is shared with the pre-WordPress prepend bootstrapper; WP_Filesystem and wp_json_encode() are unavailable there.
		fwrite( $fh, (string) json_encode( $data ) );
		@flock( $fh, LOCK_UN ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- this WAF kernel class is shared with the pre-WordPress prepend bootstrapper; WP_Filesystem is unavailable there.
		fclose( $fh );
	}

	/**
	 * The filter-term histogram of the last $days days (today included): terms => page views, where
	 * the key FT_TOP + 1 means "more than FT_TOP".
	 *
	 * @param int $days Days to include.
	 * @return array<int, int>
	 */
	public function filter_terms_histogram( int $days = 14 ): array {
		$now    = $this->clock ?? time();
		$cutoff = gmdate( 'Ymd', $now - ( max( 1, $days ) - 1 ) * 86400 );
		$out    = array();
		foreach ( self::files_in( $this->dir . '/stats', 'ft', '.json' ) as $file ) {
			$data = json_decode( (string) @file_get_contents( (string) $file ), true ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors
			foreach ( is_array( $data ) ? $data : array() as $day => $buckets ) {
				if ( strcmp( (string) $day, $cutoff ) < 0 || ! is_array( $buckets ) ) {
					continue;
				}
				foreach ( $buckets as $terms => $count ) {
					$t = (int) $terms;
					if ( $t >= 1 ) {
						$out[ $t ] = ( $out[ $t ] ?? 0 ) + max( 0, (int) $count );
					}
				}
			}
		}
		ksort( $out );
		return $out;
	}

	/* ---------------------------- Campaign watch ---------------------------- */

	/** Shard files per minute of the campaign view. */
	public const CM_SHARDS = 8;

	/** Minutes of campaign view kept. */
	public const CM_MINUTES = 60;

	/** Page families per shard-minute (the rest share '*'). */
	public const CM_FAMILIES = 24;

	/** Fingerprints per family per shard-minute (the rest share '*'). */
	public const CM_FPS = 12;

	/** Address hashes kept per family / per fingerprint per shard-minute (a lower bound of distinct addresses). */
	public const CM_IPS_FAMILY = 32;
	public const CM_IPS_FP     = 8;

	/**
	 * Count one filtered page view in the campaign view (KAN-206): per minute, per page family,
	 * per client fingerprint, with a bounded sample of address hashes and, when a rule matched,
	 * what it did. One small locked write to one of CM_SHARDS files for the current minute; files
	 * older than CM_MINUTES are removed when a new minute file is started. Never throws.
	 *
	 * Bounded against an attacker: families, fingerprints and address samples are capped per file,
	 * overflow shares one '*' entry, and a file only ever holds one minute. Families and fingerprints
	 * the site already knows (in the baseline or under a rule: $reserved_*) always get their own
	 * entry, so a flood of junk pages cannot push a real one into '*'; that list is bounded by the
	 * firewall config ({@see \LoyalSecurity\Modules\Firewall\CampaignWatch::known()}).
	 *
	 * @param string $family       Page family.
	 * @param string $fingerprint  Client fingerprint.
	 * @param bool   $consistent   Whether the headers fit the User-Agent.
	 * @param string $ip           Client address ('' when unresolved: not sampled).
	 * @param int    $user         Signed-in user (0 = unproven); distinct users are sampled.
	 * @param string $rule         Matching rule id ('' = none).
	 * @param string $action       'none' | 'shadow' | 'limit'.
	 * @param bool   $reserved_fam The family always gets its own entry.
	 * @param bool   $reserved_fp  The fingerprint always gets its own entry.
	 */
	public function record_campaign( string $family, string $fingerprint, bool $consistent, string $ip, int $user, string $rule = '', string $action = 'none', bool $reserved_fam = false, bool $reserved_fp = false ): void {
		$proven = $user > 0;
		$dir = $this->dir . '/stats';
		if ( ! is_dir( $dir ) ) {
			// phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- this WAF kernel class is shared with the pre-WordPress prepend bootstrapper; WP_Filesystem is unavailable there.
			@mkdir( $dir, 0750, true );
		}
		$minute = intdiv( $this->clock ?? time(), 60 );
		$file   = $dir . '/cm-' . $minute . '-' . mt_rand( 0, self::CM_SHARDS - 1 ) . '.json'; // phpcs:ignore WordPress.WP.AlternativeFunctions.rand_mt_rand
		$fresh  = ! is_file( $file );
		$fh     = @fopen( $file, 'c+' ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors
		if ( ! $fh ) {
			return;
		}
		@flock( $fh, LOCK_EX ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		$data = json_decode( (string) stream_get_contents( $fh ), true );
		$data = is_array( $data ) ? $data : array();
		$fams = isset( $data['f'] ) && is_array( $data['f'] ) ? $data['f'] : array();
		if ( ! $reserved_fam && ! isset( $fams[ $family ] ) && count( $fams ) >= self::CM_FAMILIES ) {
			$family = '*';
		}
		$f        = isset( $fams[ $family ] ) && is_array( $fams[ $family ] ) ? $fams[ $family ] : array( 'h' => 0, 'u' => 0, 'x' => 0, 'i' => array(), 'p' => array() );
		$f['h']   = (int) $f['h'] + 1;
		$f['u']   = (int) $f['u'] + ( $proven ? 0 : 1 );
		$f['x']   = (int) ( $f['x'] ?? 0 ) + ( $consistent ? 0 : 1 );
		$ip_hash  = '' === $ip ? '' : substr( sha1( Ip::canonical( $ip ) ), 0, 8 );
		if ( '' !== $ip_hash && ! in_array( $ip_hash, (array) $f['i'], true ) && count( (array) $f['i'] ) < self::CM_IPS_FAMILY ) {
			$f['i'][] = $ip_hash;
		}
		$fps = isset( $f['p'] ) && is_array( $f['p'] ) ? $f['p'] : array();
		if ( ! $reserved_fp && ! isset( $fps[ $fingerprint ] ) && count( $fps ) >= self::CM_FPS ) {
			$fingerprint = '*';
		}
		$user_hash = $proven ? substr( sha1( 'u' . $user ), 0, 8 ) : '';
		$p    = isset( $fps[ $fingerprint ] ) && is_array( $fps[ $fingerprint ] ) ? $fps[ $fingerprint ] : array( 'h' => 0, 'u' => 0, 'x' => 0, 'i' => array() );
		if ( '' !== $user_hash ) {
			$p['s'] = isset( $p['s'] ) && is_array( $p['s'] ) ? $p['s'] : array();
			if ( ! in_array( $user_hash, $p['s'], true ) && count( $p['s'] ) < self::CM_IPS_FP ) {
				$p['s'][] = $user_hash;
			}
		}
		$p['h'] = (int) $p['h'] + 1;
		$p['u'] = (int) $p['u'] + ( $proven ? 0 : 1 );
		$p['x'] = (int) $p['x'] + ( $consistent ? 0 : 1 );
		if ( '' !== $ip_hash && ! in_array( $ip_hash, (array) $p['i'], true ) && count( (array) $p['i'] ) < self::CM_IPS_FP ) {
			$p['i'][] = $ip_hash;
		}
		$fps[ $fingerprint ] = $p;
		$f['p']              = $fps;
		$fams[ $family ]     = $f;
		$data['f']           = $fams;
		if ( '' !== $rule ) {
			$rules          = isset( $data['r'] ) && is_array( $data['r'] ) ? $data['r'] : array();
			$r              = isset( $rules[ $rule ] ) && is_array( $rules[ $rule ] ) ? $rules[ $rule ] : array( 'm' => 0, 'p' => 0, 'w' => 0, 'l' => 0 );
			$r['m']         = (int) $r['m'] + 1;
			$r['p']         = (int) $r['p'] + ( $proven ? 1 : 0 );
			if ( '' !== $user_hash ) {
				$r['s'] = isset( $r['s'] ) && is_array( $r['s'] ) ? $r['s'] : array();
				if ( ! in_array( $user_hash, $r['s'], true ) && count( $r['s'] ) < self::CM_IPS_FP ) {
					$r['s'][] = $user_hash;
				}
			}
			$r['w']         = (int) $r['w'] + ( 'shadow' === $action ? 1 : 0 );
			$r['l']         = (int) $r['l'] + ( 'limit' === $action ? 1 : 0 );
			$rules[ $rule ] = $r;
			if ( count( $rules ) <= 64 ) {
				$data['r'] = $rules;
			}
		}
		ftruncate( $fh, 0 );
		rewind( $fh );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.json_encode_json_encode -- this WAF kernel class is shared with the pre-WordPress prepend bootstrapper; WP_Filesystem and wp_json_encode() are unavailable there.
		fwrite( $fh, (string) json_encode( $data ) );
		@flock( $fh, LOCK_UN ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- this WAF kernel class is shared with the pre-WordPress prepend bootstrapper; WP_Filesystem is unavailable there.
		fclose( $fh );
		if ( $fresh ) {
			$this->gc_campaign( $minute );
		}
	}

	/**
	 * Remove campaign files older than CM_MINUTES (and anything unparseable by name).
	 *
	 * @param int $minute Current minute number.
	 */
	private function gc_campaign( int $minute ): void {
		foreach ( self::files_in( $this->dir . '/stats', 'cm-', '.json' ) as $file ) {
			if ( ! preg_match( '/cm-(\d+)-\d+\.json$/', (string) $file, $m ) || (int) $m[1] < $minute - self::CM_MINUTES ) {
				@unlink( (string) $file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.unlink_unlink
			}
		}
	}

	/**
	 * The campaign view of the last $minutes minutes (the current one included), merged:
	 * array{ families: array<string, array{h:int,u:int,x:int,ips:int,fps:array<string,array{h:int,u:int,x:int,ips:int}>}>,
	 * rules: array<string, array{m:int,p:int,w:int,l:int}>, minutes:int }.
	 * `ips` is a lower bound of distinct addresses (the samples are capped).
	 *
	 * @param int $minutes Minutes to merge.
	 * @return array<string,mixed>
	 */
	public function campaign_window( int $minutes = 15 ): array {
		$now      = intdiv( $this->clock ?? time(), 60 );
		$from     = $now - max( 1, $minutes ) + 1;
		$families = array();
		$ipsets   = array();
		$usersets = array();
		$rules    = array();
		foreach ( self::files_in( $this->dir . '/stats', 'cm-', '.json' ) as $file ) {
			if ( ! preg_match( '/cm-(\d+)-\d+\.json$/', (string) $file, $m ) || (int) $m[1] < $from || (int) $m[1] > $now ) {
				continue;
			}
			$data = json_decode( (string) @file_get_contents( (string) $file ), true ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors
			if ( ! is_array( $data ) ) {
				continue;
			}
			foreach ( (array) ( $data['f'] ?? array() ) as $fam => $f ) {
				if ( ! is_array( $f ) ) {
					continue;
				}
				$fam = (string) $fam;
				$cur = $families[ $fam ] ?? array( 'h' => 0, 'u' => 0, 'x' => 0, 'fps' => array() );
				foreach ( array( 'h', 'u', 'x' ) as $k ) {
					$cur[ $k ] += (int) ( $f[ $k ] ?? 0 );
				}
				foreach ( (array) ( $f['i'] ?? array() ) as $hash ) {
					$ipsets[ $fam ][ (string) $hash ] = true;
				}
				foreach ( (array) ( $f['p'] ?? array() ) as $fp => $p ) {
					if ( ! is_array( $p ) ) {
						continue;
					}
					$fp  = (string) $fp;
					$fpc = $cur['fps'][ $fp ] ?? array( 'h' => 0, 'u' => 0, 'x' => 0 );
					foreach ( array( 'h', 'u', 'x' ) as $k ) {
						$fpc[ $k ] += (int) ( $p[ $k ] ?? 0 );
					}
					foreach ( (array) ( $p['i'] ?? array() ) as $hash ) {
						$ipsets[ $fam . "\0" . $fp ][ (string) $hash ] = true;
					}
					foreach ( (array) ( $p['s'] ?? array() ) as $hash ) {
						$usersets[ $fam . "\0" . $fp ][ (string) $hash ] = true;
					}
					$cur['fps'][ $fp ] = $fpc;
				}
				$families[ $fam ] = $cur;
			}
			foreach ( (array) ( $data['r'] ?? array() ) as $id => $r ) {
				$cur = $rules[ (string) $id ] ?? array( 'm' => 0, 'p' => 0, 'w' => 0, 'l' => 0 );
				foreach ( array( 'm', 'p', 'w', 'l' ) as $k ) {
					$cur[ $k ] += (int) ( is_array( $r ) ? ( $r[ $k ] ?? 0 ) : 0 );
				}
				foreach ( (array) ( is_array( $r ) ? ( $r['s'] ?? array() ) : array() ) as $hash ) {
					$usersets[ "\1" . (string) $id ][ (string) $hash ] = true;
				}
				$rules[ (string) $id ] = $cur;
			}
		}
		foreach ( $families as $fam => &$f ) {
			$f['ips'] = count( $ipsets[ $fam ] ?? array() );
			foreach ( $f['fps'] as $fp => &$p ) {
				$p['ips']   = count( $ipsets[ $fam . "\0" . $fp ] ?? array() );
				$p['users'] = count( $usersets[ $fam . "\0" . $fp ] ?? array() );
			}
			unset( $p );
			uasort( $f['fps'], static fn( $a, $b ) => $b['h'] <=> $a['h'] );
		}
		unset( $f );
		uasort( $families, static fn( $a, $b ) => $b['h'] <=> $a['h'] );
		foreach ( $rules as $id => &$r ) {
			$r['users'] = count( $usersets[ "\1" . (string) $id ] ?? array() );
		}
		unset( $r );
		return array(
			'families' => $families,
			'rules'    => $rules,
			'minutes'  => $minutes,
		);
	}

	/**
	 * Garbage-collect rate state (hourly WP-Cron): drop expired entries from the bucket files,
	 * and delete per-IP files left by versions before 1.5.4 once they are $max_age old (their
	 * counts simply restart in the buckets).
	 */
	public function gc_rate( int $max_age = 3600 ): void {
		$now   = $this->clock ?? time();
		$files = self::files_in( $this->dir . '/rate', '', '.json' );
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
		$files = self::files_in( $this->dir . '/verified-bots', '', '.json' );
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
