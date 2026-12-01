<?php
/**
 * State, lock and clean-up of a resumable integrity job.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Integrity;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Modules\Firewall\BanStore;
use LoyalSecurity\Support\Filesystem;
use LoyalSecurity\Support\Storage;

/**
 * What a background integrity run (or baseline snapshot) needs to survive several short requests:
 * a state file per job, the one lock that lets a single driver work at a time, and the pointer to
 * the job that is currently running. {@see IntegrityModule} owns the steps themselves.
 *
 * State file: `data-<key>/integrity-jobs/<id>.state.json`, rewritten atomically (temporary file,
 * then rename) after every step. It holds the plan (a short list of steps), the cursor, the
 * counters and the partial result lists, and nothing a visitor could use. It is still signed like
 * the checksum cache files ({@see ChecksumCache}): one line holding a hex HMAC-SHA256 keyed with the
 * site's `auth` salt, a newline, and the JSON body; the HMAC is checked before the body is decoded,
 * the size is checked before the file is read, and the decoded shape is validated, so a planted or
 * damaged file is a failed job, never a crash and never a way to point a step at another folder.
 * The official core checksum list a core check works through is kept the same way, in
 * `<id>.core.json`, so it is fetched once per job and not once per slice.
 *
 * Lists in the saved result are capped (see {@see compact()}); the findings table keeps every
 * finding in full.
 */
final class IntegrityJob {

	/** Folder name inside the private storage folder. */
	public const FOLDER = 'integrity-jobs';

	/** State file format version. */
	public const FORMAT = 1;

	/** Option holding the lock of the driver that is working right now. */
	public const LOCK_OPTION = 'loyalsec_integrity_lock';

	/** Option holding the id of the job that is running. */
	public const CURRENT_OPTION = 'loyalsec_integrity_job';

	/** A lock nobody has refreshed for this long (seconds) belongs to a worker that died. */
	public const LOCK_STALE = 120;

	/** While a step runs, the lock is refreshed from inside it at most this often (seconds), well inside {@see LOCK_STALE}. */
	public const TICK_SECONDS = 30;

	/** A running job untouched for this long (seconds) is abandoned and a new one may start. */
	public const ACTIVE_WINDOW = 900;

	/** Job files older than this (seconds) are deleted by the daily prune. */
	public const RETAIN = DAY_IN_SECONDS;

	/** Largest state file read, in bytes. */
	public const MAX_STATE_BYTES = 4 * 1024 * 1024;

	/** Largest core checksum file read, in bytes. */
	public const MAX_MANIFEST_BYTES = 8 * 1024 * 1024;

	/** Most steps a plan may hold. */
	public const MAX_UNITS = 5000;

	/** Most failed-step entries kept. */
	public const MAX_ERRORS = 50;

	/** Entries kept per list in a saved result. */
	public const RESULT_CAP = 500;

	/** Most core files kept for the malware check of modified or unexpected core files. */
	public const MAX_DEEP = 10000;

	/** Most bytes (encoded) the saved list of core files for the malware check may take. */
	public const MAX_DEEP_BYTES = 1048576;

	/** Longest core file path (bytes) kept for the malware check; a longer one is counted, not stored. */
	public const MAX_DEEP_PATH = 4096;

	/** Length of the hex HMAC that opens a file. */
	private const MAC_LENGTH = 64;

	/** Step types per kind of job. */
	private const TYPES = array(
		'run'      => array( 'core_manifest', 'core_chunk', 'core_unknown', 'plugin', 'theme', 'mu_plugins', 'mu_dropins', 'core_deep', 'finish', 'skip' ),
		'snapshot' => array( 'snap_theme', 'snap_mu', 'snap_dropins', 'snap_plugin', 'snap_finish', 'skip' ),
	);

	/**
	 * The job folder, created on demand ('' when private storage is unavailable or not writable).
	 *
	 * @param bool $create Create the folder when missing.
	 */
	public static function dir( bool $create = true ): string {
		$storage = BanStore::storage_dir();
		if ( '' === $storage ) {
			return '';
		}
		$dir = $storage . '/' . self::FOLDER;
		if ( $create && ! is_dir( $dir ) ) {
			wp_mkdir_p( $dir );
			Storage::harden( $dir ); // Deny-all files, like the folders it sits beside.
		}
		return ( is_dir( $dir ) && wp_is_writable( $dir ) ) ? $dir : '';
	}

	public static function valid_id( $id ): bool {
		return is_string( $id ) && 1 === preg_match( '/^[a-f0-9]{16}$/', $id );
	}

	/**
	 * Path of one of a job's files.
	 *
	 * @param string $id   Job id.
	 * @param string $name `state` or `core`.
	 */
	private static function path( string $id, string $name, bool $create = true ): string {
		$dir = self::dir( $create );
		return ( '' === $dir || ! self::valid_id( $id ) ) ? '' : $dir . '/' . $id . '.' . $name . '.json';
	}

	/**
	 * HMAC of a file's body, bound to the job and the kind of file.
	 */
	private static function mac( string $id, string $name, string $body ): string {
		$key = (string) wp_salt( 'auth' );
		return '' === $key ? str_repeat( '0', self::MAC_LENGTH ) : hash_hmac( 'sha256', 'integrity-job|' . $id . '|' . $name . '|' . $body, $key );
	}

	/**
	 * Write a job file atomically.
	 *
	 * @param array<mixed> $data Data to store.
	 */
	private static function write_file( string $id, string $name, array $data, int $max ): bool {
		$file = self::path( $id, $name );
		if ( '' === $file ) {
			return false;
		}
		$body = json_encode( $data, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE ); // phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- compact file body, read back with a size cap; a file name that is not valid UTF-8 is saved with a replacement character instead of failing the save.
		if ( ! is_string( $body ) || strlen( $body ) + self::MAC_LENGTH + 1 > $max ) {
			return false;
		}
		$content = self::mac( $id, $name, $body ) . "\n" . $body;
		$token   = Storage::random_hex( 8 );
		if ( '' === $token ) {
			return false;
		}
		$tmp = $file . '.' . $token . '.tmp';
		if ( strlen( $content ) === @file_put_contents( $tmp, $content, LOCK_EX ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- a full disk is a failed save, not a warning; temp file + rename for an atomic write; WP_Filesystem has no atomic replace.
			if ( Filesystem::move( $tmp, $file ) ) { // Atomic replace (a rename).
				return true;
			}
		}
		if ( file_exists( $tmp ) ) {
			Filesystem::delete( $tmp ); // Never leave a half-written copy behind.
		}
		return false;
	}

	/**
	 * Read a job file, or null when it is missing, too large, foreign, edited or damaged. A file
	 * that fails the signature is deleted.
	 *
	 * @return array<mixed>|null
	 */
	private static function read_file( string $id, string $name, int $max ): ?array {
		$file = self::path( $id, $name, false );
		if ( '' === $file || ! is_file( $file ) ) {
			return null;
		}
		$size = (int) @filesize( $file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		if ( $size > $max ) {
			Filesystem::delete( $file ); // Never read, never decoded.
			return null;
		}
		if ( $size <= self::MAC_LENGTH + 1 ) {
			Filesystem::delete( $file );
			return null;
		}
		$raw = Filesystem::read( $file );
		if ( null === $raw ) {
			return null;
		}
		$body     = (string) substr( $raw, self::MAC_LENGTH + 1 );
		$recorded = (string) substr( $raw, 0, self::MAC_LENGTH );
		$framed   = "\n" === ( $raw[ self::MAC_LENGTH ] ?? '' );
		unset( $raw );
		if ( ! $framed || ! hash_equals( self::mac( $id, $name, $body ), $recorded ) ) {
			Filesystem::delete( $file );
			return null;
		}
		$data = json_decode( $body, true, 24 );
		return is_array( $data ) ? $data : null;
	}

	/**
	 * The state of a job, or null when there is none or it does not look like one.
	 *
	 * @return array<string,mixed>|null
	 */
	public static function read( string $id ): ?array {
		$data = self::read_file( $id, 'state', self::MAX_STATE_BYTES );
		return null === $data ? null : self::validate( $data, $id );
	}

	/**
	 * Save a job's state (and stamp it as just updated). Lists in its result are compacted first.
	 *
	 * @param array<string,mixed> $state State.
	 */
	public static function write( array &$state ): bool {
		$state['updated'] = time();
		$dropped          = 0;
		$state['res']     = self::compact( (array) ( $state['res'] ?? array() ), self::RESULT_CAP, $dropped );
		$state['truncated'] = (int) ( $state['truncated'] ?? 0 ) + $dropped;
		return self::write_file( (string) $state['id'], 'state', $state, self::MAX_STATE_BYTES );
	}

	/**
	 * The official core checksum list saved for a job.
	 *
	 * @return array<string,string>|null
	 */
	public static function read_manifest( string $id ): ?array {
		$data = self::read_file( $id, 'core', self::MAX_MANIFEST_BYTES );
		if ( null === $data ) {
			return null;
		}
		foreach ( $data as $file => $md5 ) {
			if ( ! is_string( $md5 ) || ! is_string( $file ) ) {
				return null;
			}
		}
		return $data;
	}

	/**
	 * @param array<string,string> $manifest Relative path => md5.
	 */
	public static function write_manifest( string $id, array $manifest ): bool {
		return self::write_file( $id, 'core', $manifest, self::MAX_MANIFEST_BYTES );
	}

	/**
	 * Delete a job's files.
	 */
	public static function delete( string $id ): void {
		foreach ( array( 'state', 'core' ) as $name ) {
			$file = self::path( $id, $name, false );
			if ( '' !== $file && is_file( $file ) ) {
				Filesystem::delete( $file );
			}
		}
	}

	/**
	 * Delete the core checksum list of a finished job.
	 */
	public static function delete_manifest( string $id ): void {
		$file = self::path( $id, 'core', false );
		if ( '' !== $file && is_file( $file ) ) {
			Filesystem::delete( $file );
		}
	}

	/* --------------------------------------------------------------------------------------
	 * Shape of a state file.
	 * ----------------------------------------------------------------------------------- */

	/**
	 * Check a decoded state and return it, or null when anything is off.
	 *
	 * @param array<mixed> $d  Decoded JSON.
	 * @param string       $id The id the file was asked for.
	 * @return array<string,mixed>|null
	 */
	public static function validate( array $d, string $id ): ?array {
		$kind = $d['kind'] ?? null;
		if ( self::FORMAT !== ( $d['v'] ?? null ) || ( $d['id'] ?? null ) !== $id || ! is_string( $kind ) || ! isset( self::TYPES[ $kind ] ) ) {
			return null;
		}
		if ( ! in_array( $d['status'] ?? null, array( 'running', 'done', 'failed' ), true ) ) {
			return null;
		}
		foreach ( array( 'created', 'updated', 'cursor', 'total', 'new_findings', 'changed', 'truncated', 'recorded' ) as $int ) {
			if ( ! isset( $d[ $int ] ) || ! is_int( $d[ $int ] ) || $d[ $int ] < 0 ) {
				return null;
			}
		}
		if ( ! is_string( $d['scan_id'] ?? null ) || 1 !== preg_match( '/^[a-z0-9_]{1,40}$/i', $d['scan_id'] ) ) {
			return null;
		}
		if ( ! is_array( $d['units'] ?? null ) || count( $d['units'] ) > self::MAX_UNITS || $d['cursor'] > count( $d['units'] ) ) {
			return null;
		}
		// A step that does not look right is replaced by a placeholder that reports itself when it
		// comes up; one odd entry must never cost the whole job its state.
		$units = array();
		foreach ( $d['units'] as $unit ) {
			if ( self::valid_unit( $unit, $kind ) ) {
				$units[] = $unit;
				continue;
			}
			$label = is_array( $unit ) ? (string) ( is_string( $unit['t'] ?? null ) ? $unit['t'] : '?' ) : '?';
			foreach ( array( 'f', 's' ) as $part ) {
				if ( is_array( $unit ) && is_string( $unit[ $part ] ?? null ) ) {
					$label .= ':' . $unit[ $part ];
				}
			}
			$units[] = array( 't' => 'skip', 'l' => substr( (string) preg_replace( '/[^\x20-\x7e]/', '?', $label ), 0, 120 ) );
		}
		$d['units'] = $units;
		if ( null !== ( $d['inflight'] ?? null ) && ( ! is_int( $d['inflight'] ) || $d['inflight'] < 0 ) ) {
			return null;
		}
		$d['inflight'] = $d['inflight'] ?? null;
		if ( ! is_array( $d['settings'] ?? null ) || ! is_array( $d['res'] ?? null ) || ! is_array( $d['errors'] ?? null ) || ! is_array( $d['deep'] ?? null ) ) {
			return null;
		}
		$errors = array();
		foreach ( $d['errors'] as $e ) {
			if ( is_array( $e ) && is_string( $e['u'] ?? null ) && is_string( $e['m'] ?? null ) && count( $errors ) < self::MAX_ERRORS ) {
				$errors[] = array( 'u' => $e['u'], 'm' => $e['m'] );
			}
		}
		$d['errors'] = $errors;
		// Core files kept for the malware check: base64 of the raw path, so any file name survives.
		$deep = array();
		$lost = isset( $d['deep_lost'] ) && is_int( $d['deep_lost'] ) && $d['deep_lost'] > 0 ? $d['deep_lost'] : 0;
		foreach ( $d['deep'] as $rel ) {
			if ( is_string( $rel ) && strlen( $rel ) <= 8192 && 1 === preg_match( '#^[A-Za-z0-9+/]+={0,2}$#', $rel ) ) {
				$deep[] = $rel;
			} else {
				++$lost;
			}
		}
		$d['deep']      = $deep;
		$d['deep_bytes'] = array_sum( array_map( 'strlen', $deep ) );
		$d['deep_lost'] = $lost;
		foreach ( array( 'deep_failed', 'core_restarts', 'overlaps', 'wait_since', 'waited', 'core_changed_n' ) as $int ) {
			$d[ $int ] = isset( $d[ $int ] ) && is_int( $d[ $int ] ) && $d[ $int ] > 0 ? $d[ $int ] : 0;
		}
		$d['core_ver'] = is_string( $d['core_ver'] ?? null ) ? $d['core_ver'] : '';
		$counts        = array();
		foreach ( array( 'core_modified', 'core_missing', 'core_unknown', 'plugins_modified' ) as $key ) {
			$counts[ $key ] = isset( $d['counts'][ $key ] ) && is_int( $d['counts'][ $key ] ) && $d['counts'][ $key ] > 0 ? $d['counts'][ $key ] : 0;
		}
		$d['counts'] = $counts;
		foreach ( array( 'core', 'plugins', 'themes', 'mu' ) as $part ) {
			if ( isset( $d['res'][ $part ] ) && ! is_array( $d['res'][ $part ] ) ) {
				return null;
			}
		}
		if ( isset( $d['result'] ) && ! is_array( $d['result'] ) ) {
			return null;
		}
		return $d;
	}

	/**
	 * Whether a step is one this kind of job plans, with parameters that cannot leave the plugin
	 * and theme folders.
	 *
	 * @param mixed  $unit Decoded step.
	 * @param string $kind Kind of job.
	 */
	private static function valid_unit( $unit, string $kind ): bool {
		if ( ! is_array( $unit ) || ! in_array( $unit['t'] ?? null, self::TYPES[ $kind ], true ) ) {
			return false;
		}
		switch ( $unit['t'] ) {
			case 'plugin':
			case 'snap_plugin':
				return self::safe_relative( $unit['f'] ?? null ) && is_string( $unit['v'] ?? null ) && strlen( $unit['v'] ) <= 191;
			case 'theme':
			case 'snap_theme':
				// "theme:" plus the stylesheet, which is "group/child" for a theme in a sub-folder.
				return isset( $unit['s'] ) && is_string( $unit['s'] ) && 0 === strpos( $unit['s'], 'theme:' ) && strlen( $unit['s'] ) <= 126 && self::safe_relative( substr( $unit['s'], 6 ) );
			case 'skip':
				return is_string( $unit['l'] ?? null ) && strlen( $unit['l'] ) <= 120;
			case 'core_chunk':
			case 'core_deep':
				return isset( $unit['n'] ) && is_int( $unit['n'] ) && $unit['n'] >= 0;
			case 'core_unknown':
				return in_array( $unit['a'] ?? null, CoreChecksums::UNKNOWN_AREAS, true );
		}
		return true;
	}

	/**
	 * A relative path with no way out of its folder.
	 *
	 * @param mixed $path Value to check.
	 */
	public static function safe_relative( $path ): bool {
		return is_string( $path ) && '' !== $path && strlen( $path ) <= 1024
			&& false === strpos( $path, "\0" ) && false === strpos( $path, '\\' )
			&& '/' !== $path[0] && 1 !== preg_match( '#(?:^|/)\.\.(?:/|$)#', $path );
	}

	/**
	 * A core file path that may be read for the malware check: no NUL, no way out of the WordPress
	 * folder. (A backslash or invalid UTF-8 is a legal file name on Linux, so both are fine here.)
	 *
	 * @param mixed $path Value to check.
	 */
	public static function safe_deep( $path ): bool {
		return is_string( $path ) && '' !== $path && false === strpos( $path, "\0" ) && '/' !== $path[0] && 1 !== preg_match( '#(?:^|[/\\\\])\.\.(?:[/\\\\]|$)#', $path );
	}

	/* --------------------------------------------------------------------------------------
	 * Result size.
	 * ----------------------------------------------------------------------------------- */

	/**
	 * Cap the lists of a result so it stays small however much the check found.
	 *
	 * The signed-release comparison's `official` map (every file that matched) is dropped; nothing
	 * reads it once the plugin's own check is done.
	 *
	 * @param array<string,mixed> $res     Result parts: core, plugins, themes, mu.
	 * @param int                 $cap     Entries kept per list.
	 * @param int                 $dropped Receives the number of entries cut.
	 * @return array<string,mixed>
	 */
	public static function compact( array $res, int $cap, int &$dropped ): array {
		$cut = static function ( $list ) use ( $cap, &$dropped ) {
			if ( ! is_array( $list ) ) {
				return $list;
			}
			if ( count( $list ) > $cap ) {
				$dropped += count( $list ) - $cap;
				return array_slice( $list, 0, $cap );
			}
			return $list;
		};
		$diff = static function ( $item ) use ( $cut, $cap ) {
			if ( ! is_array( $item ) ) {
				return $item;
			}
			unset( $item['official'] );
			foreach ( array( 'modified', 'added', 'deleted', 'missing' ) as $bucket ) {
				if ( isset( $item[ $bucket ] ) ) {
					$all             = is_array( $item[ $bucket ] ) ? count( $item[ $bucket ] ) : 0;
					$item[ $bucket ] = $cut( $item[ $bucket ] );
					if ( $all > $cap ) {
						$item[ $bucket . '_total' ] = $all; // The real number, for display.
					}
				}
			}
			return $item;
		};

		if ( isset( $res['core'] ) && is_array( $res['core'] ) ) {
			foreach ( array( 'modified', 'missing', 'unknown' ) as $bucket ) {
				if ( isset( $res['core'][ $bucket ] ) ) {
					$res['core'][ $bucket ] = $cut( $res['core'][ $bucket ] );
				}
			}
		}
		if ( isset( $res['plugins'] ) && is_array( $res['plugins'] ) ) {
			if ( isset( $res['plugins']['modified'] ) ) {
				$res['plugins']['modified'] = $cut( $res['plugins']['modified'] );
			}
			foreach ( array( 'unverifiable', 'manifest' ) as $bucket ) {
				if ( isset( $res['plugins'][ $bucket ] ) && is_array( $res['plugins'][ $bucket ] ) ) {
					$res['plugins'][ $bucket ] = array_map( $diff, $cut( $res['plugins'][ $bucket ] ) );
				}
			}
		}
		foreach ( array( 'themes', 'mu' ) as $part ) {
			if ( isset( $res[ $part ] ) && is_array( $res[ $part ] ) ) {
				$res[ $part ] = array_map( $diff, $cut( $res[ $part ] ) );
			}
		}
		return $res;
	}

	/* --------------------------------------------------------------------------------------
	 * The lock (one driver at a time) and the pointer to the running job.
	 * ----------------------------------------------------------------------------------- */

	/**
	 * Whether the atomic option statements can run (a database handle with an options table).
	 * Without one the Options API stands in, as the scan lock does.
	 */
	private static function db_ok(): bool {
		global $wpdb;
		return isset( $wpdb ) && is_object( $wpdb ) && ! empty( $wpdb->options )
			&& method_exists( $wpdb, 'query' ) && method_exists( $wpdb, 'get_var' ) && method_exists( $wpdb, 'prepare' );
	}

	/**
	 * Seconds-since-epoch part of a lock value ("token-counter:time").
	 */
	private static function stamp( string $value ): int {
		$pos = strrpos( $value, ':' );
		return false === $pos ? 0 : (int) substr( $value, $pos + 1 );
	}

	/**
	 * Whether a lock value is current: stamped within the stale window, and not more than a minute
	 * ahead of the clock (a stamp from the future is not believed, so it cannot hold the lock for good).
	 */
	private static function lock_fresh( string $value ): bool {
		$age = time() - self::stamp( $value );
		return $age >= -60 && $age < self::LOCK_STALE;
	}

	/**
	 * Replace an option's value only if it still holds $expected ('' = no row yet). True when this
	 * call did it; false when another process got there first.
	 */
	public static function cas_option( string $name, string $expected, string $new ): bool {
		if ( ! self::db_ok() ) {
			if ( (string) get_option( $name, '' ) !== $expected ) {
				return false;
			}
			update_option( $name, $new, false );
			return true;
		}
		if ( '' === $expected ) {
			return true === Storage::insert_option_if_absent( $name, $new, false );
		}
		return Storage::swap_option( $name, $expected, $new );
	}

	/**
	 * An option's stored value ('' when there is none).
	 */
	private static function option( string $name ): string {
		if ( self::db_ok() ) {
			return (string) Storage::read_option_uncached( $name );
		}
		return (string) get_option( $name, '' );
	}

	/**
	 * An option's stored value, straight from the database ('' when there is none).
	 */
	public static function read_option( string $name ): string {
		return self::option( $name );
	}

	/**
	 * Take the lock. Atomic: the row is created with INSERT IGNORE, and a lock nobody refreshed for
	 * {@see self::LOCK_STALE} seconds is taken over with a compare-and-set, so two callers cannot
	 * both take it.
	 *
	 * @param string $value Receives the value this caller must present to refresh or release it.
	 * @return bool True when this caller now holds the lock.
	 */
	public static function lock_take( string &$value ): bool {
		$new = Storage::random_hex( 8 ) . '-0:' . time();

		if ( ! self::db_ok() ) {
			if ( add_option( self::LOCK_OPTION, $new, '', 'no' ) ) {
				$value = $new;
				return true;
			}
			$held = (string) get_option( self::LOCK_OPTION, '' );
			if ( '' !== $held && self::lock_fresh( $held ) ) {
				return false;
			}
			update_option( self::LOCK_OPTION, $new, 'no' );
			$value = $new;
			return true;
		}

		if ( true === Storage::insert_option_if_absent( self::LOCK_OPTION, $new, false ) ) {
			$value = $new;
			return true;
		}
		$held = self::option( self::LOCK_OPTION );
		if ( '' === $held ) {
			return false; // Released between the two statements: let the next caller have it.
		}
		if ( self::lock_fresh( $held ) ) {
			return false;
		}
		if ( Storage::swap_option( self::LOCK_OPTION, $held, $new ) ) {
			$value = $new;
			return true;
		}
		return false;
	}

	/**
	 * The function that keeps the lock fresh from inside a long step, or null outside a job (KAN-119).
	 *
	 * @var callable|null
	 */
	private static $tick = null;

	/** When {@see $tick} last ran. */
	private static float $tick_at = 0.0;

	/** Seconds between two runs of {@see $tick}. */
	private static float $tick_every = self::TICK_SECONDS;

	/**
	 * Register (or with null remove) what {@see tick()} calls. The driver sets it while it works on a job.
	 *
	 * @param callable|null $fn    Called with no arguments, at most every `$every` seconds.
	 * @param float|null    $every Seconds between calls; null = {@see TICK_SECONDS} (tests pass a small one).
	 */
	public static function set_tick( ?callable $fn, ?float $every = null ): void {
		self::$tick       = $fn;
		self::$tick_at    = microtime( true );
		self::$tick_every = max( 0.0, $every ?? (float) self::TICK_SECONDS );
	}

	/** Whether a step is currently registered to be ticked (a job slice is running). */
	public static function has_tick(): bool {
		return null !== self::$tick;
	}

	/**
	 * Called by the checks after each file they hash. A step can hold a huge plugin or the whole of core, and the
	 * driver only refreshes the lock between steps, so without this a step that outlasts {@see LOCK_STALE} loses the
	 * lock to a second driver. Costs one clock read per file when it is not due, and nothing outside a job.
	 */
	public static function tick(): void {
		if ( null === self::$tick ) {
			return;
		}
		$now = microtime( true );
		if ( $now - self::$tick_at < self::$tick_every ) {
			return;
		}
		self::$tick_at = $now;
		try {
			( self::$tick )();
		} catch ( \Throwable $e ) {
			unset( $e ); // A failed refresh is found out at the end of the step, as before.
		}
	}

	/**
	 * Keep a held lock fresh. False when it was taken over meanwhile: the caller must stop.
	 *
	 * @param string $value The value {@see lock_take()} gave (updated on success).
	 */
	public static function lock_refresh( string &$value ): bool {
		// The value must change on every refresh (an UPDATE that changes nothing reports no row, and the
		// compare-and-set would read that as "taken over"), so a counter rides along with the time.
		$pos  = strrpos( $value, ':' );
		$head = false === $pos ? $value : substr( $value, 0, $pos );
		$dash = strrpos( $head, '-' );
		$base = false === $dash ? $head : substr( $head, 0, $dash );
		$seq  = false === $dash ? 0 : (int) substr( $head, $dash + 1 );
		$new  = $base . '-' . ( $seq + 1 ) . ':' . time();
		if ( ! self::db_ok() ) {
			update_option( self::LOCK_OPTION, $new, 'no' );
			$value = $new;
			return true;
		}
		if ( Storage::swap_option( self::LOCK_OPTION, $value, $new ) ) {
			$value = $new;
			return true;
		}
		return false;
	}

	/**
	 * Release the lock, only if it is still the caller's.
	 */
	public static function lock_release( string $value ): void {
		if ( '' === $value ) {
			return;
		}
		if ( ! self::db_ok() ) {
			if ( (string) get_option( self::LOCK_OPTION, '' ) === $value ) {
				delete_option( self::LOCK_OPTION );
			}
			return;
		}
		Storage::delete_option_if( self::LOCK_OPTION, $value );
	}

	/**
	 * Whether a driver holds the lock right now (a fresh one).
	 */
	public static function lock_held(): bool {
		$held = self::option( self::LOCK_OPTION );
		return '' !== $held && self::lock_fresh( $held );
	}

	/**
	 * The id of the job that is running, or '' when none is.
	 */
	public static function current_id(): string {
		$id = self::option( self::CURRENT_OPTION );
		return self::valid_id( $id ) ? $id : '';
	}

	/**
	 * Whether a job is running and has made progress recently.
	 */
	public static function is_active( string $id ): bool {
		$state = self::read( $id );
		$age = null === $state ? 0 : time() - $state['updated'];
		return null !== $state && 'running' === $state['status'] && $age >= -60 && $age <= self::ACTIVE_WINDOW;
	}

	/**
	 * Make a job the running one, unless another is. Atomic, like the lock.
	 *
	 * @param string $id    The new job's id.
	 * @param string $stale Receives the id of an abandoned job this call replaced ('' when none).
	 * @return string '' when the new job is now the running one, else the id of the job that is.
	 */
	public static function claim_current( string $id, string &$stale ): string {
		$stale = '';

		if ( ! self::db_ok() ) {
			if ( add_option( self::CURRENT_OPTION, $id, '', 'no' ) ) {
				return '';
			}
			$cur = (string) get_option( self::CURRENT_OPTION, '' );
			if ( self::valid_id( $cur ) && self::is_active( $cur ) ) {
				return $cur;
			}
			$stale = self::valid_id( $cur ) ? $cur : '';
			update_option( self::CURRENT_OPTION, $id, 'no' );
			return '';
		}

		if ( true === Storage::insert_option_if_absent( self::CURRENT_OPTION, $id, false ) ) {
			return '';
		}
		$cur = self::option( self::CURRENT_OPTION );
		if ( '' === $cur ) {
			return true === Storage::insert_option_if_absent( self::CURRENT_OPTION, $id, false ) ? '' : self::current_id();
		}
		if ( self::valid_id( $cur ) && self::is_active( $cur ) ) {
			return $cur;
		}
		if ( Storage::swap_option( self::CURRENT_OPTION, $cur, $id ) ) {
			$stale = self::valid_id( $cur ) ? $cur : '';
			return '';
		}
		return self::current_id();
	}

	/**
	 * Forget the running-job pointer, if it still names this job.
	 */
	public static function release_current( string $id ): void {
		if ( ! self::db_ok() ) {
			if ( (string) get_option( self::CURRENT_OPTION, '' ) === $id ) {
				delete_option( self::CURRENT_OPTION );
			}
			return;
		}
		Storage::delete_option_if( self::CURRENT_OPTION, $id );
	}

	/* --------------------------------------------------------------------------------------
	 * Clean-up.
	 * ----------------------------------------------------------------------------------- */

	/**
	 * Delete job files older than {@see self::RETAIN} and stray temporary files, and deal with a
	 * running-job pointer whose job is gone or untouched for that long: that job stopped without
	 * anyone saying so, so the action `loyalsec_integrity_job_lost` fires with its id (the integrity
	 * module ends it loudly: audit event, alert, notice) before the pointer is released and the
	 * files are removed. Runs on the daily prune.
	 *
	 * @return int Files deleted.
	 */
	public static function prune(): int {
		$dir = self::dir( false );
		if ( '' === $dir ) {
			return 0;
		}
		Storage::harden( $dir );

		$deleted = 0;
		$now     = time();
		$cur     = self::current_id();
		$stale   = false; // The running job's state is old: handled below, not deleted blindly.
		// Not glob(): an uploads path containing "[" breaks its pattern. Listed first, acted on after.
		$listing = array();
		try {
			foreach ( new \DirectoryIterator( $dir ) as $entry ) {
				if ( $entry->isFile() ) {
					$listing[] = array( $entry->getPathname(), $entry->getFilename(), (int) $entry->getMTime() );
				}
			}
		} catch ( \Throwable $e ) {
			unset( $e );
			return 0;
		}
		foreach ( $listing as list( $file, $name, $mtime ) ) {
			if ( preg_match( '/^([a-f0-9]{16})\.(state|core)\.json$/', $name, $m ) ) {
				if ( ( $now - $mtime ) > self::RETAIN ) {
					if ( '' !== $cur && $m[1] === $cur && 'state' === $m[2] ) {
						$stale = true;
						continue;
					}
					$deleted += Filesystem::delete( $file ) ? 1 : 0;
				}
			} elseif ( preg_match( '/\.tmp$/', $name ) && ( $now - $mtime ) > HOUR_IN_SECONDS ) {
				$deleted += Filesystem::delete( $file ) ? 1 : 0; // A write that died half-way.
			}
		}

		if ( '' !== $cur && ( $stale || ! is_file( $dir . '/' . $cur . '.state.json' ) ) ) {
			try {
				do_action( 'loyalsec_integrity_job_lost', $cur );
			} catch ( \Throwable $e ) {
				unset( $e ); // Still release the pointer: a dead job must not block the next one.
			}
			self::release_current( $cur );
			if ( $stale ) {
				self::delete( $cur );
				++$deleted;
			}
		}
		return $deleted;
	}
}
