<?php
/**
 * Shared, file-backed cache of the WordPress.org per-plugin checksum files.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Integrity;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Modules\Firewall\BanStore;
use LoyalSecurity\Support\Filesystem;
use LoyalSecurity\Support\Http;
use LoyalSecurity\Support\Storage;

/**
 * One WordPress.org checksum lookup per plugin and version, shared by everything that needs it:
 * the integrity run, the baseline snapshot's "is this plugin unverifiable?" question, the
 * scanner's official-hash allowlist and the virtual-patch suggester.
 *
 * The decoded file map is kept as a small JSON file under the private storage folder
 * (`data-<key>/checksums/`), not in the options table: a large plugin's list is hundreds of
 * kilobytes, and a transient per plugin put all of it in `wp_options` and read it back on every
 * scan batch. A per-request memo sits in front of the file. When the private folder is not
 * available (or not writable) the same data falls back to a transient, so an odd host keeps the
 * previous behaviour instead of losing the cache.
 *
 * Time to live: a successful lookup is kept {@see self::TTL}; an empty one only
 * {@see self::EMPTY_TTL}. The checksums of a released plugin version are effectively immutable,
 * so a day is safe; the one trade-off is a version re-committed under the same number, which can
 * read as stale for up to a day. File names come from an md5 of slug and version, never from the
 * raw values, so a slug or version containing path characters cannot leave the folder.
 *
 * Integrity of the cache: this file decides which files verify as official and which hashes the
 * scanner trusts, so a cache file is signed. It is one line holding a hex HMAC-SHA256, a newline,
 * and the JSON body; the HMAC covers slug, version and the raw body bytes, keyed with the site's
 * `auth` salt, and is checked BEFORE the body is decoded, so a planted file can neither be
 * trusted nor make PHP decode attacker-sized input. Size is checked first (over
 * {@see self::MAX_FILE_BYTES} is deleted unread) and decoding has a small depth limit. A file that
 * fails any check is deleted and counts as a miss; a file in an older layout is simply a miss and
 * is replaced. If the salt is empty the cache uses transients instead.
 *
 * What this does and does not protect: it stops something that can write into the folder but does
 * not know the key. WordPress keeps the `auth` salt in `wp-config.php` when the constants are set;
 * on a site with default or missing salt constants it generates them and stores them in
 * `wp_options`, so there a database read plus a write to the folder is enough to forge a file.
 * An attacker who can read the salts is out of scope. The transient fallback is exactly as
 * trustworthy as the options table it lives in, as the old transient was.
 *
 * Memory: a decoded map is several times the size of the flat hash list. {@see files()} keeps one
 * map in the per-request memo (for the integrity run's repeated lookups); {@see sha256_list()}
 * keeps nothing, so a scan batch that asks for every plugin's hashes never holds more than one map.
 *
 * The `loyalsec_officialhashes_*` transients earlier versions wrote are not touched: WordPress
 * deletes expired transients daily and the uninstall routine removes every `loyalsec_` one.
 */
final class ChecksumCache {

	/** WordPress.org per-plugin checksum endpoint. */
	private const API = 'https://downloads.wordpress.org/plugin-checksums/';

	/** Cache lifetime of a lookup that returned file hashes. A plugin version's files never change. */
	public const TTL = DAY_IN_SECONDS;

	/**
	 * Cache lifetime when a fetch comes back empty. An empty result means either "not hosted
	 * on WordPress.org" (permanently empty, harmless to re-ask) or a transient API/network
	 * failure — and the two are indistinguishable here. Caching a failure for the full day
	 * blinds the scanner's trust allowlist for that whole window, which is exactly how
	 * heuristic false positives on unmodified vendor code (e.g. WooCommerce) get persisted:
	 * one timeout on a large checksum file and every scan batch for the next day runs
	 * without that plugin's hashes. Kept short so the allowlist heals on the next batch.
	 */
	public const EMPTY_TTL = 15 * MINUTE_IN_SECONDS;

	/** Default cap on files in the cache folder (filter `loyalsec_checksum_cache_max_files`). */
	public const MAX_FILES = 250;

	/** Largest cache file read back, in bytes: the HTTP layer already caps a response at 8 MB. Anything bigger is deleted unread. */
	private const MAX_FILE_BYTES = 8 * 1024 * 1024;

	/** Nesting depth json_decode() accepts for a cache body (root, files, entry, hash list: 4). */
	private const MAX_DEPTH = 8;

	/** Length of the hex HMAC that opens a cache file. */
	private const MAC_LENGTH = 64;

	/** Folder name inside the private storage folder. */
	private const FOLDER = 'checksums';

	/** Cache file format version. */
	private const FORMAT = 2;

	/** Most full maps the per-request memo keeps at once (a 10,000-file map is about 14 MB of PHP arrays). */
	private const MEMO_MAX = 1;

	/** How far in the future a stored timestamp may be (clock skew) before the file is distrusted. */
	private const FUTURE_SKEW = 5 * MINUTE_IN_SECONDS;

	/**
	 * Per-request memo of lookups that returned files, oldest first.
	 *
	 * @var array<string, array<string, array{sha256?:array<int,mixed>,md5?:array<int,mixed>}>>
	 */
	private static array $memo = array();

	/**
	 * Per-request memo of lookups that returned nothing.
	 *
	 * @var array<string, true>
	 */
	private static array $memo_empty = array();

	/**
	 * The file map WordPress.org publishes for one plugin at one version.
	 *
	 * @param string $slug    Plugin directory name.
	 * @param string $version Installed version.
	 * @return array<string, array{sha256?:array<int,mixed>,md5?:array<int,mixed>}>|null Relative
	 *         path => hashes, or null when the plugin is not hosted on WordPress.org / has no data.
	 */
	public static function files( string $slug, string $version ): ?array {
		if ( '' === $slug || '' === $version ) {
			return null;
		}
		$key = $slug . '|' . $version;
		if ( isset( self::$memo_empty[ $key ] ) ) {
			return null;
		}
		if ( isset( self::$memo[ $key ] ) ) {
			return self::$memo[ $key ];
		}

		$files = self::resolve( $slug, $version );
		if ( null === $files ) {
			self::$memo_empty[ $key ] = true;
			return null;
		}
		self::$memo[ $key ] = $files;
		while ( count( self::$memo ) > self::MEMO_MAX ) {
			unset( self::$memo[ (string) array_key_first( self::$memo ) ] );
		}
		return $files;
	}

	/**
	 * Every sha256 hash WordPress.org publishes for one plugin version, lowercase, in file order.
	 * Unlike {@see files()} this keeps no map in memory afterwards: the decoded map is reduced to
	 * the flat list and released, so asking for every installed plugin in turn costs one map at a
	 * time, not all of them.
	 *
	 * @return string[] Empty when the plugin is not hosted on WordPress.org / has no data.
	 */
	public static function sha256_list( string $slug, string $version ): array {
		if ( '' === $slug || '' === $version ) {
			return array();
		}
		$key = $slug . '|' . $version;
		if ( isset( self::$memo_empty[ $key ] ) ) {
			return array();
		}
		$files = self::$memo[ $key ] ?? self::resolve( $slug, $version );
		if ( null === $files ) {
			self::$memo_empty[ $key ] = true;
			return array();
		}

		$out = array();
		foreach ( $files as $file_hashes ) {
			foreach ( (array) ( $file_hashes['sha256'] ?? array() ) as $hash ) {
				$out[] = strtolower( (string) $hash );
			}
		}
		return $out;
	}

	/**
	 * A fresh stored lookup or, on a miss, a fetched (and stored) one. No memo.
	 *
	 * @return array<string, array{sha256?:array<int,mixed>,md5?:array<int,mixed>}>|null
	 */
	private static function resolve( string $slug, string $version ): ?array {
		$entry = self::load( $slug, $version );
		if ( null === $entry ) {
			$entry = array( 'files' => self::fetch( $slug, $version ) );
			self::store( $slug, $version, $entry['files'] );
		}
		return $entry['files'];
	}

	/**
	 * Forget the per-request memo (a new request, in effect). Used by tests; the stored data stays.
	 */
	public static function flush_memo(): void {
		self::$memo       = array();
		self::$memo_empty = array();
	}

	/**
	 * Delete cache files that are older than twice the positive lifetime (a plugin that was
	 * updated or removed leaves its old version behind), stray temporary files, and the oldest
	 * files beyond the cap. Runs on the daily prune.
	 *
	 * @return int Files deleted.
	 */
	public static function prune(): int {
		$dir = self::dir( false );
		if ( '' === $dir ) {
			return 0;
		}
		Storage::harden( $dir ); // A folder an earlier build left without the deny files gets them.

		$deleted = 0;
		$keep    = array();
		$now     = time();
		// Not glob(): an uploads path containing "[" breaks its pattern. Listed first, acted on after,
		// so nothing is deleted while the directory is being read.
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
			if ( preg_match( '/^[a-f0-9]{32}\.json$/', $name ) ) {
				if ( ( $now - $mtime ) > 2 * self::TTL ) {
					$deleted += Filesystem::delete( $file ) ? 1 : 0;
				} else {
					$keep[ $file ] = $mtime;
				}
			} elseif ( preg_match( '/\.tmp$/', $name ) && ( $now - $mtime ) > HOUR_IN_SECONDS ) {
				$deleted += Filesystem::delete( $file ) ? 1 : 0; // A write that died half-way.
			}
		}

		/**
		 * Filters how many checksum files the cache folder may hold.
		 *
		 * @param int $max Default {@see self::MAX_FILES}.
		 */
		$max = max( 20, (int) apply_filters( 'loyalsec_checksum_cache_max_files', self::MAX_FILES ) );
		if ( count( $keep ) > $max ) {
			asort( $keep ); // Oldest first.
			foreach ( array_slice( array_keys( $keep ), 0, count( $keep ) - $max ) as $file ) {
				$deleted += Filesystem::delete( (string) $file ) ? 1 : 0;
			}
		}
		return $deleted;
	}

	/**
	 * The cache folder, created on demand ('' when private storage is unavailable or not
	 * writable, in which case the transient fallback is used).
	 *
	 * @param bool $create Create the folder when missing.
	 */
	private static function dir( bool $create = true ): string {
		$storage = BanStore::storage_dir();
		if ( '' === $storage ) {
			return '';
		}
		$dir = $storage . '/' . self::FOLDER;
		if ( $create && ! is_dir( $dir ) ) {
			wp_mkdir_p( $dir );
			Storage::harden( $dir ); // Deny-all files, like the folders it sits beside.
		}
		return ( is_dir( $dir ) && is_writable( $dir ) ) ? $dir : ''; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- read-only pre-flight check.
	}

	/**
	 * The folder to keep signed files in, or '' to use transients: no private storage, or no
	 * signing key (an empty salt would make every file unverifiable).
	 */
	private static function file_dir(): string {
		return '' === self::key() ? '' : self::dir();
	}

	/**
	 * The HMAC key.
	 */
	private static function key(): string {
		return (string) wp_salt( 'auth' );
	}

	/**
	 * Cache file for one plugin version: derived from a hash, never from the raw values.
	 */
	private static function file_for( string $dir, string $slug, string $version ): string {
		return $dir . '/' . md5( $slug . '|' . $version ) . '.json';
	}

	private static function transient_key( string $slug, string $version ): string {
		return 'loyalsec_checksums_' . md5( $slug . '|' . $version );
	}

	/**
	 * A fresh stored lookup, or null for a miss (nothing stored, expired, unreadable or corrupt).
	 *
	 * @return array{files:array<string, mixed>|null}|null
	 */
	private static function load( string $slug, string $version ): ?array {
		$dir = self::file_dir();
		if ( '' === $dir ) {
			$cached = get_transient( self::transient_key( $slug, $version ) );
			if ( ! is_array( $cached ) ) {
				return null;
			}
			if ( ! empty( $cached['empty'] ) ) {
				return array( 'files' => null );
			}
			return ( isset( $cached['files'] ) && is_array( $cached['files'] ) && $cached['files'] ) ? array( 'files' => $cached['files'] ) : null;
		}

		$file = self::file_for( $dir, $slug, $version );
		$size = is_file( $file ) ? (int) @filesize( $file ) : 0; // phpcs:ignore WordPress.PHP.NoSilencedErrors
		if ( $size > self::MAX_FILE_BYTES ) {
			Filesystem::delete( $file ); // Never read, never decoded.
			return null;
		}
		if ( $size <= self::MAC_LENGTH + 1 ) {
			return null;
		}

		// Authentic before anything is decoded: header line = HMAC of slug, version and the raw body.
		$raw = Filesystem::read( $file );
		if ( null === $raw ) {
			return null;
		}
		$body     = (string) substr( $raw, self::MAC_LENGTH + 1 );
		$recorded = (string) substr( $raw, 0, self::MAC_LENGTH );
		$framed   = "\n" === ( $raw[ self::MAC_LENGTH ] ?? '' );
		unset( $raw );
		$mac = self::mac( $slug, $version, $body );
		if ( ! $framed || '' === $mac || ! hash_equals( $mac, $recorded ) ) {
			Filesystem::delete( $file ); // Foreign, edited, an older layout or signed with another salt.
			return null;
		}

		$data = json_decode( $body, true, self::MAX_DEPTH );
		unset( $body );
		if ( ! is_array( $data )
			|| self::FORMAT !== ( $data['v'] ?? null )
			|| ! isset( $data['t'] ) || ! is_int( $data['t'] )
			|| ( $data['slug'] ?? null ) !== $slug || ( $data['version'] ?? null ) !== $version ) {
			return null;
		}

		$empty = true === ( $data['empty'] ?? false );
		$files = $empty ? null : ( $data['files'] ?? null );
		if ( ! $empty && ( ! is_array( $files ) || ! $files ) ) {
			return null;
		}

		$age = time() - $data['t'];
		if ( $age < -self::FUTURE_SKEW || $age >= ( $empty ? self::EMPTY_TTL : self::TTL ) ) {
			return null; // Expired, or stamped implausibly far in the future.
		}
		return array( 'files' => $files );
	}

	/**
	 * HMAC of what a cache file asserts: the plugin version it is for and its exact body bytes
	 * (which hold the kind, the fetched time and the file map).
	 *
	 * @return string Hex digest, or '' when there is no key.
	 */
	private static function mac( string $slug, string $version, string $body ): string {
		$key = self::key();
		return '' === $key ? '' : hash_hmac( 'sha256', $slug . '|' . $version . '|' . $body, $key );
	}

	/**
	 * Fetch and compact one lookup. Null when the plugin is not on WordPress.org or the request
	 * failed (the two cannot be told apart, see {@see self::EMPTY_TTL}).
	 *
	 * @return array<string, array{sha256?:array<int,mixed>,md5?:array<int,mixed>}>|null
	 */
	private static function fetch( string $slug, string $version ): ?array {
		$data = Http::get_json( self::API . rawurlencode( $slug ) . '/' . rawurlencode( $version ) . '.json' );
		if ( ! is_array( $data ) || empty( $data['files'] ) || ! is_array( $data['files'] ) ) {
			return null;
		}

		$files = array();
		foreach ( $data['files'] as $rel => $hashes ) {
			$entry = array();
			if ( is_array( $hashes ) ) {
				if ( isset( $hashes['sha256'] ) ) {
					$entry['sha256'] = array_values( (array) $hashes['sha256'] );
				}
				if ( isset( $hashes['md5'] ) ) {
					$entry['md5'] = array_values( (array) $hashes['md5'] );
				}
			}
			$files[ $rel ] = $entry;
		}
		return $files;
	}

	/**
	 * Persist one lookup (a null map is stored as an "empty" marker with the short lifetime).
	 *
	 * @param array<string, mixed>|null $files Compact file map, or null.
	 */
	private static function store( string $slug, string $version, ?array $files ): void {
		$dir = self::file_dir();
		if ( '' === $dir ) {
			set_transient(
				self::transient_key( $slug, $version ),
				null === $files ? array( 'empty' => true ) : array( 'files' => $files ),
				null === $files ? self::EMPTY_TTL : self::TTL
			);
			return;
		}

		$record = array(
			'v'       => self::FORMAT,
			't'       => time(),
			'slug'    => $slug,
			'version' => $version,
		);
		if ( null === $files ) {
			$record['empty'] = true;
		} else {
			$record['files'] = $files;
		}
		$body = json_encode( $record, JSON_UNESCAPED_SLASHES ); // phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- compact file body; slashes unescaped so it stays within the size cap the reader enforces.
		$mac  = is_string( $body ) ? self::mac( $slug, $version, $body ) : '';
		if ( '' === $mac || strlen( $body ) + self::MAC_LENGTH + 1 > self::MAX_FILE_BYTES ) {
			return;
		}
		$content = $mac . "\n" . $body;

		// Atomic replace: a reader sees the old complete file or the new one, never half of it.
		$file  = self::file_for( $dir, $slug, $version );
		$token = Storage::random_hex( 8 );
		if ( '' === $token ) {
			return;
		}
		$tmp = $file . '.' . $token . '.tmp';
		if ( strlen( $content ) === @file_put_contents( $tmp, $content, LOCK_EX ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- a full disk is a skipped cache write, not a warning; temp file + rename for an atomic write; WP_Filesystem has no atomic replace.
			if ( @rename( $tmp, $file ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.rename_rename -- atomic replace; see above.
				return;
			}
		}
		if ( file_exists( $tmp ) ) {
			@unlink( $tmp ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.unlink_unlink -- never leave a half-written copy behind.
		}
	}
}
