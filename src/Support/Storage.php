<?php
/**
 * Where the plugin keeps its files under the uploads directory.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Support;

defined( 'ABSPATH' ) || exit;

/**
 * The one place that decides where the plugin's files live.
 *
 * WordPress.org requires plugin data to live under the uploads directory, and uploads is
 * served by the web server. A deny-all `.htaccess` only protects that folder on Apache and
 * LiteSpeed; Nginx, Caddy and IIS ignore it. So everything sensitive (bans, firewall and
 * traffic logs, backups, config backups, quarantined files, repair snapshots, scan state) lives
 * in a private folder whose name carries a per-install random key of 128 bits:
 *
 *     uploads/loyal-security/                     root(): hardening files only, plus
 *         waf-kernel/                             the firewall bundle (PHP, prints nothing),
 *         feed/                                   signed threat-feed rules (PHP, prints nothing),
 *         recovery/                               the recovery tool's PHP state file,
 *         data-<32 hex>/                          private_dir(): everything sensitive.
 *
 * The random name is the defence that works on every server; the `.htaccess`, `web.config` and
 * `index.php` files stay as extra layers. The Attack Surface Scan tells the owner when the
 * server does serve the folder, with the rule to add.
 *
 * Pre-WordPress code (the Optimized-Mode prepend) never calls this class: the resolved paths
 * are written into its generated `waf-config.php` by {@see \LoyalSecurity\Modules\Firewall\FirewallModule::export_waf_config()}.
 */
final class Storage {

	/** Folder name under uploads. */
	public const FOLDER = 'loyal-security';

	/** Option holding the per-install random key (32 lowercase hex characters). */
	public const KEY_OPTION = 'loyalsec_storage_key';

	/** Option recording which storage layout the files on disk follow. */
	public const LAYOUT_OPTION = 'loyalsec_storage_layout';

	/** Current layout: sensitive data in `data-<key>/`. Layout 1 (1.5.3 and older) kept it all in the root. */
	public const LAYOUT = 2;

	/** Prefix of the private folder's name. */
	private const PRIVATE_PREFIX = 'data-';

	/**
	 * Entries that 1.5.3 and older kept directly in the root and that now belong in the private
	 * folder. `woo-delta-*` (Loyal Security Pro's order snapshots) is matched by prefix.
	 */
	public const PRIVATE_ITEMS = array(
		'bans.json',
		'waf-events.log',
		'waf-events.dropped',
		'repair-pending.flag',
		'backups',
		'config-backups',
		'quarantine',
		'repair-backups',
		'repair-tmp',
		'scans',
		'rate',
		'throttle',
		'traffic',
		'telemetry',
		'verified-bots',
	);

	/** Prefix of Pro's order-snapshot folders, moved along with the free plugin's data. */
	public const PRO_DELTA_PREFIX = 'woo-delta';

	/**
	 * The storage root, `uploads/loyal-security` ('' when uploads is unavailable). Holds only
	 * hardening files, the firewall bundle, the threat feed and the recovery state file.
	 */
	public static function root(): string {
		$uploads = wp_upload_dir( null, false );
		if ( ! empty( $uploads['error'] ) || empty( $uploads['basedir'] ) ) {
			return '';
		}
		return trailingslashit( (string) $uploads['basedir'] ) . self::FOLDER;
	}

	/**
	 * Public URL of the storage root ('' when unknown). Only used to check that it is NOT
	 * reachable.
	 */
	public static function root_url(): string {
		$uploads = wp_upload_dir( null, false );
		if ( ! empty( $uploads['error'] ) || empty( $uploads['baseurl'] ) ) {
			return '';
		}
		return trailingslashit( (string) $uploads['baseurl'] ) . self::FOLDER;
	}

	/**
	 * URL path of the storage root with a trailing slash, e.g. `/wp-content/uploads/loyal-security/`
	 * — what an Nginx `location` rule matches.
	 */
	public static function root_url_path(): string {
		$url  = self::root_url();
		$path = '' === $url ? '' : (string) wp_parse_url( $url, PHP_URL_PATH );
		return '' === $path ? '' : trailingslashit( $path );
	}

	/**
	 * The per-install key, created once. '' when it cannot be stored (then nothing sensitive is
	 * written: callers treat '' storage as unavailable).
	 */
	public static function key(): string {
		$key = get_option( self::KEY_OPTION, '' );
		if ( self::valid_key( $key ) ) {
			return $key;
		}

		// No key stored but exactly one data folder on disk (the option was lost, e.g. a
		// database restored from before this install had a key): adopt it, so the existing
		// backups and logs are not orphaned. Only someone with filesystem access can see it.
		$new      = '';
		$root     = self::root();
		$existing = '' === $root ? array() : (array) glob( $root . '/' . self::PRIVATE_PREFIX . '*', GLOB_ONLYDIR );
		if ( 1 === count( $existing ) ) {
			$candidate = substr( basename( (string) $existing[0] ), strlen( self::PRIVATE_PREFIX ) );
			$new       = self::valid_key( $candidate ) ? $candidate : '';
		}
		if ( '' === $new ) {
			$new = self::random_hex( 16 );
		}
		if ( '' === $new ) {
			return '';
		}

		// add_option() is not atomic (core's INSERT … ON DUPLICATE KEY UPDATE lets the second of
		// two racing first requests overwrite the first's key, orphaning whatever the first one
		// already moved). INSERT IGNORE creates the row only when none exists; everyone then
		// uses whatever value the database holds.
		$inserted = self::insert_option_if_absent( self::KEY_OPTION, $new, true );
		if ( null !== $inserted ) {
			$stored = self::read_option_uncached( self::KEY_OPTION );
			if ( null !== $stored && ! self::valid_key( $stored ) ) {
				// A malformed value: replace exactly that value, so a racing fix wins only once.
				self::swap_option( self::KEY_OPTION, $stored, $new );
				$stored = self::read_option_uncached( self::KEY_OPTION );
			}
			return self::valid_key( $stored ) ? (string) $stored : '';
		}

		// No database handle (never the case inside WordPress): best effort.
		if ( add_option( self::KEY_OPTION, $new, '', true ) ) {
			return $new;
		}
		wp_cache_delete( self::KEY_OPTION, 'options' );
		wp_cache_delete( 'alloptions', 'options' );
		$key = get_option( self::KEY_OPTION, '' );
		if ( self::valid_key( $key ) ) {
			return $key;
		}
		// A malformed value is stored: replace it.
		update_option( self::KEY_OPTION, $new, true );
		return get_option( self::KEY_OPTION, '' ) === $new ? $new : '';
	}

	/**
	 * The private folder, `uploads/loyal-security/data-<key>`, created (with its deny files)
	 * on first use. '' when uploads or the key is unavailable.
	 */
	public static function private_dir(): string {
		$root = self::root();
		$key  = '' === $root ? '' : self::key();
		if ( '' === $key ) {
			return '';
		}
		$dir = $root . '/' . self::PRIVATE_PREFIX . $key;
		if ( ! is_dir( $dir ) ) {
			wp_mkdir_p( $dir );
			self::harden( $root );
			self::harden( $dir );
		}
		return $dir;
	}

	/**
	 * Whether a path lies inside the private folder.
	 */
	public static function is_private_path( string $path ): bool {
		$dir = self::private_dir();
		return '' !== $dir && 0 === strpos( wp_normalize_path( $path ), trailingslashit( wp_normalize_path( $dir ) ) );
	}

	/**
	 * A new, unguessable path for a relocated debug log inside the private folder ('' when
	 * storage is unavailable).
	 */
	public static function new_debug_log_path(): string {
		$dir   = self::private_dir();
		$token = self::random_hex( 16 );
		return ( '' === $dir || '' === $token ) ? '' : $dir . '/debug-' . $token . '.log';
	}

	/**
	 * Drop the deny-all files into a folder (each only if missing): `.htaccess` for Apache and
	 * LiteSpeed, `web.config` for IIS, and an empty `index.php` against directory listings.
	 */
	public static function harden( string $dir ): void {
		if ( '' === $dir || ! is_dir( $dir ) ) {
			return;
		}
		$files = array(
			'.htaccess'  => "Order deny,allow\nDeny from all\n<IfModule mod_authz_core.c>\n\tRequire all denied\n</IfModule>\n",
			'index.php'  => "<?php\n// Silence is golden.\n",
			'web.config' => "<configuration>\n\t<system.webServer>\n\t\t<authorization>\n\t\t\t<deny users=\"*\" />\n\t\t</authorization>\n\t</system.webServer>\n</configuration>\n",
		);
		foreach ( $files as $name => $contents ) {
			$file = $dir . '/' . $name;
			if ( ! file_exists( $file ) ) {
				file_put_contents( $file, $contents, LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions -- tiny deny-all stubs written on the request that creates the folder; WP_Filesystem may need credentials there.
			}
		}
	}

	/**
	 * Random lowercase hex of $bytes bytes ('' if no secure source is available).
	 */
	public static function random_hex( int $bytes ): string {
		try {
			return bin2hex( random_bytes( max( 1, $bytes ) ) );
		} catch ( \Throwable $e ) {
			unset( $e );
			return '';
		}
	}

	/**
	 * Every `data-<key>` folder in the root (normally one; more after a lost key option).
	 *
	 * @return string[]
	 */
	public static function data_dirs(): array {
		$root = self::root();
		$out  = array();
		foreach ( '' === $root ? array() : (array) glob( $root . '/' . self::PRIVATE_PREFIX . '*', GLOB_ONLYDIR ) as $dir ) {
			if ( self::valid_key( substr( basename( (string) $dir ), strlen( self::PRIVATE_PREFIX ) ) ) && ! is_link( (string) $dir ) ) {
				$out[] = (string) $dir;
			}
		}
		return $out;
	}

	/* --------------------------------------------------------------------------------------
	 * Atomic option rows. The Options API has no compare-and-set; these go to the options
	 * table directly and clear the option caches afterwards.
	 * ----------------------------------------------------------------------------------- */

	/**
	 * Create an option row only when none exists. True when this call created it, false when
	 * one already existed, null when no database handle is available.
	 */
	public static function insert_option_if_absent( string $name, string $value, bool $autoload ): ?bool {
		$db = self::db();
		if ( null === $db ) {
			return null;
		}
		$on  = function_exists( 'wp_autoload_values_to_autoload' ) ? 'on' : 'yes';
		$off = function_exists( 'wp_autoload_values_to_autoload' ) ? 'off' : 'no';
		$res = $db->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- atomic create; the Options API has none.
			$db->prepare( 'INSERT IGNORE INTO %i (option_name, option_value, autoload) VALUES (%s, %s, %s)', $db->options, $name, $value, $autoload ? $on : $off )
		);
		self::flush_option_cache( $name );
		return 1 === (int) $res;
	}

	/**
	 * The stored value straight from the database (null when there is no row or no handle).
	 */
	public static function read_option_uncached( string $name ): ?string {
		$db = self::db();
		if ( null === $db ) {
			return null;
		}
		$value = $db->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- must bypass the options cache.
			$db->prepare( 'SELECT option_value FROM %i WHERE option_name = %s', $db->options, $name )
		);
		return null === $value ? null : (string) $value;
	}

	/**
	 * Replace an option's value only if it still holds $expected. True when this call did it.
	 */
	public static function swap_option( string $name, string $expected, string $value ): bool {
		$db = self::db();
		if ( null === $db ) {
			return false;
		}
		$res = $db->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- compare-and-set.
			$db->prepare( 'UPDATE %i SET option_value = %s WHERE option_name = %s AND option_value = %s', $db->options, $value, $name, $expected )
		);
		self::flush_option_cache( $name );
		return 1 === (int) $res;
	}

	/**
	 * Delete an option only if it still holds $expected (a lock released only by its owner).
	 */
	public static function delete_option_if( string $name, string $expected ): bool {
		$db = self::db();
		if ( null === $db ) {
			return false;
		}
		$res = $db->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- owner-only release.
			$db->prepare( 'DELETE FROM %i WHERE option_name = %s AND option_value = %s', $db->options, $name, $expected )
		);
		self::flush_option_cache( $name );
		return 1 === (int) $res;
	}

	/**
	 * The database handle, when it can run these queries.
	 *
	 * @return \wpdb|object|null
	 */
	private static function db() {
		global $wpdb;
		return ( isset( $wpdb ) && is_object( $wpdb ) && ! empty( $wpdb->options )
			&& method_exists( $wpdb, 'query' ) && method_exists( $wpdb, 'get_var' ) && method_exists( $wpdb, 'prepare' ) ) ? $wpdb : null;
	}

	private static function flush_option_cache( string $name ): void {
		if ( function_exists( 'wp_cache_delete' ) ) {
			wp_cache_delete( $name, 'options' );
			wp_cache_delete( 'alloptions', 'options' );
			wp_cache_delete( 'notoptions', 'options' );
		}
	}

	/**
	 * @param mixed $key Stored value.
	 */
	private static function valid_key( $key ): bool {
		return is_string( $key ) && 1 === preg_match( '/^[a-f0-9]{32}$/', $key );
	}
}
