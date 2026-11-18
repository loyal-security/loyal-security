<?php
/**
 * Move of the plugin's sensitive files into the private data folder.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Core;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Support\Storage;

/**
 * 1.5.3 and older kept bans, firewall and traffic logs, backups, config backups, quarantined
 * files and repair snapshots directly in `uploads/loyal-security/`, at fixed names that Nginx,
 * Caddy and IIS serve to anyone. This moves them into `uploads/loyal-security/data-<key>/`
 * (see {@see Storage}).
 *
 * - When: on the first request after an upgrade, and again whenever the version changes or an
 *   hour has passed since the last check (a cheap look for old-layout entries), so files a
 *   downgraded 1.5.3 wrote back into the root are picked up after upgrading again.
 * - Renames only, within the same folder tree, so large backups move instantly and are never
 *   copied. A file that cannot be renamed is copied and then deleted; a folder that cannot be
 *   renamed is left where it is and the move is retried an hour later.
 * - Idempotent: anything already moved is skipped, and when both places hold a folder their
 *   contents are merged entry by entry (append-only logs are joined, oldest first; for other
 *   files the copy in the new place is the newer one). Running it twice, or after a partial
 *   run, finishes the job without losing data. Disposable per-IP counters (rate, throttle,
 *   verified-bot caches) are never merged file by file on a visitor's request: renamed when
 *   the new place is empty, otherwise deleted from WP-Cron or the dashboard.
 * - One run at a time: a lock row created with INSERT IGNORE, taken over only once expired
 *   (compare-and-set) and released only by its owner.
 * - More than one `data-*` folder (a lost key option) is merged into the current one.
 * - The pre-WordPress firewall (Optimized Mode) reads its paths from `waf-config.php`, which is
 *   rewritten only after the files moved; requests already running with the old config may
 *   still write a few lines to the old place, so the move runs again right after the rewrite
 *   and once more ten minutes later from WP-Cron.
 * - Paths recorded elsewhere follow the files: the quarantine table, the repair-snapshot list
 *   and the recovery tool's state file.
 * - wp-config.php (a debug log relocated to the old fixed name) is only rewritten from the
 *   dashboard by an administrator, WP-Cron or WP-CLI, never on a visitor's request.
 */
final class StorageMigration {

	/** Lock row so two requests never move the same files at once. */
	private const LOCK_OPTION = 'loyalsec_storage_migrating';

	/** When a failed move may be retried (unix time). */
	private const RETRY_OPTION = 'loyalsec_storage_migrate_retry';

	/** "version|time" of the last check that found nothing left to move. */
	private const CHECK_OPTION = 'loyalsec_storage_checked';

	/** Symlinked entries left in the root (they cannot be moved safely, so stay public). */
	public const LINKS_OPTION = 'loyalsec_storage_links';

	/** WP-Cron hook for the follow-up sweep. */
	public const SWEEP_HOOK = 'loyalsec_storage_sweep';

	/** Seconds a lock is held at most (a killed request's lock expires). */
	private const LOCK_TTL = 300;

	/** Seconds before a failed move is retried. */
	private const RETRY_DELAY = 3600;

	/** Seconds between cheap re-checks for old-layout entries. */
	private const RECHECK_EVERY = 3600;

	/** Seconds after the move that the follow-up sweep runs. */
	private const SWEEP_DELAY = 600;

	/** Biggest log merged in memory; a larger leftover is kept beside the new one instead. */
	private const MAX_MERGE_BYTES = 33554432;

	/** Per-IP files that are rebuilt on demand: never worth merging. */
	private const DISPOSABLE = array( 'rate', 'throttle', 'verified-bots' );

	/** Value of the lock row this request holds ('' when none). */
	private static string $lock_value = '';

	/**
	 * Hooks: the follow-up sweep.
	 */
	public static function register_hooks(): void {
		add_action( self::SWEEP_HOOK, array( self::class, 'sweep' ) );
	}

	/**
	 * maybe_run() for the `init` hook: never takes the site down over a file move. A failure
	 * is logged and retried after RETRY_DELAY, not on every request.
	 */
	public static function maybe_run_safely(): void {
		try {
			self::maybe_run();
		} catch ( \Throwable $e ) {
			\LoyalSecurity\Support\Debug::log( 'storage move failed — ' . $e->getMessage() );
			self::retry_later();
		}
	}

	/**
	 * Run the move when needed. Cheap on almost every request: two autoloaded options read.
	 */
	public static function maybe_run(): void {
		if ( self::trusted_context() ) {
			self::relocate_legacy_debug_log( Storage::root() );
		}

		$done  = Storage::LAYOUT === (int) get_option( Storage::LAYOUT_OPTION, 0 );
		$check = explode( '|', (string) get_option( self::CHECK_OPTION, '' ) . '|' );
		$fresh = self::version() === $check[0] && (int) $check[1] > time() - self::RECHECK_EVERY;
		if ( $done && $fresh ) {
			return;
		}
		if ( (int) get_option( self::RETRY_OPTION, 0 ) > time() ) {
			return;
		}
		if ( $done && ! self::needs_move() ) {
			self::mark_checked();
			return;
		}
		self::run();
	}

	/**
	 * Whether anything still follows the old layout (a few stat calls).
	 */
	public static function needs_move(): bool {
		$root = Storage::root();
		if ( '' === $root ) {
			return false;
		}
		foreach ( Storage::PRIVATE_ITEMS as $name ) {
			if ( file_exists( $root . '/' . $name ) && ! is_link( $root . '/' . $name ) ) {
				return true;
			}
		}
		return (bool) \LoyalSecurity\Support\Filesystem::children( $root, Storage::PRO_DELTA_PREFIX, '', 'dir' ) || count( Storage::data_dirs() ) > 1;
	}

	/**
	 * Move everything; returns true when nothing sensitive is left in the old place.
	 */
	public static function run(): bool {
		$root    = Storage::root();
		$private = '' === $root ? '' : Storage::private_dir();
		if ( '' === $private || ! is_dir( $private ) ) {
			self::retry_later();
			return false;
		}
		if ( ! self::lock() ) {
			return false;
		}

		try {
			$ok = self::move_legacy( $root, $private );
			self::rewrite_recorded_paths( $root, $private );
			$ok = self::merge_stray_data_dirs( $private ) && $ok;
			self::refresh_prepend_config();
			// Requests that started before the config rewrite may have written to the old
			// place since (the firewall's log, rate and throttle counters): fold that in too.
			$ok = self::move_legacy( $root, $private ) && $ok;

			if ( $ok ) {
				update_option( Storage::LAYOUT_OPTION, Storage::LAYOUT, true );
				delete_option( self::RETRY_OPTION );
				self::mark_checked();
				if ( function_exists( 'wp_schedule_single_event' ) && ! wp_next_scheduled( self::SWEEP_HOOK ) ) {
					wp_schedule_single_event( time() + self::SWEEP_DELAY, self::SWEEP_HOOK );
				}
			} else {
				self::retry_later();
			}
			return $ok;
		} finally {
			self::unlock();
		}
	}

	/**
	 * Follow-up pass (WP-Cron): fold in anything a long-running request wrote to the old
	 * place after the move, including a debug log written there by a request that started
	 * before wp-config.php was updated.
	 */
	public static function sweep(): void {
		if ( Storage::LAYOUT !== (int) get_option( Storage::LAYOUT_OPTION, 0 ) ) {
			return;
		}
		$root    = Storage::root();
		$private = '' === $root ? '' : Storage::private_dir();
		if ( '' === $private || ! self::lock() ) {
			return;
		}
		try {
			self::move_legacy( $root, $private );
			self::merge_stray_data_dirs( $private );
			self::relocate_legacy_debug_log( $root );
			$stray = $root . '/debug.log';
			if ( is_file( $stray ) && defined( 'WP_DEBUG_LOG' ) && is_string( WP_DEBUG_LOG ) && Storage::is_private_path( WP_DEBUG_LOG ) ) {
				self::move_path( $stray, (string) WP_DEBUG_LOG );
			}
		} finally {
			self::unlock();
		}
	}

	/**
	 * Move every known sensitive entry from the root into the private folder.
	 */
	public static function move_legacy( string $root, string $private ): bool {
		$names = Storage::PRIVATE_ITEMS;
		// Loyal Security Pro keeps order snapshots beside the backups folder and finds them
		// relative to it, so they move along.
		foreach ( \LoyalSecurity\Support\Filesystem::children( $root, Storage::PRO_DELTA_PREFIX, '', 'dir' ) as $dir ) {
			$names[] = basename( (string) $dir );
		}

		$ok    = true;
		$links = array();
		foreach ( $names as $name ) {
			$src = $root . '/' . $name;
			if ( is_link( $src ) ) {
				// A symlink (e.g. backups kept on another disk) cannot be moved without
				// following it. It stays where it is, still public, and the Attack Surface
				// Scan says so; it does not hold the move up.
				$links[] = $name;
				continue;
			}
			if ( ! file_exists( $src ) ) {
				continue;
			}
			$ok = self::move_entry( $name, $src, $private . '/' . $name ) && $ok;
		}
		if ( $links ) {
			update_option( self::LINKS_OPTION, $links, false );
		} elseif ( false !== get_option( self::LINKS_OPTION, false ) ) {
			delete_option( self::LINKS_OPTION );
		}
		return $ok;
	}

	/**
	 * Merge every other `data-*` folder into the current one (self-healing after a lost or
	 * replaced key), repointing recorded paths too.
	 */
	public static function merge_stray_data_dirs( string $private ): bool {
		$ok = true;
		foreach ( Storage::data_dirs() as $dir ) {
			if ( wp_normalize_path( $dir ) === wp_normalize_path( $private ) ) {
				continue;
			}
			$entries = scandir( $dir );
			foreach ( false === $entries ? array() : $entries as $entry ) {
				if ( '.' === $entry || '..' === $entry ) {
					continue;
				}
				$ok = self::move_entry( $entry, $dir . '/' . $entry, $private . '/' . $entry ) && $ok;
			}
			self::rewrite_recorded_paths( $dir, $private );
			@rmdir( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- only succeeds once empty.
		}
		return $ok;
	}

	/**
	 * One top-level entry: disposable counters are renamed or dropped, never merged file by
	 * file on a visitor's request; everything else goes through move_path().
	 */
	private static function move_entry( string $name, string $src, string $dst ): bool {
		if ( in_array( $name, self::DISPOSABLE, true ) && file_exists( $dst ) ) {
			if ( self::trusted_context() ) {
				\LoyalSecurity\Support\Filesystem::delete_dir( $src );
			}
			// Left for WP-Cron or the dashboard otherwise; nothing in it is worth keeping.
			return true;
		}
		return self::move_path( $src, $dst );
	}

	/**
	 * Move one file or folder, merging into what is already at the destination.
	 */
	public static function move_path( string $src, string $dst ): bool {
		if ( is_link( $src ) ) {
			return false; // Not followed and not counted as moved.
		}

		if ( ! file_exists( $dst ) ) {
			if ( @rename( $src, $dst ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.rename_rename -- an instant move within uploads/loyal-security; backups can be gigabytes, so never a copy.
				return true;
			}
			if ( is_file( $src ) && @copy( $src, $dst ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions -- fallback where rename is refused; the source is deleted only after the copy succeeded.
				return @unlink( $src ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.unlink_unlink -- see above.
			}
			return false;
		}

		if ( is_dir( $src ) && is_dir( $dst ) ) {
			$ok      = true;
			$entries = scandir( $src );
			foreach ( false === $entries ? array() : $entries as $entry ) {
				if ( '.' === $entry || '..' === $entry ) {
					continue;
				}
				$ok = self::move_path( $src . '/' . $entry, $dst . '/' . $entry ) && $ok;
			}
			if ( $ok ) {
				@rmdir( $src ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- now empty.
			}
			return $ok;
		}

		if ( is_file( $src ) && is_file( $dst ) ) {
			if ( self::is_append_log( $src ) ) {
				return self::prepend_into( $src, $dst );
			}
			// Written in the new place since the move began, so it is the newer copy (bans.json
			// is rebuilt from the database anyway; stubs are identical).
			return @unlink( $src ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.unlink_unlink -- superseded copy.
		}

		return false; // A file where a folder is expected or the reverse: not ours to resolve.
	}

	/**
	 * Logs that are only ever appended to: joined rather than one copy winning.
	 */
	private static function is_append_log( string $path ): bool {
		return 1 === preg_match( '/\.(?:log|jsonl)$/', $path );
	}

	/**
	 * Put the old log's lines in front of the new one's (older first), under the same lock
	 * the writers use, then delete the old one.
	 */
	private static function prepend_into( string $src, string $dst ): bool {
		$size = (int) filesize( $src );
		if ( 0 === $size ) {
			return @unlink( $src ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.unlink_unlink -- empty leftover.
		}
		if ( $size + (int) filesize( $dst ) > self::MAX_MERGE_BYTES ) {
			// Too big to join in memory: keep it, under a name nobody can guess, beside the new one.
			return @rename( $src, $dst . '.' . Storage::random_hex( 8 ) . '.old' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.rename_rename -- see above.
		}
		$old = file_get_contents( $src ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		$fh  = fopen( $dst, 'c+' ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		if ( false === $old || false === $fh ) {
			return false;
		}
		$ok = false;
		if ( flock( $fh, LOCK_EX ) ) {
			$new = stream_get_contents( $fh );
			if ( false !== $new && rewind( $fh ) && ftruncate( $fh, 0 ) ) {
				$ok = false !== fwrite( $fh, $old . ( '' === $old || "\n" === substr( $old, -1 ) ? '' : "\n" ) . $new ); // phpcs:ignore WordPress.WP.AlternativeFunctions
				fflush( $fh );
			}
			flock( $fh, LOCK_UN );
		}
		fclose( $fh ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		return $ok && @unlink( $src ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.unlink_unlink -- merged.
	}

	/**
	 * Point stored absolute paths under $from at $to.
	 */
	public static function rewrite_recorded_paths( string $from, string $to ): void {
		global $wpdb;

		$pairs = array();
		foreach ( array( 'quarantine', 'repair-backups' ) as $sub ) {
			$olds = array_unique( array( $from . '/' . $sub . '/', wp_normalize_path( $from . '/' . $sub . '/' ) ) );
			foreach ( $olds as $old ) {
				$pairs[ $sub ][ $old ] = wp_normalize_path( $to . '/' . $sub . '/' );
			}
		}

		// Quarantined files: the manifest table holds each stored file's absolute path.
		if ( isset( $wpdb ) && is_object( $wpdb ) && method_exists( $wpdb, 'query' ) ) {
			$table = $wpdb->prefix . 'loyalsec_quarantine';
			foreach ( $pairs['quarantine'] as $old => $new ) {
				$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-time path rewrite after the storage move.
					$wpdb->prepare(
						'UPDATE %i SET stored_path = REPLACE( stored_path, %s, %s ) WHERE stored_path LIKE %s',
						$table,
						$old,
						$new,
						$wpdb->esc_like( $old ) . '%'
					)
				);
			}
		}

		// Repair snapshots: the list option records each snapshot's absolute path.
		$rows = get_option( 'loyalsec_repair_backups', array() );
		if ( is_array( $rows ) && $rows ) {
			$changed = false;
			foreach ( $rows as $i => $row ) {
				if ( ! is_array( $row ) || ! isset( $row['backup'] ) || ! is_string( $row['backup'] ) ) {
					continue;
				}
				foreach ( $pairs['repair-backups'] as $old => $new ) {
					if ( 0 === strpos( $row['backup'], $old ) ) {
						$rows[ $i ]['backup'] = $new . substr( $row['backup'], strlen( $old ) );
						$changed              = true;
						break;
					}
				}
			}
			if ( $changed ) {
				update_option( 'loyalsec_repair_backups', $rows, false );
			}
		}

		// The recovery tool's state names the backups folder it restores from.
		if ( class_exists( \LoyalSecurity\Modules\Backup\RecoveryAuth::class ) ) {
			( new \LoyalSecurity\Modules\Backup\RecoveryAuth() )->sync_storage_path();
		}
	}

	/**
	 * A debug log relocated by 1.5.3 or older went to `uploads/loyal-security/debug.log`, a
	 * fixed URL. Point WP_DEBUG_LOG at a random name in the private folder (the same managed
	 * wp-config.php block the "Relocate debug.log" button writes, backed up first and replaced
	 * atomically) and move the file. Callers run it only from trusted contexts. When
	 * wp-config.php cannot be written nothing changes and the Attack Surface Scan keeps
	 * reporting the log as exposed, with the button.
	 */
	private static function relocate_legacy_debug_log( string $root ): void {
		if ( '' === $root || ! defined( 'WP_DEBUG_LOG' ) || ! is_string( WP_DEBUG_LOG ) ) {
			return;
		}
		if ( wp_normalize_path( WP_DEBUG_LOG ) !== wp_normalize_path( $root . '/debug.log' ) ) {
			return;
		}
		// Already rewritten by an earlier call in this request (the constant keeps its old value
		// until the next request): don't pick yet another name.
		$config = \LoyalSecurity\Support\Paths::wp_config();
		$source = '' === $config ? '' : (string) file_get_contents( $config ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		if ( preg_match( "#define\\( 'WP_DEBUG_LOG', '([^']+)' \\)#", $source, $m ) && Storage::is_private_path( stripslashes( $m[1] ) ) ) {
			return;
		}
		$target = Storage::new_debug_log_path();
		if ( '' === $target ) {
			return;
		}
		$res = ( new \LoyalSecurity\Modules\Hardening\ConfigHardener() )->set_debug_log_path( $target );
		if ( empty( $res['ok'] ) ) {
			return;
		}
		if ( is_file( $root . '/debug.log' ) ) {
			self::move_path( $root . '/debug.log', $target );
		}
	}

	/**
	 * WP-Cron, WP-CLI, or an administrator's own dashboard page load (not admin-ajax, which
	 * visitors reach too) — where rewriting wp-config.php or deleting folders is acceptable.
	 */
	private static function trusted_context(): bool {
		if ( ( defined( 'WP_CLI' ) && \WP_CLI ) || ( function_exists( 'wp_doing_cron' ) && wp_doing_cron() ) ) {
			return true;
		}
		return function_exists( 'is_admin' ) && is_admin()
			&& ! ( function_exists( 'wp_doing_ajax' ) && wp_doing_ajax() )
			&& function_exists( 'current_user_can' ) && current_user_can( 'manage_options' );
	}

	/**
	 * Tell the pre-WordPress firewall where its files are now. Only when a config has been
	 * deployed (Optimized Mode was set up); the deployed bootstrap is also re-rendered on this
	 * request's `init`, as it learned the separate feed folder in 1.5.4.
	 */
	private static function refresh_prepend_config(): void {
		$kernel = ( new \LoyalSecurity\Setup\WafKernelBundler() )->deploy_dir();
		if ( '' === $kernel || ! is_file( $kernel . '/waf-config.php' ) ) {
			return;
		}
		$file     = $kernel . '/waf-config.php';
		$firewall = \LoyalSecurity\Plugin::instance()->module( 'firewall' );
		if ( $firewall instanceof \LoyalSecurity\Modules\Firewall\FirewallModule ) {
			$firewall->write_waf_config();
		} else {
			// The firewall module failed to load: change only the two paths in the existing file.
			try {
				$config = include $file;
			} catch ( \Throwable $e ) {
				$config = null;
			}
			if ( is_array( $config ) ) {
				$config['storage_dir'] = wp_normalize_path( Storage::private_dir() );
				$config['feed_dir']    = wp_normalize_path( Storage::root() . '/feed' );
				$php                   = "<?php\n// Auto-generated by Loyal Security. Do not edit.\nreturn " . var_export( $config, true ) . ";\n"; // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- PHP-literal serialization of the WAF config, as FirewallModule::write_waf_config() writes it.
				if ( false !== file_put_contents( $file, $php, LOCK_EX ) && function_exists( 'opcache_invalidate' ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions
					opcache_invalidate( $file, true );
				}
			}
		}
		delete_option( 'loyalsec_waf_kernel_version' );
	}

	/**
	 * Take the lock: create the row atomically, or take over an expired one with a
	 * compare-and-set, so exactly one request holds it.
	 */
	private static function lock(): bool {
		if ( '' !== self::$lock_value ) {
			return false; // Not re-entrant.
		}
		$value   = ( time() + self::LOCK_TTL ) . '|' . Storage::random_hex( 16 );
		$created = Storage::insert_option_if_absent( self::LOCK_OPTION, $value, false );
		if ( null === $created ) {
			// No database handle (never inside WordPress).
			$created = add_option( self::LOCK_OPTION, $value, '', false );
		}
		if ( $created ) {
			self::$lock_value = $value;
			return true;
		}
		$current = Storage::read_option_uncached( self::LOCK_OPTION );
		if ( null === $current || (int) strtok( $current, '|' ) > time() ) {
			return false;
		}
		if ( Storage::swap_option( self::LOCK_OPTION, $current, $value ) ) {
			self::$lock_value = $value;
			return true;
		}
		return false;
	}

	/**
	 * Release the lock, only if this request still holds it.
	 */
	private static function unlock(): void {
		if ( '' === self::$lock_value ) {
			return;
		}
		if ( ! Storage::delete_option_if( self::LOCK_OPTION, self::$lock_value ) && get_option( self::LOCK_OPTION, '' ) === self::$lock_value ) {
			delete_option( self::LOCK_OPTION ); // No database handle.
		}
		self::$lock_value = '';
	}

	private static function mark_checked(): void {
		update_option( self::CHECK_OPTION, self::version() . '|' . time(), true );
	}

	private static function version(): string {
		return defined( 'LOYALSEC_VERSION' ) ? (string) LOYALSEC_VERSION : '';
	}

	private static function retry_later(): void {
		update_option( self::RETRY_OPTION, time() + self::RETRY_DELAY, false );
	}
}
