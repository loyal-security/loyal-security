<?php
/**
 * Keeps the plugin from running against an out-of-date pre-WordPress firewall copy.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Setup;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Support\Debug;
use LoyalSecurity\Support\Storage;

/**
 * Optimized Mode runs a copy of the firewall classes (`uploads/loyal-security/waf-kernel/`,
 * see {@see WafKernelBundler}) through `auto_prepend_file`, before WordPress loads. Those classes
 * (`LoyalSecurity\Waf\*` and `LoyalSecurity\Support\Ip`) share their names with the plugin's own,
 * so whichever copy PHP declared first wins for the rest of the request. After a plugin update
 * the copy on disk is still the previous version's, and its classes are what is in memory when
 * the new plugin starts: any call to a method the old classes lack is a fatal error, on every
 * request, because the code that refreshes the copy only runs later (on `init`) or in the old
 * version's `upgrader_process_complete` handler (which believes nothing changed).
 *
 * Since KAN-80 a copy written by this plugin declares its classes under its own namespace
 * (`LoyalSecurityWafKernel\`) and defines LOYALSEC_WAF_KERNEL_ISOLATED, so it can no longer
 * shadow the plugin's classes, whatever version it is. Such a copy is only ever out of date, never
 * dangerous, and the resync on `init` refreshes it (version plus source fingerprint, see
 * {@see KernelFingerprint}). The guard is now the safety net for the copies that remain from
 * Free 1.5.6 and older, which do not define the constant: they share class names with the
 * plugin, so nothing in the plugin can be trusted to work against them. On such a request the
 * guard refreshes the copy on disk (the refresh writes the isolated form) and the plugin (and the
 * Pro add-on that needs it) stays out of that one request. The next request loads the isolated
 * classes and everything boots normally. Skipping is deliberate: it cannot loop, unlike a
 * redirect, and it needs no list of which methods are new.
 *
 * When the plugin has to stay out of a request and cannot fix that itself, the guard says so in an
 * admin notice of its own (see {@see render_notice()}): the usual notice needs the plugin to start.
 *
 * Everything here uses only classes that are never part of the firewall copy.
 */
final class StaleKernelGuard {

	/** Last repair outcome, kept for diagnostics. */
	public const STATE_OPTION = 'loyalsec_kernel_guard';

	/** Lock so the requests that arrive together right after an update do one repair, not many. */
	private const LOCK_OPTION = 'loyalsec_kernel_guard_lock';

	/** Seconds after which a lock left by a request that died is taken over. */
	private const LOCK_TTL = 60;

	/** Seconds a refreshed copy may still look stale (opcache, other workers) before the refresh counts as not working. */
	private const GIVE_UP_AFTER = 120;

	/** Seconds a refresh or a fallback is remembered; later staleness is a new event, not a continuation. */
	private const STATE_FRESH = 3600;

	/** Seconds after a fallback to Standard Mode during which the removed directive may still be cached by PHP. */
	private const ROLLBACK_SETTLE = 900;

	/** Seconds after a refresh during which a request that still looks stale does not refresh again (KAN-83). */
	private const RESYNC_BACKOFF = 15;

	/** Stale events, each more than GIVE_UP_AFTER after the previous refresh, that are refreshed again before giving up. */
	private const MAX_GAP_RETRIES = 2;

	/** Seconds a copy that could neither be refreshed nor switched off is left alone before another attempt. */
	private const STUCK_RETRY = 300;

	/** The outcome of this request's repair when the notice has to be shown, see {@see render_notice()}. */
	private static string $notice = '';

	/**
	 * Whether this request runs firewall classes that share their names with the plugin's own:
	 * the prepend ran, and the copy does not declare that its classes have their own namespace.
	 * That is every copy written by Free 1.5.6 and older, whatever version it says it is.
	 */
	public static function is_stale(): bool {
		if ( ! defined( 'LOYALSEC_WAF_PREPEND' ) ) {
			return false;
		}
		return ! defined( 'LOYALSEC_WAF_KERNEL_ISOLATED' );
	}

	/**
	 * Repair the copy and tell the caller to skip the plugin's boot for this request.
	 *
	 * @return bool True when the boot must be skipped.
	 */
	public static function defer_boot(): bool {
		if ( ! self::is_stale() ) {
			return false;
		}
		$outcome = 'error';
		try {
			$outcome = self::repair();
		} catch ( \Throwable $e ) {
			Debug::log( 'stale firewall copy: repair failed - ' . $e->getMessage() );
		}
		// Whatever happened above, this request must not run the plugin: its classes are stale.
		self::detach_add_ons();
		self::announce( $outcome );
		return true;
	}

	/**
	 * Tell the admin when the plugin is being skipped for a reason that will not clear by itself.
	 * The normal one-request skip after an update says nothing.
	 *
	 * @param string $outcome What repair() reported.
	 */
	private static function announce( string $outcome ): void {
		if ( ! in_array( $outcome, array( 'stuck', 'lingering', 'foreign', 'subsite' ), true ) ) {
			return;
		}
		self::$notice = $outcome;
		add_action( 'admin_notices', array( self::class, 'render_notice' ) );
		add_action( 'network_admin_notices', array( self::class, 'render_notice' ) );
	}

	/**
	 * The notice for a skipped request. It lives here, not in the notices class, because that one
	 * belongs to the plugin, which has not started. Texts are translated now, on the way out
	 * (`init` has long run), never when the guard decides.
	 */
	public static function render_notice(): void {
		if ( '' === self::$notice || ! current_user_can( function_exists( 'is_network_admin' ) && is_network_admin() ? 'manage_network_options' : 'manage_options' ) ) {
			return;
		}
		switch ( self::$notice ) {
			case 'stuck':
				$text = __( 'Its firewall copy that runs before WordPress is out of date, and it could neither be refreshed nor switched off automatically. To resume, delete the “Loyal Security WAF” block from .htaccess, or the auto_prepend_file line from .user.ini, then reload this page. Your site itself is not affected.', 'loyal-security' );
				break;
			case 'lingering':
				$text = __( 'Optimized Mode was switched off, but PHP still loads the old firewall copy after the time its settings are normally cached. The setting that loads it is somewhere this plugin cannot change (php.ini, the server or virtual host configuration, or a file outside the site folder). Remove the auto_prepend_file line that points at the Loyal Security firewall copy, then reload this page. Your site itself is not affected.', 'loyal-security' );
				break;
			case 'foreign':
				$text = __( 'This site runs a firewall copy that belongs to another WordPress install (through auto_prepend_file). Update Loyal Security on that install, or remove its auto_prepend_file setting, then reload this page. Your site itself is not affected.', 'loyal-security' );
				break;
			default:
				$text = __( 'The firewall copy shared by the whole network is out of date. Loyal Security resumes on this site once the main site has handled its next request; if it stays paused, open the main site’s dashboard. Your site itself is not affected.', 'loyal-security' );
		}
		printf(
			'<div class="notice loyalsec-notice notice-error"><p><strong>%1$s</strong> %2$s</p></div>',
			esc_html__( 'Loyal Security is paused on this page load.', 'loyal-security' ),
			esc_html( $text )
		);
	}

	/**
	 * Refresh the copy on disk; when that is impossible, return to Standard Mode so the plugin
	 * can run on the next request instead of being skipped for good.
	 *
	 * "Impossible" includes two cases that look like success: the directive loads a different
	 * file than the one refreshed (a moved uploads folder), and a request that is still stale two
	 * minutes after a refresh. Without these the plugin would stay switched off silently.
	 *
	 * @return string What happened: 'refreshed', 'backoff' (refreshed a moment ago, left alone), 'busy'
	 *                (another request is repairing), 'settling' (back in Standard Mode, waiting for PHP to
	 *                drop the directive), 'reverted' (Standard Mode restored), or one of those that
	 *                {@see announce()} reports: 'stuck' (could neither refresh nor switch off), 'lingering'
	 *                (switched off, yet still loaded after the settle window), 'foreign' (the loaded copy
	 *                belongs to another install) and 'subsite' (a network subsite whose repair from the
	 *                main site could not run).
	 */
	private static function repair(): string {
		// A network keeps ONE firewall copy, the main site's, and one directive for every site. A subsite
		// request that skipped the plugin would otherwise stay without it (login and 2FA protection
		// included) until the main site happened to receive a request, so the repair runs in the main
		// site's context: its storage folder, its options, the same lock.
		if ( PrependInstaller::is_network_subsite() ) {
			if ( ! function_exists( 'switch_to_blog' ) || ! function_exists( 'restore_current_blog' ) ) {
				return 'subsite';
			}
			$switched = false;
			try {
				$switched = switch_to_blog( PrependInstaller::main_site_id() );
				return $switched ? self::repair_for_this_site() : 'subsite';
			} catch ( \Throwable $e ) {
				Debug::log( 'stale firewall copy: repair from the main site failed - ' . $e->getMessage() );
				return 'subsite';
			} finally {
				if ( $switched ) {
					restore_current_blog();
				}
			}
		}
		return self::repair_for_this_site();
	}

	/**
	 * The repair itself, for the site WordPress is currently switched to (on a network always the main
	 * site, see {@see repair()}).
	 *
	 * @return string See {@see repair()}.
	 */
	private static function repair_for_this_site(): string {
		// The copy this request runs belongs to another WordPress install (for example a site in a
		// subfolder that inherits its parent's auto_prepend_file). Nothing here can refresh it, and
		// rolling back this install's own settings would not stop it being loaded.
		if ( ! self::prepend_is_ours() ) {
			return 'foreign';
		}

		$prior = get_option( self::STATE_OPTION, array() );
		$prior = ( is_array( $prior ) && LOYALSEC_VERSION === ( $prior['version'] ?? '' ) ) ? $prior : array();
		$age   = isset( $prior['at'] ) ? time() - (int) strtotime( $prior['at'] . ' UTC' ) : PHP_INT_MAX;

		// Already back in Standard Mode and waiting for PHP to drop the removed directive
		// (.user.ini is cached for minutes). Nothing more to do on each of those requests.
		if ( ! empty( $prior['rolled_back'] ) && $age < self::ROLLBACK_SETTLE ) {
			return 'settling';
		}
		// Still stale after the settle window, so PHP is not reading the directive this plugin removed: it
		// lives somewhere the plugin cannot change (php.ini, the vhost, another file). Repeating the refresh
		// and the rollback would only loop, so say so.
		if ( ! empty( $prior['rolled_back'] ) && $age < self::STATE_FRESH ) {
			return 'lingering';
		}
		// Neither refreshed nor switched off a moment ago: do not repeat the same writes on every request.
		if ( isset( $prior['synced'], $prior['rolled_back'] ) && ! $prior['synced'] && ! $prior['rolled_back'] && $age < self::STUCK_RETRY ) {
			return 'stuck';
		}
		// Refreshed a moment ago and this request still looks stale (opcache that has not caught up, a
		// web/PHP split): give the refresh a few seconds instead of rewriting the files on every request.
		// Measured from the LAST refresh, not from the first one (`at` is kept for the give-up below), so the
		// files are rewritten at most once per back-off window for as long as requests keep looking stale.
		if ( ! empty( $prior['synced'] ) && time() - (int) ( $prior['sync_at'] ?? 0 ) < self::RESYNC_BACKOFF ) {
			return 'backoff';
		}

		$lock = self::acquire_lock();
		if ( '' === $lock ) {
			return 'busy'; // Another request is repairing it.
		}
		try {
			// Refreshed before and stale again: the refresh is not taking effect. Two shapes of "again":
			//  - a series: requests keep arriving stale while the last refresh is less than GIVE_UP_AFTER old; the
			//    series gives up GIVE_UP_AFTER after its first refresh;
			//  - a gap: the last refresh is older than that, so this may be a new event (files replaced again, a
			//    restored backup). A refresh is tried first, but a copy that is stale again and again is not
			//    taking the refresh either, so the third such return inside the state window gives up too. A
			//    refresh only needs to happen once for an own-namespace copy, so this does not hit normal use.
			$synced_before = ! empty( $prior['synced'] );
			$gap           = $synced_before && time() - (int) ( $prior['sync_at'] ?? 0 ) > self::GIVE_UP_AFTER;
			$retries       = ( $age < self::STATE_FRESH ) ? (int) ( $prior['retries'] ?? 0 ) + ( $gap ? 1 : 0 ) : 0;
			if ( $gap ) {
				$not_taking_effect = $age < self::STATE_FRESH && $retries > self::MAX_GAP_RETRIES;
			} else {
				$not_taking_effect = $synced_before && $age >= self::GIVE_UP_AFTER && $age < self::STATE_FRESH;
			}
			$bundler = new WafKernelBundler();
			// Where the directive points is checked BEFORE anything is refreshed (KAN-197). A copy that runs from
			// somewhere else keeps loading its classes from the folder this refresh rewrites (its config holds that
			// folder's absolute path). Rewriting it in the new own-namespace form while that copy is still loaded
			// (.user.ini is cached for minutes) would leave the old bootstrapper without its classes, and it fails
			// open: nothing would be blocked until PHP drops the directive.
			$synced = ! $not_taking_effect && self::directive_points_at_bundle( $bundler ) && $bundler->sync();
			$state = array(
				'version'     => LOYALSEC_VERSION,
				'kernel'      => defined( 'LOYALSEC_WAF_KERNEL_VERSION' ) ? (string) LOYALSEC_WAF_KERNEL_VERSION : '',
				'synced'      => $synced,
				'rolled_back' => false,
				'sync_at'     => $synced ? time() : 0,
				'retries'     => $retries,
				// Kept from the first refresh of a series, so requests that keep arriving do not reset the clock.
				'at'          => ( $synced && $synced_before && ! $gap && $age < self::STATE_FRESH ) ? (string) $prior['at'] : gmdate( 'Y-m-d H:i:s' ),
			);
			if ( ! $synced ) {
				// The result is the truth now: false when the directive could not be removed (KAN-83).
				$installer            = new PrependInstaller( new ServerProbe() );
				$result               = $installer->rollback();
				$state['rolled_back'] = ! empty( $result['ok'] );
				if ( $state['rolled_back'] ) {
					update_option(
						PrependInstaller::STATUS_OPTION,
						array(
							'state'    => 'failed',
							'strategy' => '',
							// Plain text: translating before `init` is a doing-it-wrong notice since WordPress 6.7.
							'reason'   => 'The firewall files could not be refreshed after the update.',
							'at'       => gmdate( 'Y-m-d H:i:s' ),
						),
						false
					);
				} else {
					// Not "switched off": a distinct state that names the file(s) and is retried (see PrependInstaller).
					$installer->mark_rollback_failed(
						'',
						'The firewall files could not be refreshed after the update, and the setting that runs them could not be switched off automatically.',
						(array) ( $result['files'] ?? array() ),
						1
					);
				}
			}
			update_option( self::STATE_OPTION, $state, false );
			if ( $synced ) {
				Debug::log( 'stale firewall copy: refreshed' );
				return 'refreshed';
			}
			Debug::log( 'stale firewall copy: could not be refreshed; ' . ( $state['rolled_back'] ? 'Standard Mode restored' : 'Standard Mode could NOT be restored' ) );
			return $state['rolled_back'] ? 'reverted' : 'stuck';
		} finally {
			Storage::delete_option_if( self::LOCK_OPTION, $lock );
		}
	}

	/**
	 * Whether the auto_prepend_file this request runs lives inside this install (its uploads
	 * storage, its content folder or its WordPress folder). When unsure, assume it does.
	 */
	private static function prepend_is_ours(): bool {
		$loaded = (string) ini_get( 'auto_prepend_file' );
		$real   = '' === $loaded ? false : realpath( $loaded );
		if ( false === $real ) {
			return true;
		}
		$real  = trailingslashit( wp_normalize_path( $real ) );
		$roots = array( Storage::root(), defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR : '', ABSPATH );
		foreach ( $roots as $root ) {
			$root = '' === $root ? false : realpath( $root );
			if ( false !== $root && 0 === strpos( $real, trailingslashit( wp_normalize_path( $root ) ) ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether the auto_prepend_file this request runs is the bootstrapper a refresh rewrites.
	 * When unsure (no value, or a path that cannot be resolved), do not second-guess it.
	 *
	 * @param WafKernelBundler $bundler The bundler whose target is compared.
	 */
	private static function directive_points_at_bundle( WafKernelBundler $bundler ): bool {
		$loaded = (string) ini_get( 'auto_prepend_file' );
		$dir    = $bundler->deploy_dir();
		if ( '' === $loaded || '' === $dir ) {
			return true;
		}
		$a = realpath( $loaded );
		if ( false === $a ) {
			return true;
		}
		$b = realpath( $dir . '/loyalsec-waf.php' );
		if ( false === $b ) {
			// The refreshed bootstrapper does not exist (yet), so the file PHP loaded cannot be it. The check runs
			// before the refresh now (KAN-197), so this is no longer a file the refresh itself has just created.
			return false;
		}
		return wp_normalize_path( $a ) === wp_normalize_path( $b );
	}

	/**
	 * Take the repair lock.
	 *
	 * @return string The value to release the lock with, or '' when another request holds it.
	 */
	private static function acquire_lock(): string {
		// Not wp_generate_password(): pluggable functions are not loaded this early.
		$value   = time() . '|' . Storage::random_hex( 6 );
		$created = Storage::insert_option_if_absent( self::LOCK_OPTION, $value, false );
		if ( true === $created ) {
			return $value;
		}
		if ( null === $created ) {
			return '';
		}
		$held = Storage::read_option_uncached( self::LOCK_OPTION );
		if ( null === $held || time() - (int) $held < self::LOCK_TTL ) {
			return '';
		}
		return Storage::swap_option( self::LOCK_OPTION, $held, $value ) ? $value : '';
	}

	/**
	 * Keep Loyal Security Pro out of this request too. Pro boots right after this plugin and
	 * reads this plugin's container straight away, which does not exist when the boot is skipped.
	 * The hook is a closure in Pro's main file, so it is found by where it was defined.
	 */
	private static function detach_add_ons(): void {
		global $wp_filter;
		try {
			if ( empty( $wp_filter['plugins_loaded'] ) || ! ( $wp_filter['plugins_loaded'] instanceof \WP_Hook ) ) {
				return;
			}
			$pro_dir = wp_normalize_path( defined( 'LOYALSECPRO_PATH' ) ? (string) LOYALSECPRO_PATH : WP_PLUGIN_DIR . '/loyal-security-pro/' );
			foreach ( $wp_filter['plugins_loaded']->callbacks as $priority => $callbacks ) {
				if ( (int) $priority <= 5 ) {
					continue;
				}
				foreach ( $callbacks as $callback ) {
					$function = $callback['function'] ?? null;
					if ( ! ( $function instanceof \Closure ) ) {
						continue;
					}
					$file = ( new \ReflectionFunction( $function ) )->getFileName();
					if ( false !== $file && 0 === strpos( wp_normalize_path( $file ), $pro_dir ) ) {
						remove_action( 'plugins_loaded', $function, (int) $priority );
					}
				}
			}
		} catch ( \Throwable $e ) {
			Debug::log( 'stale firewall copy: could not detach add-ons - ' . $e->getMessage() );
		}
	}
}
