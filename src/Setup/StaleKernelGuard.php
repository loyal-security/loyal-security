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
 * The rendered bootstrapper defines LOYALSEC_WAF_KERNEL_VERSION. A request where the prepend ran
 * but the constant is missing or differs from this plugin's version is running stale classes.
 * Nothing in the plugin can be trusted to work against them, so on such a request the guard
 * refreshes the copy on disk and the plugin (and the Pro add-on that needs it) stays out of that
 * one request. The next request loads the new classes and everything boots normally. Skipping is
 * deliberate: it cannot loop, unlike a redirect, and it needs no list of which methods are new.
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

	/**
	 * Whether this request runs firewall classes from a different plugin version.
	 */
	public static function is_stale(): bool {
		if ( ! defined( 'LOYALSEC_WAF_PREPEND' ) ) {
			return false;
		}
		return ! defined( 'LOYALSEC_WAF_KERNEL_VERSION' ) || LOYALSEC_VERSION !== LOYALSEC_WAF_KERNEL_VERSION;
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
		try {
			self::repair();
		} catch ( \Throwable $e ) {
			Debug::log( 'stale firewall copy: repair failed - ' . $e->getMessage() );
		}
		// Whatever happened above, this request must not run the plugin: its classes are stale.
		self::detach_add_ons();
		return true;
	}

	/**
	 * Refresh the copy on disk; when that is impossible, return to Standard Mode so the plugin
	 * can run on the next request instead of being skipped for good.
	 *
	 * "Impossible" includes two cases that look like success: the directive loads a different
	 * file than the one refreshed (a moved uploads folder), and a request that is still stale two
	 * minutes after a refresh. Without these the plugin would stay switched off silently.
	 */
	private static function repair(): void {
		// A network keeps one firewall copy for the main site. A subsite's storage folder is a
		// different one, so a subsite request would compare the wrong copy and switch Optimized
		// Mode off for everyone. Leave it to the first request the main site receives.
		if ( function_exists( 'is_multisite' ) && is_multisite() && function_exists( 'is_main_site' ) && ! is_main_site() ) {
			return;
		}
		// The copy this request runs belongs to another WordPress install (for example a site in a
		// subfolder that inherits its parent's auto_prepend_file). Nothing here can refresh it, and
		// rolling back this install's own settings would not stop it being loaded.
		if ( ! self::prepend_is_ours() ) {
			return;
		}

		$prior = get_option( self::STATE_OPTION, array() );
		$prior = ( is_array( $prior ) && LOYALSEC_VERSION === ( $prior['version'] ?? '' ) ) ? $prior : array();
		$age   = isset( $prior['at'] ) ? time() - (int) strtotime( $prior['at'] . ' UTC' ) : PHP_INT_MAX;

		// Already back in Standard Mode and waiting for PHP to drop the removed directive
		// (.user.ini is cached for minutes). Nothing more to do on each of those requests.
		if ( ! empty( $prior['rolled_back'] ) && $age < self::ROLLBACK_SETTLE ) {
			return;
		}

		$lock = self::acquire_lock();
		if ( '' === $lock ) {
			return; // Another request is repairing it.
		}
		try {
			// Refreshed a while ago and still stale: the refresh is not taking effect.
			$not_taking_effect = ! empty( $prior['synced'] ) && $age >= self::GIVE_UP_AFTER && $age < self::STATE_FRESH;
			$bundler           = new WafKernelBundler();
			$synced            = ! $not_taking_effect && $bundler->sync() && self::directive_points_at_bundle( $bundler );
			$state             = array(
				'version'     => LOYALSEC_VERSION,
				'kernel'      => defined( 'LOYALSEC_WAF_KERNEL_VERSION' ) ? (string) LOYALSEC_WAF_KERNEL_VERSION : '',
				'synced'      => $synced,
				'rolled_back' => false,
				// Kept from the first refresh, so requests that keep arriving do not reset the clock.
				'at'          => ( $synced && ! empty( $prior['synced'] ) && $age < self::STATE_FRESH ) ? (string) $prior['at'] : gmdate( 'Y-m-d H:i:s' ),
			);
			if ( ! $synced ) {
				$result               = ( new PrependInstaller( new ServerProbe() ) )->rollback();
				$state['rolled_back'] = ! empty( $result['ok'] );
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
			}
			update_option( self::STATE_OPTION, $state, false );
			Debug::log( 'stale firewall copy: ' . ( $synced ? 'refreshed' : 'could not be refreshed; Standard Mode restored' ) );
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
		$b = realpath( $dir . '/loyalsec-waf.php' );
		if ( false === $a || false === $b ) {
			return true;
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
