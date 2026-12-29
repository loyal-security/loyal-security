<?php
/**
 * Plugin deactivation routine.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Core;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Setup\PrependInstaller;
use LoyalSecurity\Setup\ServerProbe;
use LoyalSecurity\Modules\Hardening\ServerRules;
use LoyalSecurity\Modules\Hardening\ConfigHardener;

/**
 * Runs on deactivation. Conservative by design: clears scheduled events but leaves data,
 * tables, and capabilities intact (full teardown happens only on uninstall).
 *
 * Server-level changes (auto_prepend_file, .htaccess blocks, wp-config constants) ARE
 * reverted here because leaving them in place after the plugin is gone causes immediate
 * site breakage (500 errors) or orphaned configuration that can never be removed.
 */
class Deactivator {

	/**
	 * @param bool $network_wide Whether the plugin is being deactivated for the whole network. WordPress
	 *                           runs this on whichever site the request is for, so a network-wide
	 *                           deactivation started from a subsite must still switch Optimized Mode off
	 *                           from the main site, which owns it (KAN-82).
	 */
	public static function deactivate( bool $network_wide = false ): void {
		// Alerts held for a combined email go now: nothing would send them once the plugin is off.
		try {
			$notifications = \LoyalSecurity\Plugin::instance()->module( 'notifications' );
			if ( $notifications && method_exists( $notifications, 'send_held_now' ) ) {
				$notifications->send_held_now();
			}
		} catch ( \Throwable $e ) { // phpcs:ignore Generic.CodeAnalysis.EmptyStatement
		}

		Cron::unschedule_all();

		// Graceful degradation: never leave the site locked in Under Attack Mode if the
		// plugin is deactivated mid-attack. Clear the emergency state and its single event.
		$expire = wp_next_scheduled( 'loyalsec_under_attack_expire' );
		if ( $expire ) {
			wp_unschedule_event( $expire, 'loyalsec_under_attack_expire' );
		}
		delete_option( 'loyalsec_under_attack' );
		delete_option( 'loyalsec_under_attack_expiry' );

		// Revert all server-level changes so the site stays functional after deactivation.
		// Each step is wrapped individually — one failure must not prevent the others.
		$switched = false;
		try {
			if ( $network_wide && PrependInstaller::is_network_subsite() && function_exists( 'switch_to_blog' ) ) {
				$switched = switch_to_blog( PrependInstaller::main_site_id() );
			}
			$installer = new PrependInstaller( new ServerProbe() );
			$rolled    = $installer->rollback();
			if ( empty( $rolled['ok'] ) && 'rollback_failed' === ( $rolled['code'] ?? '' ) ) {
				// The plugin is going away while its pre-WordPress firewall setting stays in force, and nothing
				// can show a notice once it is deactivated. Keep the facts where the plugin finds them again on
				// reactivation (the same notice as a failed switch-off, which names the file) and, with
				// WP_DEBUG_LOG on, in the PHP log.
				$files = array_values( array_map( 'strval', (array) ( $rolled['files'] ?? array() ) ) );
				update_option(
					PrependInstaller::STATUS_OPTION,
					array(
						'state'    => 'rollback_failed',
						'strategy' => '',
						'reason'   => 'The plugin was deactivated while the setting that runs its firewall before WordPress could not be removed.',
						'files'    => $files,
						'attempts' => 1,
						'at'       => gmdate( 'Y-m-d H:i:s' ),
					),
					false
				);
				\LoyalSecurity\Support\Debug::log( 'deactivated, but the auto_prepend_file setting is still in ' . implode( ', ', $files ) . '; remove it by hand' );
			}
		} catch ( \Throwable $e ) { // phpcs:ignore Generic.CodeAnalysis.EmptyStatement
		} finally {
			if ( $switched ) {
				restore_current_blog();
			}
		}

		try {
			( new ServerRules() )->revert( true );
		} catch ( \Throwable $e ) { // phpcs:ignore Generic.CodeAnalysis.EmptyStatement
		}

		try {
			( new ConfigHardener() )->revert();
		} catch ( \Throwable $e ) { // phpcs:ignore Generic.CodeAnalysis.EmptyStatement
		}

		// Web-server ban block: never leave addresses refused by Apache/nginx once the plugin that
		// manages (and expires) them is gone.
		try {
			( new \LoyalSecurity\Modules\Firewall\WebServerBan( new \LoyalSecurity\Core\Settings() ) )->clear();
		} catch ( \Throwable $e ) { // phpcs:ignore Generic.CodeAnalysis.EmptyStatement
		}

		flush_rewrite_rules();
	}
}
