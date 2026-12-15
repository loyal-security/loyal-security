<?php
/**
 * A calm pointer on the plugin's own screens when the active Loyal Security Pro is older than this release expects.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Admin;

use LoyalSecurity\Core\Capabilities;
use LoyalSecurity\Core\ProStatus;

defined( 'ABSPATH' ) || exit;

/**
 * Shown only when Pro is active and older than {@see ProStatus::MIN_PRO_VERSION} (or too old to say which version it is),
 * only on Loyal Security's own screens, and only to people who manage the plugin. It can be dismissed; the dismissal is
 * remembered per person and per expected version, so a later release that expects a newer Pro asks again. Nothing here
 * changes how anything runs: the one thing an older Pro holds back is described in the message.
 */
class ProVersionNotice {

	/** User meta: the expected Pro version this person dismissed the notice for. */
	public const DISMISS_META = 'loyalsec_pro_update_notice_dismissed';

	public function register_hooks(): void {
		add_action( 'admin_notices', array( $this, 'render' ) );
		add_action( 'admin_init', array( $this, 'maybe_dismiss' ) );
	}

	/**
	 * Whether the notice applies right now, before the screen, the person and the dismissal are looked at.
	 */
	public function applies(): bool {
		return ( new ProStatus() )->older_than_supported();
	}

	public function render(): void {
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( ! $screen || false === strpos( (string) $screen->id, 'loyal-security' ) || ! Capabilities::can_manage() ) {
			return;
		}
		if ( ! $this->applies() || $this->dismissed() ) {
			return;
		}

		$dismiss = wp_nonce_url( add_query_arg( 'loyalsec_dismiss_pro_update', ProStatus::MIN_PRO_VERSION ), 'loyalsec_dismiss_pro_update' );
		printf(
			'<div class="notice loyalsec-notice notice-info"><p>%1$s <a href="%2$s" class="button-link">%3$s</a></p></div>',
			esc_html(
				sprintf(
					/* translators: %s: the Loyal Security Pro version to update to, for example 1.11.5. */
					__( 'Update Loyal Security Pro to %s or newer. Everything works with the Pro version you have, with one exception: if Pro\'s audit-log chain is on, WordPress\'s Erase Personal Data tool leaves the person\'s security log entries as they are until Pro is updated, and says so. After updating, create a new erasure request for that address.', 'loyal-security' ),
					ProStatus::MIN_PRO_VERSION
				)
			),
			esc_url( $dismiss ),
			esc_html__( 'Dismiss', 'loyal-security' )
		);
	}

	/**
	 * Handle the Dismiss link: a signed-in person who manages the plugin, a valid nonce.
	 */
	public function maybe_dismiss(): void {
		if ( empty( $_GET['loyalsec_dismiss_pro_update'] ) || ! Capabilities::can_manage() ) {
			return;
		}
		check_admin_referer( 'loyalsec_dismiss_pro_update' );
		update_user_meta( get_current_user_id(), self::DISMISS_META, ProStatus::MIN_PRO_VERSION );
		wp_safe_redirect( remove_query_arg( array( 'loyalsec_dismiss_pro_update', '_wpnonce' ) ) );
		exit;
	}

	/**
	 * Whether the current person dismissed the notice for the version this release expects.
	 */
	private function dismissed(): bool {
		return ProStatus::MIN_PRO_VERSION === (string) get_user_meta( get_current_user_id(), self::DISMISS_META, true );
	}
}
