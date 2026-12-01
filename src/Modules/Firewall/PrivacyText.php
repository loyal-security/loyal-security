<?php
/**
 * Suggested privacy-policy text for what the burst protection remembers.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Firewall;

defined( 'ABSPATH' ) || exit;

/**
 * Adds a section to WordPress's privacy-policy guide (Settings > Privacy) saying what the protection of real customers
 * (see {@see ImpactSignals} and {@see \LoyalSecurity\Waf\Impact}) keeps and which cookies it sets, with the periods this
 * site actually uses. The owner copies it into the site's privacy policy.
 */
final class PrivacyText {

	/**
	 * Hook the guide. Registered whatever the setting says: the text is only a suggestion, and the cookies of the browser
	 * check exist whenever that mode is on.
	 */
	public static function register_hooks(): void {
		add_action( 'admin_init', array( __CLASS__, 'add' ) );
	}

	/**
	 * Add the section to the privacy-policy guide.
	 */
	public static function add(): void {
		if ( ! function_exists( 'wp_add_privacy_policy_content' ) ) {
			return;
		}
		wp_add_privacy_policy_content( __( 'Loyal Security', 'loyal-security' ), wp_kses_post( wpautop( self::content() ) ) );
	}

	/**
	 * The suggested text, with the periods this site uses.
	 */
	public static function content(): string {
		$settings = \LoyalSecurity\Plugin::instance()->container()->make( 'settings' );
		$hours    = FirewallLimits::get( $settings, 'impact_seen_hours' );
		$days     = FirewallLimits::get( $settings, 'impact_customer_days' );

		$tutorial = '<strong class="privacy-policy-tutorial">' . esc_html__( 'Suggested text:', 'loyal-security' ) . '</strong> ';
		$text     = sprintf(
			/* translators: 1: hours a signed-in visit is remembered, 2: days a paid order is remembered. */
			esc_html__( 'To avoid blocking real customers who share an internet address with a busy visitor (an office, a school or a mobile network), our security firewall remembers, on this site\'s own server only, a one-way coded form of a visitor\'s internet address, not the address itself. It does so when a signed-in user was seen from that address (for %1$d hours) or when a paid order came from it (for %2$d days). The code is made with a secret key of this site, so it cannot be turned back into an address, and it is never sent to anyone. While an order waits for payment the same coded form is kept with the order; it is removed as soon as the order is paid.', 'loyal-security' ),
			$hours,
			$days
		);
		$cookies  = esc_html__( 'Signed-in visitors receive a cookie (loyalsec_pass) for up to 12 hours that proves they are signed in, so that the firewall does not treat them like a flood of requests. A visitor who is asked to confirm their browser during a flood of requests receives two short cookies (loyalsec_chal for up to 30 minutes and loyalsec_chalsol for up to 5 minutes). These cookies are needed to keep the site secure and available.', 'loyal-security' );

		return '<h2>' . esc_html__( 'Loyal Security: keeping real customers online', 'loyal-security' ) . '</h2>'
			. '<p>' . $tutorial . $text . '</p>'
			. '<p>' . $cookies . '</p>';
	}
}
