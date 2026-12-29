<?php
/**
 * Onboarding Checklist — a post-activation setup guide for the dashboard.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Core;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Plugin;

/**
 * Evaluates a fixed list of getting-started steps and reports completion progress so the
 * dashboard can surface a guided onboarding banner.
 */
class OnboardingChecklist {

	private const DISMISS_OPTION = 'loyalsec_onboarding_dismissed';

	/** When the plugin was first installed; absent on sites that had it before this was recorded. */
	public const FIRST_INSTALL_OPTION = 'loyalsec_first_install';

	/**
	 * Evaluate every step's current state.
	 *
	 * @return array<int,array{id:string,label:string,description:string,done:bool,action_url:string,optional:bool}>
	 */
	public function get_steps(): array {
		$steps = array(
			array(
				'id'          => 'enable_firewall',
				'label'       => __( 'Enable the firewall', 'loyal-security' ),
				'description' => __( 'Turn on the Web Application Firewall to block malicious requests.', 'loyal-security' ),
				'done'        => $this->module_enabled( 'firewall' ),
				'action_url'  => '#/firewall',
				'optional'    => false,
			),
			array(
				'id'          => 'run_first_scan',
				'label'       => __( 'Run your first malware scan', 'loyal-security' ),
				'description' => __( 'Scan your files for malware, backdoors, and suspicious code.', 'loyal-security' ),
				'done'        => $this->has_scan_history(),
				'action_url'  => '#/scanner',
				'optional'    => false,
			),
			array(
				'id'          => 'enable_2fa',
				'label'       => __( 'Enable two-factor authentication', 'loyal-security' ),
				'description' => __( 'Protect logins with a second authentication factor.', 'loyal-security' ),
				'done'        => $this->module_enabled( 'auth' ),
				'action_url'  => '#/2fa',
				'optional'    => false,
			),
			array(
				'id'          => 'setup_notifications',
				'label'       => __( 'Set up notifications', 'loyal-security' ),
				'description' => __( 'Get alerted by email when security events occur.', 'loyal-security' ),
				'done'        => $this->module_enabled( 'notifications' ) && $this->has_notification_email(),
				'action_url'  => '#/notifications',
				'optional'    => false,
			),
			array(
				'id'          => 'enable_hardening',
				'label'       => __( 'Apply system hardening', 'loyal-security' ),
				'description' => __( 'Lock down WordPress with recommended hardening measures.', 'loyal-security' ),
				'done'        => $this->module_enabled( 'hardening' ),
				'action_url'  => '#/hardening',
				'optional'    => false,
			),
			array(
				'id'          => 'setup_backup',
				'label'       => __( 'Configure backups', 'loyal-security' ),
				'description' => __( 'Schedule backups so you can recover after an incident.', 'loyal-security' ),
				'done'        => $this->module_enabled( 'backup' ),
				'action_url'  => '#/backup',
				'optional'    => false,
			),
		);

		/**
		 * Filters the onboarding steps after their done-state has been evaluated.
		 *
		 * @since 1.0.0
		 *
		 * @param array<int,array<string,mixed>> $steps Step list.
		 */
		return apply_filters( 'loyalsec_onboarding_steps', $steps );
	}

	/**
	 * What the Quick setup page shows: what is switched on now and the choices as they are stored.
	 *
	 * @return array{setup_complete:bool,is_shop:bool,suggest_backup:bool,scanned:bool,alerts_on:bool,alert_email:string,backup_schedule:string,protections:array<int,array{id:string,label:string,route:string,on:bool}>}
	 */
	public function setup(): array {
		$settings = Plugin::instance()->container()->make( 'settings' );
		$firewall = $this->module_enabled( 'firewall' );
		// Behind a proxy that is not set up, wrong passwords are recorded but no address is locked out (BruteForce).
		$proxied  = \LoyalSecurity\Support\Ip::behind_unknown_proxy( ( new \LoyalSecurity\Modules\Firewall\IpResolver( $settings ) )->current(), \LoyalSecurity\Support\RequestVars::ip_headers() );
		$verifies = false;
		foreach ( array( 'verify_core', 'verify_plugins', 'verify_themes', 'verify_mu' ) as $key ) {
			$verifies = $verifies || (bool) $settings->get( 'integrity', $key, true );
		}
		$alerts   = $this->module_enabled( 'notifications' ) && (bool) $settings->get( 'notifications', 'email_enabled', true );
		$email    = trim( (string) $settings->get( 'notifications', 'email_to', '' ) );
		$schedule = $this->module_enabled( 'backup' ) ? (string) $settings->get( 'backup', 'schedule', 'none' ) : 'none';

		return array(
			'setup_complete'  => (bool) get_option( 'loyalsec_setup_complete', false ),
			'is_shop'         => class_exists( 'WooCommerce' ),
			// Only on a new install: a site that has run for a while without backups keeps that until its owner decides.
			'suggest_backup'  => ! get_option( 'loyalsec_setup_complete', false ) && $this->module_enabled( 'backup' )
				&& (int) get_option( self::FIRST_INSTALL_OPTION, 0 ) > time() - WEEK_IN_SECONDS,
			'scanned'         => $this->has_scan_history(),
			'alerts_on'       => $alerts,
			'alert_email'     => '' !== $email ? $email : (string) get_option( 'admin_email' ),
			'backup_schedule' => in_array( $schedule, array( 'daily', 'weekly' ), true ) ? $schedule : 'none',
			'protections'     => array(
				array(
					'id'    => 'firewall',
					'label' => __( 'Attacks are blocked by the firewall', 'loyal-security' ),
					'route' => 'firewall',
					// Watch-only (audit) mode records attacks and lets them through.
					'on'    => $firewall && ! $settings->get( 'firewall', 'detection_only', false ),
				),
				array(
					'id'    => 'login',
					'label' => __( 'Password guessing is stopped', 'loyal-security' ),
					'route' => $firewall && $proxied ? 'settings?highlight=firewall.trusted_proxies' : 'firewall',
					'on'    => $firewall && ! $proxied,
				),
				array(
					'id'    => 'scanner',
					'label' => __( 'Files are scanned for malware on a schedule', 'loyal-security' ),
					'route' => 'scanner',
					'on'    => $this->module_enabled( 'scanner' ) && (bool) $settings->get( 'scanner', 'scheduled_scan', true ),
				),
				array(
					'id'    => 'integrity',
					'label' => __( 'Changed files are noticed', 'loyal-security' ),
					'route' => 'integrity',
					'on'    => $this->module_enabled( 'integrity' ) && (bool) $settings->get( 'integrity', 'scheduled', true ) && $verifies,
				),
				array(
					'id'    => 'alerts',
					'label' => __( 'You get an email when something needs you', 'loyal-security' ),
					'route' => 'notifications',
					'on'    => $alerts,
				),
			),
		);
	}

	/**
	 * Percentage of non-optional steps that are complete (0–100).
	 */
	public function completion_percent(): int {
		$required = array_filter( $this->get_steps(), static fn( $s ) => empty( $s['optional'] ) );
		$total    = count( $required );
		if ( 0 === $total ) {
			return 100;
		}
		$done = count( array_filter( $required, static fn( $s ) => ! empty( $s['done'] ) ) );
		return (int) round( ( $done / $total ) * 100 );
	}

	/**
	 * Mark the onboarding banner as dismissed.
	 */
	public function dismiss(): void {
		update_option( self::DISMISS_OPTION, true, false );
	}

	/**
	 * Whether the banner has been dismissed.
	 */
	public function is_dismissed(): bool {
		return (bool) get_option( self::DISMISS_OPTION, false );
	}

	/**
	 * Whether a module exists and is enabled.
	 */
	private function module_enabled( string $module_id ): bool {
		if ( ! class_exists( Plugin::class ) ) {
			return false;
		}
		$module = Plugin::instance()->module( $module_id );
		return $module ? $module->is_enabled() : false;
	}

	/**
	 * Whether at least one scan has been recorded.
	 */
	private function has_scan_history(): bool {
		$history = get_option( 'loyalsec_scan_history', array() );
		return is_array( $history ) && ! empty( $history );
	}

	/**
	 * Whether a notification recipient email is configured.
	 */
	private function has_notification_email(): bool {
		if ( ! class_exists( Plugin::class ) ) {
			return false;
		}
		$settings = Plugin::instance()->container()->make( 'settings' );
		// An explicit recipient, or the admin_email fallback the mailer uses when empty.
		$email = trim( (string) $settings->get( 'notifications', 'email_to', '' ) );
		if ( '' !== $email ) {
			return true;
		}
		return '' !== trim( (string) get_option( 'admin_email', '' ) );
	}
}
