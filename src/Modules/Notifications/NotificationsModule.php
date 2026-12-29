<?php
/**
 * Notifications module — email alerts for security events.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Notifications;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Core\AbstractModule;
use LoyalSecurity\Core\Cron;
use LoyalSecurity\Modules\Audit\EventCatalog;

/**
 * Sends real-time email alerts when security events are logged.
 *
 * Hooks onto the `loyalsec_event_logged` action that {@see \LoyalSecurity\Modules\Audit\Logger}
 * fires after every write. Throttling is transient-based (no extra table needed).
 */
class NotificationsModule extends AbstractModule {

	public function id(): string {
		return 'notifications';
	}

	public function title(): string {
		return __( 'Notifications', 'loyal-security' );
	}

	/**
	 * Event types muted by default: blocked-and-handled noise. Attacks on a vulnerable plugin
	 * (virtual patches), lockouts, file changes, new administrators and the like still email.
	 *
	 * @return string[]
	 */
	public static function default_muted_events(): array {
		return array(
			EventCatalog::WAF_BLOCK,
			EventCatalog::WAF_BOT_BLOCK,
			EventCatalog::WAF_RATE_LIMIT,
			EventCatalog::WAF_QUERY_CARDINALITY,
			EventCatalog::WAF_FILTER_CAP,
			EventCatalog::WAF_CAMPAIGN_LIMIT,
			EventCatalog::WAF_GEO_BLOCK,
			EventCatalog::LOGIN_FAILED,
			EventCatalog::LOGIN_BLOCKED,
			EventCatalog::AUTHOR_ENUM_BLOCKED,
			EventCatalog::LOGIN_URL_PROBE_BLOCKED,
			EventCatalog::XMLRPC_PROBE,
			EventCatalog::XMLRPC_MULTICALL,
			EventCatalog::CORS_BLOCKED,
			EventCatalog::CSRF_ATTEMPT,
			EventCatalog::HOST_INJECTION,
			'hardening.host_redirect', // EventCatalog::HOST_CANONICAL_REDIRECT, as a literal: safe next to the 1.6.1 EventCatalog during an update.
			EventCatalog::HONEYPOT_HIT,
		);
	}

	public function default_settings(): array {
		return array(
			'enabled'              => true,

			/* --- Email channel --- */
			'email_enabled'        => true,
			'email_to'             => '',           // empty → use admin_email
			'email_min_severity'   => 30,           // 30 = warning, 40 = critical
			'email_categories'     => array(),      // empty → all; otherwise ['waf','auth',…]

			/* --- Recipients (see Recipients): the main address above, and more --- */
			'main_levels'          => array( 'critical', 'warning', 'summary' ),
			'main_categories'      => array(),      // empty → all. What nobody takes still goes to the main address.
			'recipients'           => array(),      // array of {id, email, levels, categories}

			/* --- Email summary --- */
			'digest_frequency'     => 'daily',      // hourly | 6hours | daily | weekly
			'digest_time'          => '08:00',      // Site time (daily, weekly; anchors the 6-hourly one).
			'digest_day'           => 1,            // Weekly: 1 (Monday) to 7 (Sunday).

			/* --- Surge alert --- */
			'surge_threshold'      => 100,          // Blocked attacks within surge_minutes; 0 = off.
			'surge_minutes'        => 60,           // 5 to 1440.

			/* --- Timings (bounds: Center::NUMBERS and CHOICES; a stored value outside them counts as the default) --- */
			'followup'             => 'normal',     // Repeats of an urgent alert: normal | less | none (counted in the summary).
			'activity_wait'        => 10,           // Minutes after the last change before the activity summary.
			'activity_mode'        => 'separate',   // separate | digest (own changes go into the email summary).
			'factor_tries'         => 5,            // Wrong second-factor codes that make an urgent alert.
			'factor_minutes'       => 15,           // Within this many minutes.

			/* --- Language of the main recipient's emails; '' = their profile's, else the site's --- */
			'main_language'        => '',

			/* --- Throttle (applies per channel) --- */
			'throttle_max'         => 10,           // max notifications per window
			'throttle_window'      => 3600,         // window in seconds (1 hour)

			/* --- Muted event types --- */
			// List of event-type strings that should NEVER trigger a notification on any
			// channel (they are still recorded in the audit log). Managed from the UI.
			// By default: requests the firewall already blocked and handled. Every site sees
			// these from bots all day, and a store sees a failed sign-in for every customer
			// typo; emailing each one buried the alerts that need action.
			'muted_events'         => self::default_muted_events(),

			// Of the muted types, those that were never muted by hand: they are not sent one by one
			// but are still part of the email summary. Muting a type by hand takes it out of here.
			'summary_events'       => self::default_muted_events(),

			// Delivery levels the owner set: `cat:<category>`, `grp:<category>/<group>` or `type:<type>` => urgent,
			// summary or dashboard. The most specific wins; what is not set goes by the lists above and the defaults
			// (see Registry::delivery()). Rules are read before these.
			'levels'               => array(),

			/* --- History --- */
			'scan_clear_email'     => false,        // email a scheduled scan that found nothing (else a summary line)
			'history_enabled'      => true,         // record sent notifications for the history view
			'history_retention_days' => 90,         // prune sent-notification history after N days

			/* --- Smart routing --- */
			'routing_rules'        => array(),      // array of {severity_min, channel, quiet_start, quiet_end}
			'quiet_hours_enabled'  => false,
			'quiet_start'          => '23:00',
			'quiet_end'            => '07:00',
		);
	}

	public function register_hooks(): void {
		// Nothing that needs to run while disabled.
	}

	/**
	 * Public accessor so external collaborators (e.g. Dispatcher) can read module settings
	 * without requiring a subclass relationship.
	 *
	 * @param string $key     Setting key.
	 * @param mixed  $default Fallback value.
	 * @return mixed
	 */
	public function get_setting( string $key, $default = null ) {
		return $this->setting( $key, $default );
	}

	public function boot(): void {
		$dispatcher = new Dispatcher( $this );
		add_action( 'loyalsec_event_logged', array( $dispatcher, 'handle' ), 10, 3 );
		// Checkout alerts are sent by WP-Cron, never in a shopper's request (KAN-290).
		add_action( Dispatcher::CHECKOUT_HOOK, array( $dispatcher, 'handle_checkout' ), 10, 3 );

		// One email per scan and after quiet hours (see Outbox). Before add-ons' own listeners of the same event.
		add_action( 'loyalsec_event_logged', array( $dispatcher, 'on_scan_end' ), 5, 3 );
		add_action( 'loyalsec_scan_batch_done', array( $dispatcher, 'on_batch_done' ), 10, 0 );
		add_action( Dispatcher::FLUSH_HOOK, array( $dispatcher, 'flush_due' ) );
		add_action( 'admin_init', array( $dispatcher, 'maybe_flush_late' ), 30 );
		// A released add-on's own alert emails, which are not to go out when kept in the dashboard only. Before any mailer.
		add_filter( 'pre_wp_mail', array( $dispatcher, 'hold_old_pro_mail' ), 1, 2 );
		// An add-on whose scan found nothing asks whether it still needs an email of its own.
		add_filter(
			'loyalsec_scan_all_clear',
			static function ( $taken ) use ( $dispatcher ) {
				try {
					return (bool) $taken || $dispatcher->center()->take_all_clear();
				} catch ( \Throwable $e ) {
					Dispatcher::caught( 'all-clear scan not noted', $e );
					return (bool) $taken; // The add-on then sends its email.
				}
			}
		);
		// Recurring, so the audit log records the scheduling once and not for every held alert.
		if ( ! wp_next_scheduled( Dispatcher::FLUSH_HOOK ) ) {
			wp_schedule_event( time() + 300, 'loyalsec_5min', Dispatcher::FLUSH_HOOK );
		}

		// The old address learns that it stops getting alerts, and weakened protection is reported.
		add_action(
			'update_option_' . LOYALSEC_OPTION_SETTINGS,
			static function ( $before, $after ) use ( $dispatcher ) {
				try {
					$dispatcher->center()->settings_changed( (array) $before, (array) $after );
				} catch ( \Throwable $e ) {
					Dispatcher::caught( 'settings change not reported', $e );
				}
			},
			10,
			2
		);
		// The old admin address gets the last alert and then what waits for it, while it still is the address.
		add_filter(
			'pre_update_option_admin_email',
			function ( $after, $before ) use ( $dispatcher ) {
				try {
					if ( '' === (string) $this->setting( 'email_to', '' ) && $this->setting( 'enabled', true ) && $this->setting( 'email_enabled', true ) && 0 !== strcasecmp( (string) $before, (string) $after ) ) {
						if ( $dispatcher->center()->admin_address_changing( (string) $before, (string) $after ) ) {
							$dispatcher->flush_all( false, array( (string) $before ) );
						}
					}
				} catch ( \Throwable $e ) {
					Dispatcher::caught( 'old admin address not told', $e );
				}
				return $after;
			},
			10,
			2
		);
		add_action( 'admin_notices', array( $this, 'failure_notice' ) );
		add_action( 'admin_notices', array( $this, 'change_notice' ) );
		add_action( 'admin_init', array( $this, 'maybe_dismiss_notice' ) );

		// Prune sent-notification history on the shared daily prune cron.
		add_action( Cron::PRUNE_LOGS, array( $this, 'prune_history' ) );
	}

	/**
	 * A warning in wp-admin while sending alerts keeps failing.
	 */
	public function failure_notice(): void {
		try {
			$this->print_failure_notice();
		} catch ( \Throwable $e ) {
			Dispatcher::caught( 'mail failure notice not shown', $e );
		}
	}

	private function print_failure_notice(): void {
		if ( ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return;
		}
		foreach ( (array) get_option( 'loyalsec_mail_failing', array() ) as $address => $count ) {
			if ( (int) $count < 3 ) {
				continue;
			}
			echo '<div class="notice notice-error"><p>' . esc_html(
				sprintf(
					/* translators: 1: plugin name, 2: number of emails, 3: email address. */
					__( '%1$s could not send its last %2$s security alerts to %3$s. Check the address under Notifications; the other recipients are not affected.', 'loyal-security' ),
					\LoyalSecurity\Support\Brand::name(),
					number_format_i18n( (int) $count ),
					$address
				)
			) . '</p></div>';
		}
		$failures = (int) get_option( 'loyalsec_mail_failures', 0 );
		if ( $failures < 3 ) {
			return;
		}
		echo '<div class="notice notice-error"><p>' . esc_html(
			sprintf(
				/* translators: 1: plugin name, 2: number of emails. */
				__( '%1$s could not send its last %2$s security alerts by email. Check that this site can send email; the alerts are kept and retried.', 'loyal-security' ),
				\LoyalSecurity\Support\Brand::name(),
				number_format_i18n( $failures )
			)
		) . '</p></div>';
	}

	/**
	 * Told once to a site that had alerts before 1.7.0 ({@see \LoyalSecurity\Core\Installer}), until dismissed.
	 */
	public function change_notice(): void {
		try {
			$this->print_change_notice();
		} catch ( \Throwable $e ) {
			Dispatcher::caught( 'notification notice not shown', $e );
		}
	}

	private function print_change_notice(): void {
		if ( ! get_option( 'loyalsec_notif_explain' ) || ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return;
		}
		$dismiss = wp_nonce_url( add_query_arg( 'loyalsec_dismiss_notif', '1' ), 'loyalsec_dismiss_notif' );
		// Somebody who is emailed critical alerts only gets no summary of warnings or of blocked attacks.
		if ( (int) $this->setting( 'email_min_severity', 30 ) >= EventCatalog::SEV_CRITICAL ) {
			/* translators: %s: plugin name. */
			$text = __( '%s alerts now arrive differently: urgent ones are still emailed at once, and other critical events are grouped into a daily summary. Because you receive critical alerts only, warnings and blocked attacks are not emailed, except for urgent safety alerts. The alert types you had muted stay off. Categories you had switched off stay off too, except for urgent safety alerts (such as a new administrator, changed files or malware), which are now sent even then.', 'loyal-security' );
		} else {
			/* translators: %s: plugin name. */
			$text = __( '%s alerts now arrive differently: urgent ones are still emailed at once, the rest (such as blocked attacks) are sent together in a daily summary, and your own changes as one activity summary. The alert types you had muted stay off. Categories you had switched off stay off too, except for urgent safety alerts (such as a new administrator, changed files or malware), which are now sent even then.', 'loyal-security' );
		}
		echo '<div class="notice notice-info"><p>' . esc_html( sprintf( $text, \LoyalSecurity\Support\Brand::name() ) ) . ' <a href="' . esc_url( admin_url( 'admin.php?page=loyal-security#/notifications' ) ) . '">' . esc_html__( 'Notification settings', 'loyal-security' ) . '</a> | <a href="' . esc_url( $dismiss ) . '">' . esc_html__( 'Dismiss', 'loyal-security' ) . '</a></p></div>';
	}

	public function maybe_dismiss_notice(): void {
		try {
			if ( empty( $_GET['loyalsec_dismiss_notif'] ) || ! \LoyalSecurity\Core\Capabilities::can_manage() ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- verified on the next line.
				return;
			}
			if ( check_admin_referer( 'loyalsec_dismiss_notif' ) ) {
				delete_option( 'loyalsec_notif_explain' );
			}
		} catch ( \Throwable $e ) {
			Dispatcher::caught( 'notification notice not dismissed', $e );
		}
	}

	/**
	 * Send held alerts before the plugin is deactivated (called by {@see \LoyalSecurity\Core\Deactivator}).
	 */
	public function send_held_now(): void {
		( new Dispatcher( $this ) )->flush_all();
	}

	/**
	 * Delete sent-notification history older than the configured retention window.
	 * Hooked to the plugin's daily prune cron.
	 */
	public function prune_history(): void {
		try {
			$days = (int) $this->setting( 'history_retention_days', 90 );
			( new NotificationLog() )->prune( $days > 0 ? $days : 90 );
		} catch ( \Throwable $e ) {
			Dispatcher::caught( 'notification history not pruned', $e );
		}
	}
}
