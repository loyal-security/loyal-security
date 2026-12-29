<?php
/**
 * Notification dispatcher — sends email alerts.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Notifications;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Modules\Audit\EventCatalog;

/**
 * Receives a logged event and fans it out to each configured channel, subject to
 * per-channel severity thresholds, a mute list, and a shared throttle counter. Every
 * dispatch is recorded to the notification history ({@see NotificationLog}) and the
 * message body is built from the shared {@see EventGuide} so alerts are self-explanatory.
 */
class Dispatcher {

	private NotificationsModule $module;
	private ?NotificationLog $log = null;

	/** Transient key prefix for throttle counters (one per channel). */
	private const TRANSIENT_PREFIX = 'loyalsec_notif_throttle_';

	/**
	 * Events logged before `init`, replayed on `init`.
	 *
	 * @var array<int, array{0: string, 1: array<string, mixed>, 2: int}>
	 */
	private array $deferred = array();

	/** The one-off event that sends a checkout alert outside the shopper's request (KAN-290). */
	public const CHECKOUT_HOOK = 'loyalsec_checkout_notify';

	/** The recurring event that sends what is held ({@see Outbox}). */
	public const FLUSH_HOOK = 'loyalsec_outbox_flush';

	/** Seconds after the last finding before a scan that never reported its end is reported anyway. */
	private const SCAN_IDLE = 600;

	/** Failed sends after which a held report is given up (and recorded as failed). */
	private const MAX_ATTEMPTS = 10;

	/** Findings or alerts listed in one combined email; the rest are counted. */
	private const LIST_MAX = 100;

	/** Emails of the hourly limit that only critical alerts may take; fewer when the limit is small ({@see reserved()}). */
	public const CRITICAL_RESERVE = 3;

	/** @var array<string, true> Scans whose "did not finish" alert is part of another email. */
	private array $covered_scans = array();

	/** Emails handed to wp_mail by this object. */
	private int $attempts = 0;

	/** The categories the Notifications screen has a checkbox for (CATEGORIES in NotificationsPanel.js). */
	private const EMAIL_CATEGORIES = array( 'waf', 'auth', 'scan', 'integrity', 'incident', 'hardening', 'settings', 'wp' );

	/** Whether {@see handle_checkout()} is delivering one now. */
	private bool $delivering = false;

	private ?Center $center = null;

	public function center(): Center {
		if ( null === $this->center ) {
			$this->center = new Center( $this->module, $this );
		}
		return $this->center;
	}

	public function __construct( NotificationsModule $module ) {
		$this->module = $module;
	}

	/**
	 * For what a hook of this module did not manage to do. A hook can run after the plugin's files were swapped under the
	 * code in memory (an older version uploaded over this one): a class not loaded yet is then missing or older, and that
	 * must not end the request. So every hook callback of the module catches \Throwable and ends up here.
	 */
	public static function caught( string $what, \Throwable $e ): void {
		try {
			\LoyalSecurity\Support\Debug::log( $what . ': ' . $e->getMessage() );
		} catch ( \Throwable $ignored ) {
			return; // Not even the log is there.
		}
	}

	/**
	 * Handle the events that were logged before `init`.
	 */
	public function flush_deferred(): void {
		$events         = $this->deferred;
		$this->deferred = array();
		foreach ( $events as $event ) {
			$this->handle( $event[0], $event[1], $event[2] );
		}
	}

	/**
	 * Deliver a checkout alert that {@see defer_checkout()} held back (WP-Cron).
	 *
	 * @param string               $type Event type.
	 * @param array<string, mixed> $data Event row.
	 * @param int                  $id   Inserted row id.
	 */
	public function handle_checkout( $type, $data = array(), $id = 0 ): void {
		$this->delivering = true;
		try {
			$this->handle( (string) $type, (array) $data, (int) $id );
		} catch ( \Throwable $e ) {
			self::caught( 'checkout alert not sent', $e );
		} finally {
			$this->delivering = false;
		}
	}

	/**
	 * Checkout events are logged while a shopper is waiting, so an alert about one is never sent there: it goes to a one-off
	 * WP-Cron event (or, if that cannot be stored, to the end of the request). Events nobody would be alerted about (below
	 * warning and below the owner's email level) are handled at once, so a run does not fill the cron table.
	 *
	 * @param string               $type Event type.
	 * @param array<string, mixed> $data Event row.
	 * @param int                  $id   Inserted row id.
	 * @return bool Whether the event was held back.
	 */
	private function defer_checkout( string $type, array $data, int $id ): bool {
		// Sign-in period alerts are held back the same way: they are raised while someone waits to sign in.
		$held = 0 === strpos( $type, 'woo.checkout.' ) || 0 === strpos( $type, 'login.stuffing.' );
		if ( $this->delivering || ! $held || ( function_exists( 'wp_doing_cron' ) && wp_doing_cron() ) ) {
			return false;
		}
		$severity = (int) ( $data['severity'] ?? EventCatalog::default_severity( $type ) );
		if ( $severity < min( EventCatalog::SEV_WARNING, (int) $this->module->get_setting( 'email_min_severity', 30 ) ) && ! $this->rules_cover( $type, $data, $severity ) ) {
			// A level set to send it still means: not while the shopper waits.
			$chosen = $this->chosen( $type, Registry::classify( $type, $this->decode_context( $data ), $severity ) );
			if ( null === $chosen || Registry::DASHBOARD === $chosen ) {
				return false;
			}
		}
		try {
			if ( false === wp_schedule_single_event( time(), self::CHECKOUT_HOOK, array( $type, $data, $id ) ) ) {
				add_action(
					'shutdown',
					function () use ( $type, $data, $id ) {
						if ( function_exists( 'fastcgi_finish_request' ) ) {
							fastcgi_finish_request();
						}
						$this->handle_checkout( $type, $data, $id );
					},
					1000
				);
			}
		} catch ( \Throwable $e ) {
			\LoyalSecurity\Support\Debug::log( 'checkout alert not queued: ' . $e->getMessage() ); // The checkout goes on.
		}
		return true;
	}

	/**
	 * Display name for outbound notifications.
	 */
	private function brand_name(): string {
		return \LoyalSecurity\Support\Brand::name();
	}

	/**
	 * Entry-point hooked to `loyalsec_event_logged`.
	 *
	 * @param string               $type  Event type constant.
	 * @param array<string, mixed> $data  Full row data as written to DB (already scrubbed).
	 * @param int                  $id    Inserted row id.
	 */
	public function handle( string $type, array $data, int $id ): void {
		try {
			$this->process( $type, $data, $id );
		} catch ( \Throwable $e ) {
			self::caught( 'alert not handled (' . $type . ')', $e );
		}
	}

	/**
	 * What {@see handle()} does.
	 *
	 * @param string               $type Event type.
	 * @param array<string, mixed> $data Row data.
	 * @param int                  $id   Row id.
	 */
	private function process( string $type, array $data, int $id ): void {
		// An event can be logged while modules boot, before `init` (for example the first
		// wp_schedule_event() on a fresh install). Building its guidance translates strings,
		// which WordPress only allows from `init` on, so hold it until then.
		if ( ! did_action( 'init' ) ) {
			if ( ! $this->deferred ) {
				add_action( 'init', array( $this, 'flush_deferred' ), 1 );
			}
			$this->deferred[] = array( $type, $data, $id );
			return;
		}

		if ( $this->defer_checkout( $type, $data, $id ) ) {
			return;
		}

		$severity = (int) ( $data['severity'] ?? EventCatalog::default_severity( $type ) );

		// The audit row could not be written ($id is 0). The alert still goes out, because a broken
		// audit table is no reason to lose a warning about the site, unless the code that logged
		// the event retries it itself and so will alert once the row can be recorded.
		if ( $id <= 0 ) {
			/**
			 * Filters whether an event whose audit row could not be written is still notified.
			 *
			 * @since 1.6.0
			 *
			 * @param bool                 $notify   Default true.
			 * @param string               $type     Event type.
			 * @param array<string, mixed> $data     Event row as it would have been stored.
			 * @param int                  $severity Severity.
			 */
			if ( ! apply_filters( 'loyalsec_notify_unrecorded_event', true, $type, $data, $severity ) ) {
				return;
			}
		}

		// A muted event type is suppressed on every channel. It stays in the audit log; we
		// simply do not alert on it and do not clutter the notification history. The types muted
		// by default are not pushed or emailed one by one, but they are part of the email summary.
		$this->center()->resolved( $type );
		$levels = method_exists( Registry::class, 'clean_levels' ) ? Registry::clean_levels( $this->module->get_setting( 'levels', array() ) ) : array();
		// A level on the type itself that sends it takes the place of its mute, for every channel.
		$muted = $this->is_muted( $type ) && 'dashboard' === ( $levels[ 'type:' . $type ] ?? 'dashboard' );
		// Muted by hand: left alone, unless one of the owner's rules asks for it (rules are read before the mute list).
		$hand = $muted && ! $this->is_default_mute( $type );
		if ( $hand && ! $this->rules_cover( $type, $data, $severity ) ) {
			// Left alone, but still a blocked attack: the surge alert has a switch of its own.
			$this->count_towards_surge( $type, $data, $severity );
			return;
		}

		// Decode context once and build shared guidance for every channel + the history row.
		$context = $this->decode_context( $data );
		$guide   = EventGuide::for_event( $type, $context, $severity );
		$def     = Registry::classify( $type, $context, $severity );
		$chosen  = $this->chosen( $type, $def );

		$ruled = null;
		if ( $this->module->get_setting( 'enabled', true ) && $this->module->get_setting( 'email_enabled', true ) ) {
			$this->count_towards_surge( $type, $data, $severity );
			$before = $this->attempts;
			try {
				$ruled = $this->maybe_send_email( $type, $data, $severity, $guide, $id, $def, ! $hand );
			} catch ( \Throwable $e ) {
				\LoyalSecurity\Support\Debug::log( 'alert not processed: ' . $e->getMessage() );
				// The queue cannot be used: send it now rather than lose it.
				if ( $before === $this->attempts && ! $hand && 'dashboard' !== $chosen && 'waf.ban.refused' !== $type && $severity >= (int) $this->module->get_setting( 'email_min_severity', 30 ) ) {
					foreach ( $this->center()->targets( Recipients::level_of( $severity ), (string) ( $def['category'] ?? 'health' ) ) as $to ) {
						$this->send_now( $to, $type, $data, $severity, $guide, $id );
					}
				}
			}
		}

		if ( $muted ) {
			return;
		}

		// The rule that decided, for add-ons. "Send nothing" holds their channels back too, safety alerts excepted.
		$rule = $ruled && $ruled['final'] ? $ruled['matches'][ count( $ruled['matches'] ) - 1 ]['rule'] : null;
		if ( $rule && 'none' === $rule['then']['level'] && ! RuleEngine::protected_alert( $def ) ) {
			return;
		}

		/**
		 * Fires for every event that passed the mute list, after the email channel ran, so an
		 * add-on can deliver it through channels of its own.
		 *
		 * @param array<string,mixed> $event   { type, data, severity, guide, id, level, category, group }.
		 * @param NotificationsModule $module  The notifications module (settings access).
		 */
		do_action(
			'loyalsec_notification_event',
			array( 'type' => $type, 'data' => $data, 'severity' => $severity, 'guide' => $guide, 'id' => $id, 'level' => $chosen ?? $def['level'], 'category' => $def['category'], 'group' => $def['group'], 'rule' => $rule ? $rule['id'] : '' ),
			$this->module
		);
	}

	/**
	 * Count a blocked attack for the surge alert, while alert emails are on.
	 *
	 * @param string               $type     Event type.
	 * @param array<string, mixed> $data     Event row.
	 * @param int                  $severity Severity.
	 */
	private function count_towards_surge( string $type, array $data, int $severity ): void {
		if ( ! $this->module->get_setting( 'enabled', true ) || ! $this->module->get_setting( 'email_enabled', true ) ) {
			return;
		}
		try {
			$context = $this->decode_context( $data );
			$this->center()->count_attack( $type, $context, Registry::classify( $type, $context, $severity ) );
		} catch ( \Throwable $e ) {
			\LoyalSecurity\Support\Debug::log( 'attack not counted: ' . $e->getMessage() );
		}
	}

	/**
	 * Whether a rule that is on names this type, whatever its conditions.
	 *
	 * @param string               $type     Event type.
	 * @param array<string, mixed> $data     Event row.
	 * @param int                  $severity Severity.
	 */
	private function rules_cover( string $type, array $data, int $severity ): bool {
		if ( ! class_exists( RuleStore::class ) ) {
			return false;
		}
		try {
			$rules = RuleStore::active();
			if ( ! $rules || RuleEngine::excluded( $type ) ) {
				return false;
			}
			$def = Registry::classify( $type, $this->decode_context( $data ), $severity );
			foreach ( $rules as $rule ) {
				if ( RuleEngine::about( $rule['when'], $type, (string) $def['category'], (string) $def['group'] ) ) {
					return true;
				}
			}
		} catch ( \Throwable $e ) {
			\LoyalSecurity\Support\Debug::log( 'notification rules not read: ' . $e->getMessage() );
		}
		return false;
	}

	/* ------------------------------------------------------------------ *
	 * Mute list
	 * ------------------------------------------------------------------ */

	/**
	 * Whether an event type has been muted by the site owner.
	 */
	private function is_muted( string $type ): bool {
		$muted = (array) $this->module->get_setting( 'muted_events', array() );
		foreach ( $muted as $m ) {
			if ( (string) $m === $type ) {
				return true;
			}
		}
		return false;
	}

	/** Muted only because it is in the default list, and not muted by hand since. */
	private function is_default_mute( string $type ): bool {
		return in_array( $type, NotificationsModule::default_muted_events(), true )
			&& in_array( $type, (array) $this->module->get_setting( 'summary_events', NotificationsModule::default_muted_events() ), true );
	}

	/** {@see Center::chosen()}; null while an update swaps the files and the earlier class is loaded. */
	private function chosen( string $type, array $def ): ?string {
		return method_exists( $this->center(), 'chosen' ) ? $this->center()->chosen( $type, $def ) : null;
	}

	/* ------------------------------------------------------------------ *
	 * Quiet hours
	 * ------------------------------------------------------------------ */

	/**
	 * Whether the site is currently within its configured quiet-hours window.
	 *
	 * CRITICAL alerts bypass this (handled by callers); routine alerts are held until it ends.
	 */
	public function is_quiet_now(): bool {
		return $this->is_quiet_hours();
	}

	private function is_quiet_hours(): bool {
		if ( ! $this->module->get_setting( 'quiet_hours_enabled', false ) ) {
			return false;
		}
		$start = (string) $this->module->get_setting( 'quiet_start', '23:00' );
		$end   = (string) $this->module->get_setting( 'quiet_end', '07:00' );
		// Compare current time (site timezone) against start/end HH:MM.
		$now = (int) current_time( 'H' ) * 60 + (int) current_time( 'i' );
		$s   = $this->hhmm_to_minutes( $start );
		$e   = $this->hhmm_to_minutes( $end );
		if ( $s > $e ) {
			// Crosses midnight.
			return $now >= $s || $now < $e;
		}
		return $now >= $s && $now < $e;
	}

	private function hhmm_to_minutes( string $hhmm ): int {
		$parts = explode( ':', $hhmm, 2 );
		return (int) ( $parts[0] ?? 0 ) * 60 + (int) ( $parts[1] ?? 0 );
	}

	/* ------------------------------------------------------------------ *
	 * Email channel
	 * ------------------------------------------------------------------ */

	/**
	 * @param string               $type     Event type.
	 * @param array<string, mixed> $data     Row data.
	 * @param int                  $severity Severity.
	 * @param array<string, mixed> $guide    Shared guidance.
	 * @param int                  $event_id Audit row id.
	 * @param array<string, mixed> $def      From {@see Registry::classify()}.
	 * @param bool                 $unmuted  Whether the type is not muted by hand.
	 * @return array<string, mixed>|null The owner's rules that applied.
	 */
	private function maybe_send_email( string $type, array $data, int $severity, array $guide, int $event_id, array $def, bool $unmuted = true ): ?array {
		// A banned address trying again is noise at any threshold: the ban itself was already reported.
		if ( 'waf.ban.refused' === $type ) {
			return null;
		}

		// A level the owner set takes the place of the category boxes. Without one: only what a checkbox stands for can be
		// switched off by leaving it unticked, and safety types never.
		$chosen = $this->chosen( $type, $def );
		// Before the rules and the category boxes: repeated wrong second-factor codes are a safety alert neither can drop.
		if ( 'auth.2fa.failed' === $type && method_exists( $this->center(), 'escalate' )
			&& ( ( null !== $chosen ? Registry::DASHBOARD !== $chosen : $unmuted ) || ( class_exists( RuleStore::class ) && RuleStore::active() ) ) ) {
			$def = $this->center()->escalate( $type, $data, $this->decode_context( $data ), $def );
		}
		$usual = null !== $chosen
			? Registry::DASHBOARD !== $chosen
			: $unmuted && ! Center::unticked( $type, $def, (array) $this->module->get_setting( 'email_categories', array() ), self::EMAIL_CATEGORIES );
		$rules = method_exists( $this->center(), 'rules_for' ) ? $this->center()->rules_for( $type, $data, $severity, $this->decode_context( $data ), $def ) : null;
		if ( ! $usual && ! $rules ) {
			return null;
		}

		/**
		 * Filters whether an event is emailed. An add-on that already sends its own, more
		 * specific email for an event can return false here so the owner gets one email, not two.
		 *
		 * @since 1.5.0
		 *
		 * @param bool                 $send     Whether to email the event.
		 * @param string               $type     Event type.
		 * @param array<string, mixed> $data     Event row.
		 * @param int                  $severity Severity.
		 */
		if ( ! apply_filters( 'loyalsec_notification_email', true, $type, $data, $severity ) ) {
			// Loyal Security Pro 1.11.5 and older mails the admin address about impossible travel and then holds this email
			// back altogether: the other recipients still get it.
			if ( ! $this->is_old_travel_guard( $type ) || ( ! $rules && ! array_diff( array_map( 'strtolower', $this->center()->targets( Recipients::level_of( $severity ), (string) ( $def['category'] ?? 'health' ) ) ), array( strtolower( (string) get_option( 'admin_email' ) ) ) ) ) ) {
				return $rules;
			}
			// Held back by hold_old_pro_mail() when kept in the dashboard: then there is nothing to leave out.
			if ( ! method_exists( $this->center(), 'dashboard_by_choice' ) || ! $this->center()->dashboard_by_choice( $type ) ) {
				$def['except'] = array( (string) get_option( 'admin_email' ) );
			}
		}

		// Those whose scan report says it need not be told a second time.
		if ( 'scan.incomplete' === $type ) {
			$covered = $this->covered_scans[ (string) ( $this->decode_context( $data )['scan_id'] ?? '' ) ] ?? null;
			if ( true === $covered ) {
				return $rules;
			}
			if ( $covered ) {
				$def['except'] = array_merge( (array) ( $def['except'] ?? array() ), $covered );
			}
		}

		if ( 'scan.finding' !== $type ) {
			if ( method_exists( $this->center(), 'deliver' ) ) {
				$this->center()->deliver( $type, $data, $severity, $this->decode_context( $data ), $guide, $event_id, $def, $usual, $rules );
			} else {
				$this->center()->route( $type, $data, $severity, $this->decode_context( $data ), $guide, $event_id, $def );
			}
			return $rules;
		}

		// Findings are a safety alert reported once per scan: a rule can only add people.
		$level  = Recipients::level_of( $severity );
		$extras = array();
		foreach ( $rules['matches'] ?? array() as $match ) {
			if ( 'urgent' === $match['rule']['then']['level'] ) {
				$extras = array_merge( $extras, RuleEngine::addresses( $match['rule'], $this->center()->entries(), array( $level ), 'malware' ) );
			}
		}
		$usual = $usual && ( null !== $chosen || $severity >= (int) $this->module->get_setting( 'email_min_severity', 30 ) );
		if ( $usual && Registry::SUMMARY === $chosen ) {
			// Set to the summary: it waits there like anything else. A rule can still add people at once.
			$this->center()->route( $type, $data, $severity, $this->decode_context( $data ), $guide, $event_id, array_merge( $def, array( 'except' => $extras, 'except_summary' => $extras ) ) );
			$usual = false;
		}
		if ( ! $usual && ! $extras ) {
			return $rules;
		}
		$targets = $usual ? $this->center()->targets( $level, 'malware' ) : array();
		foreach ( $extras as $address ) {
			if ( ! in_array( strtolower( $address ), array_map( 'strtolower', $targets ), true ) ) {
				$targets[] = $address;
			}
		}

		// Findings are not emailed one by one: they wait for the end of their scan. The first critical one of a scan is
		// urgent and goes at once. If a finding cannot be held, send it now.
		$scan_id = $this->finding_scan_id( $data );
		// Tried once per scan, whether or not it gets through.
		$urgent  = $severity >= EventCatalog::SEV_CRITICAL
			&& ! $this->outbox()->has( 'scan', 'scan.sent', $scan_id ) && ! $this->outbox()->has( 'scan', 'scan.tried', $scan_id );
		if ( ! $urgent ) {
			$held = true;
			foreach ( $targets as $to ) {
				$held = $this->hold_finding( $data, $severity, $guide, $event_id, $scan_id, $to ) && $held;
			}
			if ( $held ) {
				return $rules;
			}
		}

		foreach ( $targets as $to ) {
			// Quiet hours delay routine alerts; CRITICAL always goes through.
			if ( $severity < EventCatalog::SEV_CRITICAL && $this->is_quiet_hours() && $this->hold_quiet( $type, $data, $severity, $guide, $event_id, $to ) ) {
				continue;
			}
			if ( ! $this->allow_for( $to, $severity >= EventCatalog::SEV_CRITICAL ) ) {
				if ( $urgent ) {
					$this->note_urgent( false, $severity, $scan_id, $to );
					$this->hold_finding( $data, $severity, $guide, $event_id, $scan_id, $to );
				}
				continue;
			}
			$ok = $this->send_now( $to, $type, $data, $severity, $guide, $event_id );
			if ( $urgent ) {
				$this->note_urgent( $ok, $severity, $scan_id, $to );
				if ( ! $ok ) {
					$this->hold_finding( $data, $severity, $guide, $event_id, $scan_id, $to );
				}
			}
		}
		return $rules;
	}

	/** Whether the event is Pro's impossible-travel alert and that Pro cannot leave only the admin address out. */
	private function is_old_travel_guard( string $type ): bool {
		$pro = 'LoyalSecurityPro\\Modules\\Intelligence\\TravelGuard';
		return 'intel.travel.detected' === $type && class_exists( $pro, false ) && ! method_exists( $pro, 'other_recipients' );
	}

	/**
	 * `pre_wp_mail`. Loyal Security Pro 1.11.5 and older write some alert emails themselves and cannot ask what is kept in
	 * the dashboard only, so those are held back here. Released code does not change: the method that calls wp_mail()
	 * says which alert it is. Later versions ask for themselves.
	 *
	 * @param mixed                $sent Null unless another filter has answered.
	 * @param array<string, mixed> $mail Arguments of wp_mail().
	 * @return mixed True when the email is held back.
	 */
	public function hold_old_pro_mail( $sent, $mail = array() ) {
		if ( null !== $sent || ! defined( 'LOYALSECPRO_VERSION' ) || version_compare( (string) LOYALSECPRO_VERSION, '1.12.0', '>=' ) ) {
			return $sent;
		}
		try {
			$type = $this->old_pro_alert_left_out();
			if ( null === $type ) {
				return $sent;
			}
			if ( $this->module->get_setting( 'history_enabled', true ) ) {
				( new NotificationLog() )->record(
					array(
						'event_type' => $type,
						'severity'   => EventCatalog::default_severity( $type ),
						'channel'    => 'email',
						'recipient'  => implode( ', ', (array) ( $mail['to'] ?? '' ) ),
						'subject'    => (string) ( $mail['subject'] ?? '' ),
						'summary'    => __( 'Not emailed: your notification settings keep this in the dashboard only.', 'loyal-security' ),
						'status'     => NotificationLog::STATUS_SKIPPED,
					)
				);
			}
			return true; // Answered: the caller does not try again.
		} catch ( \Throwable $e ) {
			self::caught( 'add-on email not held back', $e );
			return $sent;
		}
	}

	/** The type of the alert whose wp_mail() call is running, if it is one of an old Pro's and kept in the dashboard. */
	private function old_pro_alert_left_out(): ?string {
		$trace  = debug_backtrace( 0, 12 ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace -- which method sends.
		$caller = array();
		foreach ( $trace as $i => $frame ) {
			if ( 'wp_mail' === ( $frame['function'] ?? '' ) && ! isset( $frame['class'] ) ) {
				$caller = $trace[ $i + 1 ] ?? array();
				break;
			}
		}
		switch ( ( $caller['class'] ?? '' ) . '::' . ( $caller['function'] ?? '' ) ) {
			case 'LoyalSecurityPro\Modules\Scanner\ScheduledScanner::send_summary':
				global $wpdb;
				$unfinished = isset( $caller['args'][2] );
				$open       = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE status = %s', $wpdb->prefix . 'loyalsec_scan_findings', 'open' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
				if ( ! $this->center()->scan_report_left_out( $unfinished, $open, true ) ) {
					return null;
				}
				return $unfinished ? 'scan.incomplete' : 'scan.completed';
			case 'LoyalSecurityPro\Modules\Agency\HubMode::send_stale_alert':
				return $this->center()->dashboard_by_choice( 'agency.hub_sites_stale' ) ? 'agency.hub_sites_stale' : null;
			case 'LoyalSecurityPro\Modules\Intelligence\TravelGuard::send_alert':
				return $this->center()->dashboard_by_choice( 'intel.travel.detected' ) ? 'intel.travel.detected' : null;
		}
		return null;
	}

	/**
	 * Email one alert now, noting it in the history.
	 *
	 * @param string               $to       Recipient.
	 * @param string               $type     Event type.
	 * @param array<string, mixed> $data     Event row.
	 * @param int                  $severity Severity.
	 * @param array<string, mixed> $guide    Guidance.
	 * @param int                  $event_id Audit row id.
	 */
	public function send_now( string $to, string $type, array $data, int $severity, array $guide, int $event_id ): bool {
		$rule = isset( $data['rule'] ) && is_array( $data['rule'] ) ? $data['rule'] : null;
		list( $subject, $body, $guide ) = $this->localized(
			$to,
			function () use ( $type, $data, $severity, $guide, $rule ) {
				// Written now, in the reader's language and saying who did it. A caller's own wording is left alone.
				if ( empty( $guide['custom'] ) ) {
					$guide = EventGuide::for_event( $type, $this->decode_context( $data ), $severity, $data );
				}
				// The subject a rule gives, with its placeholders filled in.
				$subject = $rule && '' !== (string) ( $rule['subject'] ?? '' ) ? $this->filled( (string) $rule['subject'], $rule ) : '';
				if ( '' !== $subject ) {
					$subject = function_exists( 'mb_substr' ) ? mb_substr( $subject, 0, 200 ) : substr( $subject, 0, 200 );
				} else {
					$subject = $this->email_subject( $guide, $severity );
				}
				return array( $subject, $this->email_body( $type, $data, $severity, $guide ), $guide );
			}
		);
		$ok = $this->mail( $to, $subject, $body );
		// The mark in front of the summary says which rule sent it (the History tab names it).
		$this->record( $event_id, $type, $severity, 'email', $to, $subject, ( $rule ? '{rule:' . $rule['id'] . '} ' : '' ) . $guide['meaning'], $ok );
		return $ok;
	}

	/**
	 * A rule's subject or note with its placeholders filled in. What somebody else typed (a sign-in name) cannot become a
	 * link or a second line.
	 *
	 * @param array<string, mixed> $rule name, count, user, ip.
	 */
	private function filled( string $template, array $rule ): string {
		$safe = static function ( string $value ): string {
			$value = (string) preg_replace( '/[\x00-\x1F\x7F]+/', ' ', $value );
			return method_exists( EventDetails::class, 'defang' ) ? EventDetails::defang( $value, true ) : $value;
		};
		$none = __( 'unknown', 'loyal-security' );
		return strtr(
			$template,
			array(
				'{site}'  => $safe( wp_specialchars_decode( wp_strip_all_tags( (string) get_option( 'blogname' ) ), ENT_QUOTES ) ),
				'{user}'  => '' !== (string) ( $rule['user'] ?? '' ) ? $safe( (string) $rule['user'] ) : $none,
				'{ip}'    => '' !== (string) ( $rule['ip'] ?? '' ) ? (string) $rule['ip'] : $none,
				'{count}' => number_format_i18n( max( 1, (int) ( $rule['count'] ?? 1 ) ) ),
			)
		);
	}

	/**
	 * Recipients as they were before the change being reported.
	 *
	 * @var array<int, array<string, mixed>>
	 */
	private array $former = array();

	/** @param array<int, array<string, mixed>> $entries Recipient entries that may be gone by now. */
	public function keep_languages( array $entries ): void {
		$this->former = $entries;
	}

	/** The language chosen for an address; '' for automatic. */
	private function chosen_language( string $to ): string {
		try {
			if ( ! method_exists( Recipients::class, 'language_of' ) || ! method_exists( $this->center(), 'entries' ) ) {
				return ''; // An update is replacing the files.
			}
			return Recipients::language_of( $this->center()->entries(), $to ) ?? Recipients::language_of( $this->former, $to ) ?? '';
		} catch ( \Throwable $e ) {
			self::caught( 'language of an alert not read', $e );
			return '';
		}
	}

	/**
	 * Run something in the language of the person an email goes to: the one chosen for them, else their profile's if they
	 * have an account, else the site's. Without it, an email took the language of whoever's request happened to send it.
	 *
	 * @param string   $to Address.
	 * @param callable $fn What to run.
	 * @return mixed Whatever it returns.
	 */
	public function localized( string $to, callable $fn ) {
		$switched = false;
		if ( function_exists( 'switch_to_locale' ) ) {
			$locale = $this->chosen_language( $to );
			if ( '' === $locale ) {
				$user   = get_user_by( 'email', $to );
				$locale = $user ? get_user_locale( $user ) : get_locale();
			}
			$switched = determine_locale() !== $locale && switch_to_locale( $locale );
		}
		try {
			return $fn();
		} finally {
			if ( $switched ) {
				restore_previous_locale();
			}
		}
	}

	/** wp_mail(), counting failures in a row for the warning in wp-admin ({@see NotificationsModule::failure_notice()}). */
	private function mail( string $to, string $subject, string $body ): bool {
		++$this->attempts;
		try {
			$ok = $this->deliver( $to, $subject, $body );
		} catch ( \Throwable $e ) {
			\LoyalSecurity\Support\Debug::log( 'alert email failed: ' . $e->getMessage() );
			$ok = false; // A mailer that throws is a failed send: the alert is retried.
		}
		$this->note_delivery( $to, $ok );
		return $ok;
	}

	/** An HTML email with its plain-text part. */
	private function deliver( string $to, string $subject, string $body ): bool {
		// Missing while an update swaps the files and the earlier class is loaded.
		if ( method_exists( EmailLayout::class, 'send_html' ) ) {
			return EmailLayout::send_html( $to, $subject, $body );
		}
		if ( method_exists( EmailLayout::class, 'send_own' ) ) {
			return EmailLayout::send_own( $to, $subject, $body, array( 'Content-Type: text/html; charset=UTF-8' ) );
		}
		return (bool) wp_mail( $to, $subject, $body, array( 'Content-Type: text/html; charset=UTF-8' ) );
	}

	/**
	 * Failures in a row. An additional recipient is counted by itself, so that one bad address neither hides behind the
	 * good sends to others nor makes the others' alerts retry early. Anything else (the main address, an old one) is
	 * counted for the site.
	 */
	private function note_delivery( string $to, bool $ok ): void {
		$others = array_slice( $this->center()->recipients(), 1 );
		$key    = strtolower( $to );
		if ( in_array( $key, array_map( 'strtolower', $others ), true ) ) {
			$failing = (array) get_option( 'loyalsec_mail_failing', array() );
			if ( ! $ok ) {
				$failing[ $key ] = (int) ( $failing[ $key ] ?? 0 ) + 1;
				update_option( 'loyalsec_mail_failing', $failing, false );
			} elseif ( isset( $failing[ $key ] ) ) {
				unset( $failing[ $key ] );
				update_option( 'loyalsec_mail_failing', $failing, false );
				$this->outbox()->set_due( 'retry', time(), $to );
				$this->outbox()->set_due( 'rretry', time(), $to );
			}
		} elseif ( ! $ok ) {
			update_option( 'loyalsec_mail_failures', (int) get_option( 'loyalsec_mail_failures', 0 ) + 1, false );
		} elseif ( get_option( 'loyalsec_mail_failures', 0 ) ) {
			delete_option( 'loyalsec_mail_failures' );
			$this->outbox()->set_due( 'retry', time(), null, $others ); // Mail works again.
			$this->outbox()->set_due( 'rretry', time(), null, $others );
		}
	}

	/**
	 * Note that a scan's first critical finding was dealt with, so its later ones wait for the report. The report counts a
	 * sent one as already emailed; an unsent one is held and listed there.
	 */
	private function note_urgent( bool $sent, int $severity, string $scan_id, string $to ): void {
		$type = $sent ? 'scan.sent' : 'scan.tried';
		$this->outbox()->add( 'scan', $type, array( 'recipient' => $to, 'event_type' => $type, 'severity' => $severity, 'scan_id' => $scan_id ), time() + self::SCAN_IDLE );
	}

	/**
	 * Credit line for emails whose details include a country (country blocks, impossible travel,
	 * anything with a country in its context): country data comes from DB-IP Lite, whose
	 * licence (CC BY 4.0) asks for a link wherever its results are shown.
	 *
	 * @param string               $type Event type.
	 * @param array<string, mixed> $data Event row.
	 */
	private function country_credit( string $type, array $data ): string {
		$context = isset( $data['context'] ) ? (string) $data['context'] : '';
		if ( 0 !== strpos( $type, 'waf.geo' ) && false === stripos( $context, 'country' ) ) {
			return '';
		}
		// The link text is DB-IP's required attribution wording, so it stays as is.
		return '<p style="font-size:11px;color:#999;margin:8px 0 0;">' . sprintf(
			/* translators: %s: "IP Geolocation by DB-IP" attribution link. */
			esc_html__( 'Country data: %s', 'loyal-security' ),
			'<a href="' . esc_url( 'https://db-ip.com' ) . '" style="color:#999;">IP Geolocation by DB-IP</a>'
		) . '</p>';
	}

	/**
	 * Upper-case a (possibly translated) label. strtoupper() only handles ASCII, so a Greek or
	 * Cyrillic severity would come out unchanged or broken.
	 */
	private static function upper( string $text ): string {
		$upper = function_exists( 'mb_strtoupper' ) ? mb_strtoupper( $text, 'UTF-8' ) : strtoupper( $text );
		// Greek capitals carry no accents.
		if ( 0 === strpos( determine_locale(), 'el' ) ) {
			$upper = strtr( $upper, array( 'Ά' => 'Α', 'Έ' => 'Ε', 'Ή' => 'Η', 'Ί' => 'Ι', 'Ό' => 'Ο', 'Ύ' => 'Υ', 'Ώ' => 'Ω', 'ΐ' => 'Ϊ', 'ΰ' => 'Ϋ' ) );
		}
		return $upper;
	}

	/** Emails that collect what already happened: they are not presented as alarms. */
	private static function is_summary( string $type ): bool {
		return in_array( $type, array( 'notifications.summary', 'notifications.activity', 'notifications.followup', 'notifications.digest', 'notifications.held' ), true );
	}

	/**
	 * Subject line: whether to act, then what happened.
	 *
	 * @param array<string, mixed> $guide Guidance.
	 */
	private function email_subject( array $guide, int $severity ): string {
		$blog  = wp_strip_all_tags( (string) get_option( 'blogname' ) );
		$title = (string) $guide['title'];
		if ( ! empty( $guide['by'] ) ) {
			/* translators: 1: what happened, 2: user name. */
			$title = sprintf( __( '%1$s, by %2$s', 'loyal-security' ), $title, $guide['by'] );
		}
		$label = $guide['verdict_label'] ?? self::upper( EventCatalog::severity_display( $severity ) );
		/* translators: 1: site name, 2: whether to act, e.g. "Action needed", 3: what happened. */
		return sprintf( __( '[%1$s] %2$s: %3$s', 'loyal-security' ), $blog, $label, $title );
	}

	/**
	 * Build a self-explanatory HTML email: what happened, whether it is normal, what to do,
	 * and the technical details — no raw event codes or serialized blobs.
	 *
	 * @param string               $type     Event type.
	 * @param array<string, mixed> $data     Row data.
	 * @param int                  $severity Severity.
	 * @param array{title:string,icon:string,meaning:string,legit:string,fix:string[],facts:array} $guide Guidance.
	 * @param bool                 $report   Collects held alerts: it was not triggered by whatever is sending it.
	 */
	private function email_body( string $type, array $data, int $severity, array $guide, bool $report = false ): string {
		$accent = $severity >= EventCatalog::SEV_CRITICAL ? '#c0392b' : ( $severity >= EventCatalog::SEV_WARNING ? '#e67e22' : '#2980b9' );
		$label   = EventCatalog::severity_display( $severity );
		$verdict = (string) ( $guide['verdict'] ?? '' );
		if ( 'blocked' === $verdict || 'info' === $verdict ) {
			$accent = '#2980b9'; // Nothing to do: no alarm colour.
		}
		// A summary is coloured by whether something in it needs a look, not by the highest severity inside.
		$summary   = self::is_summary( $type );
		$attention = $summary && ! empty( $guide['attention'] );
		if ( $summary ) {
			$accent = $attention ? '#e67e22' : '#2980b9';
		}

		$logs_url = esc_url( (string) admin_url( 'admin.php?page=loyal-security#/logs' ) );

		// The cron spawn token is dropped and a wp-cron request is named for what it is (rows
		// stored by an older release still carry the token).
		$uri = \LoyalSecurity\Support\RequestUri::display( (string) ( $data['request_uri'] ?? '' ) );

		/* --- "What to do" list --- */
		$fix_html = '';
		foreach ( (array) $guide['fix'] as $step ) {
			$fix_html .= '<li style="margin:4px 0;">' . esc_html( (string) $step ) . '</li>';
		}

		// What a check of the plugin found in a background run has no visitor behind it: no address, no URL.
		$background = ! $summary && method_exists( EventGuide::class, 'background_row' ) ? EventGuide::background_row( $type, $data, ! $report ) : array();

		/* --- Details: who, when, from where, then what was recorded --- */
		$rows = '';
		// A summary's lines carry their own times.
		if ( ! $summary ) {
			$rows .= $this->detail_row( __( 'When', 'loyal-security' ), Center::when( (string) ( $data['created_at'] ?? gmdate( 'Y-m-d H:i:s' ) ) ), false );
		}
		$hidden = ! empty( $background[2] );
		if ( ! $hidden && ! empty( $data['ip'] ) && 'N/A' !== $data['ip'] ) {
			$rows .= $this->detail_row( __( 'IP address', 'loyal-security' ), $data['ip'], true );
		}
		$striped = false;
		foreach ( (array) $guide['facts'] as $fact ) {
			$rows   .= $this->detail_row( (string) $fact['label'], (string) $fact['value'], $striped );
			$striped = ! $striped;
		}
		// The address of an administrator's own screen says nothing about what they did.
		$actor      = (int) ( $data['user_id'] ?? 0 );
		$own_screen = $actor > 0 && preg_match( '#/wp-(admin|json)/#', $uri ) && user_can( $actor, 'manage_options' );
		if ( $background ) {
			$rows   .= $this->detail_row( $background[0], $background[1], $striped );
			$striped = ! $striped;
		}
		if ( ! $hidden && '' !== $uri && ! $own_screen ) {
			// Somebody else wrote the address: it must not turn into a link in a mail client.
			$shown = method_exists( EventDetails::class, 'defang' ) ? EventDetails::defang( $uri ) : $uri;
			$rows .= $this->detail_row( __( 'Request URL', 'loyal-security' ), $shown, $striped );
		}
		if ( 0 !== strpos( $type, 'notifications.' ) ) {
			$rows .= $this->detail_row( __( 'Severity', 'loyal-security' ), $label, ! $striped );
		}

		$heading = static function ( string $text ): string {
			return '<h2 style="font-size:15px;margin:0 0 6px;color:#333;">' . esc_html( $text ) . '</h2>';
		};
		$paragraph = static function ( string $text ): string {
			return '<p style="margin:0 0 18px;line-height:1.5;color:#444;">' . esc_html( $text ) . '</p>';
		};
		$table = static function ( string $inner ): string {
			return '<table style="border-collapse:collapse;width:100%;font-size:13px;border:1px solid #eee;margin:0 0 18px;">' . $inner . '</table>';
		};
		$steps = $fix_html ? $heading( __( 'What to do', 'loyal-security' ) ) . '<ol style="margin:0 0 18px;padding-left:20px;line-height:1.5;color:#444;">' . $fix_html . '</ol>' : '';

		if ( $summary ) {
			$label = __( 'Needs attention', 'loyal-security' );
		} elseif ( isset( $guide['verdict_label'] ) ) {
			$label = (string) $guide['verdict_label'];
		}
		$sev_badge = $summary && ! $attention ? '' : '<span style="display:inline-block;padding:2px 10px;border-radius:10px;background:' . $accent . ';color:#fff;font-size:12px;font-weight:bold;">' . esc_html( self::upper( $label ) ) . '</span>';

		if ( ! empty( $guide['sections'] ) ) {
			// A summary: what needs a look first, each part with its own list.
			$body = $paragraph( (string) $guide['meaning'] );
			foreach ( (array) $guide['sections'] as $section ) {
				$inner   = '';
				$striped = false;
				foreach ( (array) $section['rows'] as $fact ) {
					$inner  .= $this->detail_row( (string) $fact['label'], (string) $fact['value'], $striped );
					$striped = ! $striped;
				}
				$body .= $heading( (string) $section['title'] ) . $table( $inner );
			}
			$body .= $attention ? $steps : '';
		} else {
			$body = '';
			if ( ! $summary && ! empty( $guide['verdict_label'] ) ) {
				$body .= '<p style="margin:0 0 18px;line-height:1.5;color:#222;"><strong>' . esc_html( (string) $guide['verdict_label'] ) . '.</strong> ' . esc_html( (string) $guide['verdict_line'] ) . '</p>';
			}
			$body .= $heading( __( 'What this means', 'loyal-security' ) ) . $paragraph( (string) $guide['meaning'] )
				. ( $guide['legit'] ? $heading( __( 'Is this normal, or a false positive?', 'loyal-security' ) ) . $paragraph( (string) $guide['legit'] ) : '' )
				. $steps
				. ( '' !== $rows ? $heading( __( 'Details', 'loyal-security' ) ) . $table( $rows ) : '' );
		}

		/* --- Button: the screen where this is dealt with --- */
		$button_url   = $summary || empty( $guide['button']['url'] ) ? (string) admin_url( 'admin.php?page=loyal-security#/logs' ) : (string) $guide['button']['url'];
		$button_label = __( 'View activity', 'loyal-security' );
		if ( ! $summary ) {
			$button_label = (string) ( $guide['button']['label'] ?? __( 'Investigate in dashboard', 'loyal-security' ) );
		}
		$record = '';
		if ( ! $summary && false === strpos( $button_url, '#/logs' ) ) {
			$record = ' <a href="' . $logs_url . '" style="color:' . $accent . ';font-size:13px;margin-left:12px;">' . esc_html__( 'Full record in the Audit Log', 'loyal-security' ) . '</a>';
		}

		if ( isset( $data['rule']['note'] ) && '' !== $data['rule']['note'] ) {
			$body = $heading( __( 'Your note', 'loyal-security' ) )
				. '<p style="margin:0 0 18px;line-height:1.5;color:#222;">' . nl2br( esc_html( $this->filled( (string) $data['rule']['note'], $data['rule'] ) ) ) . '</p>'
				. $body;
		}

		list( $tab, $advice, $tab_name ) = $this->foot( $type, $data, $guide );
		$notif_url                       = esc_url( (string) admin_url( 'admin.php?page=loyal-security#/notifications?tab=' . $tab ) );

		return EmailLayout::frame(
			$accent,
			esc_html( (string) $guide['icon'] ) . ' ' . esc_html( (string) $guide['title'] ),
			$sev_badge,
			$body
			. $this->country_credit( $type, $data )
			. '<div style="margin:22px 0 6px;">'
			. '<a href="' . esc_url( $button_url ) . '" style="background:' . $accent . ';color:#fff;padding:10px 18px;text-decoration:none;border-radius:5px;font-size:14px;display:inline-block;">' . esc_html( $button_label ) . '</a>'
			. $record
			. '</div>'
			. $this->why( $type, $data, $severity )
			. ( '' === $advice ? '' : '<p style="font-size:12px;color:#888;margin:14px 0 0;line-height:1.5;">'
				. sprintf( esc_html( $advice ), '<a href="' . $notif_url . '" style="color:' . $accent . ';">' . esc_html( $tab_name ) . '</a>' )
				. '</p>' ),
			' <a href="' . $notif_url . '" style="color:#999;">' . esc_html__( 'Manage alerts', 'loyal-security' ) . '</a>'
		);
	}

	/**
	 * The foot of an email: the tab of the Notifications screen where emails like it are changed, and the sentence that
	 * says so. It offers only what works for this email.
	 *
	 * @param string               $type  Event type.
	 * @param array<string, mixed> $data  Event row; `rule` when a rule sent it.
	 * @param array<string, mixed> $guide Guidance; `rule_mail` on a grouped email that rules caused.
	 * @return array{0:string, 1:string, 2:string} Tab id, sentence with %s for the tab's name ('' = none), tab name.
	 */
	private function foot( string $type, array $data, array $guide ): array {
		// A mute or a level does not stop what a rule sends.
		if ( ! empty( $data['rule']['name'] ) || ! empty( $guide['rule_mail'] ) || 'notifications.rules_changed' === $type ) {
			/* translators: %s: name of the "My rules" tab, as a link. */
			return array( 'rules', __( 'You can change or turn off your notification rules on the %s tab.', 'loyal-security' ), __( 'My rules', 'loyal-security' ) );
		}
		// The last alert to an address: it cannot be muted, and the address may not receive anything after it.
		if ( 'notifications.recipient_changed' === $type ) {
			return array( 'delivery', '', '' );
		}
		if ( 'notifications.recipient_unreachable' === $type ) {
			/* translators: %s: name of the "Delivery" tab, as a link. */
			return array( 'delivery', __( 'You can check the recipients on the %s tab.', 'loyal-security' ), __( 'Delivery', 'loyal-security' ) );
		}
		if ( 0 !== strpos( $type, 'notifications.' ) && isset( Registry::types()[ $type ] ) ) {
			/* translators: %s: name of the "What to send" tab, as a link. */
			return array( 'send', __( 'Getting too many alerts like this? You can change how this alert type reaches you on the %s tab. It is still recorded in your Audit Log.', 'loyal-security' ), __( 'What to send', 'loyal-security' ) );
		}
		/* translators: %s: name of the "What to send" tab, as a link. */
		return array( 'send', __( 'You can change what you are emailed on the %s tab.', 'loyal-security' ), __( 'What to send', 'loyal-security' ) );
	}

	/** Which part of the notification settings an alert belongs to. */
	private function why( string $type, array $data, int $severity ): string {
		if ( ! empty( $data['rule']['name'] ) ) {
			/* translators: %s: the name the owner gave a notification rule. */
			return '<p style="font-size:12px;color:#888;margin:14px 0 0;line-height:1.5;">' . esc_html( sprintf( __( 'Why you got this: your notification rule "%s".', 'loyal-security' ), (string) $data['rule']['name'] ) ) . '</p>';
		}
		if ( 0 === strpos( $type, 'notifications.' ) || ! isset( Registry::types()[ $type ] ) ) {
			return '';
		}
		$def  = Registry::classify( $type, $this->decode_context( $data ), $severity );
		$tree = Registry::categories();
		$cat  = $tree[ $def['category'] ]['label'] ?? '';
		$grp  = $tree[ $def['category'] ]['groups'][ $def['group'] ] ?? '';
		if ( '' === $cat || '' === $grp ) {
			return '';
		}
		/* translators: 1: alert category, 2: group inside it. */
		return '<p style="font-size:12px;color:#888;margin:14px 0 0;line-height:1.5;">' . esc_html( sprintf( __( 'Why you got this: it belongs to %1$s, %2$s, which this address is set to receive.', 'loyal-security' ), $cat, $grp ) ) . '</p>';
	}

	/**
	 * One <tr> for the details table.
	 */
	private function detail_row( string $label, $value, bool $stripe ): string {
		$bg = $stripe ? ' style="background:#f7f9fa;"' : '';
		return '<tr' . $bg . '>'
			. '<td style="padding:7px 10px;font-weight:600;color:#555;width:150px;vertical-align:top;border-bottom:1px solid #eee;">' . esc_html( $label ) . '</td>'
			. '<td style="padding:7px 10px;color:#333;border-bottom:1px solid #eee;word-break:break-word;">' . esc_html( (string) $value ) . '</td>'
			. '</tr>';
	}

	/* ------------------------------------------------------------------ *
	 * Held alerts: one email per scan, and what quiet hours delayed
	 * ------------------------------------------------------------------ */

	private function outbox(): Outbox {
		return new Outbox();
	}

	/**
	 * The scan that stored a finding, or '' for a finding that is not in the findings table.
	 *
	 * @param array<string, mixed> $data Event row.
	 */
	private function finding_scan_id( array $data ): string {
		global $wpdb;
		$context = $this->decode_context( $data );
		return (string) $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own table.
			$wpdb->prepare( 'SELECT scan_id FROM %i WHERE path = %s AND rule = %s ORDER BY id DESC LIMIT 1', $wpdb->prefix . 'loyalsec_scan_findings', (string) ( $context['path'] ?? '' ), (string) ( $context['rule'] ?? '' ) )
		);
	}

	/**
	 * @param array<string, mixed>                  $data  Event row.
	 * @param array{title:string,facts:array<mixed>} $guide Guidance.
	 */
	private function hold_finding( array $data, int $severity, array $guide, int $event_id, string $scan_id, ?string $only = null ): bool {
		$context = $this->decode_context( $data );
		$path    = (string) ( $context['path'] ?? '' );
		$rule    = (string) ( $context['rule'] ?? '' );
		$held    = true;
		foreach ( null === $only ? $this->center()->targets( Recipients::level_of( $severity ), 'malware' ) : array( $only ) as $to ) {
			$held = $this->localized(
				$to,
				function () use ( $to, $path, $rule, $context, $severity, $event_id, $scan_id ) {
					$file = '' === $path ? '' : EventDetails::file( $path );
					return $this->outbox()->add(
						'scan',
						$path . '|' . $rule,
						array(
							'recipient'  => $to,
							'event_type' => 'scan.finding',
							'severity'   => $severity,
							'event_id'   => $event_id,
							'scan_id'    => $scan_id,
							'title'      => (string) EventGuide::for_event( 'scan.finding', $context, $severity )['title'],
							'detail'     => '' !== $rule ? $file . ' (' . $rule . ')' : $file,
						),
						time() + self::SCAN_IDLE
					);
				}
			) && $held;
		}
		return $held;
	}

	/**
	 * @param array<string, mixed>                                $data  Event row.
	 * @param array{title:string,facts:array<int, array<string, string>>} $guide Guidance.
	 */
	public function hold_quiet( string $type, array $data, int $severity, array $guide, int $event_id, string $to = '' ): bool {
		if ( empty( $guide['custom'] ) ) {
			$guide = $this->localized(
				'' !== $to ? $to : $this->center()->recipients()[0],
				function () use ( $type, $data, $severity ) {
					return EventGuide::for_event( $type, $this->decode_context( $data ), $severity );
				}
			);
		}
		// Guarded: after a downgrade the Center in memory can be an older one.
		$ip     = method_exists( Center::class, 'shown_ip' ) ? Center::shown_ip( $type, $data ) : (string) ( $data['ip'] ?? '' );
		$detail = Center::detail_of( $data, $guide );
		return $this->outbox()->add(
			'quiet',
			// Everything that was recorded: two alerts that differ anywhere stay two lines.
			$guide['title'] . '|' . (int) ( $data['user_id'] ?? 0 ) . '|' . $detail,
			array(
				'recipient'  => $to,
				'event_type' => $type,
				'severity'   => $severity,
				'event_id'   => $event_id,
				'user_id'    => (int) ( $data['user_id'] ?? 0 ),
				'ip'         => $ip,
				'title'      => (string) $guide['title'],
				'detail'     => $detail,
			),
			$this->quiet_end()
		);
	}

	/**
	 * Unix time the current quiet window ends.
	 */
	private function quiet_end(): int {
		$now  = (int) current_time( 'H' ) * 60 + (int) current_time( 'i' );
		$end  = $this->hhmm_to_minutes( (string) $this->module->get_setting( 'quiet_end', '07:00' ) );
		$left = ( $end - $now + 1440 ) % 1440;
		return time() + ( $left > 0 ? $left : 1440 ) * 60;
	}

	/**
	 * A scan finished or gave up: send its findings as one email. Runs before the other listeners of the event.
	 *
	 * @param string               $type Event type.
	 * @param array<string, mixed> $data Event row.
	 */
	public function on_scan_end( $type, $data = array() ): void {
		if ( ( 'scan.completed' !== $type && 'scan.incomplete' !== $type ) || ! did_action( 'init' ) ) {
			return;
		}
		try {
			$context = $this->decode_context( (array) $data );
			$scan_id = (string) ( $context['scan_id'] ?? '' );
			$outbox  = $this->outbox();

			$only = null; // Whose report this is; null for everybody who has findings waiting.
			if ( $this->addon_reports_scan( $scan_id ) ) {
				$only_admin = $this->is_old_scan_owner( $scan_id );
				$others     = $only_admin ? array_slice( $this->center()->recipients(), 1 ) : $this->added_by_rules( $scan_id );
				if ( ! $others ) {
					$this->covered_scans[ $scan_id ] = true;
					$outbox->drop_scan( $scan_id );
					return;
				}
				if ( $only_admin ) {
					// An older add-on mails the admin address only: the report to the others is this plugin's.
					$admin = $this->center()->recipients()[0];
					$outbox->drop_scan( $scan_id, $admin );
					$this->covered_scans[ $scan_id ] = array( $admin );
				} else {
					// The add-on mails the usual people: the report to those only a rule names is this plugin's.
					$only = $others;
					foreach ( array_diff( $this->center()->recipients(), $only ) as $address ) {
						$outbox->drop_scan( $scan_id, $address );
					}
				}
			}
			if ( ! $outbox->has( 'scan', 'scan.finding' ) ) {
				// Only urgent findings, already sent: a scan that failed still says so. Other scans keep their notes.
				$outbox->drop_scan( $scan_id );
				$outbox->drop_scan( '' );
				return;
			}
			if ( null === $only && 'scan.completed' === $type && $this->move_manual_scan_to_summary( $scan_id ) ) {
				$this->covered_scans[ $scan_id ] = true;
				return;
			}
			// Those who get a report need no separate "did not finish" alert.
			$covered = $this->covered_scans[ $scan_id ] ?? array();
			if ( method_exists( $outbox, 'recipients_of' ) ) {
				$covered = array_merge( (array) $covered, $outbox->recipients_of( 'scan', 'scan.finding' ) );
			}
			// Kept with the findings, so a report that has to wait still says how the scan ended.
			foreach ( null === $only ? $this->center()->recipients() : $only as $to ) {
				$outbox->add(
					'scan',
					$scan_id,
					array(
						'recipient'  => $to,
						'event_type' => (string) $type,
						'severity'   => 'scan.incomplete' === $type ? EventCatalog::SEV_WARNING : EventCatalog::SEV_INFO,
						'detail'     => (string) (int) ( $context['findings'] ?? 0 ),
						'scan_id'    => $scan_id,
					),
					time()
				);
			}
			$this->covered_scans[ $scan_id ] = null === $only ? $covered : true;
			$this->flush_scan( false, false, $scan_id );
		} catch ( \Throwable $e ) {
			self::caught( 'scan report not sent', $e );
		}
	}

	/**
	 * Who has findings of a scan waiting only because a rule names them: not among those findings normally go to.
	 *
	 * @return string[]
	 */
	private function added_by_rules( string $scan_id ): array {
		$outbox = $this->outbox();
		if ( '' === $scan_id || ! class_exists( RuleStore::class ) || ! RuleStore::active() || ! method_exists( $outbox, 'finding_recipients' ) ) {
			return array();
		}
		// Findings go to the usual people at once unless they are muted, or set to the summary or the dashboard.
		$chosen = $this->chosen( 'scan.finding', Registry::classify( 'scan.finding', array(), EventCatalog::SEV_CRITICAL ) );
		$usual  = ( null === $chosen ? ! $this->is_muted( 'scan.finding' ) : Registry::URGENT === $chosen )
			? array_merge( $this->center()->targets( 'critical', 'malware' ), $this->center()->targets( 'warning', 'malware' ) )
			: array();
		$usual = array_map( 'strtolower', $usual );
		return array_values(
			array_filter(
				$outbox->finding_recipients( $scan_id ),
				static function ( $to ) use ( $usual ) {
					return '' !== $to && ! in_array( strtolower( $to ), $usual, true );
				}
			)
		);
	}

	/**
	 * A scan an administrator ran and watched emails only if it found something urgent; what it found otherwise goes into
	 * the summary. Findings of other sources in the same bucket stay where they are.
	 */
	private function move_manual_scan_to_summary( string $scan_id ): bool {
		if ( '' === $scan_id || wp_doing_cron() || ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return false;
		}
		$outbox = $this->outbox();
		$claim  = $outbox->claim( 'scan' ); // Every recipient's rows: each goes on into that recipient's summary.
		$mine   = array();
		$others = array();
		foreach ( $claim['rows'] as $row ) {
			if ( (string) $row['scan_id'] === $scan_id ) {
				$mine[] = $row;
			} else {
				$others[] = (int) $row['id'];
			}
		}
		$urgent = false;
		foreach ( $mine as $row ) {
			$urgent = $urgent || (int) $row['severity'] >= EventCatalog::SEV_CRITICAL || 'scan.finding' !== $row['event_type'];
		}
		if ( $urgent || ! $mine ) {
			$outbox->unclaim( array_column( $claim['rows'], 'id' ), time() + self::SCAN_IDLE );
			return false;
		}
		$due = $this->center()->digest_due();
		// Each finding once, whoever it was held for: into the summary of those who take summaries.
		$findings = array();
		foreach ( $mine as $row ) {
			$findings[ $row['title'] . '|' . $row['detail'] ] = $row;
		}
		foreach ( $this->center()->targets( 'summary', 'malware' ) as $to ) {
			foreach ( $findings as $group => $row ) {
				$outbox->add(
					'digest',
					$group,
					array_merge( $row, array( 'recipient' => $to, 'keep_due' => true ) ),
					$due
				);
			}
		}
		if ( $others ) {
			$outbox->unclaim( $others, time() + self::SCAN_IDLE );
		}
		$outbox->done( $claim['token'] );
		return true;
	}

	/**
	 * Whether an add-on sends its own summary of this scan, so this plugin must not send a second email.
	 *
	 * Loyal Security Pro 1.12.0 and later says so through the filter. Earlier versions cannot, so they are recognised: they
	 * keep the id of the scheduled scan they will mail about, and mail the site's admin address. When the alert address is
	 * a different one, its owner still gets this report.
	 */
	private function addon_reports_scan( string $scan_id ): bool {
		if ( '' === $scan_id ) {
			return false;
		}
		$owned = $this->is_old_scan_owner( $scan_id );

		/**
		 * Filters whether an add-on emails its own report of a scan.
		 *
		 * @since 1.7.0
		 *
		 * @param bool   $owned   Default false.
		 * @param string $scan_id Scan.
		 */
		return (bool) apply_filters( 'loyalsec_scan_report_owned', $owned, $scan_id );
	}

	/** Whether a Pro from before 1.12.0 will mail this scan's summary, to the admin address, which is the main one. */
	private function is_old_scan_owner( string $scan_id ): bool {
		$pro = 'LoyalSecurityPro\\Modules\\Scanner\\ScheduledScanner';
		return class_exists( $pro, false ) && ! method_exists( $pro, 'owns_scan' )
			&& get_option( 'loyalsec_pro_scheduled_scan_id', '' ) === $scan_id
			&& 0 === strcasecmp( $this->center()->recipients()[0], (string) get_option( 'admin_email' ) );
	}

	/**
	 * An add-on finished a batch of findings. A file scan that is still running keeps them for its own report.
	 */
	public function on_batch_done(): void {
		try {
			$this->flush_scan( $this->scan_is_moving() );
		} catch ( \Throwable $e ) {
			self::caught( 'scan report not sent', $e );
		}
	}

	/**
	 * Send whatever is due. WP-Cron calls this; {@see maybe_flush_late()} when WP-Cron does not.
	 */
	public function flush_due(): void {
		try {
			if ( (int) get_option( Outbox::DUE_OPTION, 0 ) > time() ) {
				return;
			}
			$this->outbox()->prune_marks();
			foreach ( $this->outbox()->due_buckets() as $bucket ) {
				if ( 'scan' === $bucket ) {
					$this->flush_scan( $this->scan_is_moving() );
				} elseif ( 'quiet' === $bucket ) {
					$this->flush_quiet();
				} else {
					$this->center()->flush( $bucket );
				}
			}
		} catch ( \Throwable $e ) {
			self::caught( 'held alerts not sent', $e );
		}
	}

	/** Reverts of one request go out together when it ends; WP-Cron picks them up if it does not. */
	public function flush_burst(): void {
		try {
			$this->center()->flush( 'burst' );
		} catch ( \Throwable $e ) {
			self::caught( 'held alerts not sent', $e );
		}
	}

	/**
	 * WP-Cron is late (or off): send overdue alerts when an administrator loads a page.
	 */
	public function maybe_flush_late(): void {
		try {
			$due = (int) get_option( Outbox::DUE_OPTION, 0 );
			if ( $due > 0 && $due < time() - 300 && \LoyalSecurity\Core\Capabilities::can_manage() ) {
				$this->flush_due();
			}
		} catch ( \Throwable $e ) {
			self::caught( 'late alerts not sent', $e );
		}
	}

	/**
	 * Send everything that is held, now: the plugin is being deactivated and nothing would send it later.
	 */
	public function flush_all( bool $last = true, ?array $only = null ): void {
		try {
			$this->flush_scan( false, true, '', $only );
			$this->flush_quiet( true, $only );
			$own = method_exists( Outbox::class, 'rule_buckets' ) ? $this->outbox()->rule_buckets() : array();
			foreach ( array_merge( array( 'burst', 'repeat', 'activity', 'held', 'retry', 'digest', 'rrepeat', 'rheld', 'rretry' ), $own, $last ? array( 'last' ) : array() ) as $bucket ) {
				$this->center()->flush( $bucket, true, $only );
			}
		} catch ( \Throwable $e ) {
			self::caught( 'held alerts not sent', $e );
		}
	}

	/**
	 * Whether a file scan is running and has moved recently, so its findings are still coming in.
	 */
	private function scan_is_moving(): bool {
		global $wpdb;
		return (int) $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own table.
			$wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE status = %s AND updated_at > %s', $wpdb->prefix . 'loyalsec_scan_state', 'running', gmdate( 'Y-m-d H:i:s', time() - self::SCAN_IDLE ) )
		) > 0;
	}

	/**
	 * @param bool   $wait  Put the findings off instead: their scan is still running.
	 * @param bool   $force Send despite quiet hours and the rate limit.
	 * @param string $ended The scan that has just ended, when one has.
	 */
	public function flush_scan( $wait = false, bool $force = false, string $ended = '', ?array $only = null ): void {
		foreach ( $this->claim_each( 'scan', $only ) as $to => $claim ) {
			$this->localized(
				(string) $to,
				function () use ( $to, $claim, $wait, $force, $ended ) {
					$this->report_scan( (string) $to, $claim, $wait, $force, $ended );
				}
			);
		}
	}

	/**
	 * Claim a bucket recipient by recipient; rows addressed to nobody listed go to the main one.
	 *
	 * @return array<string, array{token:string, rows:array<int, array<string, mixed>>}>
	 */
	private function claim_each( string $bucket, ?array $only = null ): array {
		$recipients = $this->center()->recipients();
		$only       = null === $only ? null : array_map( 'strtolower', $only );
		$out        = array();
		foreach ( $recipients as $i => $to ) {
			if ( null !== $only && ! in_array( strtolower( $to ), $only, true ) ) {
				continue;
			}
			$claim = $this->outbox()->claim( $bucket, 0 === $i ? null : $to, 0 === $i ? array_slice( $recipients, 1 ) : array() );
			if ( $claim['rows'] ) {
				$out[ $to ] = $claim;
			}
		}
		return $out;
	}

	/**
	 * @param array{token:string, rows:array<int, array<string, mixed>>} $claim Claimed scan rows of one recipient.
	 * @param bool                                                      $wait  See flush_scan().
	 */
	private function report_scan( string $to, array $claim, $wait, bool $force, string $ended ): void {
		$outbox = $this->outbox();
		if ( true === $wait ) {
			$outbox->release( $claim['token'], time() + self::SCAN_IDLE );
			return;
		}

		// The "first critical finding already dealt with" note of a scan that is still going stays for that scan.
		$kept = array();
		foreach ( $claim['rows'] as $i => $row ) {
			if ( $this->is_note_of_running_scan( $row, $ended ) ) {
				$kept[] = (int) $row['id'];
				unset( $claim['rows'][ $i ] );
			}
		}
		if ( $kept ) {
			$outbox->unclaim( $kept, time() + self::SCAN_IDLE );
			if ( ! $claim['rows'] ) {
				return;
			}
		}

		$findings   = array();
		$held       = 0;
		$alerted    = 0;
		$reported   = 0;
		$unfinished = false;
		$severity   = EventCatalog::SEV_INFO;
		foreach ( $claim['rows'] as $row ) {
			if ( 'scan.tried' === $row['event_type'] ) {
				continue;
			}
			if ( 'scan.sent' === $row['event_type'] ) {
				$alerted += (int) $row['hits'];
				continue;
			}
			if ( 'scan.finding' !== $row['event_type'] ) {
				$reported   = max( $reported, (int) $row['detail'] );
				$unfinished = $unfinished || 'scan.incomplete' === $row['event_type'];
				continue;
			}
			$findings[] = $row;
			// A named row is one finding however often it was seen; the overflow line stands for all it counted.
			$held      += '' === $row['detail'] ? (int) $row['hits'] : 1;
			$severity   = max( $severity, (int) $row['severity'] );
		}
		if ( ! $findings ) {
			$outbox->done( $claim['token'] );
			return;
		}
		// The log writes a limited number of rows per scan; the scan itself knows how many it found.
		$total = max( $held + $alerted, $reported );

		$facts = array();
		$shown = 0;
		foreach ( array_slice( $findings, 0, self::LIST_MAX ) as $row ) {
			if ( '' === $row['detail'] ) {
				continue; // Counted in the total.
			}
			$facts[] = array( 'label' => EventCatalog::severity_display( (int) $row['severity'] ), 'value' => $row['detail'] );
			++$shown;
		}
		if ( $held > $shown ) {
			$more    = $held - $shown;
			$facts[] = array(
				'label' => __( 'More', 'loyal-security' ),
				/* translators: %s: number of findings not listed. */
				'value' => sprintf( _n( '%s more finding. Open the Scanner screen to see it.', '%s more findings. Open the Scanner screen to see them all.', $more, 'loyal-security' ), number_format_i18n( $more ) ),
			);
		}
		if ( $alerted > 0 ) {
			$facts[] = array(
				'label' => __( 'Already sent', 'loyal-security' ),
				/* translators: %s: number of findings. */
				'value' => sprintf( _n( '%s urgent finding was emailed when it was found.', '%s urgent findings were emailed when they were found.', $alerted, 'loyal-security' ), number_format_i18n( $alerted ) ),
			);
		}
		$unlisted = $total - $held - $alerted;
		if ( $unlisted > 0 ) {
			$facts[] = array(
				'label' => __( 'Not listed', 'loyal-security' ),
				/* translators: %s: number of findings. */
				'value' => sprintf( _n( '%s further finding is not listed: it is below your email alert settings, or over the number the log records for one scan. Open the Scanner screen to see it.', '%s further findings are not listed: they are below your email alert settings, or over the number the log records for one scan. Open the Scanner screen to see them.', $unlisted, 'loyal-security' ), number_format_i18n( $unlisted ) ),
			);
		}

		$guide = EventGuide::for_event( 'scan.finding', array(), $severity );
		/* translators: %s: number of findings. */
		$guide['title']   = sprintf( _n( 'Malware scan found %s problem', 'Malware scan found %s problems', $total, 'loyal-security' ), number_format_i18n( $total ) );
		$guide['meaning'] = __( 'The scanner found files or database content that look unsafe. They are listed below.', 'loyal-security' );
		if ( $unfinished ) {
			$guide['meaning'] = __( 'The scan did not finish, so this is not an all-clear for the rest of the site. What it found before it stopped is listed below.', 'loyal-security' );
		}
		$guide['facts'] = $facts;

		$this->send_held( $claim, 'scan.finding', $severity, $guide, (int) $findings[0]['event_id'], $force, $to );
	}

	/**
	 * @param array<string, mixed> $row   A held row.
	 * @param string               $ended The scan that has just ended.
	 */
	private function is_note_of_running_scan( array $row, string $ended ): bool {
		$scan_id = (string) ( $row['scan_id'] ?? '' );
		if ( ( 'scan.sent' !== $row['event_type'] && 'scan.tried' !== $row['event_type'] ) || '' === $scan_id || $scan_id === $ended ) {
			return false;
		}
		global $wpdb;
		$state = $wpdb->get_row( $wpdb->prepare( 'SELECT status, updated_at FROM %i WHERE scan_id = %s', $wpdb->prefix . 'loyalsec_scan_state', $scan_id ), ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own table.
		if ( $state ) {
			return 'running' === $state['status'] && strtotime( $state['updated_at'] . ' UTC' ) > time() - self::SCAN_IDLE;
		}
		// A source without a progress record: recent activity is all there is to go by.
		return strtotime( $row['last_at'] . ' UTC' ) > time() - self::SCAN_IDLE;
	}

	/**
	 * Send what quiet hours held. Rows are claimed first, so two runs never send one twice.
	 *
	 * Public for the "send now" route. Without $force, quiet hours and the hourly limit are kept. With it, both are passed
	 * over: a caller that has to keep the limit takes its place itself ({@see allow_for()}) and gives it back when nothing
	 * went, as that route does.
	 *
	 * @param bool          $force Send despite quiet hours and the rate limit.
	 * @param string[]|null $only  Only what waits for these addresses; null for all.
	 */
	public function flush_quiet( bool $force = false, ?array $only = null ): void {
		foreach ( $this->claim_each( 'quiet', $only ) as $to => $claim ) {
			$this->localized(
				(string) $to,
				function () use ( $to, $claim, $force ) {
					$this->report_quiet( (string) $to, $claim, $force );
				}
			);
		}
	}

	/**
	 * @param array{token:string, rows:array<int, array<string, mixed>>} $claim Claimed rows of one recipient.
	 */
	private function report_quiet( string $to, array $claim, bool $force ): void {
		$facts    = array();
		$total    = 0;
		$severity = EventCatalog::SEV_INFO;
		foreach ( $claim['rows'] as $i => $row ) {
			$total   += (int) $row['hits'];
			$severity = max( $severity, (int) $row['severity'] );
			if ( $i >= self::LIST_MAX ) {
				continue;
			}
			$value = $row['title'] . ( '' !== $row['detail'] ? ' — ' . $row['detail'] : '' );
			if ( (int) $row['hits'] > 1 ) {
				$value .= ' (×' . number_format_i18n( (int) $row['hits'] ) . ')';
			}
			$facts[] = array( 'label' => Center::when( (string) $row['first_at'] ), 'value' => $value );
		}
		if ( count( $claim['rows'] ) > self::LIST_MAX ) {
			$facts[] = array(
				'label' => __( 'More', 'loyal-security' ),
				'value' => __( 'Further alerts are in the Audit Log.', 'loyal-security' ),
			);
		}

		$guide = EventGuide::for_event( 'notifications.digest', array(), $severity );
		/* translators: %s: number of alerts. */
		$guide['title'] = sprintf( _n( '%s alert held during quiet hours', '%s alerts held during quiet hours', $total, 'loyal-security' ), number_format_i18n( $total ) );
		$guide['facts']     = $facts;
		$guide['attention'] = $severity >= EventCatalog::SEV_CRITICAL;

		$this->send_held( $claim, 'notifications.digest', $severity, $guide, 0, $force, $to );
	}

	/**
	 * Send one combined email for claimed rows, or give them back.
	 *
	 * @param array{token:string, rows:array<int, array<string, mixed>>} $claim Claimed rows.
	 * @param array<string, mixed>                                      $guide Guidance.
	 * @param string                                                    $to    Recipient; the main one when empty.
	 * @return bool Whether the email went out.
	 */
	public function send_held( array $claim, string $type, int $severity, array $guide, int $event_id, bool $force = false, string $to = '', bool $ruled = false, bool $levelled = false ): bool {
		$outbox = $this->outbox();
		$to     = '' !== $to ? $to : $this->center()->recipients()[0];
		if ( ! $this->module->get_setting( 'enabled', true ) || ! $this->module->get_setting( 'email_enabled', true ) ) {
			$outbox->done( $claim['token'] );
			return false;
		}
		if ( ! $force && $severity < EventCatalog::SEV_CRITICAL && $this->is_quiet_hours() ) {
			$outbox->release( $claim['token'], $this->quiet_end() );
			return false;
		}
		// A summary is ordinary mail even when it lists something critical; a held alert or report keeps its weight.
		$critical = $severity >= EventCatalog::SEV_CRITICAL && ! in_array( $type, array( 'notifications.summary', 'notifications.activity', 'notifications.followup', 'notifications.digest' ), true );
		$counter = $levelled ? 'level' : ( $ruled ? 'rule' : 'for' );
		if ( 'level' === $counter ) {
			$room = $force || $this->allow_level( $to, $critical );
		} elseif ( 'rule' === $counter ) {
			$room = $force || $this->allow_rule( $to, $critical );
		} else {
			$room = $force || $this->allow_for( $to, $critical );
		}
		if ( ! $room ) {
			$outbox->release( $claim['token'], $this->window_end() );
			return false;
		}

		// A summary holds things of every weight, so its subject carries no severity.
		$subject = self::is_summary( $type )
			/* translators: 1: site name, 2: title of a summary email. */
			? sprintf( __( '[%1$s] %2$s', 'loyal-security' ), wp_strip_all_tags( (string) get_option( 'blogname' ) ), $guide['title'] )
			: $this->email_subject( $guide, $severity );
		$body    = $this->email_body( $type, array( 'created_at' => gmdate( 'Y-m-d H:i:s' ) ), $severity, $guide, true );
		$ok      = $this->mail( $to, $subject, $body );

		if ( $ok ) {
			$outbox->done( $claim['token'] );
		} else {
			// An additional address that keeps refusing must not hold alerts for ever: the main one gets them.
			$main = $this->center()->recipients()[0];
			if ( 0 !== strcasecmp( $to, $main ) && method_exists( $outbox, 'hand_over' ) ) {
				$outbox->hand_over( $claim['token'], $main, self::MAX_ATTEMPTS );
			}
			// Counted row by row: an old row that keeps failing must not take newer ones with it.
			$outbox->give_up( $claim['token'], self::MAX_ATTEMPTS );
			// Longer apart after four hours of failures; a send that works again brings them forward.
			// After two days of failures, one try a day.
			$tries  = $claim['rows'] ? min( array_map( 'intval', array_column( $claim['rows'], 'attempts' ) ) ) : 0;
			$newest = $claim['rows'] ? max( array_column( $claim['rows'], 'first_at' ) ) : gmdate( 'Y-m-d H:i:s' );
			$wait   = strtotime( $newest . ' UTC' ) < time() - 2 * DAY_IN_SECONDS ? DAY_IN_SECONDS : ( $tries >= 16 ? HOUR_IN_SECONDS : 900 );
			$outbox->release( $claim['token'], time() + $wait, true );
			if ( ! $force && 'level' === $counter ) {
				$this->refund_level( $to );
			} elseif ( ! $force && 'rule' === $counter ) {
				$this->refund_rule( $to );
			} elseif ( ! $force ) {
				$this->refund_for( $to );
			}
		}
		$this->record( $event_id, $type, $severity, 'email', $to, $subject, (string) $guide['title'], $ok );
		return $ok;
	}

	/** When an alert held by the hourly limit is looked at again. */
	public function window_end(): int {
		return time() + max( 300, $this->window() );
	}

	/**
	 * How many emails of an hourly limit are kept for critical alerts: CRITICAL_RESERVE, at most half of a small limit,
	 * so that a limit of 1 keeps none. 0 (no limit) keeps none either.
	 */
	public static function reserved( int $max ): int {
		return $max > 0 ? min( self::CRITICAL_RESERVE, intdiv( $max, 2 ) ) : 0;
	}

	/**
	 * Whether the hourly limit of a recipient leaves room for one more email, which it then counts. The limit is the same
	 * for all; only a critical alert may take its last places.
	 */
	public function allow_for( string $to, bool $critical = false ): bool {
		$first = $this->center()->recipients()[0];
		return $this->allow( $to === $first ? 'email' : 'email_' . md5( strtolower( $to ) ), $critical );
	}

	/** A send that failed used up nothing of the hourly limit. */
	public function refund_for( string $to ): void {
		$first = $this->center()->recipients()[0];
		$this->refund( $to === $first ? 'email' : 'email_' . md5( strtolower( $to ) ) );
	}

	/** The same limit, counted apart for what rules send: an attack that sets off a rule cannot hold up a safety alert. */
	public function allow_rule( string $to, bool $critical = false ): bool {
		return $this->allow( 'rule_' . md5( strtolower( $to ) ), $critical );
	}

	/** {@see refund_for()}, for what a rule sends. */
	public function refund_rule( string $to ): void {
		$this->refund( 'rule_' . md5( strtolower( $to ) ) );
	}

	/** The same limit once more, for what is urgent only through a level: it and the rules cannot hold each other up. */
	public function allow_level( string $to, bool $critical = false ): bool {
		return $this->allow( 'level_' . md5( strtolower( $to ) ), $critical );
	}

	/** {@see refund_for()}, for what a level made urgent. */
	public function refund_level( string $to ): void {
		$this->refund( 'level_' . md5( strtolower( $to ) ) );
	}

	private function refund( string $channel ): void {
		$key                   = self::TRANSIENT_PREFIX . $channel;
		list( $count, $start ) = $this->counter( $key );
		if ( null === $start || $count <= 0 ) {
			return; // Nothing counted, or left by an earlier release: that one is left to run out.
		}
		if ( 1 === $count ) {
			delete_transient( $key );
		} else {
			$this->count_in( $key, $count - 1, $start );
		}
	}

	/* ------------------------------------------------------------------ *
	 * History recording
	 * ------------------------------------------------------------------ */

	/**
	 * Record a dispatch attempt to the notification history (if history is enabled).
	 */
	private function record( int $event_id, string $type, int $severity, string $channel, string $recipient, string $subject, string $summary, bool $ok ): void {
		if ( ! $this->module->get_setting( 'history_enabled', true ) ) {
			return;
		}
		$this->history()->record(
			array(
				'event_id'   => $event_id,
				'event_type' => $type,
				'severity'   => $severity,
				'channel'    => $channel,
				'recipient'  => $recipient,
				'subject'    => $subject,
				'summary'    => $summary,
				'status'     => $ok ? NotificationLog::STATUS_SENT : NotificationLog::STATUS_FAILED,
			)
		);
	}

	private function history(): NotificationLog {
		if ( null === $this->log ) {
			$this->log = new NotificationLog();
		}
		return $this->log;
	}

	/**
	 * Decode the stored JSON context back into an array for guidance/summaries.
	 *
	 * @param array<string, mixed> $data Row data (context is a JSON string).
	 * @return array<string, mixed>
	 */
	private function decode_context( array $data ): array {
		if ( ! isset( $data['context'] ) ) {
			return array();
		}
		if ( is_array( $data['context'] ) ) {
			return $data['context'];
		}
		$decoded = json_decode( (string) $data['context'], true );
		return is_array( $decoded ) ? $decoded : array();
	}

	/* ------------------------------------------------------------------ *
	 * Throttle helpers
	 * ------------------------------------------------------------------ */

	/** The window of the hourly limit, a minute to a day whatever is stored: a window of 0 would never end. */
	private function window(): int {
		return max( MINUTE_IN_SECONDS, min( DAY_IN_SECONDS, (int) $this->module->get_setting( 'throttle_window', 3600 ) ) );
	}

	/**
	 * A channel's counter of the hourly limit: how many emails, and when the window they are counted in began. It is
	 * stored as "count|start", which a release that reads a number takes as the count. A bare number was stored by such a
	 * release and says no start. A window that is over, or anything unreadable, counts as nothing.
	 *
	 * @return array{0: int, 1: int|null}
	 */
	private function counter( string $key ): array {
		$value = get_transient( $key );
		if ( ! is_scalar( $value ) || ! preg_match( '/^(\d+)(?:\|(\d+))?\z/', (string) $value, $m ) ) {
			return array( 0, null );
		}
		if ( ! isset( $m[2] ) ) {
			return array( (int) $m[1], null );
		}
		$age = time() - (int) $m[2];
		// A minute of difference between the clocks of two web servers is not a new window.
		return $age < $this->window() && $age > -MINUTE_IN_SECONDS ? array( (int) $m[1], (int) $m[2] ) : array( 0, null );
	}

	/** Store a counter for what is left of its window: counting an email never moves the end of it. */
	private function count_in( string $key, int $count, int $start ): void {
		set_transient( $key, $count . '|' . $start, max( 1, $start + $this->window() - time() ) );
	}

	/**
	 * Check (and increment) the throttle counter for a channel.
	 * Returns true if the notification is allowed, false if the cap is reached.
	 */
	private function allow( string $channel, bool $critical = false ): bool {
		$max = (int) $this->module->get_setting( 'throttle_max', 10 );

		if ( $max <= 0 ) {
			return true; // 0 = unlimited
		}

		$key                   = self::TRANSIENT_PREFIX . $channel;
		list( $count, $start ) = $this->counter( $key );

		if ( $count >= ( $critical ? $max : $max - self::reserved( $max ) ) ) {
			return false; // Not written: a full counter runs out when it was going to.
		}

		// The first email of a window opens it. A count left without a start gets one window from now.
		$this->count_in( $key, $count + 1, $start ?? time() );

		return true;
	}

	/* ------------------------------------------------------------------ *
	 * Utilities
	 * ------------------------------------------------------------------ */

	/**
	 * Check whether an event type belongs to one of the allowed categories.
	 * Category is the leading segment(s) of the dot-separated type string.
	 * e.g. type "waf.block" matches category "waf".
	 */
	private function matches_category( string $type, array $cats ): bool {
		foreach ( $cats as $cat ) {
			if ( str_starts_with( $type, rtrim( (string) $cat, '.' ) ) ) {
				return true;
			}
		}
		return false;
	}

	/* ------------------------------------------------------------------ *
	 * Test helpers (called by REST controller)
	 * ------------------------------------------------------------------ */

	/**
	 * Send a test email immediately, bypassing throttle.
	 *
	 * @param string $to One of the recipients; the main one when empty.
	 */
	public function send_test_email( string $to = '' ): bool {
		$to = '' !== $to ? $to : $this->center()->recipients()[0];
		return $this->localized(
			$to,
			function () use ( $to ) {
				return $this->compose_test( $to );
			}
		);
	}

	private function compose_test( string $to ): bool {
		$context = array( 'note' => __( 'This is a test notification.', 'loyal-security' ) );
		$guide   = EventGuide::for_event( EventCatalog::NOTIFICATION_TEST, $context, EventCatalog::SEV_NOTICE );
		$subject = $this->email_subject( $guide, EventCatalog::SEV_NOTICE );
		$body    = $this->email_body(
			EventCatalog::NOTIFICATION_TEST,
			array(
				'created_at'  => gmdate( 'Y-m-d H:i:s' ),
				'ip'          => '127.0.0.1',
				'request_uri' => wp_parse_url( admin_url( 'admin.php' ), PHP_URL_PATH ) . '?page=loyal-security',
				'context'     => wp_json_encode( $context ),
			),
			EventCatalog::SEV_NOTICE,
			$guide
		);
		$ok = $this->deliver( $to, $subject, $body );

		$this->record( 0, EventCatalog::NOTIFICATION_TEST, EventCatalog::SEV_NOTICE, 'email', $to, $subject, __( 'Test notification', 'loyal-security' ), $ok );

		return $ok;
	}
}
