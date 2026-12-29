<?php
/**
 * The notification engine: where each event goes, and how grouped emails are put together.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Notifications;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Modules\Audit\EventCatalog;

/**
 * Buckets of the {@see Outbox} used here:
 *
 * - `repeat`: repeats of an urgent alert, followed up 15 minutes, 1 hour and 6 hours after the first (then every 6 hours),
 *   or less often, or counted in the summary instead: the owner's choice;
 * - `activity`: an administrator's own changes, one summary 10 minutes (or as set) after the last one, at most an hour
 *   after the first;
 * - `digest`: everything that waits for the hourly, 6-hourly, daily or weekly summary;
 * - `held`: alerts over the hourly limit; `retry`: alerts whose send failed;
 * - `rrepeat`, `rheld`, `rretry`: the same three for emails a rule causes, which have an hourly limit of their own;
 *   `r_<rule id>`: the summary of a rule with its own schedule, under that limit too;
 * - `burst`: hardening reverts of one request; `last`: a last alert to an old address that could not be sent;
 * - `mark`: not alerts but notes: when an urgent thing was first told, and the surge count.
 *
 * Every row says which recipient it is for. {@see entries()} is the one place that lists them.
 */
class Center {

	/**
	 * Seconds after the first urgent alert at which repeats are followed up; then every last step. The same thing is a new
	 * one again once the last step passed with nothing told.
	 */
	private const STEPS      = array( 900, 3600, 21600 );
	private const STEPS_LESS = array( 3600, 21600, 86400 );

	/** The most the activity summary waits after the first change, in seconds. */
	private const ACTIVITY_MAX = 3600;

	/** The timing settings that are numbers: default, least, most. */
	public const NUMBERS = array(
		'activity_wait'  => array( 10, 5, 60 ),
		'factor_tries'   => array( 5, 3, 50 ),
		'factor_minutes' => array( 15, 5, 60 ),
		'surge_minutes'  => array( 60, 5, 1440 ),
	);

	/** The timing settings with a fixed set of values, the default first. */
	public const CHOICES = array(
		'followup'      => array( 'normal', 'less', 'none' ),
		'activity_mode' => array( 'separate', 'digest' ),
	);

	/** An event of this type makes these worth telling at once again. */
	private const RESOLVES = array(
		'monitoring.site.down'        => array( 'monitoring.site.recovered' ),
		'monitoring.site.recovered'   => array( 'monitoring.site.down' ),
		'hardening.applied'           => array( 'hardening.reverted' ),
		'hardening.login_url.enabled' => array( 'hardening.login_url.disabled' ),
		'auth.2fa.enrolled'           => array( 'auth.2fa.disabled' ),
		'under_attack.disabled'       => array( 'under_attack.enabled' ),
	);

	/** How long a last alert that keeps being refused is tried. */
	private const LAST_GIVE_UP = 7 * DAY_IN_SECONDS;

	/** The pause between tries of a failed send. */
	private const RETRY_WAIT = 900;

	/** Lines listed in one combined email. */
	private const LIST_MAX = 100;

	/** Types counted on one line of the summary, besides the attacks. */
	private const COUNTED = array( 'waf.ban.added', 'auth.login.failed', 'http.ajax.nopriv' );

	/**
	 * Modules whose weakened settings were just alerted on, so the matching "settings changed" is not repeated.
	 *
	 * @var array<string, string[]>
	 */
	private static array $weakened = array();

	private NotificationsModule $module;
	private Dispatcher $dispatcher;

	public function __construct( NotificationsModule $module, Dispatcher $dispatcher ) {
		$this->module     = $module;
		$this->dispatcher = $dispatcher;
	}

	private function outbox(): Outbox {
		return new Outbox();
	}

	/** A number of {@see NUMBERS}; the default when what is stored is not one inside its bounds. */
	private function number( string $key ): int {
		return self::in_bounds( $key, $this->module->get_setting( $key, self::NUMBERS[ $key ][0] ) );
	}

	/**
	 * @param string $key   Key of {@see NUMBERS}.
	 * @param mixed  $value What is stored.
	 */
	private static function in_bounds( string $key, $value ): int {
		list( $default, $min, $max ) = self::NUMBERS[ $key ];
		return is_numeric( $value ) && (int) $value >= $min && (int) $value <= $max ? (int) $value : $default;
	}

	/** A value of {@see CHOICES}; the default when what is stored is not one of them. */
	private function choice( string $key ): string {
		$value = $this->module->get_setting( $key, self::CHOICES[ $key ][0] );
		return in_array( $value, self::CHOICES[ $key ], true ) ? $value : self::CHOICES[ $key ][0];
	}

	/** {@see Dispatcher::localized()}; missing while an update swaps the files and the earlier class is loaded. */
	private function localized( string $to, callable $fn ) {
		return method_exists( $this->dispatcher, 'localized' ) ? $this->dispatcher->localized( $to, $fn ) : $fn();
	}

	/**
	 * Every recipient entry, the main one first ({@see Recipients}).
	 *
	 * @return array<int, array{id:string, email:string, levels:string[], categories:string[]}>
	 */
	public function entries(): array {
		$settings = array();
		foreach ( array( 'email_to', 'main_levels', 'main_categories', 'recipients', 'main_language' ) as $key ) {
			$value = $this->module->get_setting( $key );
			if ( null !== $value ) {
				$settings[ $key ] = $value;
			}
		}
		return Recipients::from( $settings, (string) get_option( 'admin_email' ) );
	}

	/**
	 * Every address alerts go to. The first is the main one, which also gets whatever is addressed to nobody in the list.
	 *
	 * @return string[]
	 */
	public function recipients(): array {
		return Recipients::addresses( $this->entries() );
	}

	/**
	 * Who gets an alert of one level and category.
	 *
	 * @param string $level    critical, warning or summary.
	 * @param string $category Category of the {@see Registry}.
	 * @return string[] Never empty.
	 */
	public function targets( string $level, string $category ): array {
		$entries = $this->entries();
		return Recipients::once( Recipients::targets( $entries, $level, $category ), $entries[0]['email'] );
	}

	/**
	 * Who gets an alert that is sent on its own.
	 *
	 * @param string               $type     Event type.
	 * @param array<string, mixed> $def      From {@see Registry::classify()}; `except` lists addresses told otherwise.
	 * @param int                  $severity Severity.
	 * @return string[]
	 */
	private function urgent_targets( string $type, array $def, int $severity ): array {
		/**
		 * Filters who an alert sent on its own goes to, so an add-on that mails someone itself can leave that address out.
		 *
		 * @since 1.7.0
		 *
		 * @param string[] $targets Addresses.
		 * @param string   $type    Event type.
		 */
		$targets = (array) apply_filters( 'loyalsec_notification_recipients', $this->targets( Recipients::level_of( $severity ), (string) ( $def['category'] ?? 'health' ) ), $type );
		$except  = array_map( 'strtolower', (array) ( $def['except'] ?? array() ) );
		return array_values(
			array_filter(
				$targets,
				static function ( $to ) use ( $except ) {
					return ! in_array( strtolower( (string) $to ), $except, true );
				}
			)
		);
	}

	/* ------------------------------------------------------------------ *
	 * Routing
	 * ------------------------------------------------------------------ */

	/** Something came back or was switched on again. */
	public function resolved( string $type ): void {
		foreach ( self::RESOLVES[ $type ] ?? array() as $other ) {
			$this->outbox()->forget_type( $other );
		}
	}

	/**
	 * The level the owner set for one event: null when none is set on its type, group or category.
	 *
	 * @param string               $type Event type.
	 * @param array<string, mixed> $def  From {@see Registry::classify()}, or from escalate().
	 */
	public function chosen( string $type, array $def ): ?string {
		if ( ! method_exists( Registry::class, 'chosen' ) ) {
			return null; // An update is replacing the files.
		}
		$chosen = Registry::chosen( $type, $def, $this->level_settings() );
		// Repeated wrong codes and "made an administrator" are raised above their line: only `dashboard` silences them.
		return ! empty( $def['raised'] ) && Registry::SUMMARY === $chosen ? null : $chosen;
	}

	/**
	 * Whether the owner's settings keep a type in the dashboard only: set so on the type, its group or its category, muted,
	 * or its category box unticked. A type that is only that by default does not count. For the emails an add-on writes
	 * itself: they do not come through route().
	 */
	public function left_out( string $type ): bool {
		$delivery = Registry::delivery( $type, Registry::types()[ $type ] ?? array(), $this->level_settings() );
		return Registry::DASHBOARD === $delivery['level'] && 'default' !== $delivery['source'];
	}

	/**
	 * Whether "Dashboard only" was chosen for a type on the What-to-send screen: on it, its group or its category. An old
	 * mute or an unticked box is not that. For the emails of an add-on that has never looked at them: updating this plugin
	 * alone does not change what it sends.
	 */
	public function dashboard_by_choice( string $type ): bool {
		$settings = array(
			'levels'         => $this->level_settings()['levels'] ?? array(),
			'muted_events'   => array(),
			'summary_events' => array(),
		);
		return Registry::DASHBOARD === Registry::chosen( $type, Registry::types()[ $type ] ?? array(), $settings );
	}

	/**
	 * Whether an add-on's report of a scheduled scan is left out. Findings that are open are not hidden by silencing only
	 * "did not finish" or "completed".
	 *
	 * @param bool $unfinished Whether the scan did not finish.
	 * @param int  $open       Findings open on the site.
	 * @param bool $by_choice  Count only what {@see dashboard_by_choice()} does.
	 */
	public function scan_report_left_out( bool $unfinished, int $open, bool $by_choice = false ): bool {
		$out = array( $this, $by_choice ? 'dashboard_by_choice' : 'left_out' );
		if ( $unfinished ) {
			return $out( 'scan.incomplete' ) && ( 0 === $open || $out( 'scan.finding' ) );
		}
		return $out( 'scan.finding' ) || ( 0 === $open && $out( 'scan.completed' ) );
	}

	/** The settings {@see Registry::delivery()} reads. */
	private function level_settings(): array {
		$settings = array();
		foreach ( array( 'levels', 'muted_events', 'summary_events', 'email_categories' ) as $key ) {
			$value = $this->module->get_setting( $key );
			if ( null !== $value ) {
				$settings[ $key ] = $value;
			}
		}
		return $settings;
	}

	/**
	 * Decide what happens to one event that the owner has not muted.
	 *
	 * @param string               $type     Event type.
	 * @param array<string, mixed> $data     Event row.
	 * @param int                  $severity Severity.
	 * @param array<string, mixed> $context  Decoded context.
	 * @param array<string, mixed> $guide    Guidance.
	 * @param int                  $event_id Audit row id.
	 * @param array<string, mixed> $def      From {@see Registry::classify()}.
	 */
	public function route( string $type, array $data, int $severity, array $context, array $guide, int $event_id, array $def ): void {
		$min     = (int) $this->module->get_setting( 'email_min_severity', 30 );
		$safety  = ! empty( $def['safety'] );
		$user_id = (int) ( $data['user_id'] ?? 0 );

		$level = (string) $def['level'];

		// Repeated wrong second-factor codes; done already when the caller asked the rules first.
		if ( 'auth.2fa.failed' === $type && ! isset( $def['escalated'] ) ) {
			$def   = $this->escalate( $type, $data, $context, $def );
			$level = (string) $def['level'];
		}

		$chosen = $this->chosen( $type, $def );
		if ( Registry::DASHBOARD === $chosen ) {
			return;
		}

		// The admin's own changes become one summary. What weakens protection is not marked as activity.
		$own = ! empty( $def['activity'] ) && $user_id > 0 && ! wp_doing_cron() && user_can( $user_id, 'manage_options' );
		if ( $own ) {
			if ( ( null === $chosen && $min >= EventCatalog::SEV_CRITICAL && $severity < EventCatalog::SEV_CRITICAL ) || $this->already_told( $type, $context ) ) {
				return;
			}
			// Set to urgent, the owner wants to hear of their own changes at once as well.
			if ( Registry::URGENT !== $chosen ) {
				$this->hold_activity( $type, $data, $severity, $guide, $event_id, $def );
				return;
			}
		}

		if ( null !== $chosen ) {
			// What the owner set goes as set: neither the email level nor "critical only" moves it.
			if ( Registry::URGENT === $chosen && Registry::URGENT !== $level ) {
				$def['promoted'] = true;
			}
			$level = $chosen;
		} else {
			if ( Registry::URGENT === $level && $severity < $min && ! $safety ) {
				$level = Registry::DASHBOARD;
			}
			// "Info" or "Notice and above" asked for more than the default: nothing of that kind is left out of the summary.
			if ( Registry::DASHBOARD === $level && $min < EventCatalog::SEV_WARNING && $severity >= $min && 0 !== strpos( $type, 'notifications.' ) ) {
				$level = Registry::SUMMARY;
			}
			// "Critical only" gets no warning summary, and no summary of blocked requests that were never emailed before:
			// those still in the owner's mute list (muted by default; one muted by hand does not get here). Taken out of the
			// list, they were emailed before, so they stay in the summary.
			if ( Registry::SUMMARY === $level && $min >= EventCatalog::SEV_CRITICAL
				&& ( $severity < EventCatalog::SEV_CRITICAL || in_array( $type, (array) $this->module->get_setting( 'muted_events', NotificationsModule::default_muted_events() ), true ) ) ) {
				$level = Registry::DASHBOARD;
			}
		}

		if ( Registry::URGENT === $level ) {
			$this->urgent( $type, $data, $severity, $context, $guide, $event_id, $def );
		} elseif ( Registry::SUMMARY === $level ) {
			$this->hold_digest( $type, $data, $severity, $context, $guide, $event_id, $def );
		}
	}

	/**
	 * One wrong second-factor code is a typo; several in a row mean somebody has the password. The one that makes them
	 * several is an urgent alert that no rule can drop, so this is decided before the rules are asked, once per event.
	 *
	 * @param string               $type    Event type.
	 * @param array<string, mixed> $data    Event row.
	 * @param array<string, mixed> $context Decoded context.
	 * @param array<string, mixed> $def     From {@see Registry::classify()}.
	 * @return array<string, mixed> The definition to go by.
	 */
	public function escalate( string $type, array $data, array $context, array $def ): array {
		if ( 'auth.2fa.failed' !== $type || isset( $def['escalated'] ) ) {
			return $def;
		}
		// Nobody is signed in yet, so the account is in the context.
		$account          = (int) ( $context['user_id'] ?? ( $data['user_id'] ?? 0 ) );
		$outbox           = $this->outbox();
		$window           = $this->number( 'factor_minutes' ) * MINUTE_IN_SECONDS;
		$def['escalated'] = $outbox->bump( '2fa_' . $account, 1, $window ) >= $this->number( 'factor_tries' ) && $outbox->claim_once( '2fa_' . $account, $window );
		if ( $def['escalated'] ) {
			$def['level']     = Registry::URGENT;
			$def['protected'] = true;
			$def['raised']    = true; // Above the line of wrong codes, so that line cannot lower it.
		}
		return $def;
	}

	/**
	 * Whether a box left unticked switches this type off: only what a checkbox stands for, and never a safety type, nor
	 * what was raised to a safety alert (repeated wrong codes, somebody made an administrator).
	 *
	 * @param string               $type Event type.
	 * @param array<string, mixed> $def  From classify().
	 * @param string[]             $cats Ticked categories.
	 * @param string[]             $all  Categories that have a checkbox.
	 */
	public static function unticked( string $type, array $def, array $cats, array $all ): bool {
		if ( ! $cats || ! empty( $def['safety'] ) || ! empty( $def['raised'] ) ) {
			return false;
		}
		$starts = static function ( array $list ) use ( $type ): bool {
			foreach ( $list as $cat ) {
				if ( 0 === strpos( $type, rtrim( (string) $cat, '.' ) ) ) {
					return true;
				}
			}
			return false;
		};
		return ! $starts( $cats ) && $starts( $all );
	}

	/**
	 * @param array<string, mixed> $context Context of a "settings changed" event.
	 */
	private function already_told( string $type, array $context ): bool {
		$module = (string) ( $context['module'] ?? '' );
		if ( 'settings.changed' !== $type || ! isset( self::$weakened[ $module ] ) || empty( $context['keys'] ) ) {
			return false;
		}
		$told = self::$weakened[ $module ];
		unset( self::$weakened[ $module ] );
		return ! array_diff( (array) $context['keys'], $told );
	}

	/**
	 * The first alert about a thing goes at once; its repeats are counted and followed up.
	 *
	 * @param string               $type     Event type.
	 * @param array<string, mixed> $data     Event row.
	 * @param int                  $severity Severity.
	 * @param array<string, mixed> $context  Decoded context.
	 * @param array<string, mixed> $guide    Guidance.
	 * @param int                  $event_id Audit row id.
	 * @param array<string, mixed> $def      From classify().
	 * @return string[] Who has it now: sent, waiting for the end of quiet hours, or counted with an earlier alert about
	 *                  the same thing. An alert a rule's limit holds back is not among them.
	 */
	private function urgent( string $type, array $data, int $severity, array $context, array $guide, int $event_id, array $def ): array {
		$immediate = ! empty( $def['immediate'] );
		$rule      = $def['rule'] ?? null;
		// A rule names its own people.
		$targets = isset( $def['to'] ) ? (array) $def['to'] : $this->urgent_targets( $type, $def, $severity );
		// A problem that was already told and has not changed is a line of the summary, not another email.
		if ( ! empty( $def['once'] ) && ! $rule && $targets && ! $this->is_news( $type, $context ) ) {
			foreach ( $targets as $to ) {
				if ( ! $this->hold_item( 'digest', $to, $type, $data, $severity, $guide, $event_id, $this->digest_due() ) ) {
					$this->dispatcher->send_now( $to, $type, $data, $severity, $guide, $event_id );
				}
			}
			return $targets;
		}
		if ( ! $immediate && $severity < EventCatalog::SEV_CRITICAL && $this->dispatcher->is_quiet_now() ) {
			foreach ( $targets as $to ) {
				if ( ! $this->dispatcher->hold_quiet( $type, $data, $severity, $guide, $event_id, $to ) ) {
					$this->dispatcher->send_now( $to, $type, $data, $severity, $guide, $event_id );
				}
			}
			return $targets;
		}

		$outbox = $this->outbox();
		if ( ! empty( $def['burst'] ) ) {
			$this->hold_burst( $targets, $type, $data, $severity, $guide, $event_id );
			return $targets;
		}
		// A type that is urgent only because the owner set it so names no "thing": who it came from tells two apart, not
		// every line of what was recorded, or a flood of blocked requests would be a flood of emails.
		$subject = ! empty( $def['promoted'] ) && empty( $def['by'] )
			? 'from=' . (int) ( $data['user_id'] ?? 0 ) . '|' . (string) ( $data['ip'] ?? '' )
			: Registry::subject_of( $def, $context );
		$thread  = $rule ? (string) $rule['thread'] : sha1( $type . '|' . $subject . ( empty( $def['each'] ) ? '' : '|' . $event_id . '|' . wp_generate_password( 8, false, false ) ) );
		// What a rule sends, and what is urgent only because the owner set it so, is counted apart: anybody can set such a
		// thing off (blocked requests, failed sign-ins), and it must not use up the limit safety alerts go by, nor each
		// other's. A safety alert that a rule adds somebody to is one of those, not one of the rule's.
		$own     = ( $rule || ! empty( $def['promoted'] ) ) && ! RuleEngine::protected_alert( $def ) && method_exists( $this->dispatcher, 'allow_rule' );
		// In the rules' queue but no rule's: what waits there is marked, for the limit and the footer of send_claimed().
		$level_mark = $own && ! $rule && method_exists( $this->dispatcher, 'allow_level' ) ? 'p' : '';
		if ( $level_mark ) {
			$thread = $level_mark . substr( $thread, 1 ); // Still 40 characters: the column holds no more.
		}
		$served  = array();
		$prefix  = $own ? 'r' : '';
		$follow  = $this->choice( 'followup' );
		$steps   = 'less' === $follow ? self::STEPS_LESS : self::STEPS;
		foreach ( $targets as $to ) {
			if ( ! $immediate ) {
				$mark = $outbox->mark( $to, $thread );
				if ( $mark ) {
					$first = (int) strtotime( $mark['first_at'] . ' UTC' );
					$told  = max( $first, (int) strtotime( $mark['last_at'] . ' UTC' ) );
					if ( time() - $told < $steps[2] || $outbox->has( $prefix . 'repeat', $type, $thread ) ) {
						// Without follow-ups the repeat is a line of the next summary.
						$bucket = 'none' === $follow ? 'digest' : $prefix . 'repeat';
						$due    = 'none' === $follow ? $this->digest_due() : self::next_step( $first, time(), $steps );
						if ( $this->hold_item( $bucket, $to, $type, $data, $severity, $guide, $event_id, $due, $thread ) ) {
							// The same thing by the rule's measure may still be a new one by the normal measure.
							if ( $rule && ! empty( $rule['usual'] ) ) {
								$served[] = $to;
							}
							continue;
						}
					} else {
						$outbox->forget_mark( $to, $thread );
					}
				}
				// A rule's own limit: what is over it waits for the summary.
				if ( $rule && ! RuleEngine::protected_alert( $def ) && (int) $rule['max'] > 0 && $outbox->bump( 'ruleday_' . $rule['id'] . '_' . md5( strtolower( $to ) ), 1, DAY_IN_SECONDS ) > (int) $rule['max']
					&& $this->hold_item( 'digest', $to, $type, $data, $severity, $guide, $event_id, $this->digest_due() ) ) {
					$served[] = $to; // In the normal summary already.
					continue;
				}
				$critical = $severity >= EventCatalog::SEV_CRITICAL;
				if ( $level_mark ) {
					$room = $this->dispatcher->allow_level( $to, $critical );
				} else {
					$room = $own ? $this->dispatcher->allow_rule( $to, $critical ) : $this->dispatcher->allow_for( $to, $critical );
				}
				if ( ! $room ) {
					if ( $this->hold_item( $prefix . 'held', $to, $type, $data, $severity, $guide, $event_id, $this->dispatcher->window_end(), $level_mark ) ) {
						$outbox->set_mark( $to, $thread, $type );
						continue;
					}
				}
			}
			$served[] = $to;
			if ( $this->dispatcher->send_now( $to, $type, $data, $severity, $guide, $event_id ) ) {
				if ( ! $immediate ) {
					$outbox->set_mark( $to, $thread, $type );
				}
			} else {
				if ( ! $immediate ) {
					if ( $level_mark ) {
						$this->dispatcher->refund_level( $to );
					} elseif ( $own ) {
						$this->dispatcher->refund_rule( $to );
					} else {
						$this->dispatcher->refund_for( $to );
					}
				}
				$this->hold_item( $prefix . 'retry', $to, $type, $data, $severity, $guide, $event_id, time() + self::RETRY_WAIT, $level_mark );
			}
		}
		return $served;
	}

	/**
	 * The address a line or a history entry names: none for what a check of the plugin found in a background run.
	 *
	 * @param string               $type Event type.
	 * @param array<string, mixed> $data Event row.
	 */
	public static function shown_ip( string $type, array $data ): string {
		// Guarded: after a downgrade the guide in memory can be an older one.
		$row = method_exists( EventGuide::class, 'background_row' ) ? EventGuide::background_row( $type, $data, true ) : array();
		return empty( $row[2] ) ? (string) ( $data['ip'] ?? '' ) : '';
	}

	/**
	 * Whether a check that reports the same thing every day has something new, and note what it reported. It takes an
	 * add-on that names each problem in `problem_keys`: without them a changed list cannot be told from an unchanged one,
	 * so every report is new. A repeated email is better than a problem nobody hears of. A name that was not reported for
	 * eight days is forgotten.
	 *
	 * @param string               $type    Event type.
	 * @param array<string, mixed> $context What the check reported; problem_keys from a newer add-on.
	 */
	private function is_news( string $type, array $context ): bool {
		$keys = array_values( array_map( 'strval', array_filter( (array) ( $context['problem_keys'] ?? array() ), 'is_scalar' ) ) );
		if ( ! $keys ) {
			return true;
		}
		$all  = get_option( 'loyalsec_notif_once', array() );
		$all  = is_array( $all ) ? $all : array();
		$now  = time();
		$old  = $now - 8 * DAY_IN_SECONDS;
		$seen = array_filter(
			(array) ( $all[ $type ]['keys'] ?? array() ),
			static function ( $at ) use ( $old ): bool {
				return (int) $at >= $old;
			}
		);
		$news = (bool) array_diff( $keys, array_map( 'strval', array_keys( $seen ) ) );

		foreach ( $keys as $key ) {
			$seen[ $key ] = $now;
		}
		$all[ $type ] = array( 'keys' => array_slice( $seen, -100, null, true ) );
		update_option( 'loyalsec_notif_once', $all, false );
		return $news;
	}

	/**
	 * @param string[]             $targets Recipients.
	 * @param array<string, mixed> $data    Event row.
	 * @param array<string, mixed> $guide   Guidance.
	 */
	private function hold_burst( array $targets, string $type, array $data, int $severity, array $guide, int $event_id ): void {
		foreach ( $targets as $to ) {
			if ( ! $this->hold_item( 'burst', $to, $type, $data, $severity, $guide, $event_id, time() ) ) {
				$this->dispatcher->send_now( $to, $type, $data, $severity, $guide, $event_id );
			}
		}
		if ( ! has_action( 'shutdown', array( $this->dispatcher, 'flush_burst' ) ) ) {
			add_action( 'shutdown', array( $this->dispatcher, 'flush_burst' ), 100 );
		}
	}

	/**
	 * The next follow-up time after $now for a thing first told at $first.
	 *
	 * @param int[] $steps STEPS or STEPS_LESS.
	 */
	private static function next_step( int $first, int $now, array $steps ): int {
		$elapsed = max( 0, $now - $first );
		foreach ( $steps as $step ) {
			if ( $elapsed < $step ) {
				return $first + $step;
			}
		}
		$last = $steps[2];
		return $first + ( intdiv( $elapsed, $last ) + 1 ) * $last;
	}

	/**
	 * The one line of an event: what was recorded about it.
	 *
	 * @param array<string, mixed> $data  Event row.
	 * @param array<string, mixed> $guide Guidance.
	 */
	public static function detail_of( array $data, array $guide ): string {
		$detail = array();
		foreach ( (array) ( $guide['facts'] ?? array() ) as $fact ) {
			// What the title already names is not said twice on one line.
			if ( false === strpos( (string) ( $guide['title'] ?? '' ), ': ' . $fact['value'] ) ) {
				$detail[] = $fact['label'] . ': ' . $fact['value'];
			}
		}
		$ip = self::shown_ip( (string) ( $data['event_type'] ?? '' ), $data );
		if ( '' !== $ip && ! in_array( $ip, array_column( (array) ( $guide['facts'] ?? array() ), 'value' ), true ) ) {
			$detail[] = __( 'IP address', 'loyal-security' ) . ': ' . $ip;
		}
		return implode( '; ', $detail );
	}

	/**
	 * @param array<string, mixed> $data  Event row.
	 * @param array<string, mixed> $guide Guidance.
	 * @param bool                 $by    Say on the line who did it: for a list whose email does not say it once.
	 */
	private function hold_item( string $bucket, string $to, string $type, array $data, int $severity, array $guide, int $event_id, int $due, string $thread = '', bool $by = false ): bool {
		// A line of a list: in the reader's language, and without who did it (the email says that once).
		$guide  = $this->localized(
			$to,
			static function () use ( $type, $data, $severity ) {
				$context = $data['context'] ?? array();
				$context = is_array( $context ) ? $context : json_decode( (string) $context, true );
				return self::without_named_facts( $type, $data, EventGuide::for_event( $type, is_array( $context ) ? $context : array(), $severity ) );
			}
		);
		$detail = $this->localized(
			$to,
			static function () use ( $data, $guide, $by ) {
				$detail = self::detail_of( $data, $guide );
				$names  = $by ? self::admin_names( array( $data ) ) : array();
				if ( ! $names ) {
					return $detail;
				}
				// First, so that a long line cannot lose it.
				return __( 'Changed by', 'loyal-security' ) . ': ' . implode( ', ', $names ) . ( '' !== $detail ? '; ' . $detail : '' );
			}
		);
		return $this->outbox()->add(
			$bucket,
			$thread . '|' . $guide['title'] . '|' . (int) ( $data['user_id'] ?? 0 ) . '|' . $detail,
			array(
				'recipient'  => $to,
				'event_type' => $type,
				'severity'   => $severity,
				'event_id'   => $event_id,
				'scan_id'    => $thread,
				'user_id'    => (int) ( $data['user_id'] ?? 0 ),
				'ip'         => self::shown_ip( $type, $data ),
				'title'      => (string) $guide['title'],
				'detail'     => $detail,
				// A repeat never puts a follow-up, a retry or a summary off.
				'keep_due'   => in_array( $bucket, array( 'repeat', 'held', 'retry', 'rrepeat', 'rheld', 'rretry', 'digest' ), true ),
			),
			$due
		);
	}

	/**
	 * @param array<string, mixed> $data  Event row.
	 * @param array<string, mixed> $guide Guidance.
	 */
	private function hold_activity( string $type, array $data, int $severity, array $guide, int $event_id, array $def ): void {
		$outbox = $this->outbox();
		$digest = 'digest' === $this->choice( 'activity_mode' );
		$wait   = $this->number( 'activity_wait' ) * MINUTE_IN_SECONDS;
		// Everybody who takes it, whatever a rule sent them: an administrator's changes are never left out of this one.
		foreach ( $this->targets( 'summary', (string) ( $def['category'] ?? 'health' ) ) as $to ) {
			$held = $digest
				? $this->hold_item( 'digest', $to, $type, $data, $severity, $guide, $event_id, $this->digest_due(), '', true )
				: $this->hold_item( 'activity', $to, $type, $data, $severity, $guide, $event_id, time() + $wait );
			if ( ! $held ) {
				$this->dispatcher->send_now( $to, $type, $data, $severity, $guide, $event_id );
				continue;
			}
			if ( $digest ) {
				continue;
			}
			// So long after the last change, but not put off for ever by changes that never stop.
			$first = $outbox->first_at( 'activity', $to );
			$outbox->set_due( 'activity', min( time() + $wait, ( $first ? $first : time() ) + self::ACTIVITY_MAX ), $to );
		}
	}

	/**
	 * @param array<string, mixed> $data    Event row.
	 * @param array<string, mixed> $context Decoded context.
	 * @param array<string, mixed> $guide   Guidance.
	 * @param array<string, mixed> $def     From classify().
	 */
	private function hold_digest( string $type, array $data, int $severity, array $context, array $guide, int $event_id, array $def ): void {
		$counted = ! empty( $def['attack'] ) || in_array( $type, self::COUNTED, true );
		$hits    = ! empty( $context['throttle_summary'] ) ? max( 1, (int) ( $context['suppressed'] ?? 1 ) ) : 1;
		// A counted line keeps no personal detail and the plain title of its type. What was only watched is counted apart,
		// so that no line says it was blocked.
		$watching = array_intersect_key( $context, array_flip( array( 'audit_only', 'detection_only' ) ) );
		$user     = $counted ? 0 : (int) ( $data['user_id'] ?? 0 );
		$targets = isset( $def['to'] ) ? (array) $def['to'] : $this->summary_targets( $def );
		$bucket  = (string) ( $def['bucket'] ?? 'digest' );
		$due     = isset( $def['due'] ) ? (int) $def['due'] : $this->digest_due();
		foreach ( $targets as $to ) {
			$held = $this->localized(
				$to,
				function () use ( $to, $type, $data, $severity, $context, $event_id, $counted, $hits, $watching, $user, $bucket, $due ) {
					$guide  = EventGuide::for_event( $type, $counted ? $watching : $context, $severity );
					$title  = (string) $guide['title'];
					$detail = $counted ? '' : self::detail_of( $data, self::without_named_facts( $type, $data, $guide ) );
					return $this->outbox()->add(
						$bucket,
						$counted ? $type . ( $watching ? '|watching' : '' ) : $title . '|' . $user . '|' . $detail,
						array(
							'recipient'  => $to,
							'event_type' => $type,
							// What asks for action is listed under "Needs attention", whatever its severity.
							'severity'   => ! $counted && 'act' === ( $guide['verdict'] ?? '' ) ? EventCatalog::SEV_CRITICAL : $severity,
							'event_id'   => $event_id,
							'user_id'    => $user,
							'ip'         => $counted ? '' : (string) ( $data['ip'] ?? '' ),
							'title'      => $title,
							'detail'     => $detail,
							'hits'       => $hits,
							'keep_due'   => true,
						),
						$due
					);
				}
			);
			// Without the table (a postponed upgrade) warnings are sent at once, as before; counted attacks are not.
			if ( ! $held && ! $counted && $severity >= EventCatalog::SEV_WARNING ) {
				$this->dispatcher->send_now( $to, $type, $data, $severity, $guide, $event_id );
			}
		}
	}

	/* ------------------------------------------------------------------ *
	 * Digest schedule
	 * ------------------------------------------------------------------ */

	public function digest_due(): int {
		return self::next_digest(
			(string) $this->module->get_setting( 'digest_frequency', 'daily' ),
			(string) $this->module->get_setting( 'digest_time', '08:00' ),
			(int) $this->module->get_setting( 'digest_day', 1 ),
			time()
		);
	}

	/**
	 * The next summary after $now, in the site's time zone.
	 *
	 * @param string $frequency hourly, 6hours, daily or weekly.
	 * @param string $time      HH:MM (daily, weekly; the hour also anchors the 6-hourly ones).
	 * @param int    $day       1 (Monday) to 7 (Sunday), for weekly.
	 * @param int    $now       Unix time.
	 */
	public static function next_digest( string $frequency, string $time, int $day, int $now ): int {
		$parts = explode( ':', preg_match( '/^([01]\d|2[0-3]):[0-5]\d$/', $time ) ? $time : '08:00' );
		$local = ( new \DateTimeImmutable( '@' . $now ) )->setTimezone( wp_timezone() );

		if ( 'hourly' === $frequency ) {
			return $now - (int) $local->format( 'i' ) * 60 - (int) $local->format( 's' ) + 3600;
		}
		if ( '6hours' === $frequency ) {
			$next = $local->setTime( (int) $parts[0] % 6, (int) $parts[1] );
			while ( $next->getTimestamp() <= $now ) {
				$next = $next->modify( '+6 hours' );
			}
			return $next->getTimestamp();
		}
		$next = $local->setTime( (int) $parts[0], (int) $parts[1] );
		if ( 'weekly' === $frequency ) {
			$wanted = max( 1, min( 7, $day ) );
			while ( $next->getTimestamp() <= $now || (int) $next->format( 'N' ) !== $wanted ) {
				$next = $next->modify( '+1 day' );
			}
			return $next->getTimestamp();
		}
		while ( $next->getTimestamp() <= $now ) {
			$next = $next->modify( '+1 day' );
		}
		return $next->getTimestamp();
	}

	/* ------------------------------------------------------------------ *
	 * Surge
	 * ------------------------------------------------------------------ */

	/**
	 * Blocked attacks that make a surge; 0 or less is off.
	 *
	 * @param mixed $value What is stored.
	 */
	private static function surge_limit( $value ): int {
		return is_numeric( $value ) ? (int) $value : 100; // Broken is not "off".
	}

	/**
	 * Count blocked attacks, and alert once when there are many in a short time.
	 *
	 * @param string               $type    Event type.
	 * @param array<string, mixed> $context Decoded context.
	 * @param array<string, mixed> $def     From classify().
	 */
	public function count_attack( string $type, array $context, array $def ): void {
		$threshold = self::surge_limit( $this->module->get_setting( 'surge_threshold', 100 ) );
		// What the firewall only watched was let through: it is not a blocked attack.
		if ( $threshold <= 0 || empty( $def['attack'] ) || ! empty( $context['audit_only'] ) || ! empty( $context['detection_only'] ) ) {
			return;
		}
		$minutes = $this->number( 'surge_minutes' );
		$n       = ! empty( $context['throttle_summary'] ) ? max( 1, (int) ( $context['suppressed'] ?? 1 ) ) : 1;
		$outbox  = $this->outbox();
		$total   = $outbox->bump( 'surge', $n, $minutes * 60 );
		// Exactly one request sees the count cross the line; the claim keeps it to one alert per window.
		if ( $total < $threshold || $total - $n >= $threshold || ! $outbox->claim_once( 'surge', $minutes * 60 ) ) {
			return;
		}
		$outbox->forget_type( 'attack.surge' );
		$surge = array(
			'blocked' => $total,
			'minutes' => $minutes,
		);
		$def   = Registry::classify( 'attack.surge', $surge, EventCatalog::SEV_CRITICAL );
		// Muted or set to the dashboard, only an owner's rule still sends it.
		$usual = ! method_exists( Registry::class, 'delivery' ) || Registry::DASHBOARD !== Registry::delivery( 'attack.surge', $def, $this->level_settings() )['level'];
		$this->deliver(
			'attack.surge',
			array( 'context' => wp_json_encode( $surge ), 'created_at' => gmdate( 'Y-m-d H:i:s' ) ),
			EventCatalog::SEV_CRITICAL,
			$surge,
			EventGuide::for_event( 'attack.surge', $surge, EventCatalog::SEV_CRITICAL ),
			0,
			$def,
			$usual
		);
	}

	/* ------------------------------------------------------------------ *
	 * The owner's rules
	 * ------------------------------------------------------------------ */

	/**
	 * Which rules apply to an event, counting towards their thresholds. Any fault in a rule means the normal settings
	 * alone: a broken rule must not stop an alert.
	 *
	 * @param string               $type     Event type.
	 * @param array<string, mixed> $data     Event row.
	 * @param int                  $severity Severity.
	 * @param array<string, mixed> $context  Decoded context.
	 * @param array<string, mixed> $def      From {@see Registry::classify()}.
	 * @return array<string, mixed>|null Null when no rule applies.
	 */
	public function rules_for( string $type, array $data, int $severity, array $context, array $def ): ?array {
		if ( ! class_exists( RuleStore::class ) ) {
			return null; // An update is replacing the files.
		}
		try {
			$rules = RuleStore::active();
			if ( ! $rules ) {
				return null;
			}
			$event    = RuleEngine::event( $type, $data, $severity, $context, $def );
			$decision = RuleEngine::decide( $rules, $event, array( RuleEngine::class, 'count' ) );
			return $decision['matches'] ? $decision + array( 'event' => $event ) : null;
		} catch ( \Throwable $e ) {
			\LoyalSecurity\Support\Debug::log( 'notification rules not applied: ' . $e->getMessage() );
			return null;
		}
	}

	/**
	 * {@see route()} with the owner's rules in front of it.
	 *
	 * @param string                    $type     Event type.
	 * @param array<string, mixed>      $data     Event row.
	 * @param int                       $severity Severity.
	 * @param array<string, mixed>      $context  Decoded context.
	 * @param array<string, mixed>      $guide    Guidance.
	 * @param int                       $event_id Audit row id.
	 * @param array<string, mixed>      $def      From classify().
	 * @param bool                      $usual    Whether the normal settings send this type at all (not muted, not unticked).
	 * @param array<string, mixed>|null $decision From rules_for(); false to ask now.
	 */
	public function deliver( string $type, array $data, int $severity, array $context, array $guide, int $event_id, array $def, bool $usual = true, $decision = false ): void {
		if ( false === $decision ) {
			$def      = $this->escalate( $type, $data, $context, $def );
			$decision = $this->rules_for( $type, $data, $severity, $context, $def );
		}
		if ( ! $decision ) {
			if ( $usual ) {
				$this->route( $type, $data, $severity, $context, $guide, $event_id, $def );
			}
			return;
		}
		try {
			$this->apply_rules( $decision, $type, $data, $severity, $context, $guide, $event_id, $def, $usual );
		} catch ( \Throwable $e ) {
			\LoyalSecurity\Support\Debug::log( 'notification rules not applied: ' . $e->getMessage() );
			if ( $usual ) {
				$this->route( $type, $data, $severity, $context, $guide, $event_id, $def );
			}
		}
	}

	private function apply_rules( array $decision, string $type, array $data, int $severity, array $context, array $guide, int $event_id, array $def, bool $usual ): void {
		$entries   = $this->entries();
		$protected = RuleEngine::protected_alert( $def );
		$category  = (string) ( $def['category'] ?? 'health' );
		$level_of  = Recipients::level_of( $severity );
		$lower     = static function ( array $list ): array {
			return array_values( array_unique( array_map( 'strtolower', $list ) ) );
		};

		// `now`: who has it as an alert of its own. `any`: who a rule or that has served, so no second copy is made.
		// `skip`: who is not to get it in the normal summary as well.
		$now  = $lower( (array) ( $def['except'] ?? array() ) );
		$any  = $now;
		$skip = array();
		// A safety alert the owner lowered to the summary: what a rule sends at once still goes first, to those it names.
		$lowered = $protected && Registry::SUMMARY === $this->chosen( $type, $def );
		if ( $protected && $usual && ! $lowered ) {
			// Sent as it always is, before anything a rule adds: nothing a rule says can hold it up or change it.
			$this->route( $type, $data, $severity, $context, $guide, $event_id, $def );
			$now = array_merge( $now, $lower( $this->urgent_targets( $type, $def, $severity ) ) );
			$any = $now;
		}

		// The most urgent first, so that an address two rules name gets it once and at once.
		foreach ( array( 'urgent', 'summary' ) as $level ) {
			foreach ( $decision['matches'] as $match ) {
				$rule = $match['rule'];
				$then = $rule['then'];
				if ( $then['level'] !== $level || ( $protected && 'urgent' !== $level ) ) {
					continue;
				}
				$to = array_values(
					array_filter(
						RuleEngine::addresses( $rule, $entries, array( 'urgent' === $level ? $level_of : 'summary' ), $category ),
						static function ( $address ) use ( $any ) {
							return ! in_array( strtolower( (string) $address ), $any, true );
						}
					)
				);
				if ( ! $to ) {
					continue;
				}
				$mine = array_merge( $def, array( 'to' => $to ) );
				if ( 'urgent' === $level ) {
					$mine['rule'] = array(
						'id'     => $rule['id'],
						'max'    => (int) $then['max_per_day'],
						'thread' => RuleEngine::thread( $rule, $decision['event'], (string) $match['key'] ),
						// Grouped as the alert is grouped without the rule, so a repeat of one is a repeat of the other.
						'usual'  => 'auto' === $then['group'] && '' === (string) $match['key'] && Registry::URGENT === ( $def['level'] ?? '' ),
					);
					$row          = $data;
					$row['rule']  = array(
						'id'      => $rule['id'],
						'name'    => $rule['name'],
						// A safety alert keeps its own subject.
						'subject' => $protected ? '' : $then['subject'],
						'note'    => $then['note'],
						'count'   => (int) $match['count'],
						'user'    => RuleEngine::account( $decision['event'] )['login'],
						'ip'      => (string) $decision['event']['ip'],
					);
					$served = $lower( $this->urgent( $type, $row, $severity, $context, $guide, $event_id, $mine ) );
					$now    = array_merge( $now, $served );
					// A rule email that waits for its limit still arrives before the summary would.
					$skip   = array_merge( $skip, $lower( $to ) );
				} else {
					$schedule = $then['schedule'];
					if ( $schedule ) {
						$mine['bucket'] = 'r_' . $rule['id'];
						$mine['due']    = self::next_digest( $schedule['every'], $schedule['time'], (int) $schedule['day'], time() );
					}
					$this->hold_digest( $type, $data, $severity, $context, $guide, $event_id, $mine );
					// A copy on the rule's own schedule takes nobody out of the normal summary.
					if ( ! $schedule ) {
						$skip = array_merge( $skip, $lower( $to ) );
					}
				}
				$any = array_merge( $any, $lower( $to ) );
			}
		}

		// The last match did not decide: the normal settings still do, for whoever has not got it yet.
		if ( $usual && ( $lowered || ( ! $decision['final'] && ! $protected ) ) ) {
			$def['except']         = $now;
			$def['except_summary'] = $skip;
			$this->route( $type, $data, $severity, $context, $guide, $event_id, $def );
		}
	}

	/** Who takes summaries of this kind, without those a rule has already served in this one. */
	private function summary_targets( array $def ): array {
		$except = array_map( 'strtolower', (array) ( $def['except_summary'] ?? array() ) );
		return array_values(
			array_filter(
				$this->targets( 'summary', (string) ( $def['category'] ?? 'health' ) ),
				static function ( $to ) use ( $except ) {
					return ! in_array( strtolower( (string) $to ), $except, true );
				}
			)
		);
	}

	/** The name of a rule, '' when it is gone. */
	public static function rule_name( string $id ): string {
		if ( class_exists( RuleStore::class ) ) {
			foreach ( RuleStore::read()['rules'] as $rule ) {
				if ( $rule['id'] === $id ) {
					return (string) $rule['name'];
				}
			}
		}
		return '';
	}

	/**
	 * The rules were saved. Whoever may now get less is told at their address, whoever made the change; a new summary
	 * time takes effect for what is already waiting; and the change is recorded.
	 *
	 * @param array<int, array<string, mixed>> $before Rules before.
	 * @param array<int, array<string, mixed>> $after  Rules after.
	 * @param bool                             $erased Changed by a privacy erasure: no rule is named, as the names may be
	 *                                                 what is being erased.
	 * @return string[] Addresses that were told.
	 */
	public function rules_changed( array $before, array $after, bool $erased = false ): array {
		$told = array();
		if ( $this->module->get_setting( 'enabled', true ) && $this->module->get_setting( 'email_enabled', true ) ) {
			$tree = Registry::categories();
			foreach ( RuleEngine::reductions( $before, $after, $this->entries() ) as $entry ) {
				$areas = array();
				foreach ( $entry['categories'] as $category ) {
					$areas[] = $tree[ $category ]['label'] ?? $category;
				}
				$this->localized(
					$entry['email'],
					function () use ( $entry, $areas, $erased ) {
						if ( $erased ) {
							/* translators: %s: alert categories. */
							$what = sprintf( __( 'Possibly some of the alerts about %s, because personal details were erased from the notification rules', 'loyal-security' ), implode( ', ', $areas ) );
						} else {
							/* translators: 1: rule names, 2: alert categories. */
							$what = sprintf( __( 'Possibly some of the alerts about %2$s, because of a change to these notification rules: %1$s', 'loyal-security' ), implode( ', ', $entry['rules'] ), implode( ', ', $areas ) );
						}
						$this->last_alert( $entry['email'], '', 'fewer', $what );
					}
				);
				$told[] = $entry['email'];
			}
		}

		$old = array();
		foreach ( $before as $rule ) {
			$old[ $rule['id'] ] = $rule;
		}
		foreach ( $after as $rule ) {
			$schedule = $rule['then']['schedule'];
			if ( $schedule && isset( $old[ $rule['id'] ] ) && $old[ $rule['id'] ]['then']['schedule'] !== $schedule ) {
				$this->outbox()->set_due( 'r_' . $rule['id'], self::next_digest( $schedule['every'], $schedule['time'], (int) $schedule['day'], time() ) );
			}
		}

		$names = array_values(
			array_unique(
				array_merge(
					array_column( array_udiff( $after, $before, array( self::class, 'compare_rules' ) ), 'name' ),
					array_column( array_udiff( $before, $after, array( self::class, 'compare_rules' ) ), 'name' )
				)
			)
		);
		\LoyalSecurity\Plugin::instance()->container()->make( 'logger' )->log(
			'notifications.rules_changed',
			array(
				'changed' => $erased ? __( 'personal details were erased', 'loyal-security' ) : implode( ', ', array_slice( $names, 0, 20 ) ),
				'rules'   => count( $after ),
			),
			EventCatalog::SEV_NOTICE
		);
		return $told;
	}

	private static function compare_rules( array $a, array $b ): int {
		return strcmp( (string) wp_json_encode( $a ), (string) wp_json_encode( $b ) );
	}

	/* ------------------------------------------------------------------ *
	 * Sending what is held
	 * ------------------------------------------------------------------ */

	/**
	 * @param string        $bucket repeat, activity, digest, held or retry.
	 * @param bool          $force  Send everything now, despite quiet hours and the hourly limit.
	 * @param string[]|null $only   Only what waits for these addresses; null for all.
	 */
	public function flush( string $bucket, bool $force = false, ?array $only = null ): void {
		$outbox     = $this->outbox();
		$recipients = $this->recipients();
		if ( 'last' === $bucket ) {
			$this->flush_last( $force );
			return;
		}
		$only = null === $only ? null : array_map( 'strtolower', $only );
		$kind = self::kind_of( $bucket );
		foreach ( $recipients as $i => $to ) {
			if ( null !== $only && ! in_array( strtolower( $to ), $only, true ) ) {
				continue;
			}
			$claim = $outbox->claim(
				$bucket,
				0 === $i ? null : $to,
				0 === $i ? array_slice( $recipients, 1 ) : array(),
				! $force && in_array( $kind, array( 'repeat', 'retry' ), true )
			);
			if ( $claim['rows'] ) {
				$this->localized(
					$to,
					function () use ( $bucket, $to, $claim, $force ) {
						$this->send_claimed( $bucket, $to, $claim, $force );
					}
				);
			}
		}
	}

	/** The bucket an email is worded as: what a rule holds is worded like what is held otherwise. */
	private static function kind_of( string $bucket ): string {
		return in_array( $bucket, array( 'rrepeat', 'rheld', 'rretry' ), true ) ? substr( $bucket, 1 ) : $bucket;
	}

	/**
	 * @param array{token:string, rows:array<int, array<string, mixed>>} $claim Claimed rows.
	 */
	private function send_claimed( string $bucket, string $to, array $claim, bool $force ): void {
		// Emails a rule causes go by the rules' hourly limit.
		$ruled    = 0 === strpos( $bucket, 'r_' ) || self::kind_of( $bucket ) !== $bucket;
		$bucket   = self::kind_of( $bucket );
		$rows     = $claim['rows'];
		$total    = 0;
		$severity = EventCatalog::SEV_INFO;
		foreach ( $rows as $row ) {
			$total   += (int) $row['hits'];
			$severity = max( $severity, (int) $row['severity'] );
		}
		$n        = number_format_i18n( $total );
		$sections = array();

		// A rule with its own schedule has a summary of its own (bucket `r_<rule id>`).
		$own = 0 === strpos( $bucket, 'r_' );
		if ( 'digest' === $bucket || $own ) {
			$type     = 'notifications.summary';
			$sections = $this->digest_sections( $rows );
			$facts    = array_merge( array(), ...array_column( $sections, 'rows' ) );
			/* translators: %s: number of events. */
			$title = sprintf( _n( 'Security summary: %s event', 'Security summary: %s events', $total, 'loyal-security' ), $n );
			$name  = $own ? self::rule_name( substr( $bucket, 2 ) ) : '';
			if ( '' !== $name ) {
				/* translators: 1: rule name, 2: e.g. "Security summary: 3 events". */
				$title = sprintf( __( '%1$s - %2$s', 'loyal-security' ), $name, $title );
			}
			$urgent = count( self::needing_attention( $rows ) );
			if ( $urgent ) {
				/* translators: %s: number of entries. */
				$title .= ', ' . sprintf( _n( '%s needs attention', '%s need attention', $urgent, 'loyal-security' ), number_format_i18n( $urgent ) );
			}
		} else {
			$facts = array();
			// Whose changes these are; with several administrators each line says which.
			$admins = 'activity' === $bucket ? self::admin_names( $rows ) : array();
			if ( $admins ) {
				$facts[] = array( 'label' => __( 'Changed by', 'loyal-security' ), 'value' => implode( ', ', $admins ) );
			}
			foreach ( array_slice( $rows, 0, self::LIST_MAX ) as $row ) {
				$by      = count( $admins ) > 1 && isset( $admins[ (int) $row['user_id'] ] ) ? ' — ' . $admins[ (int) $row['user_id'] ] : '';
				$facts[] = array( 'label' => self::when( (string) $row['first_at'] ), 'value' => self::line( $row ) . $by );
			}
			if ( count( $rows ) > self::LIST_MAX ) {
				$facts[] = array( 'label' => __( 'More', 'loyal-security' ), 'value' => __( 'Further alerts are in the Audit Log.', 'loyal-security' ) );
			}
			if ( 'burst' === $bucket ) {
				$type = 'hardening.reverted';
				/* translators: %s: number of changes. */
				$title = sprintf( _n( '%s hardening protection was switched back', '%s hardening protections were switched back', $total, 'loyal-security' ), $n );
			} elseif ( 'activity' === $bucket ) {
				$type = 'notifications.activity';
				/* translators: %s: number of changes. */
				$title = sprintf( _n( 'Your recent activity: %s change', 'Your recent activity: %s changes', $total, 'loyal-security' ), $n );
			} elseif ( 'repeat' === $bucket ) {
				$type = 'notifications.followup';
				/* translators: %s: number of repeats. */
				$title = sprintf( _n( '%s repeat of an earlier alert', '%s repeats of earlier alerts', $total, 'loyal-security' ), $n );
				if ( 1 === count( array_unique( array_column( $rows, 'title' ) ) ) ) {
					$title .= ': ' . $rows[0]['title'];
				}
			} elseif ( 'held' === $bucket ) {
				$type = 'notifications.held';
				/* translators: %s: number of alerts. */
				$title = sprintf( _n( '%s alert was held by your hourly limit', '%s alerts were held by your hourly limit', $total, 'loyal-security' ), $n );
			} else {
				$type = 'notifications.held';
				/* translators: %s: number of alerts. */
				$title = sprintf( _n( '%s alert that could not be sent earlier', '%s alerts that could not be sent earlier', $total, 'loyal-security' ), $n );
			}
		}

		$guide          = EventGuide::for_event( $type, array(), $severity );
		$guide['title']     = $title;
		$guide['facts']     = $facts;
		// The footer points at the owner's rules only when a rule had a part in it, not for a level they chose.
		$guide['rule_mail'] = $ruled && array_filter(
			$rows,
			static function ( array $row ): bool {
				return 0 !== strpos( (string) ( $row['scan_id'] ?? '' ), 'p' );
			}
		);
		if ( in_array( $bucket, array( 'repeat', 'held', 'retry' ), true ) ) {
			$guide['attention'] = $severity >= EventCatalog::SEV_CRITICAL;
		} elseif ( 'digest' === $bucket || $own ) {
			$guide['sections']  = $sections;
			$guide['attention'] = (bool) self::needing_attention( $rows );
		}
		$threads        = 'repeat' === $bucket ? array_unique( array_column( $rows, 'scan_id' ) ) : array();

		// Only what a level made urgent: counted where it was when it came in. With a rule's mail among it, the rules'.
		$levelled = $ruled && ! $guide['rule_mail'];
		if ( $this->dispatcher->send_held( $claim, $type, $severity, $guide, 0, $force, $to, $ruled, $levelled ) ) {
			foreach ( $threads as $thread ) {
				$this->outbox()->touch_mark( $to, (string) $thread );
			}
		}
	}

	/**
	 * @param array<string, mixed> $row A held row.
	 */
	private static function line( array $row ): string {
		$value = $row['title'] . ( '' !== $row['detail'] ? ' — ' . $row['detail'] : '' );
		if ( (int) $row['hits'] > 1 ) {
			$value .= ' (×' . number_format_i18n( (int) $row['hits'] ) . ')';
		}
		return $value;
	}

	/**
	 * A stored time (UTC) in the site's time zone, with the zone named.
	 *
	 * @param string $utc `Y-m-d H:i:s`.
	 */
	public static function when( string $utc ): string {
		$time = strtotime( $utc . ' UTC' );
		return false === $time ? $utc : (string) wp_date( 'Y-m-d H:i T', $time );
	}

	/**
	 * Who made the changes of the rows.
	 *
	 * @param array<int, array<string, mixed>> $rows Held rows.
	 * @return array<int, string> User id => name.
	 */
	private static function admin_names( array $rows ): array {
		$out = array();
		foreach ( array_unique( array_map( 'intval', array_column( $rows, 'user_id' ) ) ) as $id ) {
			if ( $id <= 0 ) {
				continue;
			}
			$user = get_userdata( $id );
			if ( ! $user ) {
				/* translators: %d: user ID. */
				$out[ $id ] = sprintf( __( 'deleted user #%d', 'loyal-security' ), $id );
			} else {
				$out[ $id ] = $user->display_name === $user->user_login ? $user->user_login : $user->display_name . ' (' . $user->user_login . ')';
			}
		}
		return $out;
	}

	/**
	 * For a summary line: a title that names the plugin makes its file path a repeat.
	 *
	 * @param string               $type  Event type.
	 * @param array<string, mixed> $data  Event row.
	 * @param array<string, mixed> $guide Guidance.
	 * @return array<string, mixed> Guidance.
	 */
	private static function without_named_facts( string $type, array $data, array $guide ): array {
		if ( EventCatalog::PLUGIN_ACTIVATED !== $type && EventCatalog::PLUGIN_DEACTIVATED !== $type ) {
			return $guide;
		}
		$context = $data['context'] ?? array();
		$context = is_array( $context ) ? $context : json_decode( (string) $context, true );
		$plugin  = is_array( $context ) ? (string) ( $context['plugin'] ?? '' ) : '';
		if ( '' !== $plugin && empty( $context['throttle_summary'] ) ) {
			$name           = EventDetails::plugin( $plugin );
			$guide['facts'] = array_values(
				array_filter(
					(array) ( $guide['facts'] ?? array() ),
					static function ( array $fact ) use ( $plugin, $name ): bool {
						return $fact['value'] !== $plugin && $fact['value'] !== $name;
					}
				)
			);
		}
		return $guide;
	}

	/**
	 * A scan that completed with nothing new and nothing open (`loyalsec_scan_all_clear`): it is noted in the history
	 * and listed in the summary instead of being emailed by itself. Somebody who is emailed critical alerts only, or
	 * nothing, has the history entry.
	 *
	 * @return bool Whether it needs no email of its own.
	 */
	public function take_all_clear(): bool {
		if ( $this->module->get_setting( 'scan_clear_email', false ) ) {
			return false;
		}
		$title  = __( 'Scheduled scan: all clear', 'loyal-security' );
		$chosen = $this->chosen( EventCatalog::SCAN_COMPLETED, Registry::classify( EventCatalog::SCAN_COMPLETED, array(), EventCatalog::SEV_INFO ) );
		$listed = $this->module->get_setting( 'enabled', true ) && $this->module->get_setting( 'email_enabled', true )
			&& ( null !== $chosen ? Registry::DASHBOARD !== $chosen : (int) $this->module->get_setting( 'email_min_severity', 30 ) < EventCatalog::SEV_CRITICAL );
		if ( $listed ) {
			foreach ( $this->targets( 'summary', 'malware' ) as $to ) {
				$held = $this->outbox()->add(
					'digest',
					'scan.all_clear',
					array(
						'recipient'  => $to,
						'event_type' => EventCatalog::SCAN_COMPLETED,
						'severity'   => EventCatalog::SEV_INFO,
						'title'      => $this->localized(
							$to,
							static function () {
								return __( 'Scheduled scan: all clear', 'loyal-security' );
							}
						),
						'keep_due'   => true,
					),
					$this->digest_due()
				);
				if ( ! $held ) {
					return false; // No queue to put the line in: the email is sent as before.
				}
			}
		}
		if ( $this->module->get_setting( 'history_enabled', true ) ) {
			( new NotificationLog() )->record(
				array(
					'event_type' => EventCatalog::SCAN_COMPLETED,
					'severity'   => EventCatalog::SEV_INFO,
					'channel'    => 'email',
					'subject'    => $title,
					'summary'    => $listed
						? __( 'Not emailed by itself: it is listed in the next summary.', 'loyal-security' )
						: __( 'Not emailed.', 'loyal-security' ),
					'status'     => NotificationLog::STATUS_SKIPPED,
				)
			);
		}
		return true;
	}

	/**
	 * Lines of a summary that need a look: critical ones that are not just counted.
	 *
	 * @param array<int, array<string, mixed>> $rows Held rows.
	 * @return array<int, array<string, mixed>>
	 */
	private static function needing_attention( array $rows ): array {
		return array_values(
			array_filter(
				$rows,
				static function ( array $row ): bool {
					return '' !== $row['detail'] && (int) $row['severity'] >= EventCatalog::SEV_CRITICAL;
				}
			)
		);
	}

	/**
	 * A summary in parts: what needs attention, what is only counted, and the rest, the more serious first.
	 *
	 * @param array<int, array<string, mixed>> $rows Held rows.
	 * @return array<int, array{title:string, rows:array<int, array{label:string, value:string}>}>
	 */
	private function digest_sections( array $rows ): array {
		$attention = array();
		$counts    = array();
		$other     = array();
		$types     = Registry::types();
		usort(
			$rows,
			static function ( array $a, array $b ): int {
				return array( (int) $b['severity'], (string) $a['first_at'] ) <=> array( (int) $a['severity'], (string) $b['first_at'] );
			}
		);
		foreach ( $rows as $row ) {
			$type    = (string) $row['event_type'];
			$counted = '' === $row['detail'] && ( ! empty( $types[ $type ]['attack'] ) || in_array( $type, self::COUNTED, true ) );
			if ( $counted ) {
				$counts[] = array( 'label' => (string) $row['title'], 'value' => number_format_i18n( (int) $row['hits'] ) );
			} elseif ( self::needing_attention( array( $row ) ) ) {
				$attention[] = array( 'label' => self::when( (string) $row['first_at'] ), 'value' => self::line( $row ) );
			} else {
				$other[] = array( 'label' => self::when( (string) $row['first_at'] ), 'value' => self::line( $row ) );
			}
		}
		$sections = array();
		$room     = self::LIST_MAX;
		$cut      = false;
		foreach ( array(
			array( __( 'Needs attention', 'loyal-security' ), $attention ),
			array( __( 'Counted', 'loyal-security' ), $counts ),
			array( __( 'Also happened', 'loyal-security' ), $other ),
		) as $part ) {
			$cut  = $cut || count( $part[1] ) > $room;
			$list = array_slice( $part[1], 0, max( 0, $room ) );
			$room -= count( $list );
			if ( $list ) {
				$sections[] = array( 'title' => $part[0], 'rows' => $list );
			}
		}
		if ( $cut && $sections ) {
			$sections[ count( $sections ) - 1 ]['rows'][] = array( 'label' => __( 'More', 'loyal-security' ), 'value' => __( 'Further alerts are in the Audit Log.', 'loyal-security' ) );
		}
		return $sections;
	}

	/* ------------------------------------------------------------------ *
	 * Settings changes: the last alert to the old address, and weakened protection
	 * ------------------------------------------------------------------ */

	/** Settings whose "off" is a weaker protection. Booleans that protect while true. */
	private const PROTECTIVE = array(
		'firewall'    => array( 'enabled', 'virtual_patching', 'rate_limit_enabled', 'ddos_enabled', 'bot_verify_enabled', 'query_cardinality_enabled', 'filter_cap_enabled', 'campaign_watch_enabled', 'bruteforce_escalation_enabled', 'ddos_escalation_enabled', 'response_scaling_enabled', 'block_empty_ua', 'block_http_clients', 'webserver_ban' ),
		'auth'        => array( 'enabled', 'breach_check', 'force_2fa', 'block_concurrent', 'pw_mixed_case', 'pw_number', 'pw_special', 'captcha_protect_login', 'captcha_protect_register', 'captcha_protect_lostpassword' ),
		'scanner'     => array( 'enabled', 'scheduled_scan', 'scan_database' ),
		'hardening'   => array( 'enabled', 'disable_xmlrpc', 'disable_pingback', 'restrict_rest_users', 'restrict_rest_all', 'restrict_rest_cors', 'block_author_enum', 'csrf_referer_check', 'csrf_block', 'block_open_redirect', 'redirect_block', 'honeypot_enabled', 'honeypot_ban', 'block_ssrf', 'normalize_login_errors', 'validate_host_header', 'add_xfo', 'add_xcto', 'add_referrer_policy', 'add_permissions_policy', 'add_hsts', 'add_coop', 'add_corp' ),
		'audit'       => array( 'enabled' ),
		'integrity'   => array( 'enabled', 'scheduled', 'verify_core', 'verify_plugins', 'verify_themes', 'verify_mu' ),
		'threatintel' => array( 'enabled', 'auto_sync' ),
		'incident'    => array( 'enabled' ),
		'csp'         => array( 'enabled' ),
		'sentinel'    => array( 'enabled' ),
	);

	/**
	 * Lists where every new entry switches checks off for somebody. Routine allow lists (CORS origins, REST namespaces,
	 * domain aliases and the like) are left to the activity summary.
	 */
	private const EXCEPTIONS = array(
		'firewall' => array( 'disabled_rules', 'disabled_virtual_patches', 'ip_whitelist', 'trusted_proxies' ),
	);

	/** Switches with a fixed set of values, weakest first. */
	private const MODES = array(
		'firewall' => array(
			'checkout_guard_mode' => array( 'off', 'shadow', 'on' ),
			'login_stuffing_mode' => array( 'off', 'shadow', 'on' ),
			'challenge_mode'      => array( 'off', 'shadow', 'on' ),
		),
		'csp'      => array( 'mode' => array( 'report-only', 'enforce' ) ),
	);

	/** The signed-in user's own address; '' when nobody is signed in or what is seen is a proxy's. */
	private static function own_address(): string {
		if ( get_current_user_id() <= 0 ) {
			return '';
		}
		$ip = ( new \LoyalSecurity\Modules\Firewall\IpResolver( \LoyalSecurity\Plugin::instance()->container()->make( 'settings' ) ) )->current();
		if ( \LoyalSecurity\Modules\Firewall\BanStore::is_proxy_address( $ip ) || \LoyalSecurity\Support\Ip::behind_unknown_proxy( $ip, \LoyalSecurity\Support\RequestVars::ip_headers() ) ) {
			return '';
		}
		return $ip;
	}

	/**
	 * Which protections a settings write switched off or lowered. A key that was never stored counts at its default.
	 *
	 * @param array<string, mixed> $before Settings tree before.
	 * @param array<string, mixed> $after  Settings tree after.
	 * @return array<string, string[]> Module => keys.
	 */
	public static function weakened_keys( array $before, array $after ): array {
		$out = array();
		foreach ( $after as $module => $values ) {
			if ( ! is_array( $values ) || 'notifications' === $module ) {
				continue;
			}
			$m        = \LoyalSecurity\Plugin::instance()->module( (string) $module );
			$defaults = $m && method_exists( $m, 'default_settings' ) ? $m->default_settings() : array();
			$old      = array_merge( $defaults, isset( $before[ $module ] ) && is_array( $before[ $module ] ) ? $before[ $module ] : array() );
			$new      = array_merge( $defaults, $values );
			foreach ( self::PROTECTIVE[ $module ] ?? array() as $key ) {
				// Which forms a CAPTCHA covers matters only while there is one.
				if ( 0 === strpos( $key, 'captcha_protect_' ) && 'none' === ( $new['captcha_provider'] ?? 'none' ) ) {
					continue;
				}
				if ( ! empty( $old[ $key ] ) && array_key_exists( $key, $new ) && empty( $new[ $key ] ) ) {
					$out[ $module ][] = $key;
				}
			}
			foreach ( self::EXCEPTIONS[ $module ] ?? array() as $key ) {
				$list = static function ( $value ): array {
					$items = array();
					foreach ( (array) $value as $k => $v ) {
						$items[] = (string) wp_json_encode( is_int( $k ) ? $v : array( $k, $v ) );
					}
					return $items;
				};
				$added = array_diff( $list( $new[ $key ] ?? array() ), $list( $old[ $key ] ?? array() ) );
				// Allowing the address you are working from (the setup wizard does) is your own change, not a weakening.
				if ( 'ip_whitelist' === $key ) {
					$own = self::own_address();
					if ( '' !== $own ) {
						$added = array_diff( $added, array( (string) wp_json_encode( $own ) ) );
					}
				}
				if ( $added ) {
					$out[ $module ][] = $key;
				}
			}
			foreach ( self::MODES[ $module ] ?? array() as $key => $order ) {
				$a = array_search( $old[ $key ] ?? null, $order, true );
				$b = array_search( $new[ $key ] ?? null, $order, true );
				if ( false !== $a && false !== $b && $b < $a ) {
					$out[ $module ][] = $key;
				}
			}
			if ( 'firewall' === $module ) {
				if ( empty( $old['detection_only'] ) && ! empty( $new['detection_only'] ) ) {
					$out[ $module ][] = 'detection_only';
				}
				if ( empty( $old['trust_proxy'] ) && ! empty( $new['trust_proxy'] ) ) {
					$out[ $module ][] = 'trust_proxy';
				}
				if ( 'off' !== ( $old['geo_mode'] ?? 'off' ) && 'off' === ( $new['geo_mode'] ?? 'off' ) ) {
					$out[ $module ][] = 'geo_mode';
				}
				// A higher score is needed before a request is blocked.
				if ( (int) ( $new['threshold'] ?? 0 ) > (int) ( $old['threshold'] ?? 0 ) ) {
					$out[ $module ][] = 'threshold';
				}
			} elseif ( 'auth' === $module ) {
				if ( 'none' !== ( $old['captcha_provider'] ?? 'none' ) && 'none' === ( $new['captcha_provider'] ?? 'none' ) ) {
					$out[ $module ][] = 'captcha_provider';
				}
				if ( (int) ( $new['pw_min_length'] ?? 0 ) < (int) ( $old['pw_min_length'] ?? 0 ) ) {
					$out[ $module ][] = 'pw_min_length';
				}
			} elseif ( 'hardening' === $module && ! empty( $new['restrict_rest_all'] ) && empty( $old['rest_learning_mode'] ) && ! empty( $new['rest_learning_mode'] ) ) {
				$out[ $module ][] = 'rest_learning_mode';
			}
		}
		return $out;
	}

	/**
	 * The stored settings changed.
	 *
	 * @param array<string, mixed> $before Settings tree before.
	 * @param array<string, mixed> $after  Settings tree after.
	 */
	public function settings_changed( array $before, array $after ): void {
		$defaults = $this->module->default_settings();
		$old      = array_merge( $defaults, isset( $before['notifications'] ) && is_array( $before['notifications'] ) ? $before['notifications'] : array() );
		$new      = array_merge( $defaults, isset( $after['notifications'] ) && is_array( $after['notifications'] ) ? $after['notifications'] : array() );

		if ( ! empty( $old['enabled'] ) && ! empty( $old['email_enabled'] ) ) {
			$this->tell_old_recipients( $old, $new, $before, $after );
		} elseif ( ! empty( $new['enabled'] ) && ! empty( $new['email_enabled'] ) ) {
			$this->tell_kept_back( $defaults, $old, $new );
		}

		foreach ( array( 'digest_frequency', 'digest_time', 'digest_day' ) as $key ) {
			if ( (string) $old[ $key ] !== (string) $new[ $key ] ) {
				$this->outbox()->set_due( 'digest', self::next_digest( (string) $new['digest_frequency'], (string) $new['digest_time'], (int) $new['digest_day'], time() ) );
				break;
			}
		}

		// Switched back on: the next switching off is told at once.
		if ( self::weakened_keys( $after, $before ) ) {
			foreach ( array( 'settings.protection_weakened', 'firewall.disabled', 'hardening.login_url.disabled' ) as $type ) {
				$this->outbox()->forget_type( $type );
			}
		}

		$weakened = self::weakened_keys( $before, $after );
		if ( $weakened ) {
			$list = array();
			foreach ( $weakened as $module => $keys ) {
				self::$weakened[ $module ] = $keys;
				foreach ( $keys as $key ) {
					$list[] = $module . '.' . $key;
				}
			}
			\LoyalSecurity\Plugin::instance()->container()->make( 'logger' )->log( 'settings.protection_weakened', array( 'changed' => implode( ', ', $list ) ), EventCatalog::SEV_CRITICAL );
		}
	}

	/**
	 * What a save stops emailing that somebody should hear about: safety alerts that are kept in the dashboard from now
	 * on, "critical only", the surge alert switched off, and more wrong two-factor codes or blocked attacks needed before
	 * an alert, or less time to collect them in.
	 *
	 * @param array<string, mixed> $old Notification settings before (defaults applied).
	 * @param array<string, mixed> $new Notification settings after.
	 * @return array{types:string[], critical:bool, surge:bool, tries:int[], minutes:int[], surge_tries:int[], surge_minutes:int[]}|array{}
	 *                                             Empty when nothing of that happened; the lists of numbers are the old and
	 *                                             the new one.
	 */
	private function quieter( array $old, array $new ): array {
		$types = array();
		if ( method_exists( Registry::class, 'delivery' ) ) {
			foreach ( Registry::types() as $type => $def ) {
				if ( ! Registry::is_safety( (string) $type ) || Registry::DASHBOARD === Registry::delivery( (string) $type, $def, $old )['level'] ) {
					continue;
				}
				$after = Registry::delivery( (string) $type, $def, $new );
				// Some types are a safety alert only in one of their cases; a box silences the ordinary case, never that one.
				$ordinary = empty( $def['safety'] ) && empty( $def['protected'] );
				if ( Registry::DASHBOARD === $after['level'] && ! ( 'unticked' === $after['source'] && $ordinary ) ) {
					$types[] = (string) $type;
				}
			}
		}
		$critical = (int) $old['email_min_severity'] < EventCatalog::SEV_CRITICAL && (int) $new['email_min_severity'] >= EventCatalog::SEV_CRITICAL;
		$was_surge = self::surge_limit( $old['surge_threshold'] ?? null );
		$now_surge = self::surge_limit( $new['surge_threshold'] ?? null );
		$surge     = $was_surge > 0 && $now_surge <= 0;
		// Still on, but it takes more blocked attacks, or counts them for a shorter time.
		$both_on      = $was_surge > 0 && $now_surge > 0;
		$surge_tries  = $both_on && $now_surge > $was_surge ? array( $was_surge, $now_surge ) : array();
		$was_window   = self::in_bounds( 'surge_minutes', $old['surge_minutes'] ?? null );
		$now_window   = self::in_bounds( 'surge_minutes', $new['surge_minutes'] ?? null );
		$surge_window = $both_on && $now_window < $was_window ? array( $was_window, $now_window ) : array();
		$was_tries = self::in_bounds( 'factor_tries', $old['factor_tries'] ?? null );
		$now_tries = self::in_bounds( 'factor_tries', $new['factor_tries'] ?? null );
		$tries     = $now_tries > $was_tries ? array( $was_tries, $now_tries ) : array();
		$was_time  = self::in_bounds( 'factor_minutes', $old['factor_minutes'] ?? null );
		$now_time  = self::in_bounds( 'factor_minutes', $new['factor_minutes'] ?? null );
		$minutes   = $now_time < $was_time ? array( $was_time, $now_time ) : array();
		return $types || $critical || $surge || $tries || $minutes || $surge_tries || $surge_window
			? array(
				'types'         => $types,
				'critical'      => $critical,
				'surge'         => $surge,
				'tries'         => $tries,
				'minutes'       => $minutes,
				'surge_tries'   => $surge_tries,
				'surge_minutes' => $surge_window,
			)
			: array();
	}

	/**
	 * The facts of {@see quieter()} for an email. The list of alerts is kept short: the queue holds one line of it.
	 *
	 * @param array<string, mixed> $quiet From quieter().
	 * @return array<int, array{label:string, value:string}>
	 */
	private static function quieter_facts( array $quiet ): array {
		$facts  = array();
		$titles = array();
		$length = 0;
		foreach ( $quiet['types'] ?? array() as $type ) {
			$title   = (string) EventGuide::for_event( $type, array(), EventCatalog::default_severity( $type ) )['title'];
			$length += strlen( $title );
			if ( $titles && $length > 240 ) {
				break;
			}
			$titles[] = $title;
		}
		if ( $titles ) {
			$more  = count( $quiet['types'] ) - count( $titles );
			$value = implode( ', ', $titles );
			if ( $more > 0 ) {
				/* translators: 1: names of alerts, 2: number of further alerts. */
				$value = sprintf( _n( '%1$s and %2$s more', '%1$s and %2$s more', $more, 'loyal-security' ), $value, number_format_i18n( $more ) );
			}
			$facts[] = array( 'label' => __( 'No longer emailed', 'loyal-security' ), 'value' => $value );
		}
		if ( ! empty( $quiet['critical'] ) ) {
			$facts[] = array( 'label' => __( 'Email level', 'loyal-security' ), 'value' => __( 'Critical only', 'loyal-security' ) );
		}
		if ( ! empty( $quiet['surge'] ) ) {
			$facts[] = array( 'label' => __( 'Attack surge alert', 'loyal-security' ), 'value' => __( 'Turned off', 'loyal-security' ) );
		}
		if ( ! empty( $quiet['surge_tries'] ) ) {
			$facts[] = array(
				'label' => __( 'Blocked attacks before the surge alert', 'loyal-security' ),
				/* translators: 1: the number before, 2: the number now. */
				'value' => sprintf( __( 'Raised from %1$s to %2$s', 'loyal-security' ), number_format_i18n( $quiet['surge_tries'][0] ), number_format_i18n( $quiet['surge_tries'][1] ) ),
			);
		}
		if ( ! empty( $quiet['surge_minutes'] ) ) {
			$facts[] = array(
				'label' => __( 'Counting time for the surge alert', 'loyal-security' ),
				/* translators: 1: minutes before, 2: minutes now. */
				'value' => sprintf( _n( 'Shortened from %1$s to %2$s minute', 'Shortened from %1$s to %2$s minutes', $quiet['surge_minutes'][1], 'loyal-security' ), number_format_i18n( $quiet['surge_minutes'][0] ), number_format_i18n( $quiet['surge_minutes'][1] ) ),
			);
		}
		if ( ! empty( $quiet['tries'] ) ) {
			$facts[] = array(
				'label' => __( 'Wrong two-factor codes before an urgent alert', 'loyal-security' ),
				/* translators: 1: the number before, 2: the number now. */
				'value' => sprintf( __( 'Raised from %1$s to %2$s', 'loyal-security' ), number_format_i18n( $quiet['tries'][0] ), number_format_i18n( $quiet['tries'][1] ) ),
			);
		}
		if ( ! empty( $quiet['minutes'] ) ) {
			$facts[] = array(
				'label' => __( 'Counting time for wrong two-factor codes', 'loyal-security' ),
				/* translators: 1: minutes before, 2: minutes now. */
				'value' => sprintf( _n( 'Shortened from %1$s to %2$s minute', 'Shortened from %1$s to %2$s minutes', $quiet['minutes'][1], 'loyal-security' ), number_format_i18n( $quiet['minutes'][0] ), number_format_i18n( $quiet['minutes'][1] ) ),
			);
		}
		return $facts;
	}

	/**
	 * Alert emails are on again. What was silenced while they were off was told to nobody, so what is now kept back that
	 * the default settings would email is reported: to the main address, and to the one before if this save changes it.
	 *
	 * @param array<string, mixed> $defaults Default notification settings.
	 * @param array<string, mixed> $old      Notification settings before (defaults applied).
	 * @param array<string, mixed> $new      Notification settings after.
	 */
	private function tell_kept_back( array $defaults, array $old, array $new ): void {
		$quiet = $this->quieter( $defaults, $new );
		if ( ! $quiet ) {
			return;
		}
		$admin = (string) get_option( 'admin_email' );
		$now   = Recipients::from( $new, $admin )[0]['email'];
		$was   = Recipients::from( $old, $admin )[0]['email'];
		foreach ( 0 === strcasecmp( $now, $was ) ? array( $now ) : array( $now, $was ) as $address ) {
			$this->last_alert( $address, '', 'quieter', '', $quiet );
		}
	}

	/**
	 * Whoever stops getting alerts, or gets fewer, is told at the old address; what waits for an address that stops is
	 * sent to it first. The main address is also told when the save leaves safety alerts unsent. One email each.
	 *
	 * @param array<string, mixed> $old    Notification settings before (defaults applied).
	 * @param array<string, mixed> $new    Notification settings after.
	 * @param array<string, mixed> $before Settings tree before.
	 * @param array<string, mixed> $after  Settings tree after.
	 */
	private function tell_old_recipients( array $old, array $new, array $before, array $after ): void {
		$admin = (string) get_option( 'admin_email' );
		$was   = Recipients::from( $old, $admin );
		$is    = Recipients::from( $new, $admin );
		$off   = empty( $new['enabled'] ) || empty( $new['email_enabled'] );
		// Whoever is removed here is still written to in the language chosen for them.
		if ( method_exists( $this->dispatcher, 'keep_languages' ) ) {
			$this->dispatcher->keep_languages( $was );
		}
		$keeps = array_map( 'strtolower', Recipients::addresses( $is ) );
		$lost  = $off ? array() : Recipients::lost( $was, $is, array_keys( Registry::categories() ) );
		$quiet = $off ? array() : $this->quieter( $old, $new );
		$stop  = array();

		// The last alert first, then what is waiting: both to the old address, so a change cannot redirect or erase it,
		// and a mailer that hangs on the second cannot cost the first.
		foreach ( Recipients::addresses( $was ) as $address ) {
			$key  = strtolower( $address );
			$main = 0 === strcasecmp( $address, $was[0]['email'] );
			$less = $main ? $quiet : array();
			if ( $off ) {
				$this->last_alert( $address, '', 'off' );
			} elseif ( ! in_array( $key, $keeps, true ) ) {
				// Only the main address is told where alerts go now.
				$moved = $main && 0 !== strcasecmp( $address, $is[0]['email'] );
				$this->last_alert( $address, $moved ? $is[0]['email'] : '', 'removed', '', $less );
			} elseif ( isset( $lost[ $key ] ) ) {
				$this->last_alert( $address, '', 'fewer', self::describe( $lost[ $key ] ), $less );
				continue; // Still a recipient: what waits stays.
			} else {
				if ( $less ) {
					$this->last_alert( $address, '', 'quieter', '', $less );
				}
				continue;
			}
			$stop[] = $address;
		}

		if ( $stop ) {
			$this->send_pending_as( $before, $after, $stop );
		}
		foreach ( $stop as $address ) {
			$waiting = $this->outbox()->waiting_titles( $address, 5 );
			if ( $waiting ) {
				/* translators: %s: titles of alerts. */
				$this->outbox()->add_to_last( $address, '; ' . sprintf( __( 'Not yet delivered: %s', 'loyal-security' ), implode( ', ', $waiting ) ) );
			}
		}

		// Failure notes of addresses that are no longer recipients (the sends above may have added one).
		if ( get_option( 'loyalsec_mail_failing' ) ) {
			update_option( 'loyalsec_mail_failing', array_intersect_key( (array) get_option( 'loyalsec_mail_failing' ), array_flip( $keeps ) ), false );
		}
	}

	/**
	 * What an address no longer receives, in words.
	 *
	 * @param array<string, string[]> $lost Level => categories.
	 */
	private static function describe( array $lost ): string {
		$names = array(
			'critical' => __( 'Critical alerts', 'loyal-security' ),
			'warning'  => __( 'Warnings', 'loyal-security' ),
			'summary'  => __( 'Summaries and activity', 'loyal-security' ),
		);
		$all   = Registry::categories();
		$parts = array();
		foreach ( $lost as $level => $categories ) {
			$which = count( $categories ) === count( $all )
				? __( 'all categories', 'loyal-security' )
				: implode(
					', ',
					array_map(
						static function ( $category ) use ( $all ) {
							return $all[ $category ]['label'] ?? $category;
						},
						$categories
					)
				);
			$parts[] = ( $names[ $level ] ?? $level ) . ' (' . $which . ')';
		}
		return implode( '; ', $parts );
	}

	/**
	 * Send everything that is held while the settings read as they did before the change.
	 *
	 * @param array<string, mixed> $before Settings tree before.
	 * @param array<string, mixed> $after  Settings tree after.
	 * @param string[]             $only   Addresses that stop getting alerts.
	 */
	private function send_pending_as( array $before, array $after, array $only ): void {
		$settings = \LoyalSecurity\Plugin::instance()->container()->make( 'settings' );
		if ( ! method_exists( $settings, 'refresh_cache' ) ) {
			return;
		}
		$settings->refresh_cache( $after, $before );
		try {
			$this->dispatcher->flush_all( false, $only );
		} finally {
			$settings->refresh_cache( $before, $after );
		}
	}

	/** The last alerts that could not be sent: each to its own old address, whatever the settings say now. */
	private function flush_last( bool $force ): void {
		$outbox = $this->outbox();
		$claim  = $outbox->claim( 'last', null, array(), ! $force );
		foreach ( $claim['rows'] as $row ) {
			$guide          = EventGuide::for_event( 'notifications.recipient_changed', array(), EventCatalog::SEV_CRITICAL );
			$guide['title']  = (string) $row['title'];
			$guide['facts']  = array( array( 'label' => self::when( (string) $row['first_at'] ), 'value' => (string) $row['detail'] ) );
			$guide['custom'] = true;
			if ( $this->dispatcher->send_now( (string) $row['recipient'], 'notifications.recipient_changed', array( 'created_at' => gmdate( 'Y-m-d H:i:s' ) ), EventCatalog::SEV_CRITICAL, $guide, 0 ) ) {
				$outbox->remove( (int) $row['id'] );
				continue;
			}
			$tries = (int) $row['attempts'] + 1;
			if ( strtotime( $row['first_at'] . ' UTC' ) < time() - self::LAST_GIVE_UP ) {
				$outbox->remove( (int) $row['id'] );
				\LoyalSecurity\Plugin::instance()->container()->make( 'logger' )->log( 'notifications.recipient_unreachable', array( 'address' => (string) $row['recipient'], 'tries' => $tries ), EventCatalog::SEV_WARNING );
				continue;
			}
			// Quarter-hourly for the first hour, hourly for some hours, then daily.
			$wait = $tries < 4 ? self::RETRY_WAIT : ( $tries < 10 ? HOUR_IN_SECONDS : DAY_IN_SECONDS );
			$outbox->retry_row( (int) $row['id'], time() + $wait );
		}
	}

	/**
	 * The site's admin address, which is also the main recipient here, is about to change. The old one is told while it
	 * still is the address: that it stops getting alerts, or, listed as a recipient of its own, that it gets fewer.
	 *
	 * @param string $before Address now.
	 * @param string $after  Address to be.
	 * @return bool Whether it stops, so that what waits for it has to be sent now.
	 */
	public function admin_address_changing( string $before, string $after ): bool {
		$others = array_map( 'strtolower', array_column( array_slice( $this->entries(), 1 ), 'email' ) );
		if ( ! in_array( strtolower( $before ), $others, true ) ) {
			$this->last_alert( $before, $after );
			return true;
		}
		$settings = array();
		foreach ( array( 'main_levels', 'main_categories', 'recipients' ) as $key ) {
			$settings[ $key ] = $this->module->get_setting( $key );
		}
		$lost = Recipients::lost( Recipients::from( $settings, $before ), Recipients::from( $settings, $after ), array_keys( Registry::categories() ) );
		if ( isset( $lost[ strtolower( $before ) ] ) ) {
			$this->last_alert( $before, $after, 'fewer', self::describe( $lost[ strtolower( $before ) ] ) );
		}
		return false;
	}

	/**
	 * The one alert that cannot be turned off: the old address learns that it stops getting alerts. Quiet hours, the
	 * mute list and the hourly limit do not apply.
	 *
	 * @param string $old_to Address that received alerts until now.
	 * @param string $new_to Where they go now, or '' when that is not said.
	 * @param string $kind   off, removed, fewer or quieter; '' picks off or removed by $new_to.
	 * @param string $lost   For fewer: what is no longer sent there.
	 * @param array  $quiet  From quieter(): what the same save stops emailing.
	 */
	public function last_alert( string $old_to, string $new_to, string $kind = '', string $lost = '', array $quiet = array() ): void {
		$kind = '' !== $kind ? $kind : ( '' === $new_to ? 'off' : 'removed' );
		if ( '' === $old_to || ! Recipients::valid_main( $old_to ) ) {
			return;
		}
		$this->localized(
			$old_to,
			function () use ( $old_to, $new_to, $kind, $lost, $quiet ) {
				$this->write_last_alert( $old_to, $new_to, $kind, $lost, $quiet );
			}
		);
	}

	private function write_last_alert( string $old_to, string $new_to, string $kind, string $lost, array $quiet ): void {
		$user  = wp_get_current_user();
		$facts = array(
			array(
				'label' => __( 'Changed by', 'loyal-security' ),
				'value' => $user && $user->exists() ? $user->user_login : __( 'No signed-in user', 'loyal-security' ),
			),
		);
		if ( '' !== $new_to ) {
			$facts[] = array( 'label' => __( 'Alerts now go to', 'loyal-security' ), 'value' => $new_to );
		}
		if ( '' !== $lost ) {
			$facts[] = array( 'label' => __( 'No longer sent to this address', 'loyal-security' ), 'value' => $lost );
		}
		$facts          = array_merge( $facts, self::quieter_facts( $quiet ) );
		$type           = 'notifications.recipient_changed';
		$guide          = EventGuide::for_event( $type, array(), EventCatalog::SEV_CRITICAL );
		if ( 'off' === $kind ) {
			$guide['title'] = __( 'Security alerts for this site were turned off', 'loyal-security' );
		} elseif ( 'fewer' === $kind ) {
			$guide['title'] = __( 'This address now receives fewer security alerts for this site', 'loyal-security' );
		} elseif ( 'quieter' === $kind ) {
			$guide['title'] = __( 'Fewer security alerts are now emailed for this site', 'loyal-security' );
		} else {
			$guide['title'] = __( 'This address no longer receives security alerts for this site', 'loyal-security' );
		}
		$guide['facts']  = $facts;
		$guide['custom'] = true;
		$detail          = array();
		foreach ( $facts as $fact ) {
			$detail[] = $fact['label'] . ': ' . $fact['value'];
		}
		// Kept before it is sent, so a mailer that hangs or ends the request cannot lose it.
		$kept = $this->outbox()->add(
			'last',
			$old_to . '|' . $guide['title'] . '|' . implode( '; ', $detail ),
			array(
				'recipient'  => $old_to,
				'event_type' => $type,
				'severity'   => EventCatalog::SEV_CRITICAL,
				'title'      => $guide['title'],
				'detail'     => implode( '; ', $detail ),
			),
			time()
		);
		if ( $kept ) {
			$this->flush_last( false );
		} else {
			$this->dispatcher->send_now( $old_to, $type, array( 'created_at' => gmdate( 'Y-m-d H:i:s' ) ), EventCatalog::SEV_CRITICAL, $guide, 0 );
		}
	}
}
