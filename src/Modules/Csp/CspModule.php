<?php
/**
 * CSP Manager module.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Csp;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Core\AbstractModule;

/**
 * Emits a configurable Content-Security-Policy header on every frontend response.
 * Completely skips wp-admin pages (WordPress core and our own React panel both require
 * unsafe-inline; enforcing CSP there would break the admin UI).
 */
class CspModule extends AbstractModule {

	public function id(): string {
		return 'csp';
	}

	public function title(): string {
		return __( 'CSP Manager', 'loyal-security' );
	}

	/** Cron hook name for the pending-domain notification check. */
	public const CRON_NOTIFY = 'loyalsec_csp_notify_check';

	/** Cron hook name for draining the report spool the Optimized Mode firewall fills (KAN-121). */
	public const CRON_DRAIN = 'loyalsec_csp_drain_reports';

	/** Most spool batches one cron drain works off (the spool holds about 500 reports when full). */
	public const DRAIN_BATCHES = 5;

	/** Allowed `violations_sample` values: report-uri is sent on about 1 in N responses. */
	public const SAMPLE_CHOICES = array( 1, 2, 5, 10, 20, 50, 100 );

	/** Default `violations_sample`. */
	public const SAMPLE_DEFAULT = 10;

	/**
	 * Readiness windows (KAN-137). Report-Only samples about 1 in N page views, so "nothing new for
	 * a day" and "seven days in Report-Only" mean N times fewer looks at the site than they did
	 * when every page view reported. The configured windows are therefore scaled by N (see
	 * {@see readiness()}); the numbers below are the settings' bounds and the ceiling of the scaling.
	 */
	public const QUIET_HOURS_DEFAULT  = 24;
	public const QUIET_HOURS_MIN      = 1;
	public const QUIET_HOURS_MAX      = 168;
	public const ENFORCE_DAYS_DEFAULT = 7;
	public const ENFORCE_DAYS_MIN     = 1;
	public const ENFORCE_DAYS_MAX     = 90;

	/**
	 * The longest quiet period the sampling scale can produce: 14 days. Two full weeks cover every
	 * weekly traffic pattern (a page only visited on Mondays is seen twice); beyond that the owner
	 * would wait weeks for a notice that rarely arrives, and the better answer is a denser sample,
	 * which the screens say.
	 */
	public const QUIET_CAP_HOURS = 336;

	/** Option: when the effective reporting rate (sampling, or logging on/off) last changed. */
	public const SAMPLE_CHANGED_OPTION = 'loyalsec_csp_sample_changed_at';

	/** User meta: pending-domain count at which the user dismissed the CSP notice. */
	private const PENDING_DISMISS_META = 'loyalsec_csp_notice_dismissed_at';

	public function default_settings(): array {
		return array(
			'enabled'              => false, // opt-in; first-time users should scan before enforcing
			'mode'                 => 'report-only', // 'report-only' or 'enforce'
			'presets'              => array(), // enabled preset slugs
			'custom_directives'    => array(), // directive → [extra sources]
			'violations_log'       => true,
			// Report-uri sampling: the policy header carries `report-uri` on about 1 in N frontend
			// Report-Only responses (allowed values: see SAMPLE_CHOICES; 0 = never, same as
			// violations_log off; Enforce mode always reports). Browsers POST one report per violation per page view, and each POST is a
			// full uncached WordPress request, so reporting every response is costly on a busy
			// site. Hit counts in the Violations tab are approximate because of this.
			'violations_sample'    => self::SAMPLE_DEFAULT,
			// Learning-system settings.
			'notify_new_domains'   => true,  // email admin when new external domains appear
			// Hours with no new domains → "ready to apply" notification. Scaled up by the sampling
			// factor in Report-Only (see readiness()); range QUIET_HOURS_MIN..QUIET_HOURS_MAX.
			'cooldown_hours'       => self::QUIET_HOURS_DEFAULT,
			// Days in Report-Only before the panel suggests Enforce (never fewer than the effective
			// quiet period); range ENFORCE_DAYS_MIN..ENFORCE_DAYS_MAX.
			'enforce_ready_days'   => self::ENFORCE_DAYS_DEFAULT,
			// Strict inline protection: tags every inline <script>/<style> with a per-request
			// nonce so modern browsers stop honouring 'unsafe-inline', without breaking older
			// ones (see CspPolicy::build()'s docblock). Off by default — existing sites with CSP
			// already in 'enforce' shouldn't have their inline-script coverage change under them
			// on a plugin update; an admin opts in after (ideally) validating in report-only.
			'nonce_protect_inline' => false,
			// Drops 'unsafe-eval' from script-src. No graceful degrade exists for this one (see
			// CspPolicy::build()) — a real behavior change for anything that calls eval(), so
			// it's opt-in same as the nonce setting, independently of it.
			'strict_eval'          => false,
		) + CspLimits::defaults(); // The report endpoint's limits (KAN-213), each with a range: see CspLimits.
	}

	/**
	 * Hooks that run whether or not the CSP manager is on.
	 */
	public function register_hooks(): void {
		// KAN-184: the Google Analytics service can be switched off in the same save that turns the CSP manager off, so
		// this cannot wait for boot(). After Settings refreshed its copy (priority 0).
		add_action( 'update_option_' . LOYALSEC_OPTION_SETTINGS, array( $this, 'drop_auto_hosts' ), 20, 2 );
		// The spool drain runs with the CSP manager off as well: it then throws away what the firewall spooled before its
		// config caught up (KAN-194). With nothing waiting that costs one option read and two stat calls.
		add_action( self::CRON_DRAIN, array( $this, 'run_drain' ) );
	}

	/**
	 * `update_option_{settings}`: once the Google Analytics service is off, take the Google country sites the plugin
	 * added for it out of the custom sources again (never a source the owner added: see {@see CspAutoHosts}).
	 *
	 * @param mixed $old Previous settings.
	 * @param mixed $new New settings.
	 */
	public function drop_auto_hosts( $old, $new ): void {
		unset( $old );
		try {
			$custom = CspAutoHosts::reconcile( is_array( $new ) && is_array( $new['csp'] ?? null ) ? $new['csp'] : array() );
			if ( null !== $custom ) {
				$this->settings()->set( 'csp', 'custom_directives', $custom ); // Runs this hook once more, which then finds nothing to do.
			}
		} catch ( \Throwable $e ) {
			unset( $e ); // The sources stay as they are; the next save tries again.
		}
	}

	/**
	 * Whether a site with these CSP settings takes violation reports at all (KAN-194): the CSP manager is on, violation
	 * logging is on, and the policy asks browsers to report (Enforce always does; Report-Only unless the sampling is
	 * "never"). When it does not, a report is answered and nothing in it is stored or counted. The same rule decides
	 * whether the Optimized Mode firewall answers reports (FirewallModule::export_csp_report()).
	 *
	 * @param array<string, mixed> $csp The `csp` settings (an absent key takes its default).
	 */
	public static function accepts_reports( array $csp ): bool {
		if ( empty( $csp['enabled'] ) ) {
			return false;
		}
		if ( array_key_exists( 'violations_log', $csp ) && ! $csp['violations_log'] ) {
			return false;
		}
		if ( 'enforce' === ( $csp['mode'] ?? 'report-only' ) ) {
			return true;
		}
		return self::normalise_sample( $csp['violations_sample'] ?? self::SAMPLE_DEFAULT ) > 0;
	}

	public function boot(): void {
		// Register the hourly cron for pending-domain notification checks.
		if ( ! wp_next_scheduled( self::CRON_NOTIFY ) ) {
			wp_schedule_event( time(), 'hourly', self::CRON_NOTIFY );
		}
		add_action( self::CRON_NOTIFY, array( $this, 'run_notify_check' ) );

		// Optimized Mode: the pre-WordPress firewall spools CSP reports to a file (KAN-121); this drains them into the
		// Violations/Pending stores every five minutes. The CSP screens drain too, so what they show is current. The
		// event is only ever scheduled in Optimized Mode; one left behind by a switch back to Standard finds nothing
		// (two stat calls) and still empties a spool that was left over. Deactivator sweeps it with the others. The
		// callback itself is hooked in register_hooks(), so the event still runs while the CSP manager is off.
		if ( 'optimized' === \LoyalSecurity\Setup\PrependInstaller::local_mode() && ! wp_next_scheduled( self::CRON_DRAIN ) ) {
			wp_schedule_event( time() + MINUTE_IN_SECONDS, 'loyalsec_5min', self::CRON_DRAIN );
		}

		// Remember when the reporting rate last changed, whichever screen, REST route or WP-CLI
		// command changed it (see sample_changed_at()).
		add_action( 'update_option_' . LOYALSEC_OPTION_SETTINGS, array( $this, 'on_settings_updated' ), 10, 2 );

		// Show admin notice when there are pending domains to review.
		add_action( 'admin_notices', array( $this, 'maybe_show_pending_notice' ) );
		add_action( 'admin_init', array( $this, 'maybe_dismiss_pending_notice' ) );

		// Never emit CSP headers on wp-admin pages — WP core and the plugin's own React app
		// require unsafe-inline for styles and scripts; enforcing CSP there breaks the admin UI.
		if ( is_admin() ) {
			return;
		}

		add_action( 'send_headers', array( $this, 'emit_header' ), 5 );

		if ( (bool) $this->setting( 'nonce_protect_inline', false ) ) {
			( new CspInlineTagger() )->register();
		}
	}

	/**
	 * Build and send the CSP header.
	 * Priority 5 so it runs before most other send_headers callbacks.
	 */
	public function emit_header(): void {
		if ( headers_sent() ) {
			return;
		}

		try {
			$line = $this->header_line();
			header( $line[0] . ': ' . $line[1] );
		} catch ( \Throwable $e ) {
			// Silently fail rather than break the site's frontend.
		}
	}

	/**
	 * Whether the Optimized Mode firewall copy that ran on THIS request answers CSP reports itself and
	 * samples them per report (KAN-121). The copy says so by defining the constant when the config it loaded
	 * carries `csp_report`; a copy without that step (an older one, or Standard Mode) never does, and then the
	 * page header and the REST handler behave exactly as before.
	 */
	/** Query parameter on a report address whose page was not sampled when it was generated. */
	public const EARLY_MARK = 'ls_es';

	public static function early_report_active(): bool {
		return defined( 'LOYALSEC_WAF_CSP_REPORT_EARLY' ) && true === (bool) constant( 'LOYALSEC_WAF_CSP_REPORT_EARLY' );
	}

	/**
	 * Cron callback and screen trigger: move the spooled reports into the stores.
	 */
	public function run_drain(): void {
		try {
			// The cron run works the spool off completely (a few batches inside a time budget), not one batch: on a busy
			// site 200 reports per five minutes could fall behind and leave the spool full (KAN-194).
			( new \LoyalSecurity\Rest\Controllers\CspController( $this->container ) )->drain_spool( self::DRAIN_BATCHES );
		} catch ( \Throwable $e ) {
			unset( $e ); // A spool that cannot be read waits for the next run.
		}
	}

	/**
	 * The header name and value for this response.
	 *
	 * `report-uri` is added only when violation logging is on AND, in Report-Only mode, this
	 * response is one of the sampled 1-in-N draws ({@see sample_hit()}). Enforce mode always
	 * reports. Everything else about the header is identical to an unsampled response.
	 *
	 * When the Optimized Mode firewall answers reports itself ({@see early_report_active()}) there is no draw
	 * here: the header always carries `report-uri` and the firewall keeps 1 in N per report. A draw made when
	 * the page is generated would be frozen by any page cache (a cached page with the header makes every
	 * visitor report, one without makes none).
	 *
	 * @param callable|null $rng Random-integer source, `fn( int $min, int $max ): int` (tests).
	 * @return array{0:string, 1:string} Header name, header value.
	 */
	public function header_line( ?callable $rng = null ): array {
		$policy = $this->build_policy();

		$mode = $this->setting( 'mode', 'report-only' );
		// Sampling applies in Report-Only only. In Enforce mode a report means a resource really was
		// blocked, so every violation is reported (the endpoint's own throttle still protects the server).
		$sample = 'enforce' === $mode ? 1 : self::normalise_sample( $this->setting( 'violations_sample', self::SAMPLE_DEFAULT ) );
		if ( (bool) $this->setting( 'violations_log', true ) && ( ( $sample > 0 && self::early_report_active() ) || self::sample_hit( $sample, $rng ) ) ) {
			$report_uri = rest_url( LOYALSEC_REST_NAMESPACE . '/csp/report' );
			// A page that carries no page-view draw says so in its report address (KAN-121): whatever answers the report
			// later, even after Optimized Mode was switched off while this page sat in a cache, then knows the sampling
			// is still to be done per report.
			if ( $sample > 1 && self::early_report_active() ) {
				$report_uri = add_query_arg( self::EARLY_MARK, '1', $report_uri );
			}
			$policy .= '; report-uri ' . $report_uri;
		}

		return array(
			'enforce' === $mode ? 'Content-Security-Policy' : 'Content-Security-Policy-Report-Only',
			$policy,
		);
	}

	/**
	 * Clean a stored or submitted `violations_sample` value.
	 *
	 * Absent, empty or non-numeric values give the default; 0 stays 0 (never report); a negative
	 * number gives the default; anything above the largest choice is clamped to it, and a value
	 * between two choices snaps to the nearest one (the lower on a tie).
	 *
	 * @param mixed $value Raw value.
	 */
	public static function normalise_sample( $value ): int {
		if ( is_bool( $value ) || null === $value || ! is_numeric( $value ) ) {
			return self::SAMPLE_DEFAULT;
		}
		$n = (int) round( (float) $value );
		if ( $n < 0 ) {
			return self::SAMPLE_DEFAULT;
		}
		if ( 0 === $n ) {
			return 0;
		}
		$best = self::SAMPLE_CHOICES[0];
		foreach ( self::SAMPLE_CHOICES as $choice ) {
			if ( abs( $choice - $n ) < abs( $best - $n ) ) {
				$best = $choice;
			}
		}
		return $best;
	}

	/**
	 * Whether this response is one of the 1-in-N sampled ones. Stateless: one cheap random draw
	 * per response, no file, cache or database read.
	 *
	 * @param int           $n   Sample denominator (0 = never; 1 = always).
	 * @param callable|null $rng `fn( int $min, int $max ): int`; defaults to random_int().
	 */
	public static function sample_hit( int $n, ?callable $rng = null ): bool {
		if ( $n <= 0 ) {
			return false;
		}
		if ( 1 === $n ) {
			return true;
		}
		if ( null !== $rng ) {
			return 1 === (int) $rng( 1, $n );
		}
		try {
			return 1 === random_int( 1, $n );
		} catch ( \Throwable $e ) {
			return true; // No random source: report rather than silently never reporting.
		}
	}

	/**
	 * Whether a submitted readiness window is a usable number (not junk). Booleans, arrays, null,
	 * empty strings, non-numeric text and infinities are not.
	 *
	 * @param mixed $value Raw value.
	 */
	public static function is_window_input( $value ): bool {
		return ! is_bool( $value ) && is_numeric( $value ) && is_finite( (float) $value );
	}

	/**
	 * Clean a stored or submitted `cooldown_hours` value: junk gives the default, anything else is
	 * rounded and clamped to QUIET_HOURS_MIN..QUIET_HOURS_MAX (so never 0).
	 *
	 * @param mixed $value Raw value.
	 */
	public static function normalise_quiet_hours( $value ): int {
		return self::clamp_window( $value, self::QUIET_HOURS_MIN, self::QUIET_HOURS_MAX, self::QUIET_HOURS_DEFAULT );
	}

	/**
	 * Clean a stored or submitted `enforce_ready_days` value (see {@see normalise_quiet_hours()}).
	 *
	 * @param mixed $value Raw value.
	 */
	public static function normalise_enforce_days( $value ): int {
		return self::clamp_window( $value, self::ENFORCE_DAYS_MIN, self::ENFORCE_DAYS_MAX, self::ENFORCE_DAYS_DEFAULT );
	}

	/**
	 * Round and clamp a window value; junk gives the default.
	 *
	 * @param mixed $value   Raw value.
	 * @param int   $min     Smallest allowed.
	 * @param int   $max     Largest allowed.
	 * @param int   $default Value for junk.
	 */
	private static function clamp_window( $value, int $min, int $max, int $default ): int {
		if ( ! self::is_window_input( $value ) ) {
			return $default;
		}
		$n = round( (float) $value );
		if ( $n < $min ) {
			return $min;
		}
		if ( $n > $max ) {
			return $max;
		}
		return (int) $n;
	}

	/**
	 * The readiness windows that actually apply, given the settings. Pure function of its arguments:
	 * nothing is read, so it costs nothing and can run anywhere (never on the request path).
	 *
	 * Report-Only sends `report-uri` on about 1 in N page views, so a violation that happens on a
	 * rarely loaded page is seen N times less often than before sampling. To keep the same expected
	 * number of looks, the quiet period is multiplied by N: N = 1 gives exactly the configured
	 * hours, 1 in 10 gives ten times as many. The product is capped at QUIET_CAP_HOURS (and is never
	 * below the configured value). The "ready to enforce" gate waits at least as many days as the
	 * effective quiet period, so it never fires before the "ready to apply" notice could. Enforce
	 * mode always reports (N = 1) and keeps the configured windows. When nothing is reported
	 * (Report-Only with sampling off or logging off) nothing is learned, so there is no effective
	 * window and nothing may be called ready.
	 *
	 * @param string $mode         'report-only' or 'enforce'.
	 * @param bool   $log          The `violations_log` setting.
	 * @param mixed  $sample       The `violations_sample` setting (0 = never report).
	 * @param mixed  $quiet_hours  The `cooldown_hours` setting.
	 * @param mixed  $enforce_days The `enforce_ready_days` setting.
	 * @return array{learning:bool, sampled:bool, factor:int, cooldown_hours:int, cooldown_hours_effective:?int, cooldown_capped:bool, enforce_ready_days:int, enforce_ready_days_effective:?int}
	 */
	public static function readiness( string $mode, bool $log, $sample, $quiet_hours, $enforce_days ): array {
		$quiet   = self::normalise_quiet_hours( $quiet_hours );
		$days    = self::normalise_enforce_days( $enforce_days );
		$enforce = 'enforce' === $mode;
		$n       = self::normalise_sample( $sample );
		$factor  = $enforce ? 1 : max( 1, $n );
		$learn   = $enforce || ( $log && $n > 0 );
		$scaled  = $quiet * $factor;
		$eff     = $learn ? max( $quiet, min( $scaled, self::QUIET_CAP_HOURS ) ) : null;

		return array(
			'learning'                     => $learn,
			'sampled'                      => $learn && $factor > 1,
			'factor'                       => $factor,
			'cooldown_hours'               => $quiet,
			'cooldown_hours_effective'     => $eff,
			'cooldown_capped'              => $learn && $eff < $scaled,
			'enforce_ready_days'           => $days,
			'enforce_ready_days_effective' => $learn ? max( $days, (int) ceil( $eff / 24 ) ) : null,
		);
	}

	/**
	 * How often a CSP settings array reports: the sampling denominator, or 0 when logging is off or
	 * sampling is off.
	 *
	 * @param array<string, mixed> $csp The `csp` part of the stored settings (defaults apply to absent keys).
	 */
	public static function reporting_rate( array $csp ): int {
		$log = array_key_exists( 'violations_log', $csp ) ? (bool) $csp['violations_log'] : true;
		return $log ? self::normalise_sample( $csp['violations_sample'] ?? self::SAMPLE_DEFAULT ) : 0;
	}

	/**
	 * `update_option_{settings}`: stamp the moment the reporting rate changed. Saving the same rate
	 * again, or changing anything else, leaves the stamp alone.
	 *
	 * @param mixed $old Previous settings.
	 * @param mixed $new New settings.
	 */
	public function on_settings_updated( $old, $new ): void {
		$before = self::reporting_rate( is_array( $old ) && is_array( $old['csp'] ?? null ) ? $old['csp'] : array() );
		$after  = self::reporting_rate( is_array( $new ) && is_array( $new['csp'] ?? null ) ? $new['csp'] : array() );
		if ( $before !== $after ) {
			update_option( self::SAMPLE_CHANGED_OPTION, time(), false );
		}
	}

	/**
	 * Unix time the effective reporting rate last changed (0 = never). A rate that rises (1 in 100
	 * to every page view) must not be credited with the sparse days before it, so the quiet period
	 * and the enforce gate count from this moment when it is later than the start of the mode.
	 */
	public static function sample_changed_at(): int {
		return (int) get_option( self::SAMPLE_CHANGED_OPTION, 0 );
	}

	/**
	 * The readiness windows for the current settings.
	 *
	 * @return array<string, mixed> See {@see readiness()}.
	 */
	public function current_readiness(): array {
		return self::readiness(
			(string) $this->setting( 'mode', 'report-only' ),
			(bool) $this->setting( 'violations_log', true ),
			$this->setting( 'violations_sample', self::SAMPLE_DEFAULT ),
			$this->setting( 'cooldown_hours', self::QUIET_HOURS_DEFAULT ),
			$this->setting( 'enforce_ready_days', self::ENFORCE_DAYS_DEFAULT )
		);
	}

	/**
	 * Build the policy string from current settings.
	 */
	public function build_policy(): string {
		$nonce = (bool) $this->setting( 'nonce_protect_inline', false ) ? CspNonce::value() : '';
		return CspPolicy::build(
			array(
				'presets'           => (array) $this->setting( 'presets', array() ),
				'custom_directives' => (array) $this->setting( 'custom_directives', array() ),
			),
			$nonce,
			(bool) $this->setting( 'strict_eval', false )
		);
	}

	/**
	 * Return a scanner instance.
	 */
	public function scanner(): CspScanner {
		return new CspScanner();
	}

	/* ------------------------------------------------------------------ */
	/* Learning-system: notification cron                                   */
	/* ------------------------------------------------------------------ */

	/**
	 * Hourly cron callback: decide whether to email the admin about pending domains.
	 *
	 * Two triggers:
	 *   (a) New domains arrived since the last notification → send "new resources" alert
	 *       (throttled to at most once per hour).
	 *   (b) Cooldown elapsed with no new domains AND there are still pending entries →
	 *       send "policy is stable and ready to apply" alert.
	 */
	public function run_notify_check(): void {
		// Entries the policy already allows (a service switched on later, a source added from the violation log, a
		// wildcard) are settled first, so the email, the dashboard badge and the Pro watcher do not count them until
		// someone opens the CSP screen (KAN-185). Read-only towards the policy: nothing is added to it here.
		try {
			( new \LoyalSecurity\Rest\Controllers\CspController( $this->container ) )->settle_covered_pending();
		} catch ( \Throwable $e ) {
			unset( $e ); // The counts stay as they are until the next run or the screen.
		}

		if ( ! $this->setting( 'notify_new_domains', true ) ) {
			return;
		}

		$store   = new CspPendingStore();
		$pending = $store->count_pending();

		if ( $pending === 0 ) {
			return;
		}

		$now           = time();
		$last_new      = $store->last_new_ts();
		$last_notified = $store->last_notified_ts();
		// The quiet period follows the Report-Only sampling rate (see readiness()): with 1 in 10
		// page views reporting, "no new domains for 24 hours" is 10 times too little evidence.
		$ready    = $this->current_readiness();
		$cooldown = (int) ( $ready['cooldown_hours_effective'] ?? $ready['cooldown_hours'] ) * 3600;
		// A rate that went up recently has no sparse history to count (Report-Only only).
		$rate_changed = 'enforce' === $this->setting( 'mode', 'report-only' ) ? 0 : self::sample_changed_at();

		$send_new      = $store->has_new_flag() && ( $last_notified + 3600 ) < $now;
		// Nothing is reported while sampling or logging is off, so a quiet spell proves nothing.
		$send_cooldown = $ready['learning']
			&& ! $store->has_new_flag()
			&& $last_new > 0
			&& ( $last_new + $cooldown ) < $now
			&& ( $last_notified + $cooldown ) < $now
			&& ( $rate_changed + $cooldown ) < $now;

		if ( ! $send_new && ! $send_cooldown ) {
			return;
		}

		$this->send_pending_email( $pending, $send_cooldown, $ready );
		$store->clear_new_flag();
	}

	/**
	 * Email the admin about pending CSP domains.
	 *
	 * @param int  $count      Number of pending domains.
	 * @param bool $is_stable  True → "ready to apply" message; false → "new resources" message.
	 * @param array<string, mixed>|null $ready The readiness windows ({@see readiness()}); read from the settings when omitted.
	 */
	private function send_pending_email( int $count, bool $is_stable, ?array $ready = null ): void {
		$to    = (string) get_option( 'admin_email' );
		$blog  = wp_strip_all_tags( (string) get_option( 'blogname' ) );
		$url   = esc_url( (string) admin_url( 'admin.php?page=loyal-security#/csp' ) );
		$ready = $ready ?? $this->current_readiness();
		// The hours the quiet period really lasted (scaled by the sampling rate in Report-Only).
		$hours = (int) ( $ready['cooldown_hours_effective'] ?? $ready['cooldown_hours'] );

		// The <strong> tags are added after escaping, so translators keep them as written.
		$strong = static function ( string $text ): string {
			return str_replace( array( '&lt;strong&gt;', '&lt;/strong&gt;' ), array( '<strong>', '</strong>' ), esc_html( $text ) );
		};

		if ( $is_stable ) {
			$subject = sprintf(
				/* translators: 1: site name, 2: number of resources. */
				_n( '[%1$s] CSP policy ready to apply — %2$d resource domain pending', '[%1$s] CSP policy ready to apply — %2$d resource domains pending', $count, 'loyal-security' ),
				$blog,
				$count
			);
			$intro   = '<p>' . $strong(
				sprintf(
					/* translators: %d: number of external resources. Keep the <strong> tags. */
					_n( 'Your Content Security Policy monitor has been collecting data and detected <strong>%d external resource domain</strong> that needs review.', 'Your Content Security Policy monitor has been collecting data and detected <strong>%d external resource domains</strong> that need review.', $count, 'loyal-security' ),
					$count
				)
			) . ' ' . $strong(
				sprintf(
					/* translators: %d: number of hours. Keep the <strong> tags. */
					_n( 'No new resources have appeared for <strong>%d hour</strong>, which means the policy is stable and ready to enforce.', 'No new resources have appeared for <strong>%d hours</strong>, which means the policy is stable and ready to enforce.', $hours, 'loyal-security' ),
					$hours
				)
			) . '</p>';
			if ( ! empty( $ready['sampled'] ) ) {
				// Only while sampling: with every page view reporting, the email is unchanged.
				$intro .= '<p>' . esc_html(
					sprintf(
						/* translators: %d: sampling denominator; reports are sent on about one page view in this many. */
						__( 'This result rests on sampled page views: reports are sent from about 1 in %d page views, so a resource on a page that few people visit may not have been seen yet. For a faster and more complete check, choose “every page view” under “Send reports from” in the CSP settings.', 'loyal-security' ),
						(int) $ready['factor']
					)
				) . '</p>';
			}
		} else {
			$subject = sprintf(
				/* translators: 1: site name, 2: number of resources. */
				_n( '[%1$s] CSP monitor: %2$d new external resource domain detected', '[%1$s] CSP monitor: %2$d new external resource domains detected', $count, 'loyal-security' ),
				$blog,
				$count
			);
			$intro   = '<p>' . $strong(
				sprintf(
					/* translators: %d: number of external resources. Keep the <strong> tags. */
					_n( 'Loyal Security detected <strong>%d external resource domain</strong> on your site that is not yet reviewed in your Content Security Policy.', 'Loyal Security detected <strong>%d external resource domains</strong> on your site that are not yet reviewed in your Content Security Policy.', $count, 'loyal-security' ),
					$count
				)
			) . '</p>';
		}

		$body = '<html><body style="font-family:sans-serif;color:#222;max-width:600px;margin:auto;">'
			. '<h2 style="border-left:4px solid #0073aa;padding-left:12px;">' . esc_html__( 'Loyal Security — CSP Monitor', 'loyal-security' ) . '</h2>'
			. $intro
			. '<p>' . esc_html__( 'Open the CSP Manager to approve resources you want to allow or dismiss ones you want to keep blocked:', 'loyal-security' ) . '</p>'
			. '<p><a href="' . $url . '" style="background:#0073aa;color:#fff;padding:8px 18px;text-decoration:none;border-radius:4px;display:inline-block;">' . esc_html__( 'Review Pending Resources →', 'loyal-security' ) . '</a></p>'
			. '<p style="font-size:11px;color:#999;margin-top:28px;">' . sprintf(
				/* translators: %s: link to the site. */
				esc_html__( 'Sent by Loyal Security on %s.', 'loyal-security' ),
				'<a href="' . esc_url( (string) home_url() ) . '">' . esc_html( $blog ) . '</a>'
			) . ' '
			. '<a href="' . esc_url( (string) admin_url( 'admin.php?page=loyal-security#/csp' ) ) . '">' . esc_html__( 'Manage CSP settings', 'loyal-security' ) . '</a></p>'
			. '</body></html>';

		// Marked as the plugin's own, so that the watch on the site's mail leaves it alone.
		if ( method_exists( '\\LoyalSecurity\\Modules\\Notifications\\EmailLayout', 'send_own' ) ) {
			\LoyalSecurity\Modules\Notifications\EmailLayout::send_own( $to, $subject, $body, array( 'Content-Type: text/html; charset=UTF-8' ) );
		} else {
			wp_mail( $to, $subject, $body, array( 'Content-Type: text/html; charset=UTF-8' ) );
		}
	}

	/* ------------------------------------------------------------------ */
	/* Learning-system: admin notice                                        */
	/* ------------------------------------------------------------------ */

	/**
	 * Show a dismissible admin notice when there are pending domains to review.
	 * Only shown to admins and only when the current screen isn't already the plugin page.
	 */
	public function maybe_show_pending_notice(): void {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		// Dashboard and Plugins screens only (the CSP screen itself lists pending domains).
		if ( ! \LoyalSecurity\Admin\Notices::on_overview_screen() ) {
			return;
		}

		$count = ( new CspPendingStore() )->count_pending();
		if ( $count === 0 ) {
			return;
		}

		// Dismissed by this user at this count or higher: stay quiet until more domains arrive.
		if ( (int) get_user_meta( get_current_user_id(), self::PENDING_DISMISS_META, true ) >= $count ) {
			return;
		}

		$dismiss = wp_nonce_url( add_query_arg( 'loyalsec_dismiss_csp_pending', (string) $count ), 'loyalsec_dismiss_csp_pending' );

		// Says so when the list rests on sampled page views (Report-Only, 1 in N).
		$ready  = $this->current_readiness();
		$sample = '';
		if ( ! empty( $ready['sampled'] ) ) {
			$sample = ' ' . sprintf(
				/* translators: %d: sampling denominator; reports are sent on about one page view in this many. */
				__( 'This list rests on sampled page views (about 1 in %d), so it may be incomplete. Choose “every page view” in the CSP settings for a faster, more complete check.', 'loyal-security' ),
				(int) $ready['factor']
			);
		}
		printf(
			'<div class="notice loyalsec-notice notice-warning"><p><strong>%1$s</strong> %2$s%7$s <a href="%3$s">%4$s</a> <a href="%5$s" class="button-link">%6$s</a></p></div>',
			esc_html__( 'Loyal Security CSP Monitor:', 'loyal-security' ),
			esc_html(
				sprintf(
					/* translators: %d: number of external resource domains awaiting review. */
					_n( '%d external resource domain is pending review.', '%d external resource domains are pending review.', $count, 'loyal-security' ),
					$count
				)
			),
			esc_url( admin_url( 'admin.php?page=loyal-security#/csp' ) ),
			esc_html__( 'Review and approve →', 'loyal-security' ),
			esc_url( $dismiss ),
			esc_html__( 'Dismiss', 'loyal-security' ),
			esc_html( $sample )
		);
	}

	/**
	 * Record the pending count at which the current user dismissed the CSP notice.
	 */
	public function maybe_dismiss_pending_notice(): void {
		if ( empty( $_GET['loyalsec_dismiss_csp_pending'] ) || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		check_admin_referer( 'loyalsec_dismiss_csp_pending' );
		update_user_meta( get_current_user_id(), self::PENDING_DISMISS_META, absint( wp_unslash( $_GET['loyalsec_dismiss_csp_pending'] ) ) );
	}
}
