<?php
/**
 * CSP Manager REST controller.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Rest\Controllers;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Rest\AbstractController;
use LoyalSecurity\Modules\Csp\CspAutoHosts;
use LoyalSecurity\Modules\Csp\CspModule;
use LoyalSecurity\Modules\Csp\CspPolicy;
use LoyalSecurity\Modules\Csp\CspNonce;
use LoyalSecurity\Modules\Csp\CspLimits;
use LoyalSecurity\Modules\Csp\CspPendingStore;
use LoyalSecurity\Modules\Csp\CspReportSpool;
use LoyalSecurity\Modules\Csp\CspReportThrottle;
use LoyalSecurity\Modules\Csp\CspViolationStore;
use LoyalSecurity\Modules\Firewall\BanStore;
use LoyalSecurity\Modules\Firewall\IpResolver;
use LoyalSecurity\Plugin;
use WP_REST_Request;
use WP_REST_Response;
use WP_Error;

/**
 * Endpoints:
 *   GET    /csp/policy           — return current settings + compiled header preview + presets list.
 *   POST   /csp/policy           — save settings.
 *   GET    /csp/presets          — list all available presets (label, icon).
 *   POST   /csp/scan             — trigger a frontend resource scan; returns domains + suggested presets.
 *   GET    /csp/scan             — return last cached scan result.
 *   POST   /csp/report           — CSP violation report receiver (public, no auth).
 *   GET    /csp/violations       — list violation reports, grouped + filterable + paginated.
 *   DELETE /csp/violations       — clear the violation log.
 *   POST   /csp/violations/allow — add a violation's blocked source directly into the active policy.
 *   POST   /csp/violations/allow-all — add every listed host source at once (preview first); keywords and schemes are left for one-by-one review.
 */
class CspController extends AbstractController {

	public function register_routes(): void {
		$ns = $this->namespace();

		register_rest_route( $ns, '/csp/policy', array(
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'get_policy' ),
				'permission_callback' => array( $this, 'permission_check' ),
			),
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'save_policy' ),
				'permission_callback' => array( $this, 'permission_check' ),
			),
		) );

		register_rest_route( $ns, '/csp/presets', array(
			'methods'             => 'GET',
			'callback'            => array( $this, 'get_presets' ),
			'permission_callback' => array( $this, 'permission_check' ),
		) );

		register_rest_route( $ns, '/csp/scan', array(
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'get_scan' ),
				'permission_callback' => array( $this, 'permission_check' ),
			),
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'run_scan' ),
				'permission_callback' => array( $this, 'permission_check' ),
			),
		) );

		// Public — browsers POST CSP violation reports here without auth.
		register_rest_route( $ns, '/csp/report', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'receive_report' ),
			'permission_callback' => '__return_true',
		) );
		// WordPress decodes a JSON body while it validates the request, BEFORE the handler runs, so the size cap has to
		// be enforced one step earlier (KAN-126). Added once however many times the routes are registered.
		if ( ! has_filter( 'rest_pre_dispatch', array( $this, 'cap_report_body' ) ) ) {
			add_filter( 'rest_pre_dispatch', array( $this, 'cap_report_body' ), 10, 3 );
		}

		register_rest_route( $ns, '/csp/violations', array(
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'get_violations' ),
				'permission_callback' => array( $this, 'permission_check' ),
			),
			array(
				'methods'             => 'DELETE',
				'callback'            => array( $this, 'clear_violations' ),
				'permission_callback' => array( $this, 'permission_check' ),
			),
		) );

		register_rest_route( $ns, '/csp/violations/allow', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'allow_violation' ),
			'permission_callback' => array( $this, 'permission_check' ),
		) );

		register_rest_route( $ns, '/csp/violations/allow-all', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'allow_all_violations' ),
			'permission_callback' => array( $this, 'permission_check' ),
		) );

		// Pending-domain learning system endpoints.
		register_rest_route( $ns, '/csp/pending', array(
			'methods'             => 'GET',
			'callback'            => array( $this, 'get_pending' ),
			'permission_callback' => array( $this, 'permission_check' ),
		) );

		register_rest_route( $ns, '/csp/pending/approve', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'approve_pending' ),
			'permission_callback' => array( $this, 'permission_check' ),
		) );

		register_rest_route( $ns, '/csp/pending/dismiss', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'dismiss_pending' ),
			'permission_callback' => array( $this, 'permission_check' ),
		) );

		register_rest_route( $ns, '/csp/pending/clear', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'clear_pending' ),
			'permission_callback' => array( $this, 'permission_check' ),
		) );

		// Codebase (PHP/JS file) scan — separate from the HTML page scan.
		register_rest_route( $ns, '/csp/codebase-scan', array(
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'get_codebase_scan' ),
				'permission_callback' => array( $this, 'permission_check' ),
			),
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'run_codebase_scan' ),
				'permission_callback' => array( $this, 'permission_check' ),
			),
		) );
	}

	/* ------------------------------------------------------------------ */
	/* Handlers                                                             */
	/* ------------------------------------------------------------------ */

	/** Standalone option (not folded into the Settings blob — same reasoning as
	 *  UnderAttackMode's options: cheap to read every request, and Settings has no
	 *  built-in change-history for us to derive this from otherwise). */
	private const MODE_CHANGED_AT_OPTION = 'loyalsec_csp_mode_changed_at';

	/* The days in Report-Only before we suggest Enforce (default 7, matching Wordfence's Learning
	 * Mode window) are the `enforce_ready_days` setting, scaled by the Report-Only sampling rate:
	 * see CspModule::readiness(). */

	/** CSP3 fetch directives this policy never defines explicitly, mapped to the ancestor
	 *  directive it does — see the comment in allow_violation() for why this mapping exists. */
	/**
	 * Directives whose sources "Add all to CSP" may add. Script, frame, worker, object and the like are
	 * never bulk-added: a violation report can be forged, so those need an individual decision.
	 */
	private const BULK_DIRECTIVES = array( 'img-src', 'font-src', 'media-src', 'connect-src', 'manifest-src', 'style-src' );

	/** Most sources one "Add all to CSP" press adds, so the owner can read every one of them. */
	private const MAX_BULK_ITEMS = 50;

	/** Most Google country sites added automatically per directive (the owner can add more by hand). */
	private const MAX_AUTO_GOOGLE_HOSTS = 40;

	private const DIRECTIVE_FALLBACK = array(
		'script-src-elem' => 'script-src',
		'script-src-attr' => 'script-src',
		'style-src-elem'  => 'style-src',
		'style-src-attr'  => 'style-src',
	);

	public function get_policy(): WP_REST_Response {
		$this->drain_spool(); // What the firewall spooled since the last run, so the counts below are current.
		$module   = $this->csp_module();
		$settings = $this->container->make( 'settings' );
		$mode     = (string) $settings->get( 'csp', 'mode', 'report-only' );

		$changed_at        = (int) get_option( self::MODE_CHANGED_AT_OPTION, 0 );
		$days_in_mode      = $changed_at ? (int) floor( ( time() - $changed_at ) / DAY_IN_SECONDS ) : null;
		$violations_since  = $changed_at ? ( new CspViolationStore() )->count_since( $changed_at ) : null;

		// The windows follow the sampling rate (KAN-137). Evidence counts from the later of the mode
		// change and the last change of the reporting rate, so a rate that rose does not inherit
		// the sparse days before it.
		$log       = (bool) $settings->get( 'csp', 'violations_log', true );
		$sample    = CspModule::normalise_sample( $settings->get( 'csp', 'violations_sample', CspModule::SAMPLE_DEFAULT ) );
		$readiness = CspModule::readiness(
			$mode,
			$log,
			$sample,
			$settings->get( 'csp', 'cooldown_hours', CspModule::QUIET_HOURS_DEFAULT ),
			$settings->get( 'csp', 'enforce_ready_days', CspModule::ENFORCE_DAYS_DEFAULT )
		);
		$evidence_from    = $changed_at ? max( $changed_at, CspModule::sample_changed_at() ) : 0;
		$evidence_days    = $evidence_from ? (int) floor( ( time() - $evidence_from ) / DAY_IN_SECONDS ) : null;
		$ready_to_enforce = 'report-only' === $mode
			&& $readiness['learning']
			&& null !== $evidence_days
			&& $evidence_days >= (int) $readiness['enforce_ready_days_effective'];

		return $this->ok( array(
			'enabled'                    => (bool) $settings->get( 'csp', 'enabled', false ),
			'mode'                       => $mode,
			'presets'                    => (array) $settings->get( 'csp', 'presets', array() ),
			'custom_directives'          => (array) $settings->get( 'csp', 'custom_directives', array() ),
			'violations_log'             => (bool) $settings->get( 'csp', 'violations_log', true ),
			'violations_sample'          => $sample,
			'nonce_protect_inline'       => (bool) $settings->get( 'csp', 'nonce_protect_inline', false ),
			'strict_eval'                => (bool) $settings->get( 'csp', 'strict_eval', false ),
			'cooldown_hours'             => $readiness['cooldown_hours'],
			'enforce_ready_days'         => $readiness['enforce_ready_days'],
			'preview'                    => $module ? $module->build_policy() : '',
			'presets_list'               => CspPolicy::presets_list(),
			'report_uri'                 => rest_url( LOYALSEC_REST_NAMESPACE . '/csp/report' ),
			'mode_changed_at'            => $changed_at ?: null,
			'days_in_current_mode'       => $days_in_mode,
			'violations_since_mode_change' => $violations_since,
			'ready_to_enforce'           => $ready_to_enforce,
			// Effective values (scaled by the sampling rate); null while nothing is being reported.
			'ready_to_enforce_days'      => $readiness['enforce_ready_days_effective'],
			'cooldown_hours_effective'   => $readiness['cooldown_hours_effective'],
			'cooldown_capped'            => $readiness['cooldown_capped'],
			'readiness_learning'         => $readiness['learning'],
			'readiness_sampled'          => $readiness['sampled'],
			'sample_factor'              => $readiness['factor'],
			// The report limits (KAN-213): value, default, range, unit and whether a filter changes the saved value.
			'report_limits'              => CspLimits::describe(),
			'readiness_limits'           => array(
				'cooldown_hours'     => array( CspModule::QUIET_HOURS_MIN, CspModule::QUIET_HOURS_MAX ),
				'enforce_ready_days' => array( CspModule::ENFORCE_DAYS_MIN, CspModule::ENFORCE_DAYS_MAX ),
				'cooldown_cap_hours' => CspModule::QUIET_CAP_HOURS,
			),
		) );
	}

	public function save_policy( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		$settings = $this->container->make( 'settings' );

		// The readiness windows: absent keeps what is stored, a number is rounded and clamped (never
		// 0), anything else is refused before a single setting is written.
		$windows = array();
		foreach ( array(
			'cooldown_hours'     => CspModule::QUIET_HOURS_DEFAULT,
			'enforce_ready_days' => CspModule::ENFORCE_DAYS_DEFAULT,
		) as $key => $default ) {
			$raw = $request->get_param( $key );
			if ( null === $raw ) {
				$raw = $settings->get( 'csp', $key, $default );
			} elseif ( ! CspModule::is_window_input( $raw ) ) {
				return $this->fail( 'invalid_' . $key, __( 'The readiness periods must be whole numbers of hours or days.', 'loyal-security' ), 400 );
			}
			$windows[ $key ] = 'cooldown_hours' === $key ? CspModule::normalise_quiet_hours( $raw ) : CspModule::normalise_enforce_days( $raw );
		}

		// The report limits: absent keeps what is stored; a number is rounded and kept inside its range; anything else is
		// refused before a single setting is written.
		$limits    = array();
		$submitted = $request->get_param( 'report_limits' );
		if ( null !== $submitted && ! is_array( $submitted ) ) {
			return $this->fail( 'invalid_report_limits', __( 'The report limits must be whole numbers.', 'loyal-security' ), 400 );
		}
		foreach ( (array) $submitted as $key => $raw ) {
			if ( ! CspLimits::is_limit( (string) $key ) ) {
				continue;
			}
			if ( ! CspLimits::is_input( $raw ) ) {
				return $this->fail( 'invalid_' . $key, __( 'The report limits must be whole numbers.', 'loyal-security' ), 400 );
			}
			$limits[ (string) $key ] = CspLimits::clamp( (string) $key, $raw );
		}

		$enabled  = (bool) $request->get_param( 'enabled' );
		$mode     = in_array( $request->get_param( 'mode' ), array( 'enforce', 'report-only' ), true )
			? $request->get_param( 'mode' ) : 'report-only';

		// Only stamp the change-timestamp when the effective mode actually moves (Off counts
		// as its own state here) — a re-save with the same mode (e.g. toggling a preset) must
		// not reset the "days in this mode" clock.
		$previous_mode      = (string) $settings->get( 'csp', 'mode', 'report-only' );
		$previous_enabled   = (bool) $settings->get( 'csp', 'enabled', false );
		$previous_effective = $previous_enabled ? $previous_mode : 'off';
		$next_effective     = $enabled ? $mode : 'off';
		if ( $next_effective !== $previous_effective ) {
			update_option( self::MODE_CHANGED_AT_OPTION, time(), false );
		}
		$presets      = array_map( 'sanitize_key', (array) ( $request->get_param( 'presets' ) ?? array() ) );
		$vlog         = (bool) ( $request->get_param( 'violations_log' ) ?? true );
		// Absent from the request (an older client): keep what is stored.
		$sample       = null === $request->get_param( 'violations_sample' )
			? CspModule::normalise_sample( $settings->get( 'csp', 'violations_sample', CspModule::SAMPLE_DEFAULT ) )
			: CspModule::normalise_sample( $request->get_param( 'violations_sample' ) );
		$nonce_inline = (bool) ( $request->get_param( 'nonce_protect_inline' ) ?? false );
		$strict_eval  = (bool) ( $request->get_param( 'strict_eval' ) ?? false );

		// Sanitise custom directives: directive-name → array of source values.
		$raw_custom    = (array) ( $request->get_param( 'custom_directives' ) ?? array() );
		$clean_custom  = array();
		foreach ( $raw_custom as $directive => $values ) {
			$directive = sanitize_key( (string) $directive );
			if ( $directive && \LoyalSecurity\Modules\Csp\CspPolicy::is_valid_directive( $directive ) ) {
				$clean_custom[ $directive ] = array_values(
					array_filter(
						array_map( 'trim', array_map( 'sanitize_text_field', (array) $values ) ),
						array( \LoyalSecurity\Modules\Csp\CspPolicy::class, 'is_valid_source' )
					)
				);
			}
		}

		$settings->update_module( 'csp', array(
			'enabled'              => $enabled,
			'mode'                 => $mode,
			'presets'              => $presets,
			'custom_directives'    => $clean_custom,
			'violations_log'       => $vlog,
			'violations_sample'    => $sample,
			'cooldown_hours'       => $windows['cooldown_hours'],
			'enforce_ready_days'   => $windows['enforce_ready_days'],
			'nonce_protect_inline' => $nonce_inline,
			'strict_eval'          => $strict_eval,
		) + $limits );

		$preview = CspPolicy::build(
			array(
				'presets'           => $presets,
				// As stored: switching the Google Analytics service off also takes out the country sites it added (KAN-184).
				'custom_directives' => (array) $settings->get( 'csp', 'custom_directives', $clean_custom ),
			),
			$nonce_inline ? CspNonce::value() : '',
			$strict_eval
		);

		return $this->ok( array( 'saved' => true, 'preview' => $preview ) );
	}

	public function get_presets(): WP_REST_Response {
		return $this->ok( array( 'presets' => CspPolicy::presets_list() ) );
	}

	/** Trigger a fresh site scan (may take a few seconds). */
	public function run_scan(): WP_REST_Response|WP_Error {
		$module = $this->csp_module();
		if ( ! $module ) {
			return $this->fail( 'module_missing', __( 'CSP module not loaded.', 'loyal-security' ), 503 );
		}
		$result = $module->scanner()->scan();
		return $this->ok( $result );
	}

	/** Return the most recently cached scan result (or null). */
	public function get_scan(): WP_REST_Response {
		$module = $this->csp_module();
		if ( ! $module ) {
			return $this->ok( null );
		}
		return $this->ok( $module->scanner()->get_cached() );
	}

	/** Default of the largest report body parsed, in bytes (the `limit_report_bytes` setting, see {@see CspLimits}). A real report is well under 2 KB. */
	public const MAX_REPORT_BYTES = 16384;

	/**
	 * `rest_pre_dispatch` filter: answer an oversized report 204 before WordPress decodes it.
	 *
	 * For `application/json` and `application/reports+json` WordPress parses the body in
	 * `WP_REST_Server::has_valid_params()`, which runs before the route's callback, so the cap inside
	 * {@see receive_report()} cannot save that parse. This runs earlier and only looks at this route's POSTs; every
	 * other request, and any request another filter already answered, passes through untouched.
	 *
	 * @param mixed           $result  Response so far (null = nothing yet).
	 * @param mixed           $server  REST server.
	 * @param WP_REST_Request $request Request.
	 * @return mixed
	 */
	public function cap_report_body( $result, $server, $request ) {
		unset( $server );
		if ( null !== $result || ! $request instanceof WP_REST_Request || 'POST' !== $request->get_method() ) {
			return $result;
		}
		// WordPress matches routes case-insensitively, so this does too (the exact spelling is not the only way in).
		if ( 0 !== strcasecmp( rtrim( (string) $request->get_route(), '/' ), '/' . $this->namespace() . '/csp/report' ) ) {
			return $result;
		}
		// A site that takes no reports (CSP off, violation logging off, or sampling set to "never") answers here, before
		// the body is read or decoded, and stores nothing (KAN-194).
		if ( ! $this->reports_wanted() ) {
			return new WP_REST_Response( null, 204 );
		}
		$max = CspLimits::get( 'limit_report_bytes' );
		if ( (int) $request->get_header( 'content_length' ) > $max || strlen( (string) $request->get_body() ) > $max ) {
			return new WP_REST_Response( null, 204 );
		}
		return $result;
	}

	/**
	 * Public: receive a browser-posted CSP violation report (JSON).
	 * Supports both the older report-uri format and the newer Reporting API format.
	 * Also feeds external domains into the pending-review store.
	 *
	 * The route is public and every report is a full uncached WordPress request, so the cheap
	 * checks come first and none of them touches the database: an oversized body is dropped
	 * unparsed by this handler (for a JSON content type WordPress itself decodes the body before the
 * handler runs, so this cap does not save that parse; only `application/csp-report` bodies are
 * never decoded); an address over its rate limit is dropped before anything else is changed; a
	 * repeat of a violation (directive, blocked URI and document path) inside the interval is only
	 * counted in a small state file and added to `hits` by the next report that is written, while
	 * the first report of a violation is always written ({@see CspReportThrottle}). Hits are scaled
	 * up by the Report-Only sampling rate, so the counts in the Violations tab are estimates.
	 * Every dropped report still answers 204, exactly like a stored one. Nothing at all is stored while the site takes
	 * no reports ({@see reports_wanted()}): the route stays public, because browsers post reports anonymously.
	 */
	public function receive_report( WP_REST_Request $request ): WP_REST_Response {
		if ( ! $this->reports_wanted() ) {
			return new WP_REST_Response( null, 204 ); // Also checked one step earlier ({@see cap_report_body()}).
		}
		$length = (int) $request->get_header( 'content_length' );
		$max    = CspLimits::get( 'limit_report_bytes' );
		$body   = $length > $max ? '' : (string) $request->get_body();
		if ( $length > $max || strlen( $body ) > $max ) {
			return new WP_REST_Response( null, 204 );
		}

		// With the Optimized Mode firewall answering reports the page header always carries report-uri and the
		// sampling is per report (KAN-121). A report that still got here (the firewall let it through: an address
		// it exempts, or a failure on its side) is sampled the same way, or the header's "every page view" would
		// reach the stores unsampled. Without that firewall nothing is drawn here: the header was sampled.
		$factor = $this->sample_factor();
		// The page's own report address tells too (CspModule::EARLY_MARK): a page cached while the firewall was
		// answering reports keeps an always-on address, and after the firewall is off its reports reach here, where they
		// must still be sampled (and scaled) once, not counted N times over.
		$unsampled_page = '1' === (string) $request->get_param( CspModule::EARLY_MARK );
		// A report that already took its draw in the firewall step (and fell through because it could not be spooled) is
		// not drawn a second time.
		$drawn = ! empty( $GLOBALS['loyalsec_csp_sampled'] );
		if ( $factor > 1 && ! $drawn && ( CspModule::early_report_active() || $unsampled_page ) && ! CspModule::sample_hit( $factor ) ) {
			return new WP_REST_Response( null, 204 );
		}

		$this->process_report( $body, $factor );
		return new WP_REST_Response( null, 204 );
	}

	/**
	 * Move the reports the Optimized Mode firewall spooled into the stores (KAN-121), a batch at a time.
	 * Called from WP-Cron and at the start of the screens that show the data. Never throws.
	 *
	 * While the site takes no reports ({@see reports_wanted()}) what waits is thrown away unread: the firewall may
	 * still have spooled a few between the settings change and its next config (KAN-194).
	 *
	 * @param int $batches Most batches to work off (the screens take one; the cron run works the spool off).
	 * @return int Reports handled.
	 */
	public function drain_spool( int $batches = 1 ): int {
		try {
			$spool = new CspReportSpool( CspReportSpool::dir_in( BanStore::storage_dir() ) );
			if ( ! $this->reports_wanted() ) {
				$spool->discard();
				return 0;
			}
			// The address is not passed on to the report throttle: the firewall already limited each address when it
			// accepted the report, and a batch handled in one second would otherwise look like a flood from it. It IS
			// whose new-domain budget a report spends (KAN-120), so a flood through the spool is bounded like one through REST.
			// A report is dated when the firewall took it, not when it is drained (up to five minutes later).
			$handler = function ( string $body, int $factor, string $client = '', int $at = 0 ): void {
				$this->process_report( $body, $factor, '', $client, $at > 0 ? $at : null );
			};
			$done  = 0;
			$until = microtime( true ) + self::DRAIN_SECONDS;
			for ( $i = 0; $i < max( 1, $batches ); $i++ ) {
				if ( $i > 0 && ( microtime( true ) >= $until || ! $spool->has_work() ) ) {
					break;
				}
				$done += $spool->drain( $handler );
			}
			return $done;
		} catch ( \Throwable $e ) {
			unset( $e );
			return 0;
		}
	}

	/** Seconds after which a drain of several batches stops starting new ones. */
	private const DRAIN_SECONDS = 20;

	/**
	 * Whether the site takes CSP violation reports right now (see {@see CspModule::accepts_reports()}). Settings that
	 * cannot be read count as "no": a report is then answered and nothing is stored.
	 */
	private function reports_wanted(): bool {
		try {
			$settings = $this->container->make( 'settings' );
			return CspModule::accepts_reports(
				array(
					'enabled'           => (bool) $settings->get( 'csp', 'enabled', false ),
					'violations_log'    => (bool) $settings->get( 'csp', 'violations_log', true ),
					'mode'              => (string) $settings->get( 'csp', 'mode', 'report-only' ),
					'violations_sample' => $settings->get( 'csp', 'violations_sample', CspModule::SAMPLE_DEFAULT ),
				)
			);
		} catch ( \Throwable $e ) {
			unset( $e );
			return false;
		}
	}

	/**
	 * Parse one report body and write it down: the part of {@see receive_report()} that follows the size cap and
	 * the endpoint sample, shared with the spool drain so a report counts the same whichever way it arrived.
	 * Every dropped report is silent (the REST route answers 204 for all of them).
	 *
	 * @param string      $body   Raw report body (already within MAX_REPORT_BYTES).
	 * @param int         $factor How many reports this one stands for: the sampling denominator (hits are scaled by it).
	 * @param string|null $ip     Client address for the per-address limit; null = the current request's, '' = none.
	 * @param string|null $budget Address whose new-domain budget a new pending domain spends; null = the one used for the limit.
	 * @param int|null    $at     When the report arrived (unix time; the spool's stamp); null = now.
	 */
	public function process_report( string $body, int $factor, ?string $ip = null, ?string $budget = null, ?int $at = null ): void {
		// A report the firewall kept is its slimmed copy (the fields the plugin reads, JSON-escaped), so the cap is never
		// tighter than 4 KB here: the owner's limit already ran on the body as it was posted.
		if ( strlen( $body ) > max( 4096, CspLimits::get( 'limit_report_bytes' ) ) ) {
			return;
		}

		$data = json_decode( $body, true );
		if ( ! is_array( $data ) ) {
			return;
		}

		// The classic CSP report-uri format wraps the report in 'csp-report'.
		$report = $data['csp-report'] ?? $data;

		$blocked   = sanitize_text_field( (string) ( $report['blocked-uri'] ?? $report['blockedURL'] ?? '' ) );
		$directive = sanitize_text_field( (string) ( $report['violated-directive'] ?? $report['effectiveDirective'] ?? '' ) );
		$doc_uri   = esc_url_raw( (string) ( $report['document-uri'] ?? $report['documentURL'] ?? '' ) );

		if ( ! $blocked && ! $directive ) {
			return;
		}

		// `violated-directive` (the older report-uri format) can come back with the matched
		// source list appended, e.g. "script-src 'self' https://example.com" — strip that down
		// to the bare directive name so grouping/filtering/display all key on the same value.
		$dir_name = (string) strtok( $directive, ' ' );

		// A repeat inside the interval is dropped here, before any database access.
		/**
		 * Seconds during which a repeat of one violation is only counted, not written.
		 *
		 * @param int $seconds Default 300.
		 */
		$interval = (int) apply_filters( 'loyalsec_csp_report_interval', CspReportThrottle::INTERVAL );
		// One decision per report, in this order: an address over its limit is refused before
		// anything about the violation is touched; a repeat inside the interval is only counted;
		// the first report of a violation is always written ({@see CspReportThrottle}).
		$client = null === $ip ? ( new IpResolver( $this->container->make( 'settings' ) ) )->current() : $ip;
		if ( null === $ip && $this->is_shared_address( $client ) ) {
			// Every visitor behind an unresolved address or an untrusted proxy looks like one: they share a bucket with a
			// larger allowance instead of one client's limit hiding everyone else's reports (KAN-126 item 5).
			$client = CspReportThrottle::SHARED;
		}
		$budget = $budget ?? $client;
		$weight = $this->report_throttle()->decide(
			$client,
			sha1( $dir_name . '|' . $blocked . '|' . (string) wp_parse_url( $doc_uri, PHP_URL_PATH ) ),
			$interval
		);
		if ( $weight < 1 ) {
			return;
		}
		// Each report that reached us stands for $factor reports (the Report-Only sampling rate:
		// page views, or reports when the firewall samples), so scale the hits up: the Violations
		// tab then shows estimates.
		$weight *= max( 1, $factor );

		// Record into the grouped violations log (for the Violations tab). Repeat hits on the
		// same (directive, blocked-uri) bump a counter rather than adding a row per report.
		( new CspViolationStore() )->record(
			$dir_name,
			$blocked,
			$doc_uri,
			esc_url_raw( (string) ( $report['referrer'] ?? '' ) ),
			$weight,
			$at
		);

		// URI-scheme keywords (blob, data, etc.) are not hostnames but they may indicate
		// that a core WordPress preset directive is missing.  Map them to the wordpress
		// preset rather than silently discarding them.
		$scheme_to_preset = array(
			'blob'   => 'wordpress', // worker-src / img-src blob: → wordpress preset
			'data'   => 'wordpress', // font-src / img-src data:  → wordpress preset
		);

		$truly_inline = array( 'eval', 'inline', 'wasm-eval', 'wasm-unsafe-eval', 'unsafe-inline', 'unsafe-eval', 'self', 'none' );

		if ( $blocked && $dir_name && ! in_array( $blocked, $truly_inline, true ) ) {
			$store = new CspPendingStore();

			if ( isset( $scheme_to_preset[ $blocked ] ) ) {
				// Scheme violation: use a synthetic key like "blob: (worker-src)" so the admin
				// can see it and the system can suggest the right preset.
				$synthetic = $blocked . ': (' . $dir_name . ')';
				$preset    = $scheme_to_preset[ $blocked ];
				if ( ! $this->may_add_domain( $store, $synthetic, $budget ) ) {
					return;
				}
				$is_new    = $store->record( $synthetic, $dir_name, $weight );

				if ( $is_new ) {
					// Force the preset hint so the pending review always shows the right button.
					$store->set_preset_hint( $synthetic, $preset );
				}
			} elseif ( str_contains( $blocked, '.' ) ) {
				$domain   = (string) ( wp_parse_url( $blocked, PHP_URL_HOST ) ?: '' );
				$own_host = (string) ( wp_parse_url( home_url(), PHP_URL_HOST ) ?: '' );

				// A new domain the policy already allows never needs a review. Read-only on purpose: this
				// public endpoint must never change the policy or trigger the settings hooks.
				if ( $domain && $domain !== $own_host ) {
					if ( ! $store->knows( $domain ) ) {
						// A domain the policy already allows needs no review, so it is not stored at all: nothing to
						// approve, no "new resources" mail, no slot of the sender's budget, and no write for a forged
						// report of an invented name under an allowed wildcard to cause (the violation log still counts it).
						if ( $this->pending_entry_covered( array( 'domain' => $domain, 'directives' => array( $dir_name ) ), $this->container->make( 'settings' ) ) ) {
							return;
						}
						if ( ! $this->report_throttle()->new_domain_allowed( $budget ) ) {
							return; // This address has added its share of new domains for now (KAN-120).
						}
					}
				}
				if ( $domain && $domain !== $own_host && $store->record( $domain, $dir_name, $weight ) ) {
					$entry = $store->get_entry( $domain );
					if ( $entry && $this->pending_entry_covered( $entry, $this->container->make( 'settings' ) ) ) {
						$store->approve( $domain );
					}
				}
			}
		}
	}

	/**
	 * Whether a client address stands for many visitors: unresolved, or the internal address of a proxy that is not in
	 * Trusted proxies (the same test the firewall step makes).
	 *
	 * @param string $client Resolved client address.
	 */
	private function is_shared_address( string $client ): bool {
		return '' === $client || '0.0.0.0' === $client || \LoyalSecurity\Support\Ip::behind_unknown_proxy( $client, $_SERVER );
	}

	/**
	 * Whether this report may put a NEW domain on the pending-review list. A domain the list already holds is always
	 * welcome (it only refreshes a count); a new one costs the sending address one of its few new-domain slots per hour,
	 * so one client cannot fill the list with invented names and crowd out the real ones (KAN-120).
	 *
	 * @param CspPendingStore $store  The list.
	 * @param string          $domain Domain or synthetic key about to be recorded.
	 * @param string          $client Address the report came from ('' = already limited by the firewall).
	 */
	private function may_add_domain( CspPendingStore $store, string $domain, string $client ): bool {
		return $store->knows( $domain ) || $this->report_throttle()->new_domain_allowed( $client );
	}

	/** Return CSP violations (grouped, filterable, paginated), most recently seen first. */
	public function get_violations( WP_REST_Request $request ): WP_REST_Response {
		$this->drain_spool(); // Reports the firewall spooled become rows first.
		$store  = new CspViolationStore();
		$result = $store->query( array(
			'directive' => sanitize_key( (string) ( $request->get_param( 'directive' ) ?? '' ) ),
			'search'    => sanitize_text_field( (string) ( $request->get_param( 'search' ) ?? '' ) ),
			'page'      => (int) ( $request->get_param( 'page' ) ?: 1 ),
			'per_page'  => (int) ( $request->get_param( 'per_page' ) ?: 50 ),
		) );

		// Map DB columns to the shape the panel already renders (ts = last_seen). `allowable` says whether
		// "Add to CSP" can work for the row at all, `allowed` whether the policy already covers it.
		$settings        = $this->container->make( 'settings' );
		$result['items'] = array_map(
			function ( array $row ) use ( $settings ): array {
				$target = $this->allow_target( (string) $row['directive'], (string) $row['blocked_uri'] );
				return array(
					'id'         => (int) $row['id'],
					'ts'         => strtotime( $row['last_seen'] . ' UTC' ) ?: 0,
					'first_seen' => strtotime( $row['first_seen'] . ' UTC' ) ?: 0,
					'directive'  => $row['directive'],
					'blocked'    => $row['blocked_uri'],
					'doc_uri'    => $row['doc_uri'],
					'hits'       => (int) $row['hits'],
					'allowable'  => null !== $target,
					'allowed'    => null !== $target && $this->target_is_covered( $target, $settings ),
				);
			},
			$result['items']
		);
		$result['directives'] = $store->distinct_directives();

		return $this->ok( $result );
	}

	/** Clear the violation log entirely. */
	public function clear_violations(): WP_REST_Response {
		( new CspViolationStore() )->clear();
		return $this->ok( array( 'cleared' => true ) );
	}

	/**
	 * What allowing a violation would write into the policy.
	 *
	 * Browsers report violations against the specific CSP3 fetch directive that actually governs the
	 * resource (e.g. `script-src-elem` for a <script> tag), which this policy never defines explicitly:
	 * only its broader ancestor (`script-src`) is. Per spec, a directive that IS explicitly present is
	 * authoritative on its own and does NOT fall back to the ancestor for anything else. Writing the
	 * violation's exact reported directive straight into custom_directives would therefore create a
	 * brand-new top-level directive containing only the one approved source, silently dropping
	 * 'self'/'unsafe-inline'/'unsafe-eval' and blocking every other script or style on the site.
	 * So the directive is normalised to the ancestor this policy actually defines: "Add to CSP" only
	 * ever extends an existing baseline, never creates an orphan one.
	 *
	 * A service preset is only the answer when the preset really lets this host through in this
	 * directive. Otherwise (for example a preset that lists `*.analytics.google.com`, which does not
	 * match the bare host `analytics.google.com`) enabling it again would change nothing, so the host
	 * itself is added as a custom source.
	 *
	 * @param string $directive Directive as reported (already a bare directive name, see receive_report()).
	 * @param string $blocked   Blocked URI as reported.
	 * @return array{kind: string, preset?: string, directive?: string, value?: string, host: bool, bulk: bool}|null
	 *         `kind` is `preset` or `custom`. `host` is false for keyword and scheme sources
	 *         ('unsafe-inline', 'unsafe-eval', data:, blob:), which weaken the policy. `bulk` is true only
	 *         for a host or preset in a passive directive (see BULK_DIRECTIVES): the only thing "Add all"
	 *         adds. Null when nothing can be added automatically.
	 */
	private function allow_target( string $directive, string $blocked ): ?array {
		$directive = self::DIRECTIVE_FALLBACK[ $directive ] ?? $directive;

		// Keyword violations (report as the bare token, no quotes) map to their quoted CSP form.
		$keyword_map = array(
			'unsafe-inline'    => "'unsafe-inline'",
			'unsafe-eval'      => "'unsafe-eval'",
			'inline'           => "'unsafe-inline'",
			'eval'             => "'unsafe-eval'",
			'wasm-eval'        => "'wasm-unsafe-eval'",
			'wasm-unsafe-eval' => "'wasm-unsafe-eval'",
		);
		// Scheme violations (blob:, data:) map straight onto the literal scheme token.
		$scheme_map = array(
			'blob' => 'blob:',
			'data' => 'data:',
		);

		$host_source = true;
		if ( isset( $keyword_map[ $blocked ] ) ) {
			$value = $keyword_map[ $blocked ];
			$host_source = false;
		} elseif ( isset( $scheme_map[ $blocked ] ) ) {
			$value = $scheme_map[ $blocked ];
			$host_source = false;
		} elseif ( str_contains( $blocked, '.' ) ) {
			$domain = (string) ( wp_parse_url( $blocked, PHP_URL_HOST ) ?: $blocked );
			$preset = ( new CspPendingStore() )->find_preset( $domain );
			if ( $preset && \LoyalSecurity\Modules\Csp\CspPolicy::preset_covers( $preset, $directive, $domain ) ) {
				return array(
					'kind'   => 'preset',
					'preset' => $preset,
					'host'   => true,
					'bulk'   => in_array( $directive, self::BULK_DIRECTIVES, true ),
				);
			}
			$value = $domain;
		} else {
			return null;
		}

		if ( ! \LoyalSecurity\Modules\Csp\CspPolicy::is_valid_source( $value ) || ! \LoyalSecurity\Modules\Csp\CspPolicy::is_valid_directive( $directive ) ) {
			return null;
		}

		return array(
			'kind'      => 'custom',
			'directive' => $directive,
			'value'     => $value,
			'host'      => $host_source,
			'bulk'      => $host_source && in_array( $directive, self::BULK_DIRECTIVES, true ),
		);
	}

	/**
	 * Whether the active policy already contains what allow_target() describes.
	 *
	 * @param array<string, mixed> $target   Result of allow_target().
	 * @param object               $settings Settings repository.
	 */
	private function target_is_covered( array $target, $settings ): bool {
		if ( 'preset' === $target['kind'] ) {
			return in_array( $target['preset'], (array) $settings->get( 'csp', 'presets', array() ), true );
		}
		$custom = (array) $settings->get( 'csp', 'custom_directives', array() );
		if ( isset( $custom[ $target['directive'] ] ) && is_array( $custom[ $target['directive'] ] ) && in_array( $target['value'], $custom[ $target['directive'] ], true ) ) {
			return true;
		}
		// A host (not a keyword or a scheme) is also covered by a wildcard source or an enabled preset.
		if ( $target['host'] ) {
			return $this->policy_covers( $target['directive'], (string) $target['value'], $settings );
		}
		return false;
	}

	/**
	 * Whether the active policy already lets a host through in a directive.
	 *
	 * @param string $directive Normalised directive name.
	 * @param string $host      Host.
	 * @param object $settings  Settings repository.
	 */
	private function policy_covers( string $directive, string $host, $settings ): bool {
		return \LoyalSecurity\Modules\Csp\CspPolicy::policy_covers_host(
			array_map( 'strval', (array) $settings->get( 'csp', 'presets', array() ) ),
			(array) $settings->get( 'csp', 'custom_directives', array() ),
			$directive,
			$host
		);
	}

	/**
	 * With the Google Analytics service enabled, Google's own country sites belong to it: its audience
	 * request goes to the visitor's country site (www.google.co.uk, www.google.com.au ...), which no
	 * wildcard can express. Such a host is added to the policy as a plain source in the directives the
	 * service uses, without waiting for a review.
	 *
	 * Runs only from the signed-in review screen (never from the public report endpoint, so a forged
	 * report cannot change the policy or trigger the settings hooks), writes the settings once, and adds
	 * at most MAX_AUTO_GOOGLE_HOSTS hosts per directive. Only hosts on Google's published list qualify.
	 * Filterable. The hosts added here are remembered ({@see CspAutoHosts}) and leave the policy again when the
	 * service is switched off; a host already in the policy (the owner's own) is never touched.
	 *
	 * @param array<int, array<string, mixed>> $pending  Pending entries.
	 * @param object                           $settings Settings repository.
	 * @return int Hosts added.
	 */
	private function auto_allow_google_pending( array $pending, $settings ): int {
		if ( ! in_array( 'google-analytics', (array) $settings->get( 'csp', 'presets', array() ), true ) ) {
			return 0;
		}
		$custom = (array) $settings->get( 'csp', 'custom_directives', array() );
		$added  = 0;
		$hosts  = array(); // Directive => hosts added here, remembered so they leave again with the service (KAN-184).
		foreach ( $pending as $entry ) {
			$host = (string) ( $entry['domain'] ?? '' );
			if ( ! \LoyalSecurity\Modules\Csp\CspPolicy::is_google_country_host( $host ) ) {
				continue;
			}
			foreach ( (array) ( $entry['directives'] ?? array() ) as $dir ) {
				$dir = (string) strtok( (string) $dir, ' ' );
				$dir = self::DIRECTIVE_FALLBACK[ $dir ] ?? $dir;
				if ( ! in_array( $dir, array( 'img-src', 'connect-src' ), true ) ) {
					continue;
				}
				$list = isset( $custom[ $dir ] ) && is_array( $custom[ $dir ] ) ? $custom[ $dir ] : array();
				if ( in_array( $host, $list, true ) ) {
					continue;
				}
				$have = count( array_filter( $list, static fn( $v ) => is_string( $v ) && \LoyalSecurity\Modules\Csp\CspPolicy::is_google_country_host( $v ) ) );
				if ( $have >= self::MAX_AUTO_GOOGLE_HOSTS ) {
					continue;
				}
				/**
				 * Filters whether a Google country site is added automatically while the Google Analytics service is on.
				 *
				 * @param bool   $allow     Default true.
				 * @param string $host      Host.
				 * @param string $directive Directive.
				 */
				if ( ! apply_filters( 'loyalsec_csp_auto_allow_google_domains', true, $host, $dir ) ) {
					continue;
				}
				$list[]         = $host;
				$custom[ $dir ] = $list;
				$hosts[ $dir ][] = $host;
				++$added;
			}
		}
		if ( $added ) {
			// Remembered before the settings are written: the save runs the hook that would otherwise not know them.
			CspAutoHosts::remember( $hosts );
			$settings->set( 'csp', 'custom_directives', $custom );
		}
		return $added;
	}

	/**
	 * Whether every directive a pending entry was reported for is already allowed by the active policy
	 * (a preset the owner enabled later, a source added from the violation log, a wildcard). Synthetic keys
	 * such as "blob: (worker-src)" are decided by hand and never count as covered.
	 *
	 * @param array<string, mixed> $entry    Pending entry (with `domain`).
	 * @param object               $settings Settings repository.
	 */
	private function pending_entry_covered( array $entry, $settings ): bool {
		$domain     = (string) ( $entry['domain'] ?? '' );
		$directives = (array) ( $entry['directives'] ?? array() );
		if ( '' === $domain || ! str_contains( $domain, '.' ) || str_contains( $domain, ' ' ) || ! $directives ) {
			return false;
		}
		foreach ( $directives as $dir ) {
			$dir = (string) strtok( (string) $dir, ' ' );
			$dir = self::DIRECTIVE_FALLBACK[ $dir ] ?? $dir;
			if ( ! $this->policy_covers( $dir, $domain, $settings ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Add a violation's blocked source directly into the active CSP policy — either by
	 * enabling a matched preset, or by adding the literal value/domain to custom_directives.
	 *
	 * Body params:
	 *   id (int) — violation row id (from GET /csp/violations).
	 */
	public function allow_violation( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		$id = (int) $request->get_param( 'id' );
		if ( ! $id ) {
			return $this->fail( 'invalid_id', __( 'id is required.', 'loyal-security' ), 400 );
		}

		$row = ( new CspViolationStore() )->get( $id );
		if ( ! $row ) {
			return $this->fail( 'not_found', __( 'Violation not found.', 'loyal-security' ), 404 );
		}

		$target = $this->allow_target( (string) $row['directive'], (string) $row['blocked_uri'] );
		if ( null === $target ) {
			return $this->fail(
				'not_allowlistable',
				__( 'This violation has no source that can be added automatically — use Custom Sources instead.', 'loyal-security' ),
				400
			);
		}

		$settings = $this->container->make( 'settings' );

		if ( 'preset' === $target['kind'] ) {
			$existing = (array) $settings->get( 'csp', 'presets', array() );
			if ( ! in_array( $target['preset'], $existing, true ) ) {
				$settings->set( 'csp', 'presets', array_merge( $existing, array( $target['preset'] ) ) );
			}
			return $this->ok( array( 'applied' => 'preset', 'preset' => $target['preset'] ) );
		}

		$directive = $target['directive'];
		$value     = $target['value'];
		$custom    = (array) $settings->get( 'csp', 'custom_directives', array() );
		if ( ! isset( $custom[ $directive ] ) || ! is_array( $custom[ $directive ] ) ) {
			$custom[ $directive ] = array();
		}
		if ( ! in_array( $value, $custom[ $directive ], true ) ) {
			$custom[ $directive ][] = $value;
		}
		CspAutoHosts::forget( array( $directive => array( $value ) ) ); // The owner's choice now, whoever added it first.
		$settings->set( 'csp', 'custom_directives', $custom );

		return $this->ok( array( 'applied' => 'custom', 'directive' => $directive, 'value' => $value ) );
	}

	/**
	 * Add the host sources in the (optionally filtered) violation log to the policy in one step.
	 *
	 * Violation reports can be sent by anyone, so this is built to be read before it is applied:
	 * a request without `items` only previews (nothing is written) and lists what would be added.
	 * To apply, the client sends back exactly the `items` it showed; only those that still compute as
	 * addable are written, so a report that arrives between the preview and the confirmation is never
	 * added unseen. Only hosts and presets in passive directives (BULK_DIRECTIVES) take part, at most
	 * MAX_BULK_ITEMS per press; keyword, scheme and script/frame/worker sources, and anything the
	 * policy already covers, are counted and left alone.
	 *
	 * Body params:
	 *   directive (string, optional) — same filter as GET /csp/violations.
	 *   search    (string, optional) — same filter as GET /csp/violations.
	 *   items     (array, optional)  — the previewed items to apply; absent or empty = preview only.
	 */
	public function allow_all_violations( WP_REST_Request $request ): WP_REST_Response {
		$requested = $request->get_param( 'items' );
		$apply     = is_array( $requested ) && count( $requested ) > 0;
		$store     = new CspViolationStore();
		$settings  = $this->container->make( 'settings' );
		$args      = array(
			'directive' => sanitize_key( (string) ( $request->get_param( 'directive' ) ?? '' ) ),
			'search'    => sanitize_text_field( (string) ( $request->get_param( 'search' ) ?? '' ) ),
			'per_page'  => 200,
		);

		$key_of = static fn( array $i ): string => 'preset' === ( $i['kind'] ?? '' )
			? 'p:' . ( $i['preset'] ?? '' )
			: 'c:' . ( $i['directive'] ?? '' ) . '|' . ( $i['value'] ?? '' );

		$want = array();
		if ( $apply ) {
			foreach ( $requested as $i ) {
				if ( is_array( $i ) ) {
					$want[ $key_of( $i ) ] = true;
				}
			}
		}

		$items     = array(); // What would be added: array{kind, preset?, directive?, value?}.
		$more      = 0;       // Addable sources beyond MAX_BULK_ITEMS.
		$seen      = array();
		$already   = 0;
		$review    = 0;
		$invalid   = 0;
		$truncated = false;
		$max_pages = 10; // 2000 grouped rows is far more than a real log holds.

		for ( $page = 1; $page <= $max_pages; $page++ ) {
			$res = $store->query( $args + array( 'page' => $page ) );
			foreach ( (array) ( $res['items'] ?? array() ) as $row ) {
				$row_key = (string) $row['directive'] . '|' . (string) $row['blocked_uri'];
				if ( isset( $seen[ $row_key ] ) ) {
					continue;
				}
				$seen[ $row_key ] = true;

				$target = $this->allow_target( (string) $row['directive'], (string) $row['blocked_uri'] );
				if ( null === $target ) {
					++$invalid;
				} elseif ( ! $target['bulk'] ) {
					++$review;
				} elseif ( $this->target_is_covered( $target, $settings ) ) {
					++$already;
				} else {
					$item_key = $key_of( $target );
					if ( isset( $items[ $item_key ] ) ) {
						continue;
					}
					if ( $apply && ! isset( $want[ $item_key ] ) ) {
						continue; // Applying: only what the owner was shown counts, whatever the cap would pick now.
					}
					if ( count( $items ) < self::MAX_BULK_ITEMS ) {
						$items[ $item_key ] = $target;
					} else {
						++$more;
					}
				}
			}
			if ( $page * 200 >= (int) ( $res['total'] ?? 0 ) ) {
				break;
			}
			if ( $max_pages === $page ) {
				$truncated = true;
			}
		}

		if ( $apply ) {
			// Only what the owner was shown (and still computes as addable).
			$items = array_filter( $items, static fn( $k ) => isset( $want[ $k ] ), ARRAY_FILTER_USE_KEY );
			$more  = 0;
		}
		$items = array_values( $items );

		if ( $apply && $items ) {
			$presets = (array) $settings->get( 'csp', 'presets', array() );
			$custom  = (array) $settings->get( 'csp', 'custom_directives', array() );
			$chosen  = array();
			foreach ( $items as $item ) {
				if ( 'preset' === $item['kind'] ) {
					if ( ! in_array( $item['preset'], $presets, true ) ) {
						$presets[] = $item['preset'];
					}
					continue;
				}
				$chosen[ $item['directive'] ][] = $item['value'];
				if ( ! isset( $custom[ $item['directive'] ] ) || ! is_array( $custom[ $item['directive'] ] ) ) {
					$custom[ $item['directive'] ] = array();
				}
				if ( ! in_array( $item['value'], $custom[ $item['directive'] ], true ) ) {
					$custom[ $item['directive'] ][] = $item['value'];
				}
			}
			CspAutoHosts::forget( $chosen ); // The owner's choice now (KAN-184).
			$settings->set( 'csp', 'presets', $presets );
			$settings->set( 'csp', 'custom_directives', $custom );
		}

		return $this->ok( array(
			'preview'   => ! $apply,
			'added'     => count( $items ),
			'more'      => $more,
			'items'     => array_map(
				static fn( array $i ): array => array(
					'kind'      => $i['kind'],
					'preset'    => $i['preset'] ?? '',
					'directive' => $i['directive'] ?? '',
					'value'     => $i['value'] ?? '',
				),
				$items
			),
			'already'   => $already,
			'review'    => $review,
			'invalid'   => $invalid,
			'truncated' => $truncated,
		) );
	}

	/* ------------------------------------------------------------------ */
	/* Pending-domain learning system                                       */
	/* ------------------------------------------------------------------ */

	/**
	 * List all pending (unreviewed) domains. Entries the active policy already covers (a preset enabled
	 * after they were recorded, a source added from the violation log, a Google country site while Google
	 * Analytics is on) are settled first and do not appear.
	 */
	public function get_pending(): WP_REST_Response {
		$this->drain_spool(); // Domains seen in spooled reports become pending entries first.
		$store    = new CspPendingStore();
		$settings = $this->container->make( 'settings' );
		$this->auto_allow_google_pending( $store->get_pending(), $settings );
		$this->settle_covered_pending( $store );
		$items = $store->get_pending();
		// The count shown is the one the Violations tab adds up for that host (both are estimates scaled
		// by the sampling rate); the pending entry alone can miss repeats that were only counted.
		$hosts = array();
		foreach ( $items as $item ) {
			if ( str_contains( (string) $item['domain'], '.' ) && ! str_contains( (string) $item['domain'], ' ' ) ) {
				$hosts[] = (string) $item['domain'];
			}
		}
		$logged = $hosts ? ( new CspViolationStore() )->hits_by_host( $hosts ) : array();
		foreach ( $items as $i => $item ) {
			$items[ $i ]['count'] = max( (int) ( $item['count'] ?? 0 ), (int) ( $logged[ strtolower( (string) $item['domain'] ) ] ?? 0 ) );
		}
		return $this->ok( array(
			'items' => $items,
			'total' => count( $items ),
		) );
	}

	/**
	 * Mark the pending entries the active policy already allows as approved, so nothing counts them as waiting for a
	 * review: the CSP screen, and the hourly check behind the email, the dashboard badge and Pro's watcher (KAN-185).
	 * Read-only towards the policy: nothing is added to it here (the Google country sites are added only by the
	 * signed-in screen, {@see get_pending()}). One option write at most.
	 *
	 * @param CspPendingStore|null $store The pending list (a new handle when omitted).
	 * @return int Entries settled.
	 */
	public function settle_covered_pending( ?CspPendingStore $store = null ): int {
		$store    = $store ?? new CspPendingStore();
		$settings = $this->container->make( 'settings' );
		$settled  = array();
		foreach ( $store->get_pending() as $entry ) {
			if ( $this->pending_entry_covered( $entry, $settings ) ) {
				$settled[] = (string) $entry['domain'];
			}
		}
		$store->approve_many( $settled );
		return count( $settled );
	}

	/**
	 * Approve a pending domain and write it into the active CSP policy.
	 *
	 * Body params:
	 *   domain  (string)          – hostname to approve.
	 *   action  ('preset'|'custom') – 'preset' enables the matched preset; 'custom' adds
	 *                                 the domain directly to custom_directives.
	 *   preset  (string, optional) – preset slug; required when action = 'preset'.
	 */
	public function approve_pending( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		$domain = sanitize_text_field( (string) ( $request->get_param( 'domain' ) ?? '' ) );
		$action = in_array( $request->get_param( 'action' ), array( 'preset', 'custom' ), true )
			? (string) $request->get_param( 'action' ) : 'custom';
		$preset = sanitize_key( (string) ( $request->get_param( 'preset' ) ?? '' ) );

		if ( ! $domain ) {
			return $this->fail( 'invalid_domain', __( 'domain is required.', 'loyal-security' ), 400 );
		}
		// Pending entries come from browser violation reports, which anyone can send.
		if ( ! \LoyalSecurity\Modules\Csp\CspPolicy::is_valid_source( $domain ) ) {
			return $this->fail( 'invalid_domain', __( 'This is not a valid source, so it can’t be added to the policy.', 'loyal-security' ), 400 );
		}

		$store = new CspPendingStore();
		$entry = $store->get_entry( $domain );

		$settings = $this->container->make( 'settings' );

		if ( 'preset' === $action && $preset ) {
			// Enable the named preset in the CSP policy.
			$existing = (array) $settings->get( 'csp', 'presets', array() );
			if ( ! in_array( $preset, $existing, true ) ) {
				$settings->set( 'csp', 'presets', array_merge( $existing, array( $preset ) ) );
			}
		} else {
			// Add the domain directly to custom_directives for each affected directive.
			$directives = $entry ? (array) ( $entry['directives'] ?? array() ) : array( 'default-src' );
			$custom     = (array) $settings->get( 'csp', 'custom_directives', array() );
			$chosen     = array();
			foreach ( $directives as $dir ) {
				// Normalise in case older entries stored full directive values, and fold the -elem/-attr
				// names into the directive the policy actually defines.
				$dir = (string) strtok( (string) $dir, ' ' );
				$dir = self::DIRECTIVE_FALLBACK[ $dir ] ?? $dir;
				if ( ! \LoyalSecurity\Modules\Csp\CspPolicy::is_valid_directive( $dir ) ) {
					continue;
				}
				if ( ! isset( $custom[ $dir ] ) || ! is_array( $custom[ $dir ] ) ) {
					$custom[ $dir ] = array();
				}
				if ( ! in_array( $domain, $custom[ $dir ], true ) ) {
					$custom[ $dir ][] = $domain;
				}
				$chosen[ $dir ] = array( $domain );
			}
			CspAutoHosts::forget( $chosen ); // Approved by the owner: theirs now, even if the plugin added it first (KAN-184).
			$settings->set( 'csp', 'custom_directives', $custom );
		}

		$store->approve( $domain );
		return $this->ok( array( 'approved' => true, 'domain' => $domain ) );
	}

	/** Dismiss a pending domain (mark as intentionally blocked / not needed). */
	public function dismiss_pending( WP_REST_Request $request ): WP_REST_Response|WP_Error {
		$domain = sanitize_text_field( (string) ( $request->get_param( 'domain' ) ?? '' ) );
		if ( ! $domain ) {
			return $this->fail( 'invalid_domain', __( 'domain is required.', 'loyal-security' ), 400 );
		}
		( new CspPendingStore() )->dismiss( $domain );
		return $this->ok( array( 'dismissed' => true, 'domain' => $domain ) );
	}

	/** Clear the entire pending store. */
	public function clear_pending(): WP_REST_Response {
		( new CspPendingStore() )->clear();
		return $this->ok( array( 'cleared' => true ) );
	}

	/* ------------------------------------------------------------------ */
	/* Codebase scan                                                        */
	/* ------------------------------------------------------------------ */

	/** Return the last cached codebase scan result (or null). */
	public function get_codebase_scan(): WP_REST_Response {
		$module = $this->csp_module();
		if ( ! $module ) {
			return $this->ok( null );
		}
		return $this->ok( $module->scanner()->get_cached_codebase() );
	}

	/** Run a fresh codebase (PHP / JS file) scan. May take 10–30 seconds on large sites. */
	public function run_codebase_scan(): WP_REST_Response|WP_Error {
		$module = $this->csp_module();
		if ( ! $module ) {
			return $this->fail( 'module_missing', __( 'CSP module not loaded.', 'loyal-security' ), 503 );
		}
		$result = $module->scanner()->scan_codebase();
		return $this->ok( $result );
	}

	/* ------------------------------------------------------------------ */
	/* Helpers                                                              */
	/* ------------------------------------------------------------------ */

	/**
	 * How many reports one received report stands for: the Report-Only sampling denominator, or 1
	 * in Enforce mode (which always reports every violation) and when sampling is off.
	 */
	private function sample_factor(): int {
		$settings = $this->container->make( 'settings' );
		if ( 'enforce' === (string) $settings->get( 'csp', 'mode', 'report-only' ) ) {
			return 1;
		}
		return max( 1, CspModule::normalise_sample( $settings->get( 'csp', 'violations_sample', CspModule::SAMPLE_DEFAULT ) ) );
	}

	/** The report throttle, keyed to the plugin's private storage directory. */
	protected function report_throttle(): CspReportThrottle {
		return new CspReportThrottle( BanStore::storage_dir() );
	}

	private function csp_module(): ?CspModule {
		$module = Plugin::instance()->module( 'csp' );
		return ( $module instanceof CspModule ) ? $module : null;
	}

	private function empty_policy(): array {
		return array(
			'enabled'           => false,
			'mode'              => 'report-only',
			'presets'           => array(),
			'custom_directives' => array(),
			'violations_log'    => true,
			'violations_sample' => CspModule::SAMPLE_DEFAULT,
			'cooldown_hours'    => CspModule::QUIET_HOURS_DEFAULT,
			'enforce_ready_days' => CspModule::ENFORCE_DAYS_DEFAULT,
			'nonce_protect_inline' => false,
			'strict_eval'          => false,
			'preview'           => '',
			'presets_list'      => CspPolicy::presets_list(),
			'report_uri'        => rest_url( LOYALSEC_REST_NAMESPACE . '/csp/report' ),
		);
	}
}
