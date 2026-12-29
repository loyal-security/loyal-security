<?php
/**
 * Shutdown-hook traffic capture (Live Traffic, all-traffic mode).
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Traffic;

defined( 'ABSPATH' ) || exit;


/**
 * Hooks to PHP's shutdown handler and writes one entry per request into the
 * circular TrafficBuffer. Only loaded by TrafficModule while the "Capture All" setting is
 * on. Skips our own REST polling endpoints to prevent recursion.
 *
 * Other modules (WAF, auth) can call TrafficCapture::annotate() before the
 * shutdown fires to attach their event context to the buffer entry.
 */
class TrafficCapture {

	/** Event context set by WAF/auth when they fire on this request. */
	private static ?array $security_context = null;

	private TrafficBuffer $buffer;

	/** Request start in milliseconds (set at construction time). */
	private int $started_ms;

	/** Static assets to skip in all-traffic mode (saves buffer space). */
	private const SKIP_EXTENSIONS = array( '.css', '.js', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.woff', '.woff2', '.ttf', '.otf', '.eot', '.webp', '.avif', '.mp4', '.pdf', '.zip' );

	public function __construct( TrafficBuffer $buffer ) {
		$this->buffer     = $buffer;
		$this->started_ms = (int) ( microtime( true ) * 1000 );
	}

	/* ------------------------------------------------------------------ */
	/* Annotation (called from WAF / auth modules)                         */
	/* ------------------------------------------------------------------ */

	/**
	 * Called by WAF/auth when they fire a security event, so the buffer entry
	 * for the same request is annotated with the event context.
	 *
	 * @param string               $event_type EventCatalog constant.
	 * @param int                  $severity   Numeric severity.
	 * @param array<string, mixed> $ctx        Extra context (rule_id, decoded_payload …).
	 */
	public static function annotate( string $event_type, int $severity, array $ctx = array() ): void {
		self::$security_context = array(
			'event_type'      => $event_type,
			'severity'        => $severity,
			'rule_id'         => $ctx['rule_id'] ?? null,
			'rule_category'   => $ctx['rule_category'] ?? null,
			'decoded_payload' => $ctx['decoded_payload'] ?? null,
		);
	}

	/**
	 * `loyalsec_event_logged` listener: tag this request's buffer entry with the most severe
	 * security event it raised (a WAF block, a bot block, a failed sign-in...). Without it every
	 * entry read "Normal" and the Blocked counter stayed at 0.
	 *
	 * @param string               $type Event type.
	 * @param array<string, mixed> $data Logged row.
	 */
	public static function on_event( $type, $data ): void {
		$severity = (int) ( $data['severity'] ?? 0 );
		// A refused banned address is quiet in the audit log, but it was still a blocked request.
		if ( 'waf.ban.refused' === $type ) {
			$severity = \LoyalSecurity\Modules\Audit\EventCatalog::SEV_WARNING;
		}
		if ( $severity < \LoyalSecurity\Modules\Audit\EventCatalog::SEV_NOTICE ) {
			return;
		}
		$ctx = json_decode( (string) ( $data['context'] ?? '' ), true );
		$ctx = is_array( $ctx ) ? $ctx : array();
		// Events replayed from earlier Optimized-Mode requests belong to those requests, and
		// summary rows (throttle summaries, notes about the log) to no request at all.
		if ( in_array( $ctx['via'] ?? '', array( 'prepend', 'summary' ), true ) || ! empty( $ctx['throttle_summary'] ) ) {
			return;
		}
		if ( self::$security_context && (int) self::$security_context['severity'] >= $severity ) {
			return;
		}
		$rule = $ctx['rule_id'] ?? ( $ctx['rule'] ?? null );
		self::annotate(
			(string) $type,
			$severity,
			array(
				'rule_id'       => is_scalar( $rule ) ? (string) $rule : null,
				'rule_category' => isset( $ctx['category'] ) && is_scalar( $ctx['category'] ) ? (string) $ctx['category'] : null,
			)
		);
	}

	/* ------------------------------------------------------------------ */
	/* Hook registration                                                    */
	/* ------------------------------------------------------------------ */

	public function register( bool $skip_static = true ): void {
		$skip = $skip_static;
		add_action(
			'shutdown',
			function () use ( $skip ) {
				$this->capture( $skip );
			},
			9999
		);
	}

	/* ------------------------------------------------------------------ */
	/* Capture                                                              */
	/* ------------------------------------------------------------------ */

	/**
	 * Whether a request URI is a call to this plugin's own REST namespace: the namespace under the
	 * REST prefix in the PATH (as sent, or percent-decoded once as WordPress does), or `rest_route`
	 * naming it. The query string is not searched, so `/shop/?x=/wp-json/loyal-security/` is an
	 * ordinary request and stays in the log.
	 *
	 * @param string $uri         Request URI (path and query string).
	 * @param string $rest_prefix REST prefix without slashes, e.g. "wp-json".
	 * @param string $rest_namespace Own namespace, e.g. "loyal-security/v1".
	 */
	public static function is_own_rest_call( string $uri, string $rest_prefix, string $rest_namespace ): bool {
		$mark = strpos( $uri, '?' );
		$path = false === $mark ? $uri : substr( $uri, 0, $mark );
		$qs   = false === $mark ? '' : substr( $uri, $mark + 1 );
		$tail = '/' . $rest_prefix . '/' . $rest_namespace . '/';
		foreach ( array( $path, rawurldecode( $path ) ) as $candidate ) {
			if ( str_contains( $candidate, $tail ) ) {
				return true;
			}
		}
		$args = array();
		wp_parse_str( substr( $qs, 0, strcspn( $qs, '#' ) ), $args );
		return isset( $args['rest_route'] ) && is_string( $args['rest_route'] ) && str_starts_with( $args['rest_route'], '/' . $rest_namespace );
	}

	/**
	 * Whether a request stays out of the traffic log: this plugin's own REST polling, and (when
	 * asked) static files by extension.
	 *
	 * @param string $raw_uri     The request URI exactly as sent ({@see RequestVars::raw_uri()}).
	 * @param bool   $skip_static Skip static assets.
	 */
	public static function should_skip( string $raw_uri, bool $skip_static ): bool {
		$raw_uri = '' === $raw_uri ? '/' : $raw_uri;
		if ( self::is_own_rest_call( $raw_uri, trim( rest_get_url_prefix(), '/' ), LOYALSEC_REST_NAMESPACE ) ) {
			return true;
		}
		if ( $skip_static ) {
			$path = strtolower( substr( $raw_uri, 0, strcspn( $raw_uri, '?#' ) ) );
			foreach ( self::SKIP_EXTENSIONS as $ext ) {
				if ( str_ends_with( $path, $ext ) ) {
					return true;
				}
			}
		}
		return false;
	}

	/** @internal Called on PHP shutdown via the registered closure above. */
	public function capture( bool $skip_static = true ): void {
		// Never capture CLI or cron — no meaningful HTTP context.
		if ( defined( 'DOING_CRON' ) && \DOING_CRON ) {
			return;
		}
		if ( defined( 'WP_CLI' ) && \WP_CLI ) {
			return;
		}

		// What is STORED is the sanitised reading, like the audit log: sanitize_text_field() strips
		// percent-encoded bytes, which turned an attack like ?x=%24%7Bjndi... into an unrecognisable
		// "?x=jndi...". What is DECIDED (our own polling, static file) reads the URI as sent:
		// esc_url_raw() deletes %0a, `{` and friends, so `?rest_route%0a=/loyal-security/v1` looked
		// like our own call and an ordinary page request never reached the log.
		$uri = \LoyalSecurity\Support\RequestVars::uri();
		$uri = '' === $uri ? '/' : $uri;

		if ( self::should_skip( \LoyalSecurity\Support\RequestVars::raw_uri(), $skip_static ) ) {
			return;
		}

		$method  = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_text_field( wp_unslash( (string) $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET';
		$ua      = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( (string) $_SERVER['HTTP_USER_AGENT'] ) ) : '';
		$referer = isset( $_SERVER['HTTP_REFERER'] ) ? sanitize_text_field( wp_unslash( (string) $_SERVER['HTTP_REFERER'] ) ) : '';

		$ip      = \LoyalSecurity\Modules\Firewall\IpResolver::request_ip();
		$status  = http_response_code();
		$elapsed = (int) ( microtime( true ) * 1000 ) - $this->started_ms;

		$parsed = UserAgentParser::parse( $ua );

		// The CDN's country header when the request really came through it, otherwise the
		// bundled IP-to-country table (the same resolution the firewall's country rules use).
		$country = ( new \LoyalSecurity\Modules\Firewall\GeoBlocker( \LoyalSecurity\Plugin::instance()->container()->make( 'settings' ) ) )
			->country( $ip, \LoyalSecurity\Support\RequestVars::geo_headers() );

		$sec = self::$security_context;

		$this->buffer->push(
			array(
				'ts'              => time(),
				'method'          => substr( $method, 0, 10 ),
				'uri'             => substr( $uri, 0, 500 ),
				'status'          => is_int( $status ) ? $status : 200,
				'ip'              => substr( $ip, 0, 45 ),
				'country'         => $country,
				'ua_type'         => $parsed['type'],
				'ua_family'       => $parsed['family'],
				'ua_os'           => $parsed['os'],
				'referer'         => substr( $referer, 0, 300 ),
				'response_ms'     => max( 0, $elapsed ),
				'event_type'      => $sec ? (string) $sec['event_type'] : 'request.normal',
				'severity'        => $sec ? (int) $sec['severity'] : 0,
				'rule_id'         => $sec ? $sec['rule_id'] : null,
				'rule_category'   => $sec ? $sec['rule_category'] : null,
				'decoded_payload' => $sec ? $sec['decoded_payload'] : null,
			)
		);
	}
}
