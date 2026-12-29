<?php
/**
 * REST API exposure hardening.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Hardening;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Modules\Audit\EventCatalog;
use LoyalSecurity\Modules\Audit\Logger;

/**
 * Restricts information disclosure through the REST API: hides the user-enumeration
 * endpoints from unauthenticated callers, and (optionally) requires authentication for the
 * entire API.
 */
class RestApiGuard {

	/** Option storing the anonymous-namespace tally built while learning mode is active. */
	private const OPT_LEARNING = 'loyalsec_rest_learning_namespaces';
	private const LEARNING_CAP = 200;

	/**
	 * Routes of payment gateways that WooCommerce shops use (KAN-313): callbacks the payment provider's
	 * server sends without a sign-in, and routes the shop's own checkout page calls for the visitor.
	 * Each route does its own check (a signature, a shared secret, a token, or the visitor's nonce, the
	 * way the Store API does), so "Require auth for the entire REST API" must not stand in front of
	 * them: a payment confirmation that never arrives leaves a paid order unpaid.
	 *
	 * Key: the route without its leading slash, lower case. A key ending in "/*" covers everything
	 * below that path (not the path itself); any other key matches that one route. Value: the HTTP methods let through (empty: any).
	 * Each entry was read from the gateway plugin's own code.
	 *
	 * Used only while WooCommerce is active. Add or remove entries with the `loyalsec_rest_gateway_routes`
	 * filter; custom integrations go in the "Always-public namespaces" list instead.
	 */
	private const GATEWAY_ROUTES = array(
		// WooPayments: payment confirmations (signed by the Jetpack connection), the storefront's
		// public currency configuration, and the WooPay session route (WooPay's signature or attestation).
		'wc/v3/payments/webhook'                      => array( 'POST' ),
		'wc/v3/payments/multi-currency/public/config' => array( 'GET' ),
		'payments/woopay/session'                     => array( 'GET', 'POST' ),
		// PayPal Payments: webhook (verified with PayPal) and shipping callback (cart token). The
		// agentic store sync (`wc/v3/agentic/*`) is left out on purpose: PayPal does not verify its
		// token while the shop is connected in sandbox mode. Add it with the filter if you use it live.
		'paypal/v1/incoming'                          => array( 'POST' ),
		'paypal/v1/shipping-callback'                 => array( 'POST' ),
		// Mollie: webhook (secret or a known payment) and the express buttons (nonce or token).
		'mollie/v1/webhook'                           => array( 'POST' ),
		'mollie/v1/express/session'                   => array( 'POST' ),
		'mollie/v1/express/order'                     => array( 'POST' ),
		'mollie/v1/express/shipping'                  => array( 'POST' ),
		// Klarna express checkout notifications (signature).
		'klarna/v1/kec/notifications'                 => array( 'POST' ),
		// Checkout.com: the checkout page asks for the payment status (checkout nonce).
		'ckoplugin/v1/payment-status'                 => array( 'GET' ),
		// Razorpay Magic Checkout (HMAC signature or nonce on every route).
		'1cc/v1'                                      => array( 'POST' ),
		'1cc/v1/*'                                    => array( 'POST' ),
	);

	/**
	 * The routes WordPress.com calls while a site is being connected (WooPayments and other WooCommerce
	 * extensions connect through the Jetpack connection code as well, without the Jetpack plugin). At that
	 * point the site has no token to sign with yet; each route checks a secret or nonce from WordPress.com
	 * itself. Once connected, WordPress.com signs its calls, and a signature Jetpack has verified is let
	 * through on every route (see register()), so no other Jetpack route needs a place here.
	 */
	private const JETPACK_ROUTES = array(
		'jetpack/v4/remote_authorize'    => array( 'POST' ),
		'jetpack/v4/remote_register'     => array( 'POST' ),
		'jetpack/v4/verify_registration' => array( 'POST' ),
	);

	private bool  $restrict_users;
	private bool  $require_auth;
	/** @var string[] REST namespace prefixes that are always public (exempt from require_auth). */
	private array $public_namespaces;
	private bool  $learning_mode;
	private ?Logger $logger;

	/**
	 * @param string[] $public_namespaces Namespace prefixes (e.g. 'wc/store') exempt from auth.
	 */
	public function __construct( bool $restrict_users, bool $require_auth, array $public_namespaces = array(), bool $learning_mode = true, ?Logger $logger = null ) {
		$this->restrict_users    = $restrict_users;
		$this->require_auth      = $require_auth;
		$this->public_namespaces = $public_namespaces;
		$this->learning_mode     = $learning_mode;
		$this->logger            = $logger;
	}

	public function register(): void {
		if ( $this->restrict_users ) {
			add_filter( 'rest_endpoints', array( $this, 'hide_users' ) );
		}
		if ( $this->require_auth ) {
			// Priority 20: after the Jetpack connection (priority 10) has judged a signed request from
			// WordPress.com. A request it verified comes in as `true` and is let through below; an
			// unsigned one still reaches this check as null.
			add_filter( 'rest_authentication_errors', array( $this, 'require_authentication' ), 20 );
		}
	}

	/**
	 * Remove the users endpoints unless the caller can list users.
	 *
	 * @param array<string, mixed> $endpoints REST endpoints.
	 * @return array<string, mixed>
	 */
	public function hide_users( array $endpoints ): array {
		// Anyone who writes posts needs this endpoint: the block editor's author picker reads
		// it. Hidden from visitors and from accounts that cannot write (subscribers, customers).
		if ( current_user_can( 'list_users' ) || current_user_can( 'edit_posts' ) ) {
			return $endpoints;
		}
		foreach ( array( '/wp/v2/users', '/wp/v2/users/(?P<id>[\d]+)' ) as $route ) {
			if ( isset( $endpoints[ $route ] ) ) {
				unset( $endpoints[ $route ] );
			}
		}
		return $endpoints;
	}

	/**
	 * Require authentication for all REST requests.
	 *
	 * Exempts any namespace listed in $public_namespaces (e.g. WooCommerce store API,
	 * Contact Form 7) so plugins that need unauthenticated REST access still work.
	 *
	 * @param mixed $result Current auth result.
	 * @return mixed
	 */
	public function require_authentication( $result ) {
		if ( ! empty( $result ) ) {
			return $result;
		}
		if ( is_user_logged_in() ) {
			return $result;
		}
		// Sign-in starts before a user can authenticate. Exempt only the public WebAuthn
		// challenge, leaving registration/management protected by the API and route checks.
		// Use the same parsed route as core dispatch so pretty and ?rest_route URLs agree.
		$route  = $GLOBALS['wp']->query_vars['rest_route'] ?? null;
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( (string) $_SERVER['REQUEST_METHOD'] ) ) : '';
		if ( defined( 'REST_REQUEST' ) && REST_REQUEST && is_string( $route )
			&& '/' . LOYALSEC_REST_NAMESPACE . '/auth/passkey/login-options' === untrailingslashit( $route )
			&& in_array( $method, array( 'GET', 'HEAD' ), true ) ) {
			return $result;
		}
		// Browsers deliver CSP violation reports anonymously, so the plugin's own report endpoint
		// stays reachable. POST only; the handler enforces its own size cap and per-IP throttle.
		if ( defined( 'REST_REQUEST' ) && REST_REQUEST && is_string( $route )
			&& '/' . LOYALSEC_REST_NAMESPACE . '/csp/report' === untrailingslashit( $route )
			&& 'POST' === $method ) {
			return $result;
		}
		if ( $this->current_route_is_public() ) {
			return $result;
		}

		if ( $this->learning_mode ) {
			$this->record_learning_hit();
			return $result;
		}

		return new \WP_Error(
			'loyalsec_rest_forbidden',
			__( 'REST API access is restricted to authenticated users.', 'loyal-security' ),
			array( 'status' => 401 )
		);
	}

	/**
	 * Learning mode: observe (never block) which anonymous namespace/route was hit, so the
	 * dashboard can suggest exemptions before an admin flips sitewide REST auth from log-only
	 * to enforcing.
	 */
	private function record_learning_hit(): void {
		$route     = (string) strtok( \LoyalSecurity\Support\RequestVars::uri(), '?' ); // Logged only: the log-safe copy.
		$namespace = $this->namespace_of_route( $this->dispatched_route() );

		$tally = get_option( self::OPT_LEARNING, array() );
		if ( ! is_array( $tally ) ) {
			$tally = array();
		}
		$now = time();

		// One audit row per namespace per hour is enough to learn from (the tally below keeps
		// the full count); one per request let anonymous REST traffic fill the log.
		if ( '' === $namespace ) {
			// The REST index has no tally entry; a transient marks the hour instead.
			$log = ! get_transient( 'loyalsec_rest_learning_root' );
			if ( $log ) {
				set_transient( 'loyalsec_rest_learning_root', 1, HOUR_IN_SECONDS );
			}
		} else {
			$log = ( $now - (int) ( $tally[ $namespace ]['logged'] ?? 0 ) ) >= HOUR_IN_SECONDS;
		}
		if ( null !== $this->logger && $log ) {
			$this->logger->log(
				EventCatalog::REST_LEARNING,
				array( 'namespace' => $namespace, 'route' => $route, 'ip' => \LoyalSecurity\Modules\Firewall\IpResolver::request_ip() ) // phpcs:ignore WordPress.Security.NonceVerification
			);
		}

		if ( '' === $namespace ) {
			return;
		}
		if ( isset( $tally[ $namespace ] ) && is_array( $tally[ $namespace ] ) ) {
			$tally[ $namespace ]['count']     = (int) $tally[ $namespace ]['count'] + 1;
			$tally[ $namespace ]['last_seen'] = $now;
		} else {
			$tally[ $namespace ] = array( 'count' => 1, 'last_seen' => $now );
		}
		if ( $log ) {
			$tally[ $namespace ]['logged'] = $now;
		}

		// LRU-trim: keep the most recently seen namespaces if the tally grows past the cap.
		if ( count( $tally ) > self::LEARNING_CAP ) {
			uasort( $tally, static fn( $a, $b ) => ( $b['last_seen'] ?? 0 ) <=> ( $a['last_seen'] ?? 0 ) );
			$tally = array_slice( $tally, 0, self::LEARNING_CAP, true );
		}

		update_option( self::OPT_LEARNING, $tally, false );
	}

	/**
	 * Read the current learning tally for the dashboard.
	 *
	 * @return array<int, array{namespace:string,count:int,last_seen:int}>
	 */
	public static function learning_tally(): array {
		$tally = get_option( self::OPT_LEARNING, array() );
		if ( ! is_array( $tally ) ) {
			return array();
		}
		$out = array();
		foreach ( $tally as $namespace => $row ) {
			$out[] = array(
				'namespace' => (string) $namespace,
				'count'     => (int) ( $row['count'] ?? 0 ),
				'last_seen' => (int) ( $row['last_seen'] ?? 0 ),
			);
		}
		usort( $out, static fn( $a, $b ) => $b['last_seen'] <=> $a['last_seen'] );
		return $out;
	}

	/**
	 * Namespace segment of the route WordPress dispatches (see dispatched_route()), so learning
	 * records what a request really reached, whatever way its URL was spelled.
	 *
	 * @param string $route Route without its leading slash.
	 */
	private function namespace_of_route( string $route ): string {
		$parts = explode( '/', $route );
		if ( count( $parts ) >= 2 ) {
			return $parts[0] . '/' . $parts[1];
		}
		return $parts[0];
	}

	/**
	 * The route WordPress is dispatching, without its leading slash: the parsed `rest_route` query
	 * variable, the same value core's rest_api_loaded() hands to the REST server. A `?rest_route=`
	 * parameter overrides the path core derived from `/wp-json/...`, and the path is percent-decoded
	 * once on the way in, so the REQUEST_URI is not a reliable statement of what will run.
	 */
	private function dispatched_route(): string {
		$route = $GLOBALS['wp']->query_vars['rest_route'] ?? null;
		return is_string( $route ) ? ltrim( $route, '/' ) : '';
	}

	/**
	 * Whether the current REST request is for a public namespace or a payment-gateway callback route.
	 * Decided on the route WordPress dispatches (see dispatched_route()), never on REQUEST_URI:
	 * `/wp-json/wc/store/x?rest_route=/wp/v2/users` began with a public namespace in the URI while core
	 * served the users route to the visitor.
	 */
	private function current_route_is_public(): bool {
		if ( ! defined( 'REST_REQUEST' ) || ! REST_REQUEST ) {
			return false;
		}
		$route = $this->dispatched_route();
		foreach ( $this->public_namespaces as $ns ) {
			$ns = trim( (string) $ns, '/' );
			// A whole path segment, never a bare prefix: `wc/store` is public, `wc/store-evil` is not.
			if ( '' !== $ns && ( $route === $ns || str_starts_with( $route, $ns . '/' ) ) ) {
				return true;
			}
		}
		return $this->current_route_is_gateway_callback( $route );
	}

	/**
	 * Whether the route is a payment-gateway callback that proves its caller itself (see GATEWAY_ROUTES).
	 * Matches the exact route (or, for an entry ending in "/*", a whole path segment below it) and, where
	 * the entry names methods, only those methods.
	 *
	 * @param string $route Dispatched route without its leading slash.
	 */
	private function current_route_is_gateway_callback( string $route ): bool {
		$routes = self::gateway_routes();
		if ( ! $routes ) {
			return false;
		}
		// WordPress matches routes without regard to case and without a trailing slash or backslash.
		$route  = strtolower( rtrim( $route, '/\\' ) );
		$method = $this->request_method();
		foreach ( $routes as $path => $methods ) {
			$path   = strtolower( trim( (string) $path, '/' ) );
			$prefix = false;
			if ( str_ends_with( $path, '/*' ) ) {
				$prefix = true;
				$path   = rtrim( substr( $path, 0, -2 ), '/' );
			}
			if ( '' === $path ) {
				continue;
			}
			$hit = $prefix ? str_starts_with( $route, $path . '/' ) : $route === $path;
			if ( ! $hit ) {
				continue;
			}
			$methods = array_map( 'strtoupper', array_map( 'strval', (array) $methods ) );
			// Core answers HEAD with the GET handler.
			if ( ! $methods || in_array( $method, $methods, true ) || ( 'HEAD' === $method && in_array( 'GET', $methods, true ) ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * The HTTP method WordPress will dispatch: the request method, or the override that core's REST
	 * server applies (`?_method=` first, then the `X-HTTP-Method-Override` header).
	 */
	private function request_method(): string {
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_text_field( wp_unslash( (string) $_SERVER['REQUEST_METHOD'] ) ) : '';
		if ( isset( $_GET['_method'] ) && is_string( $_GET['_method'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only routing, as core does.
			$method = sanitize_text_field( wp_unslash( $_GET['_method'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		} elseif ( isset( $_SERVER['HTTP_X_HTTP_METHOD_OVERRIDE'] ) && is_string( $_SERVER['HTTP_X_HTTP_METHOD_OVERRIDE'] ) ) {
			$method = sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_HTTP_METHOD_OVERRIDE'] ) );
		}
		return strtoupper( $method );
	}

	/**
	 * The gateway callback routes that are let through on this site right now (route => methods).
	 * Empty unless WooCommerce is active (the Jetpack connection routes also when that connection's code
	 * is present). Shown in the settings screen as well.
	 *
	 * @return array<string, string[]>
	 */
	public static function gateway_routes(): array {
		$routes = array();
		$woo    = class_exists( 'WooCommerce', false ) || defined( 'WC_VERSION' );
		if ( $woo ) {
			$routes = self::GATEWAY_ROUTES;
		}
		if ( $woo || ( class_exists( XmlRpcGuard::class ) && XmlRpcGuard::jetpack_connection_present() ) ) {
			$routes = array_merge( $routes, self::JETPACK_ROUTES );
		}
		if ( ! $routes ) {
			return array();
		}
		/**
		 * Filters the payment-gateway callback routes that "Require auth for entire REST API" lets
		 * through. Key: route without its leading slash (an entry ending in "/*" covers everything below
		 * it); value: allowed HTTP methods (empty: any). Return an empty array to turn the list off.
		 *
		 * @since 1.7.0
		 *
		 * @param array<string, string[]> $routes Route => methods.
		 */
		$routes = apply_filters( 'loyalsec_rest_gateway_routes', $routes );
		return is_array( $routes ) ? $routes : array();
	}
}
