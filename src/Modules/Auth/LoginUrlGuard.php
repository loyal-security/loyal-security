<?php
/**
 * Custom Login URL — runtime request guard.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Auth;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Modules\Audit\EventCatalog;
use LoyalSecurity\Modules\Audit\Logger;

/**
 * Hides the credential-entry surface of wp-login.php behind a custom slug. The `/<slug>`
 * → wp-login.php mapping itself is a physical Apache rewrite ({@see LoginUrlInstaller}) so
 * there is no double-bootstrap trick here — this class only decides, once wp-login.php is
 * already executing, whether the request arrived via the intended slug (let it run) or hit
 * the original /wp-login.php path directly (404 it, unless the request is one of the
 * actions that must keep working regardless of the slug: validated password-reset/logout
 * links and the public post-password/privacy-confirmation handlers). Credential and
 * confirmation screens use the custom route.
 */
class LoginUrlGuard {

	/**
	 * Actions whose core-generated links retain the literal /wp-login.php path,
	 * because WordPress core generates them via site_url()/network_site_url() directly rather
	 * than through the wp_login_url() function this class filters.
	 *
	 * @var string[]
	 */
	private const ALLOWED_ACTIONS = array( 'logout', 'rp', 'resetpass', 'postpass', 'confirmaction' );

	/** Query arg + transient for LoginUrlInstaller::verify()'s "what path did the guard see" probe. */
	public const PROBE_ARG       = 'loyalsec_lu_probe';
	public const PROBE_TRANSIENT = 'loyalsec_login_url_probe';
	public const PROBE_HEADER    = 'X-LoyalSec-Login-Path';

	private string $slug;
	private Logger $logger;

	public function __construct( string $slug, Logger $logger ) {
		$this->slug   = strtolower( trim( $slug, '/' ) );
		$this->logger = $logger;
	}

	public function register(): void {
		if ( '' === $this->slug ) {
			return;
		}
		// wp-config.php escape hatch. Checked here, not only in intercept(): with the link
		// filters still active, /wp-login.php would load but its form would post to the
		// (possibly broken) slug, so the recovery would not actually let anyone sign in.
		if ( self::disabled_by_constant() ) {
			return;
		}
		add_filter( 'login_url', array( $this, 'rewrite_login_url' ), 10, 3 );
		add_filter( 'site_url', array( $this, 'rewrite_login_post_url' ), 10, 3 );
		add_filter( 'network_site_url', array( $this, 'rewrite_login_post_url' ), 10, 3 );
		add_filter( 'wp_redirect', array( $this, 'rewrite_login_redirect' ) );
		// Core otherwise advertises wp_login_url() to anonymous /login and /login.php probes.
		remove_action( 'template_redirect', 'wp_redirect_admin_locations', 1000 );
		// The Customizer can call auth_redirect() during setup_theme, before init.
		add_action( 'setup_theme', array( $this, 'intercept' ), -1 );
	}

	/**
	 * Point core-generated plain login links at the custom slug. Anonymous wp-admin page
	 * requests are rejected by intercept() before core can disclose it through auth_redirect().
	 *
	 * @param string $login_url    Generated login URL.
	 * @param string $redirect     Redirect-to target, if any.
	 * @param bool   $force_reauth Whether reauthentication is being forced.
	 */
	public function rewrite_login_url( $login_url, $redirect, $force_reauth ) {
		$url = home_url( '/' . $this->slug );
		if ( $redirect ) {
			$url = add_query_arg( 'redirect_to', rawurlencode( (string) $redirect ), $url );
		}
		if ( $force_reauth ) {
			$url = add_query_arg( 'reauth', '1', $url );
		}
		return $url;
	}

	/**
	 * Every other wp-login.php link core builds — the login and lost-password <form> targets,
	 * the "Lost your password?" link, the register link — goes through
	 * `site_url( 'wp-login.php?action=…' )` rather than wp_login_url(), so rewrite_login_url()
	 * above never sees it. Left unfiltered, those links point at the literal /wp-login.php
	 * path, which intercept() 404s. They are retargeted at the slug with their query string
	 * (the `action`) kept, so e.g. the lost-password form still submits as a lost-password
	 * request rather than a login attempt.
	 *
	 * URLs for ALLOWED_ACTIONS are left on the literal path, which intercept() already lets
	 * through. That keeps each of those flows on a single path — which the password-reset flow
	 * needs: core sets its `wp-resetpass-*` cookie on the path the emailed `rp` link was
	 * opened on, so the `resetpass` form must post back to that same path for the browser to
	 * send the cookie.
	 *
	 * @param string $url    Filtered URL.
	 * @param string $path   Path relative to the site URL.
	 * @param string $scheme Scheme context.
	 */
	public function rewrite_login_post_url( $url, $path, $scheme ) {
		if ( ! preg_match( '#^/?wp-login\.php(?:\?|$)#', (string) $path ) ) {
			return $url;
		}
		$query = (string) wp_parse_url( $url, PHP_URL_QUERY );
		$args  = array();
		wp_parse_str( $query, $args );
		$action = isset( $args['action'] ) ? sanitize_key( (string) $args['action'] ) : '';
		if ( in_array( $action, self::ALLOWED_ACTIONS, true ) ) {
			return $url;
		}
		$target = home_url( '/' . $this->slug );
		return '' === $query ? $target : $target . '?' . $query;
	}

	/** Keep core's relative registration/lost-password confirmation redirects on the custom route. */
	public function rewrite_login_redirect( $location ) {
		if ( $this->request_path() !== $this->slug ) {
			return $location;
		}
		$parts = wp_parse_url( $location );
		$site = wp_parse_url( site_url( '/' ) );
		$site_path = rtrim( (string) ( $site['path'] ?? '' ), '/' ) . '/wp-login.php';
		if ( ! is_array( $parts ) || ! isset( $parts['path'] ) || ! in_array( $parts['path'], array( 'wp-login.php', $site_path ), true ) ) {
			return $location;
		}
		if ( isset( $parts['host'] ) && ( ! isset( $site['host'] ) || strtolower( $parts['host'] ) !== strtolower( $site['host'] ) ) ) {
			return $location;
		}
		$query = isset( $parts['query'] ) ? '?' . $parts['query'] : '';
		return $this->rewrite_login_post_url( $location, 'wp-login.php' . $query, 'login' );
	}

	/**
	 * Gate direct requests to wp-login.php. Requests that arrived via the Apache rewrite from
	 * `/<slug>` carry the original path in REQUEST_URI (Apache rewrites the served script, not
	 * the visible URL), so they're distinguished here from a literal hit on /wp-login.php.
	 *
	 * Nginx has no equivalent guarantee: on a proxied/multi-hop vhost (e.g. a CloudPanel-style
	 * vhost that proxy_passes to a second internal server block before fastcgi_pass), nginx's
	 * `rewrite ... last` genuinely replaces REQUEST_URI by the time PHP sees it — confirmed by
	 * direct testing, not assumed — so request_path() alone would 404 a legitimate slug hit
	 * exactly like a direct one. `nginx_snippet()` now has the Nginx admin forward the original
	 * URI in a header before the rewrite; request_path() prefers that header when present and
	 * only falls back to REQUEST_URI (the Apache-correct signal) when it's absent.
	 */
	public function intercept(): void {
		if ( self::disabled_by_constant() ) {
			return; // wp-config.php escape hatch — always available, zero new attack surface.
		}

		$script = isset( $_SERVER['SCRIPT_FILENAME'] ) ? basename( sanitize_text_field( wp_unslash( (string) $_SERVER['SCRIPT_FILENAME'] ) ) ) : '';
		// Core's admin.php calls auth_redirect() after boot. Letting it reach that point
		// reveals the slug in the Location header, even though wp-login.php itself is hidden.
		// These two public dispatchers intentionally support unauthenticated actions and do
		// not run admin.php's authentication redirect. Do not exempt arbitrary AJAX requests
		// or action parameters: neither makes an admin page safe to expose.
		if ( is_admin() && ! in_array( $script, array( 'admin-ajax.php', 'admin-post.php' ), true ) ) {
			// Match auth_redirect()'s cookie check, rather than is_user_logged_in(): a valid
			// front-end logged_in cookie alone cannot authenticate an admin request. Otherwise
			// an expired/missing admin cookie would still trigger the revealing redirect.
			$scheme = apply_filters( 'auth_redirect_scheme', '' ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core's own filter, applied exactly as auth_redirect() does.
			if ( ! wp_validate_auth_cookie( '', $scheme ) ) {
				$this->block_request( 'admin' );
			}
		}
		if ( 'wp-login.php' !== $script ) {
			return;
		}

		if ( $this->request_path() === $this->slug ) {
			return; // Arrived via the intended rewrite — let wp-login.php run normally.
		}

		// Match core's routing exactly: normalizing POSTPASS to postpass here would allow a
		// request that core treats as its default login form. Core also overrides the action
		// when key/checkemail is present, regardless of an otherwise allowed action value.
		$action = isset( $_REQUEST['action'] ) && is_string( $_REQUEST['action'] ) ? $_REQUEST['action'] : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended,WordPress.Security.ValidatedSanitizedInput.MissingUnslash,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- compared as sent, exactly as core's own routing does (a sanitised copy would route differently).
		if ( isset( $_GET['key'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			$action = 'resetpass';
		}
		if ( isset( $_GET['checkemail'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			$action = 'checkemail';
		}
		if ( in_array( $action, array( 'postpass', 'confirmaction' ), true ) ) {
			return;
		}
		if ( 'logout' === $action && is_user_logged_in() && isset( $_REQUEST['_wpnonce'] ) && is_string( $_REQUEST['_wpnonce'] ) && wp_verify_nonce( sanitize_text_field( wp_unslash( $_REQUEST['_wpnonce'] ) ), 'log-out' ) ) {
			return;
		}
		if ( in_array( $action, array( 'rp', 'resetpass' ), true ) && $this->valid_reset_request() ) {
			return;
		}

		$this->block_request( sanitize_key( $action ) ?: 'login' );
	}

	/** Only a real emailed key or its core reset cookie may open the legacy reset handler. */
	private function valid_reset_request(): bool {
		$login = '';
		$key   = '';
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- the reset key authenticates this request.
		if ( isset( $_GET['key'], $_GET['login'] ) && is_string( $_GET['key'] ) && is_string( $_GET['login'] ) ) {
			$key   = sanitize_text_field( wp_unslash( $_GET['key'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			$login = sanitize_text_field( wp_unslash( $_GET['login'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		} elseif ( isset( $_COOKIE[ 'wp-resetpass-' . COOKIEHASH ] ) && is_string( $_COOKIE[ 'wp-resetpass-' . COOKIEHASH ] ) ) {
			$parts = explode( ':', sanitize_text_field( wp_unslash( $_COOKIE[ 'wp-resetpass-' . COOKIEHASH ] ) ), 2 );
			$login = $parts[0];
			$key   = $parts[1] ?? '';
		}
		return '' !== $key && '' !== $login && ! is_wp_error( check_password_reset_key( $key, $login ) );
	}

	/** Reject a public probe without redirecting to, or otherwise disclosing, the slug. */
	private function block_request( string $action ): void {
		$this->logger->log(
			EventCatalog::LOGIN_URL_PROBE_BLOCKED,
			array( 'ip' => \LoyalSecurity\Modules\Firewall\IpResolver::request_ip(), 'action' => $action ),
			EventCatalog::SEV_WARNING
		);

		status_header( 404 );
		nocache_headers();
		exit;
	}

	/**
	 * Lower-cased request path, relative to the site's own (sub-directory-aware) home path,
	 * with the query string and surrounding slashes stripped.
	 */
	private function request_path(): string {
		return self::resolve_request_path();
	}

	/**
	 * Whether the wp-config.php recovery constant is set.
	 */
	public static function disabled_by_constant(): bool {
		return defined( 'LOYALSEC_DISABLE_LOGIN_URL' ) && LOYALSEC_DISABLE_LOGIN_URL;
	}

	/**
	 * Always-on (while the Auth module runs) answer to LoginUrlInstaller::verify(): when
	 * wp-login.php is requested with the single-use token verify() just stored, report the path
	 * this guard would compare against the slug. Lets verify() refuse an Nginx rule that serves
	 * the login form but does not pass the original address on (the 2026-10-18 lock-out: the
	 * form loaded, so the old check passed, then the guard 404'd every login). Reveals nothing
	 * but the requester's own path, and only to a request carrying a fresh admin-issued token.
	 */
	public static function register_probe(): void {
		// Answer before the guard can 404 the negative (spoofed-header) verification request.
		add_action( 'setup_theme', array( self::class, 'answer_probe' ), -2 );
	}

	/**
	 * See register_probe().
	 */
	public static function answer_probe(): void {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- authenticated by a single-use random token (hash_equals) stored by an admin-only REST action; read-only.
		$given = isset( $_GET[ self::PROBE_ARG ] ) ? sanitize_text_field( wp_unslash( (string) $_GET[ self::PROBE_ARG ] ) ) : '';
		if ( '' === $given || headers_sent() ) {
			return;
		}
		$token = get_transient( self::PROBE_TRANSIENT );
		if ( ! is_string( $token ) || '' === $token || ! hash_equals( $token, $given ) ) {
			return;
		}
		$path = (string) preg_replace( '#[^a-z0-9/_.-]#', '', self::resolve_request_path() );
		header( 'X-LoyalSec-Login-Path: ' . ( '' === $path ? '-' : $path ) ); // = PROBE_HEADER.
	}

	/**
	 * The path intercept() compares with the slug. Static so the probe above reports exactly
	 * what the guard would see.
	 */
	public static function resolve_request_path(): string {
		// Nginx signal, preferred when present — see intercept()'s docblock for why REQUEST_URI
		// alone isn't trustworthy on every Nginx vhost topology. Absent on Apache (and on Nginx
		// vhosts that haven't added the header from nginx_snippet()), where REQUEST_URI is
		// already correct. The header name must match LoginUrlInstaller::ORIGINAL_URI_HEADER.
		// Apache preserves REQUEST_URI through its rewrite and must never trust a client
		// header. Nginx requires the vhost to overwrite this header in EVERY public proxy/
		// FastCGI location; verify() checks that spoofing it cannot impersonate the slug.
		$raw = LoginUrlInstaller::is_nginx() && isset( $_SERVER['HTTP_X_LOYALSEC_ORIGINAL_URI'] )
			? sanitize_text_field( wp_unslash( (string) $_SERVER['HTTP_X_LOYALSEC_ORIGINAL_URI'] ) )
			: \LoyalSecurity\Support\RequestVars::raw_uri(); // The path as sent: a rewritten slug request matches the slug byte for byte.
		$uri = (string) strtok( $raw, '?' );
		$home_path = (string) wp_parse_url( home_url( '/' ), PHP_URL_PATH );
		if ( '' !== $home_path && 0 === strpos( $uri, $home_path ) ) {
			$uri = substr( $uri, strlen( $home_path ) );
		}
		return strtolower( trim( $uri, '/' ) );
	}
}
