<?php
/**
 * Issues the signed cookie that tells the pre-WordPress firewall a trusted user is signed in.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Firewall;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Core\Settings;
use LoyalSecurity\Waf\TrustToken;

/**
 * See {@see TrustToken} for why this exists. The cookie is set when an administrator or editor
 * signs in, renewed while they keep using the site, and removed when they sign out or lose the
 * role. It lasts at most two days, and never longer than the WordPress session itself.
 */
class TrustCookie {

	/** Option holding the signing secret, baked into the firewall config. */
	public const KEY_OPTION = 'loyalsec_trust_key';

	/** Longest a token stays valid. */
	private const LIFETIME = 2 * DAY_IN_SECONDS;

	/** Longest a proven-visitor pass stays valid (renewed while the user is active). */
	private const PASS_LIFETIME = 12 * HOUR_IN_SECONDS;

	private Settings $settings;

	public function __construct( Settings $settings ) {
		$this->settings = $settings;
	}

	public function register_hooks(): void {
		add_action( 'set_logged_in_cookie', array( $this, 'on_login' ), 10, 4 );
		add_action( 'clear_auth_cookie', array( $this, 'clear' ) );
		add_action( 'init', array( $this, 'refresh' ), 2 );
	}

	/**
	 * The signing secret (created on first use).
	 */
	public static function key(): string {
		$key = (string) get_option( self::KEY_OPTION, '' );
		if ( 32 > strlen( $key ) ) {
			$key = wp_generate_password( 48, false, false );
			update_option( self::KEY_OPTION, $key, true );
		}
		return $key;
	}

	/**
	 * `set_logged_in_cookie`: issue the token alongside WordPress's own cookie.
	 *
	 * @param string $logged_in_cookie Cookie value (unused).
	 * @param int    $expire           Cookie expiry (unused).
	 * @param int    $expiration       Session expiry.
	 * @param int    $user_id          User id.
	 */
	public function on_login( $logged_in_cookie, $expire, $expiration, $user_id ): void {
		unset( $logged_in_cookie, $expire );
		$user_id = (int) $user_id;
		if ( $user_id > 0 && $this->enabled() && $this->trusted( $user_id ) ) {
			$this->send( $user_id, min( (int) $expiration, time() + self::LIFETIME ) );
		}
		if ( $user_id > 0 ) {
			$this->send_pass( $user_id, min( (int) $expiration, time() + self::PASS_LIFETIME ) );
		}
	}

	/**
	 * `init`: renew the token for a trusted user before it runs out, and remove it from anyone
	 * who is no longer trusted.
	 */
	public function refresh(): void {
		if ( headers_sent() || ( defined( 'WP_CLI' ) && WP_CLI ) || wp_doing_cron() ) {
			return;
		}
		$have    = isset( $_COOKIE[ TrustToken::COOKIE ] ) ? sanitize_text_field( wp_unslash( (string) $_COOKIE[ TrustToken::COOKIE ] ) ) : '';
		$user_id = get_current_user_id();
		$this->refresh_pass( $user_id );
		if ( $user_id > 0 && $this->enabled() && $this->trusted( $user_id ) ) {
			$now = time();
			$uid = '' === $have ? 0 : TrustToken::verify( $have, self::key(), $now + DAY_IN_SECONDS );
			if ( $uid !== $user_id ) {
				$this->send( $user_id, $now + self::LIFETIME );
			}
			return;
		}
		if ( '' !== $have && ! headers_sent() ) {
			// Only the trusted-user cookie: a signed-in user who lost the role keeps the pass.
			setcookie( TrustToken::COOKIE, '', array( 'expires' => time() - YEAR_IN_SECONDS ) + $this->cookie_options() );
		}
	}

	/**
	 * `clear_auth_cookie`: remove the token.
	 */
	public function clear(): void {
		if ( headers_sent() ) {
			return;
		}
		setcookie( TrustToken::COOKIE, '', array( 'expires' => time() - YEAR_IN_SECONDS ) + $this->cookie_options() );
		setcookie( \LoyalSecurity\Waf\Campaign::PASS_COOKIE, '', array( 'expires' => time() - YEAR_IN_SECONDS ) + $this->cookie_options() );
	}

	/**
	 * Proven-visitor pass (KAN-206): every signed-in user carries one naming them, so campaign rules
	 * (which limit a shared budget for unproven visitors) give them a budget of their own instead, in
	 * Optimized Mode too where the firewall cannot ask WordPress who is signed in. The budget is per
	 * USER, so passes minted from one account and handed to a botnet are still one budget. Short-lived
	 * (PASS_LIFETIME), renewed while the user is active, removed at sign-out. It grants nothing else:
	 * every other firewall check still applies.
	 *
	 * @param int $user_id Current user (0 = signed out).
	 */
	private function refresh_pass( int $user_id ): void {
		$have = isset( $_COOKIE[ \LoyalSecurity\Waf\Campaign::PASS_COOKIE ] ) ? sanitize_text_field( wp_unslash( (string) $_COOKIE[ \LoyalSecurity\Waf\Campaign::PASS_COOKIE ] ) ) : '';
		if ( $user_id > 0 ) {
			// Renew when missing, for someone else, or within the last third of its life.
			if ( \LoyalSecurity\Waf\Campaign::pass_token_user( $have, self::key(), time() + intdiv( self::PASS_LIFETIME, 3 ) ) !== $user_id ) {
				$this->send_pass( $user_id, time() + self::PASS_LIFETIME );
			}
			return;
		}
		if ( '' !== $have ) {
			setcookie( \LoyalSecurity\Waf\Campaign::PASS_COOKIE, '', array( 'expires' => time() - YEAR_IN_SECONDS ) + $this->cookie_options() );
		}
	}

	/**
	 * Set the proven-visitor pass.
	 *
	 * @param int $user_id User it names.
	 * @param int $expires Unix time it ends.
	 */
	private function send_pass( int $user_id, int $expires ): void {
		if ( headers_sent() || $user_id < 1 ) {
			return;
		}
		setcookie( \LoyalSecurity\Waf\Campaign::PASS_COOKIE, \LoyalSecurity\Waf\Campaign::make_pass( $user_id, $expires, self::key() ), array( 'expires' => $expires ) + $this->cookie_options() );
		/**
		 * Fires when a signed-in user is given or renewed their proven-visitor pass (at most every few hours per user). Used to
		 * remember that a signed-in user was seen from this address.
		 *
		 * @param int $user_id The user.
		 */
		do_action( 'loyalsec_pass_issued', $user_id );
	}

	private function send( int $user_id, int $expires ): void {
		if ( headers_sent() ) {
			return;
		}
		setcookie( TrustToken::COOKIE, TrustToken::make( $user_id, $expires, self::key() ), array( 'expires' => $expires ) + $this->cookie_options() );
	}

	/**
	 * @return array<string, mixed>
	 */
	private function cookie_options(): array {
		return array(
			'path'     => COOKIEPATH ? COOKIEPATH : '/',
			'domain'   => COOKIE_DOMAIN ? COOKIE_DOMAIN : '',
			'secure'   => is_ssl(),
			'httponly' => true,
			'samesite' => 'Lax',
		);
	}

	private function enabled(): bool {
		return (bool) $this->settings->get( 'firewall', 'whitelist_admins', true );
	}

	private function trusted( int $user_id ): bool {
		return user_can( $user_id, 'manage_options' ) || user_can( $user_id, 'unfiltered_html' );
	}
}
