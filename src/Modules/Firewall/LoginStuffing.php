<?php
/**
 * Password guessing spread over many addresses (credential stuffing).
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Firewall;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Core\Settings;
use LoyalSecurity\Modules\Audit\EventCatalog;
use LoyalSecurity\Modules\Audit\Logger;
use LoyalSecurity\Modules\Auth\AccountForms;
use LoyalSecurity\Modules\Auth\BrowserPass;
use LoyalSecurity\Modules\Auth\Captcha;
use LoyalSecurity\Modules\Auth\PasskeyLogin;
use LoyalSecurity\Waf\FileStore;

/**
 * {@see BruteForce} limits one address. This watches what no single address shows, on wp-login.php and the WooCommerce
 * My Account sign-in:
 *
 * - one username failing many times from several addresses, and
 * - failed sign-ins across the whole site rising at once.
 *
 * For a limited time a sign-in then needs verification: the CAPTCHA where sign-in already carries one, else the built-in
 * browser check. It never locks an account and never bans an address. Never asked: a browser that has signed in to that
 * account before, allowed addresses, addresses customers or signed-in users are seen from, and sign-in at checkout.
 * Modes: off, watch only (`shadow`, the default) and on. Anything that fails lets the sign-in through.
 */
final class LoginStuffing {

	public const MODES = array( 'off', 'shadow', 'on' );

	/** Error code of a sign-in that must verify first. Never counted as a failed login. */
	public const CODE = 'loyalsec_verify_required';

	/** Cookie of a browser that has signed in to an account. */
	public const DEVICE_COOKIE = 'loyalsec_known_device';

	public const DEVICE_DAYS    = 90;
	public const SITE_WINDOW    = 600;
	public const ACCOUNT_WINDOW = 3600;

	/** Different addresses a signal needs: one address alone is the per-address lockout's business. */
	public const SITE_ADDRESSES    = 5;
	public const ACCOUNT_ADDRESSES = 3;

	/** Most distinct addresses remembered (below the query-cardinality limiter's own cap, whose files are shared). */
	private const ADDRESS_CAP = 20;

	private const SITE_KEY    = 'loyalsec_stuffing_site';
	private const ACCOUNT_KEY = 'loyalsec_stuffing_u_';

	/** Failures that are not a wrong username or password. */
	private const NOT_GUESSES = array( 'loyalsec_2fa_required', 'empty_username', 'empty_password', 'loyalsec_login_locked', 'loyalsec_banned', 'loyalsec_captcha', self::CODE );

	private Settings $settings;
	private IpResolver $ip;
	private Logger $logger;

	public function __construct( Settings $settings, IpResolver $ip, Logger $logger ) {
		$this->settings = $settings;
		$this->ip       = $ip;
		$this->logger   = $logger;
	}

	public function register_hooks(): void {
		BrowserPass::register( $this->settings );
		add_action( 'wp_login_failed', array( $this, 'on_failed' ), 9, 2 );
		// After WordPress's own checks and the lockout gate (99): an error returned before them would be overwritten.
		add_filter( 'authenticate', array( $this, 'gate' ), 100, 3 );
		add_action( 'wp_login', array( $this, 'remember_device' ), 10, 2 );
	}

	/**
	 * The mode in effect. A firewall that is off does nothing; in Audit mode it only watches.
	 *
	 * @param object $settings Anything with `get( module, key, default )`.
	 */
	public static function mode( $settings ): string {
		if ( ! (bool) $settings->get( 'firewall', 'enabled', true ) ) {
			return 'off';
		}
		$mode = $settings->get( 'firewall', 'login_stuffing_mode', 'shadow' );
		$mode = is_string( $mode ) && in_array( $mode, self::MODES, true ) ? $mode : 'shadow';
		return 'on' === $mode && (bool) $settings->get( 'firewall', 'detection_only', false ) ? 'shadow' : $mode;
	}

	/** When the site-wide verification ends (0 when none runs). */
	public static function site_until(): int {
		$until = (int) get_transient( self::SITE_KEY );
		return $until > time() ? $until : 0;
	}

	/**
	 * Which covered sign-in form this request is: `wp-login`, `account`, `checkout` (WooCommerce's) or ''.
	 */
	private function surface(): string {
		if ( 'POST' !== sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ?? '' ) ) ) {
			return '';
		}
		$woo = AccountForms::login_context();
		if ( '' !== $woo ) {
			return $woo;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- only tells which form this is.
		return did_action( 'login_init' ) && isset( $_POST['log'], $_POST['pwd'] ) ? 'wp-login' : '';
	}

	/** The visitor's address, '' when it is not an identity or is left alone. */
	private function counted_ip(): string {
		$ip = $this->ip->current();
		if ( '' === $ip || '0.0.0.0' === $ip
			|| \LoyalSecurity\Support\Ip::behind_unknown_proxy( $ip, \LoyalSecurity\Support\RequestVars::ip_headers() )
			|| CheckoutGuard::exempt_visitor( $ip ) ) {
			return '';
		}
		return $ip;
	}

	/**
	 * The keyed hash an account is counted under (never the username itself): the user ID when the account exists, so that
	 * guessing by username and by email counts together, else what was typed.
	 *
	 * @param string $username Submitted username or email address.
	 * @param string $key      Site key.
	 */
	public static function account_hash( string $username, string $key ): string {
		$user    = self::find_user( trim( $username ) );
		$subject = $user ? 'id|' . $user->ID : 'name|' . strtolower( trim( $username ) );
		return substr( hash_hmac( 'sha256', 'login-account|' . $subject, $key ), 0, 16 );
	}

	/**
	 * The account a sign-in names, by username, then by email. After WordPress's own lookup an existing account comes from
	 * its cache; an unknown name costs one or two queries, on failed sign-ins and during verification only.
	 */
	private static function find_user( string $username ): ?\WP_User {
		if ( '' === $username ) {
			return null;
		}
		$user = get_user_by( 'login', $username );
		if ( ! $user && is_email( $username ) ) {
			$user = get_user_by( 'email', $username );
		}
		return $user instanceof \WP_User ? $user : null;
	}

	/**
	 * @param string $username Attempted username.
	 * @param mixed  $error    The login error.
	 */
	public function on_failed( $username, $error = null ): void {
		try {
			$mode = self::mode( $this->settings );
			if ( 'off' === $mode || '' === $this->surface() ) {
				return;
			}
			if ( $error instanceof \WP_Error && $error->get_error_codes() && ! array_diff( $error->get_error_codes(), self::NOT_GUESSES ) ) {
				return;
			}
			$key = TrustCookie::key();
			$dir = BanStore::storage_dir();
			$ip  = $this->counted_ip();
			if ( '' === $key || '' === $dir || '' === $ip ) {
				return;
			}
			$this->record( new FileStore( $dir ), (string) $username, CheckoutGuard::group_key( $ip, $key ), $key, $mode );
		} catch ( \Throwable $e ) {
			\LoyalSecurity\Support\Debug::log( 'sign-in watch skipped: ' . $e->getMessage() );
		}
	}

	/**
	 * Count one failed sign-in and start a verification period when a signal is reached.
	 *
	 * @param FileStore $store    Counters.
	 * @param string    $username Submitted username.
	 * @param string    $address  Keyed hash of the address.
	 * @param string    $key      Site key.
	 * @param string    $mode     `shadow` or `on`.
	 */
	public function record( FileStore $store, string $username, string $address, string $key, string $mode ): void {
		$account   = self::account_hash( $username, $key );
		$threshold = FirewallLimits::get( $this->settings, 'login_stuffing_site_failures' );
		$failures  = $store->hit_rate( 'cs:F', $threshold, self::SITE_WINDOW )['count'];
		$addresses = $store->hit_distinct( 'cs:A', $address, self::ADDRESS_CAP, self::SITE_WINDOW )['count'];
		if ( $failures >= $threshold && $addresses >= self::SITE_ADDRESSES ) {
			$this->start( self::SITE_KEY, 'site', $mode, $failures, $addresses, '' );
		}

		if ( '' === trim( $username ) ) {
			return;
		}
		$threshold = FirewallLimits::get( $this->settings, 'login_stuffing_account_failures' );
		$failures  = $store->hit_rate( 'cs:u|' . $account, $threshold, self::ACCOUNT_WINDOW )['count'];
		$addresses = $store->hit_distinct( 'cs:ua|' . $account, $address, self::ADDRESS_CAP, self::ACCOUNT_WINDOW )['count'];
		if ( $failures >= $threshold && $addresses >= self::ACCOUNT_ADDRESSES ) {
			$this->start( self::ACCOUNT_KEY . $account, 'account', $mode, $failures, $addresses, $account );
		}
	}

	/**
	 * Start (or extend) a period, and log its start once.
	 */
	private function start( string $transient, string $scope, string $mode, int $failures, int $addresses, string $account ): void {
		$minutes = FirewallLimits::get( $this->settings, 'login_stuffing_minutes' );
		$running = (int) get_transient( $transient ) > time();
		set_transient( $transient, time() + $minutes * MINUTE_IN_SECONDS, $minutes * MINUTE_IN_SECONDS );
		if ( $running ) {
			return;
		}
		// Many accounts attacked at once make one entry per period, not one each.
		$reported = 'loyalsec_stuffing_reported_' . $scope . '_' . $mode;
		if ( get_transient( $reported ) ) {
			return;
		}
		set_transient( $reported, 1, $minutes * MINUTE_IN_SECONDS );
		$context = array(
			'scope'     => $scope,
			'failures'  => $failures,
			'addresses' => $addresses,
			'minutes'   => $minutes,
		);
		if ( '' !== $account ) {
			$context['account_code'] = $account;
		}
		// No address: the entry is about many of them.
		$this->logger->write_summary(
			array(
				'type'    => 'on' === $mode ? EventCatalog::LOGIN_VERIFY_ON : EventCatalog::LOGIN_VERIFY_WOULD,
				'ip'      => '',
				'ts'      => gmdate( 'Y-m-d H:i:s' ),
				'context' => $context,
			)
		);
	}

	/**
	 * Whether a sign-in as this username must verify now.
	 *
	 * @param string $username Submitted username.
	 */
	public static function active_for( string $username ): bool {
		if ( self::site_until() > 0 ) {
			return true;
		}
		$key = TrustCookie::key();
		return '' !== $key && '' !== trim( $username )
			&& (int) get_transient( self::ACCOUNT_KEY . self::account_hash( $username, $key ) ) > time();
	}

	/**
	 * `authenticate`, last: during a period, an unverified sign-in gets the same answer whether or not the password was
	 * right.
	 *
	 * @param mixed  $user     Result so far.
	 * @param string $username Submitted username.
	 * @param string $password Submitted password.
	 * @return mixed
	 */
	public function gate( $user, $username = '', $password = '' ) {
		try {
			$username = (string) $username;
			if ( '' === trim( $username ) || '' === (string) $password || 'on' !== self::mode( $this->settings ) ) {
				return $user;
			}
			$surface = $this->surface();
			if ( 'wp-login' !== $surface && 'account' !== $surface ) {
				return $user;
			}
			if ( is_wp_error( $user ) && array_intersect( $user->get_error_codes(), array( 'loyalsec_banned', 'loyalsec_login_locked', 'loyalsec_captcha' ) ) ) {
				return $user;
			}
			if ( $user instanceof \WP_User && class_exists( PasskeyLogin::class ) && PasskeyLogin::verified_user_id() === (int) $user->ID ) {
				return $user;
			}
			// Where sign-in already carries the CAPTCHA, its own check is the verification.
			/** This filter is documented in src/Modules/Auth/AccountForms.php */
			if ( class_exists( Captcha::class ) && ( new Captcha( $this->settings ) )->guards_login()
				&& ( 'wp-login' === $surface || (bool) apply_filters( 'loyalsec_captcha_account_forms', true, 'login' ) ) ) {
				return $user;
			}
			if ( ! self::active_for( $username ) || $this->left_alone( $username ) || BrowserPass::passed() ) {
				return $user;
			}
			return new \WP_Error( self::CODE, self::message( $surface ) );
		} catch ( \Throwable $e ) {
			\LoyalSecurity\Support\Debug::log( 'sign-in check skipped: ' . $e->getMessage() );
			return $user;
		}
	}

	/** Whether this visitor is never asked. */
	private function left_alone( string $username ): bool {
		$ip = $this->counted_ip();
		if ( '' === $ip ) {
			return true;
		}
		if ( $this->known_device( $username ) ) {
			return true;
		}
		$key = TrustCookie::key();
		$dir = BanStore::storage_dir();
		if ( '' === $key || '' === $dir ) {
			return true;
		}
		$store = new FileStore( $dir );
		return $store->impact_lookup( 'cust', $ip, $key )['has'] || $store->impact_lookup( 'seen', $ip, $key )['has'];
	}

	/**
	 * What an unverified sign-in reads. The link leads to the browser check, then back to the form.
	 *
	 * @param string $surface `wp-login` or `account`.
	 */
	private static function message( string $surface ): string {
		$url = 'account' === $surface && function_exists( 'wc_get_page_permalink' ) ? wc_get_page_permalink( 'myaccount' ) : wp_login_url();
		return sprintf(
			/* translators: 1: opening link tag, 2: closing link tag. */
			__( 'Please verify your browser before signing in. %1$sVerify your browser%2$s, then sign in again.', 'loyal-security' ),
			'<a href="' . esc_url( BrowserPass::url( $url ) ) . '">',
			'</a>'
		);
	}

	/**
	 * The device cookie's value for an account: user id, expiry and a keyed signature that a password change voids.
	 */
	public static function device_value( \WP_User $user, int $expires, string $key ): string {
		$sig = hash_hmac( 'sha256', 'known-device|' . $user->ID . '|' . $expires . '|' . $user->user_pass, $key );
		return $user->ID . '.' . $expires . '.' . substr( $sig, 0, 40 );
	}

	/** Whether this browser has signed in to the account before. */
	private function known_device( string $username ): bool {
		$given = isset( $_COOKIE[ self::DEVICE_COOKIE ] ) && is_string( $_COOKIE[ self::DEVICE_COOKIE ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ self::DEVICE_COOKIE ] ) ) : '';
		$parts = explode( '.', $given );
		$key   = TrustCookie::key();
		if ( 3 !== count( $parts ) || '' === $key || (int) $parts[1] < time() ) {
			return false;
		}
		$user = self::find_user( $username );
		return $user && hash_equals( self::device_value( $user, (int) $parts[1], $key ), $given );
	}

	/**
	 * `wp_login`: remember that this browser knows the account's password.
	 *
	 * @param string   $login Username.
	 * @param \WP_User $user  User.
	 */
	public function remember_device( $login, $user = null ): void {
		unset( $login );
		try {
			$key = TrustCookie::key();
			if ( ! $user instanceof \WP_User || '' === $key || 'off' === self::mode( $this->settings ) || headers_sent() ) {
				return;
			}
			$expires = time() + self::DEVICE_DAYS * DAY_IN_SECONDS;
			setcookie(
				self::DEVICE_COOKIE,
				self::device_value( $user, $expires, $key ),
				array(
					'expires'  => $expires,
					'path'     => defined( 'COOKIEPATH' ) && COOKIEPATH ? COOKIEPATH : '/',
					'domain'   => defined( 'COOKIE_DOMAIN' ) ? (string) COOKIE_DOMAIN : '',
					'secure'   => is_ssl(),
					'httponly' => true,
					'samesite' => 'Lax',
				)
			);
		} catch ( \Throwable $e ) {
			\LoyalSecurity\Support\Debug::log( 'device not remembered: ' . $e->getMessage() );
		}
	}
}
