<?php
/**
 * The WooCommerce My Account sign-in, registration and lost-password forms.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Auth;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Core\Settings;
use LoyalSecurity\Modules\Audit\EventCatalog;
use LoyalSecurity\Modules\Firewall\IpResolver;
use LoyalSecurity\Modules\Firewall\TrustCookie;
use LoyalSecurity\Support\Ip;
use LoyalSecurity\Support\RequestVars;
use LoyalSecurity\Waf\Challenge;
use LoyalSecurity\Waf\RequestContext;

/**
 * Puts the CAPTCHA on the My Account forms, and tells a My Account sign-in from a sign-in at checkout.
 *
 * - Checkout is never asked for anything. Its sign-in form (checkout, order payment, order tracking) gets a signed hidden
 *   field instead of the CAPTCHA, and a sign-in carrying it, from the address and browser it was printed for, is left alone. Creating an account at checkout does not run
 *   the hooks used here (`woocommerce_process_registration_errors` belongs to the My Account form only).
 * - The token is fetched and kept fresh by the provider's script; nothing intercepts the submit.
 * - A provider that cannot be reached lets the form through. A missing or refused answer is refused, with a link to the
 *   built-in browser check, so a blocked script or a low score never leaves a real person without a way in.
 */
final class AccountForms {

	/** Hidden field of the checkout sign-in form. */
	public const FIELD = 'loyalsec_lf';

	/** How long the marker is accepted. A later attempt is asked once; the page printed with that answer has a new one. */
	private const MARKER_SECONDS = 7200;

	private Captcha $captcha;
	private Settings $settings;

	/**
	 * Which sign-in of this request is running: '' none, `account` or `checkout`.
	 *
	 * @var string
	 */
	private static string $context = '';

	/**
	 * Whether the My Account login/register template is being printed.
	 *
	 * @var bool
	 */
	private bool $in_account_template = false;

	public function __construct( Captcha $captcha, Settings $settings ) {
		$this->captcha  = $captcha;
		$this->settings = $settings;
	}

	/** Which WooCommerce sign-in this request is: '' none, `account` (My Account) or `checkout`. */
	public static function login_context(): string {
		return self::$context;
	}

	/** Forget the request (tests). */
	public static function reset(): void {
		self::$context = '';
	}

	public function register(): void {
		BrowserPass::register( $this->settings );

		add_action( 'woocommerce_before_customer_login_form', array( $this, 'template_start' ), 1, 0 );
		add_action( 'woocommerce_after_customer_login_form', array( $this, 'template_end' ), 99, 0 );
		add_action( 'woocommerce_login_form', array( $this, 'render_login' ), 20, 0 );
		add_filter( 'woocommerce_process_login_errors', array( $this, 'on_login' ), 20, 1 );

		if ( $this->protects( 'register' ) ) {
			add_action( 'woocommerce_register_form', array( $this, 'render_field' ), 20, 0 );
			add_filter( 'woocommerce_process_registration_errors', array( $this, 'on_register' ), 20, 1 );
		}
		if ( $this->protects( 'lostpassword' ) ) {
			add_action( 'woocommerce_lostpassword_form', array( $this, 'render_field' ), 20, 0 );
			add_action( 'lostpassword_post', array( $this, 'on_lostpassword' ), 10, 1 );
		}
	}

	/**
	 * Whether the CAPTCHA covers one of the account forms.
	 *
	 * @param string $form `login`, `register` or `lostpassword`.
	 */
	private function protects( string $form ): bool {
		if ( ! $this->captcha->configured() || '' === (string) $this->settings->get( 'auth', 'captcha_secret_key', '' )
			|| ! (bool) $this->settings->get( 'auth', 'captcha_protect_' . $form, true ) ) {
			return false;
		}
		/**
		 * Turn the CAPTCHA on the WooCommerce My Account forms off in code.
		 *
		 * @since 1.7.0
		 *
		 * @param bool   $protect Default true.
		 * @param string $form    `login`, `register` or `lostpassword`.
		 */
		return (bool) apply_filters( 'loyalsec_captcha_account_forms', true, $form );
	}

	public function template_start(): void {
		$this->in_account_template = true;
	}

	public function template_end(): void {
		$this->in_account_template = false;
	}

	/** The sign-in form: a marker on a checkout one, the CAPTCHA everywhere else. */
	public function render_login(): void {
		if ( ! $this->in_account_template && self::is_checkout_page() ) {
			try {
				$mark = $this->marker( time() + self::MARKER_SECONDS );
				if ( '' !== $mark ) {
					echo '<input type="hidden" name="' . esc_attr( self::FIELD ) . '" value="' . esc_attr( $mark ) . '" />';
				}
			} catch ( \Throwable $e ) {
				\LoyalSecurity\Support\Debug::log( 'checkout sign-in marker skipped: ' . $e->getMessage() );
			}
			return;
		}
		if ( $this->protects( 'login' ) ) {
			$this->render_field();
		}
	}

	/** Whether the page being printed is a checkout: checkout, order payment or order tracking. */
	private static function is_checkout_page(): bool {
		if ( function_exists( 'is_checkout' ) && is_checkout() ) {
			return true;
		}
		$post = function_exists( 'get_post' ) ? get_post() : null;
		return $post && function_exists( 'has_shortcode' ) && has_shortcode( (string) $post->post_content, 'woocommerce_order_tracking' );
	}

	/**
	 * The checkout sign-in marker: `<expires>.<signature>`, tied to the visitor's address and browser family like the
	 * browser-check pass ({@see Challenge::bind()}), so a copied one is worth nothing elsewhere. '' without a site key.
	 *
	 * @param int $expires Unix time it stops being accepted.
	 */
	private function marker( int $expires ): string {
		$key = TrustCookie::key();
		return '' === $key ? '' : $expires . '.' . substr( hash_hmac( 'sha256', 'checkout-login|' . $this->visitor() . '|' . $expires, $key ), 0, 32 );
	}

	/** What the marker is tied to. */
	private function visitor(): string {
		$req             = new RequestContext();
		$req->ip         = ( new IpResolver( $this->settings ) )->current();
		$req->user_agent = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : ''; // Only reduced to a browser family.
		// Behind a proxy the site does not know, the address is the proxy's and can differ between two requests.
		if ( Ip::behind_unknown_proxy( $req->ip, RequestVars::ip_headers() ) ) {
			$req->ip = 'proxy';
		}
		return Challenge::bind( $req );
	}

	/** Whether the posted sign-in carries the marker a checkout form gave this visitor, not yet expired. */
	private function is_checkout_login(): bool {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- WooCommerce checked its nonce; this is our own signed field.
		$given = isset( $_POST[ self::FIELD ] ) && is_string( $_POST[ self::FIELD ] ) ? sanitize_text_field( wp_unslash( $_POST[ self::FIELD ] ) ) : '';
		if ( 1 !== preg_match( '/^(\d{10})\.[a-f0-9]{32}$/', $given, $m ) || (int) $m[1] <= time() ) {
			return false;
		}
		$mark = $this->marker( (int) $m[1] );
		return '' !== $mark && hash_equals( $mark, $given );
	}

	/**
	 * `woocommerce_process_login_errors`: runs for every WooCommerce sign-in form, just before the password is checked.
	 *
	 * @param mixed $errors Validation errors.
	 * @return mixed
	 */
	public function on_login( $errors ) {
		try {
			self::$context = $this->is_checkout_login() ? 'checkout' : 'account';
		} catch ( \Throwable $e ) {
			// Never stand between a shopper and a checkout.
			self::$context = 'checkout';
			\LoyalSecurity\Support\Debug::log( 'sign-in form not told apart: ' . $e->getMessage() );
		}
		return 'account' === self::$context && $this->protects( 'login' )
			? $this->add_refusal( $errors, 'account' )
			: $errors;
	}

	/**
	 * `woocommerce_process_registration_errors`: the My Account registration form only.
	 *
	 * @param mixed $errors Validation errors.
	 * @return mixed
	 */
	public function on_register( $errors ) {
		return $this->add_refusal( $errors, 'account' );
	}

	/**
	 * `lostpassword_post` (before WooCommerce says whether the account exists), only for the My Account lost-password POST.
	 *
	 * @param mixed $errors Errors shown on the form.
	 */
	public function on_lostpassword( $errors ): void {
		if ( $errors instanceof \WP_Error && self::is_lostpassword_post() ) {
			$this->add_refusal( $errors, 'lost-password' );
		}
	}

	/** The condition under which WooCommerce's own form handler processes a lost-password request. */
	private static function is_lostpassword_post(): bool {
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- the nonce is verified right here.
		if ( ! isset( $_POST['wc_reset_password'], $_POST['user_login'] ) ) {
			return false;
		}
		// phpcs:enable
		$nonce = '';
		foreach ( array( 'woocommerce-lost-password-nonce', '_wpnonce' ) as $name ) {
			if ( isset( $_REQUEST[ $name ] ) && is_string( $_REQUEST[ $name ] ) ) {
				$nonce = sanitize_text_field( wp_unslash( $_REQUEST[ $name ] ) );
				break;
			}
		}
		if ( ! wp_verify_nonce( $nonce, 'lost_password' ) ) {
			return false;
		}
		return true;
	}

	/**
	 * Add the refusal to a form's errors, unless it already has one.
	 *
	 * @param mixed  $errors Errors.
	 * @param string $page   `account` or `lost-password`.
	 * @return mixed
	 */
	private function add_refusal( $errors, string $page ) {
		if ( ! $errors instanceof \WP_Error || '' !== (string) $errors->get_error_code() ) {
			return $errors;
		}
		try {
			if ( $this->refused() ) {
				$url = 'lost-password' === $page && function_exists( 'wc_get_account_endpoint_url' )
					? wc_get_account_endpoint_url( 'lost-password' )
					: ( function_exists( 'wc_get_page_permalink' ) ? wc_get_page_permalink( 'myaccount' ) : home_url( '/' ) );
				$errors->add( 'loyalsec_captcha', self::message( $url ) );
			}
		} catch ( \Throwable $e ) {
			\LoyalSecurity\Support\Debug::log( 'account form check skipped: ' . $e->getMessage() );
		}
		return $errors;
	}

	/** Whether this submission is refused. */
	private function refused(): bool {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- WooCommerce checked the form's nonce.
		$token  = isset( $_POST['loyalsec_captcha'] ) && is_string( $_POST['loyalsec_captcha'] ) ? sanitize_text_field( wp_unslash( $_POST['loyalsec_captcha'] ) ) : '';
		$answer = '' === $token ? false : $this->captcha->answer( $token );
		if ( true === $answer ) {
			return false;
		}
		if ( null === $answer ) {
			$this->note_unreachable();
			return false;
		}
		return ! ( BrowserPass::passed() && BrowserPass::use_allowance() );
	}

	/** Record, at most once an hour, that forms were let through because the provider could not answer. */
	private function note_unreachable(): void {
		try {
			if ( get_transient( 'loyalsec_captcha_unreachable' ) ) {
				return;
			}
			set_transient( 'loyalsec_captcha_unreachable', 1, HOUR_IN_SECONDS );
			\LoyalSecurity\Plugin::instance()->container()->make( 'logger' )->log(
				EventCatalog::CAPTCHA_UNREACHABLE,
				array( 'provider' => $this->captcha->provider() )
			);
		} catch ( \Throwable $e ) {
			\LoyalSecurity\Support\Debug::log( 'captcha outage not logged: ' . $e->getMessage() );
		}
	}

	/**
	 * What a refused visitor reads.
	 *
	 * @param string $url The form's page.
	 */
	public static function message( string $url ): string {
		return sprintf(
			/* translators: 1: opening link tag, 2: closing link tag. */
			__( 'CAPTCHA verification failed. Please try again. If the check does not appear or keeps failing, %1$sverify your browser here%2$s, then submit the form again.', 'loyal-security' ),
			'<a href="' . esc_url( BrowserPass::url( $url ) ) . '">',
			'</a>'
		);
	}

	/** The CAPTCHA of an account form, and its script. */
	public function render_field(): void {
		$site = preg_replace( '/[^A-Za-z0-9_-]/', '', (string) $this->settings->get( 'auth', 'captcha_site_key', '' ) );
		if ( 'turnstile' === $this->captcha->provider() ) {
			echo '<div class="cf-turnstile" data-sitekey="' . esc_attr( $site ) . '" data-response-field-name="loyalsec_captcha"></div>';
			Captcha::enqueue_turnstile();
		} elseif ( 'recaptcha_v3' === $this->captcha->provider() ) {
			echo '<input type="hidden" name="loyalsec_captcha" class="loyalsec-captcha-token" />';
			if ( wp_script_is( 'loyalsec-recaptcha-account', 'enqueued' ) ) {
				return;
			}
			wp_enqueue_script( 'loyalsec-recaptcha-account', 'https://www.google.com/recaptcha/api.js?render=' . rawurlencode( $site ), array(), null, true ); // phpcs:ignore
			// A v3 token lives two minutes: fetch a new one while the form is open, and when the tab comes back.
			wp_add_inline_script(
				'loyalsec-recaptcha-account',
				'(function(){function run(){if(!window.grecaptcha){return;}grecaptcha.ready(function(){grecaptcha.execute(' . wp_json_encode( $site ) . ',{action:"login"}).then(function(t){var f=document.querySelectorAll("input.loyalsec-captcha-token");for(var i=0;i<f.length;i++){f[i].value=t;}});});}'
				. 'run();window.addEventListener("load",run);window.setInterval(run,90000);document.addEventListener("visibilitychange",function(){if(!document.hidden){run();}});})();'
			);
		}
	}
}
