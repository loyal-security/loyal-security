<?php
/**
 * The way through for a real person when a sign-in check cannot be completed: the firewall's own browser check.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Auth;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Core\Settings;
use LoyalSecurity\Modules\Firewall\BanStore;
use LoyalSecurity\Modules\Firewall\CheckoutGuard;
use LoyalSecurity\Modules\Firewall\FirewallModule;
use LoyalSecurity\Modules\Firewall\IpResolver;
use LoyalSecurity\Modules\Firewall\TrustCookie;
use LoyalSecurity\Waf\FileStore;
use LoyalSecurity\Waf\RequestContext;

/**
 * A CAPTCHA script can be blocked by a browser extension or a network, and a check that runs for a short time can ask
 * someone whose form carries no CAPTCHA. In both cases the refusal links to the same page with `?loyalsec_check=1`: it
 * shows the built-in browser check (no third party), which leaves a pass cookie bound to the address and the browser for
 * 30 minutes, and the form can be submitted again. Anything that fails here lets the person through.
 */
final class BrowserPass {

	/** Query flag that asks for the check page. */
	public const QUERY = 'loyalsec_check';

	/** Submissions one address may make on a pass instead of a CAPTCHA, and the window in seconds. */
	public const ALLOWANCE = 20;
	public const WINDOW    = 1800;

	/**
	 * Settings.
	 *
	 * @var Settings|null
	 */
	private static ?Settings $settings = null;

	/**
	 * Serve the check page where a refusal links to it (the sign-in screen and front-end pages).
	 *
	 * @param Settings $settings Settings.
	 */
	public static function register( Settings $settings ): void {
		if ( null !== self::$settings ) {
			return;
		}
		self::$settings = $settings;
		add_action( 'login_init', array( __CLASS__, 'maybe_serve' ), 1, 0 );
		add_action( 'template_redirect', array( __CLASS__, 'maybe_serve' ), 6, 0 );
	}

	/**
	 * A link to a page with the check asked for.
	 *
	 * @param string $url Page address.
	 */
	public static function url( string $url ): string {
		return add_query_arg( self::QUERY, '1', $url );
	}

	/** Whether the visitor holds a valid pass (or has just answered the check). */
	public static function passed(): bool {
		try {
			return CheckoutGuard::has_pass();
		} catch ( \Throwable $e ) {
			unset( $e );
			return true;
		}
	}

	/**
	 * Count one submission made on a pass; false when the address has used up its allowance.
	 */
	public static function use_allowance(): bool {
		try {
			$key = TrustCookie::key();
			$dir = BanStore::storage_dir();
			$ip  = null !== self::$settings ? ( new IpResolver( self::$settings ) )->current() : '';
			if ( '' === $key || '' === $dir || '' === $ip ) {
				return true;
			}
			$hit = ( new FileStore( $dir ) )->hit_rate( 'ap|' . CheckoutGuard::group_key( $ip, $key ), self::ALLOWANCE, self::WINDOW );
			return empty( $hit['exceeded'] );
		} catch ( \Throwable $e ) {
			unset( $e );
			return true;
		}
	}

	/**
	 * A browser opening a page. Not {@see \LoyalSecurity\Waf\Challenge::is_navigation()}: that one leaves out the sign-in
	 * screen, which is one of the pages served here.
	 *
	 * @param RequestContext $req Request.
	 */
	public static function is_page_view( RequestContext $req ): bool {
		$h = $req->headers;
		return 'GET' === strtoupper( $req->method )
			&& false !== stripos( (string) ( $h['accept'] ?? '' ), 'text/html' )
			&& ! isset( $h['x-requested-with'] )
			&& 'navigate' === strtolower( (string) ( $h['sec-fetch-mode'] ?? 'navigate' ) )
			&& 'document' === strtolower( (string) ( $h['sec-fetch-dest'] ?? 'document' ) );
	}

	/** Show the check on a page view that asks for it and has no pass yet. */
	public static function maybe_serve(): void {
		try {
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- only asks for the check page; nothing is changed.
			if ( ! isset( $_GET[ self::QUERY ] ) || null === self::$settings || ! method_exists( FirewallModule::class, 'browser_check_page' ) ) {
				return;
			}
			[ $trust, $ranges ] = ( new IpResolver( self::$settings ) )->trust();
			$req                = RequestContext::capture( $trust, $ranges, true );
			if ( ! self::is_page_view( $req ) || CheckoutGuard::has_pass( $req ) ) {
				return;
			}
			FirewallModule::browser_check_page(
				$req,
				array(
					'title' => __( 'Checking your browser', 'loyal-security' ),
					'lead'  => __( 'Your browser is being checked. It takes a second and the page loads on its own.', 'loyal-security' ),
				)
			);
		} catch ( \Throwable $e ) {
			\LoyalSecurity\Support\Debug::log( 'browser check skipped: ' . $e->getMessage() );
		}
	}
}
