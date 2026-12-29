<?php
/**
 * The way through a checkout brake for a real shopper.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Firewall;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Support\Ip;
use LoyalSecurity\Support\RequestVars;
use LoyalSecurity\Waf\Campaign;
use LoyalSecurity\Waf\Challenge;
use LoyalSecurity\Waf\FileStore;
use LoyalSecurity\Waf\RequestContext;

/**
 * A payment refused during a brake must have a way out, wherever the shopper paid from: a page WooCommerce does not know
 * as the checkout (a Checkout block or shortcode on another page, a template, a synced pattern), a wallet button on a product
 * or cart page. The check is shown in two places only, so that an edge that stores every page cannot put it under the address
 * of a page other visitors open: the shop's checkout page, and a link carrying a random value. Nothing here lets anything
 * through by itself:
 *
 *  - the QUERY argument is on the link in the refusal: that address, with its random value, shows the check;
 *  - the MARK ({@see mark()}) is set on a refused response, until the brake ends: the checkout page then shows the check to
 *    this browser whatever its cart holds (for places that show the refusal as plain text, without the link);
 *  - the PASS is what solving the check gives: signed with the site key over the browser family, the network the address is
 *    in (IPv4 /16, IPv6 /32) and an expiry, good for {@see USES} payments in 30 minutes. A shopper whose address changes
 *    inside that network goes on paying; one who changes network is refused once and passes the check again. The number of
 *    payments is counted per solved check, so one answer cannot be spread over many payments.
 */
final class CheckoutPass {

	/** Cookie saying "this browser was asked to check": the next page view shows the check. */
	public const MARK_COOKIE = 'loyalsec_checkout_check';

	/** Cookie carrying the pass. */
	public const PASS_COOKIE = 'loyalsec_checkout_pass';

	/** Query argument of the link in a refusal: 32 random hex characters. */
	public const QUERY = 'loyalsec_checkout_check';

	/** Payments one solved check is good for. */
	public const USES = 10;

	/** What a checkout challenge and pass are bound to: the browser family and, loosely, the address. */
	public static function bind( RequestContext $req ): string {
		return 'checkout|' . Campaign::ua_family( $req->user_agent ) . '|' . self::network( $req->ip );
	}

	/**
	 * The network of an address (IPv4 /16, IPv6 /32), '' when the address says nothing about the visitor: behind a proxy the
	 * site does not know it is the proxy's and can differ between two requests (the rule of the checkout sign-in marker).
	 *
	 * @param string $ip Client address.
	 */
	public static function network( string $ip ): string {
		// An edge nobody trusted (or a forwarding header of the client's own): the address is the edge's and can differ between two requests
		// of one shopper (a CDN rotates its edge addresses), so nothing of it binds the pass: a check passed once holds on the next request.
		if ( Ip::behind_unknown_proxy( $ip, RequestVars::ip_headers() ) || CheckoutGuard::forwarded_by_untrusted_peer( $ip, $_SERVER ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- read only as a whole by the proxy check.
			return '';
		}
		$ip = Ip::canonical( $ip );
		if ( ! Ip::is_valid( $ip ) ) {
			return '';
		}
		$bin = (string) inet_pton( $ip );
		$len = strlen( $bin );
		return bin2hex( substr( $bin, 0, 4 === $len ? 2 : 4 ) ) . ( 4 === $len ? '/16' : '/32' );
	}

	/** Whether this browser was refused a payment during this brake. */
	public static function marked(): bool {
		return isset( $_COOKIE[ self::MARK_COOKIE ] );
	}

	/** Whether this address is the one of a link in a refusal. */
	public static function linked(): bool {
		$value = isset( $_GET[ self::QUERY ] ) && is_string( $_GET[ self::QUERY ] ) ? sanitize_text_field( wp_unslash( $_GET[ self::QUERY ] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- only asks for the check page; nothing is changed.
		return 1 === preg_match( '/^[a-f0-9]{32}$/D', $value );
	}

	/** A value for the link: random, so no stored copy of that address exists anywhere. */
	public static function nonce(): string {
		return bin2hex( random_bytes( 16 ) );
	}

	/**
	 * A cookie of the current request ('' when not sent).
	 *
	 * @param string $name Cookie name.
	 */
	public static function cookie( string $name ): string {
		return isset( $_COOKIE[ $name ] ) && is_string( $_COOKIE[ $name ] ) ? sanitize_text_field( wp_unslash( $_COOKIE[ $name ] ) ) : '';
	}

	/**
	 * The link a refusal carries: the page the shopper is on (this site only), else `$fallback`, with the query argument.
	 *
	 * @param string $fallback The checkout page.
	 */
	public static function link( string $fallback ): string {
		if ( ! function_exists( 'add_query_arg' ) ) {
			return '';
		}
		$from = self::referer();
		// Never a background request's address: that is not a page anyone can open.
		if ( '' !== $from && ( false !== stripos( $from, 'wc-ajax=' ) || false !== stripos( $from, '/wp-json/' ) || false !== stripos( $from, 'rest_route=' ) ) ) {
			$from = '';
		}
		$url = '' !== $from && function_exists( 'wp_validate_redirect' ) ? (string) wp_validate_redirect( $from, '' ) : '';
		$url = '' !== $url ? $url : $fallback;
		return '' === $url ? '' : (string) add_query_arg( self::QUERY, self::nonce(), $url );
	}

	/**
	 * Whether the request came from a page other than the checkout page (or does not say which page it came from).
	 *
	 * @param string $checkout The checkout page's address ('' when not known: then no).
	 */
	public static function from_elsewhere( string $checkout ): bool {
		if ( '' === $checkout || ! function_exists( 'wp_parse_url' ) ) {
			return false;
		}
		$at   = static function ( string $url ): array {
			$parts = (array) wp_parse_url( $url );
			parse_str( (string) ( $parts['query'] ?? '' ), $query );
			return array( rtrim( (string) ( $parts['path'] ?? '' ), '/' ) . '/', (string) ( $query['page_id'] ?? '' ) );
		};
		$from = self::referer();
		if ( '' === $from ) {
			return true;
		}
		[ $path, $id ]           = $at( $from );
		[ $here, $checkout_id ]  = $at( $checkout );
		$same                    = $path === $here || ( '/' !== $here && 0 === strpos( $path, $here . 'order-pay/' ) );
		return ! $same || $id !== $checkout_id;
	}

	/** Whether the request says which page it came from. */
	public static function has_referer(): bool {
		return '' !== self::referer();
	}

	/** The page the request says it came from ('' when it does not say). */
	private static function referer(): string {
		return isset( $_SERVER['HTTP_REFERER'] ) && function_exists( 'esc_url_raw' ) ? esc_url_raw( wp_unslash( $_SERVER['HTTP_REFERER'] ) ) : '';
	}

	/**
	 * Mark this browser, until the brake ends.
	 *
	 * @param int $until When the brake ends.
	 * @param int $now   Current Unix time.
	 */
	public static function mark( int $until, int $now ): void {
		if ( $until > $now ) {
			self::send( self::MARK_COOKIE, '1', $until );
		}
	}

	/** Take the mark off a browser that carries it. */
	public static function unmark(): void {
		if ( isset( $_COOKIE[ self::MARK_COOKIE ] ) ) {
			self::send( self::MARK_COOKIE, 'x', 1 );
		}
	}

	/**
	 * A pass value: `<expires>.<id>.<hmac>`.
	 *
	 * @param int    $expires Unix time it stops being valid.
	 * @param string $id      24 hex characters naming the solved check.
	 * @param string $bind    {@see bind()}.
	 * @param string $key     Site secret.
	 */
	public static function token( int $expires, string $id, string $bind, string $key ): string {
		return $expires . '.' . $id . '.' . hash_hmac( 'sha256', 'checkout-pass|' . $bind . '|' . $expires . '|' . $id, $key );
	}

	/**
	 * The solved check a genuine, unexpired pass of this browser names, else ''.
	 *
	 * @param string $token Cookie value.
	 * @param string $bind  {@see bind()}.
	 * @param string $key   Site secret.
	 * @param int    $now   Current Unix time.
	 */
	public static function token_id( string $token, string $bind, string $key, int $now ): string {
		if ( strlen( $key ) < 32 || strlen( $token ) > 120 || 1 !== preg_match( '/^(\d{10})\.([a-f0-9]{24})\.([a-f0-9]{64})$/', $token, $m ) ) {
			return '';
		}
		return (int) $m[1] > $now && hash_equals( self::token( (int) $m[1], $m[2], $bind, $key ), $token ) ? $m[2] : '';
	}

	/**
	 * Whether a solved check has payments left.
	 *
	 * @param FileStore|null $store Counters (null: no storage, so yes).
	 * @param string         $id    {@see token_id()}.
	 */
	public static function has_uses_left( ?FileStore $store, string $id ): bool {
		if ( '' === $id ) {
			return false;
		}
		// The read has a member of its own in the set, taken off the count.
		return null === $store || (int) $store->hit_distinct( 'cg:u|' . $id, 'read', self::USES + 5, Challenge::PASS_TTL )['count'] - 1 < self::USES;
	}

	/**
	 * Count one payment on a solved check; false when it has none left.
	 *
	 * @param FileStore|null $store Counters.
	 * @param string         $id    {@see token_id()}.
	 */
	public static function use_once( ?FileStore $store, string $id ): bool {
		if ( ! self::has_uses_left( $store, $id ) ) {
			return false;
		}
		if ( null !== $store ) {
			$store->hit_distinct( 'cg:u|' . $id, bin2hex( random_bytes( 8 ) ), self::USES + 5, Challenge::PASS_TTL );
		}
		return true;
	}

	/**
	 * Turn the answer the check page stored into a pass, and take the mark off. Returns the solved check's name, or '' when
	 * there is no right answer, or the one there has no payments left (the check is shown again, and its new answer replaces
	 * it).
	 *
	 * @param RequestContext $req   The page view.
	 * @param FileStore|null $store Counters.
	 * @param string         $key   Site secret.
	 * @param int            $now   Current Unix time.
	 */
	public static function redeem( RequestContext $req, ?FileStore $store, string $key, int $now ): string {
		// The cleaned value, so one solved check has one name however its cookie is dressed up.
		$answer = self::cookie( Challenge::SOLUTION_COOKIE );
		$bind   = self::bind( $req );
		if ( ! Challenge::solution_valid( $answer, $bind, $key, $now ) ) {
			return '';
		}
		$id = substr( hash( 'sha256', 'checkout-answer|' . $answer ), 0, 24 );
		if ( ! self::has_uses_left( $store, $id ) ) {
			return '';
		}
		$expires = $now + Challenge::PASS_TTL;
		self::send( self::PASS_COOKIE, self::token( $expires, $id, $bind, $key ), $expires );
		self::send( Challenge::SOLUTION_COOKIE, 'x', 1 );
		self::unmark();
		return $id;
	}

	/**
	 * Send a cookie (never readable by scripts).
	 *
	 * @param string $name    Name.
	 * @param string $value   Value.
	 * @param int    $expires Unix time (in the past to clear it).
	 */
	private static function send( string $name, string $value, int $expires ): void {
		if ( ! headers_sent() ) {
			header( Challenge::cookie_line( $name, $value, $expires, function_exists( 'is_ssl' ) && is_ssl() ), false );
		}
	}
}
