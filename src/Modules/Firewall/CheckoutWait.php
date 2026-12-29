<?php
/**
 * The answer a checkout gets when a request limit refuses its submit.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Firewall;

defined( 'ABSPATH' ) || exit;

/**
 * A request limit answers 429 with a plain page. A checkout cannot read that page, so a shopper was told something
 * unhelpful (KAN-327). For a checkout submit the refusal is written in the form that checkout reads, and says to wait:
 * a WooCommerce "failure" result for the classic checkout, a JSON error for the Store API (Blocks) checkout. The
 * request still ends at the firewall; only the answer differs.
 *
 * The Optimized Mode copy has the same two rules as plain functions in {@see \LoyalSecurity\Setup\PrependBootstrapTemplate}
 * (WordPress is not loaded there). docs/tests/kan327-checkout-wait.php checks that both give the same result.
 */
final class CheckoutWait {

	/** Other add-ons detect this: the firewall tells a shopper at checkout to wait. */
	public const API = 1;

	/** The refusals that are request limits. Bans, signatures and the like keep their own page. */
	private const TYPES = array( 'waf.ratelimit', 'waf.ddos', 'waf.query_cardinality', 'waf.campaign_limit' );

	/**
	 * The words the shopper reads. Also written into the Optimized Mode config.
	 */
	public static function message(): string {
		return __( 'Too many requests came from your connection, so this attempt was not processed and nothing was charged for it. Please wait a while and try again. If it keeps happening, please contact the shop.', 'loyal-security' );
	}

	/**
	 * Which checkout a refused request is a submit of.
	 *
	 * @param string              $type        Event type of the refusal.
	 * @param int                 $status      HTTP status of the refusal.
	 * @param string              $method      Request method.
	 * @param string              $path        Request path, without the query string.
	 * @param array<mixed, mixed> $get         Query parameters.
	 * @param array<mixed, mixed> $post        Posted fields.
	 * @param string              $rest_prefix The site's REST path prefix, e.g. "/wp-json/".
	 * @return string 'classic', 'store', or '' for every other request.
	 */
	public static function kind( string $type, int $status, string $method, string $path, array $get, array $post, string $rest_prefix ): string {
		if ( 429 !== $status || 'POST' !== strtoupper( $method ) || ! in_array( $type, self::TYPES, true ) ) {
			return '';
		}
		// WooCommerce answers wc-ajax on front-end addresses only, not on wp-login.php, xmlrpc.php and the like.
		if ( isset( $get['wc-ajax'] ) && 'checkout' === $get['wc-ajax'] && 1 !== preg_match( '#(?<!/index)\.php(/|$)#', strtolower( rawurldecode( $path ) ) ) ) {
			return 'classic';
		}
		// A rest_route parameter decides the route, whatever the path says.
		$route = $get['rest_route'] ?? ( $post['rest_route'] ?? '' );
		if ( ! is_string( $route ) ) {
			return '';
		}
		if ( '' !== $route ) {
			return 1 === preg_match( '#^/?wc/store(/v\d+)?/checkout(/\d+)?/?$#i', $route ) ? 'store' : '';
		}
		$prefix = strtolower( trim( $rest_prefix, '/' ) );
		$prefix = '' === $prefix ? 'wp-json' : $prefix;
		$path   = (string) preg_replace( '#/{2,}#', '/', strtolower( rawurldecode( $path ) ) );
		return 1 === preg_match( '#/' . preg_quote( $prefix, '#' ) . '/wc/store(/v\d+)?/checkout(/\d+)?/?$#', $path ) ? 'store' : '';
	}

	/**
	 * The status and body that answer a refused submit.
	 *
	 * @param string $kind    'classic' or 'store', from {@see kind()}.
	 * @param string $message Words for the shopper.
	 * @return array{status: int, body: string}|null Null when the answer cannot be written.
	 */
	public static function answer( string $kind, string $message ): ?array {
		if ( 'classic' === $kind ) {
			// WooCommerce's checkout script reads only a successful response; anything else makes it tell the shopper
			// to check for charges.
			$status  = 200;
			$payload = array(
				'result'   => 'failure',
				'messages' => '<ul class="woocommerce-error" role="alert"><li>' . htmlspecialchars( $message, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' ) . '</li></ul>',
				'refresh'  => false,
				'reload'   => false,
			);
		} else {
			$status  = 429;
			$payload = array(
				'code'    => 'loyalsec_rate_limited',
				'message' => $message,
				'data'    => array( 'status' => 429 ),
			);
		}
		$body = wp_json_encode( $payload );
		return is_string( $body ) ? array(
			'status' => $status,
			'body'   => $body,
		) : null;
	}
}
