<?php
/**
 * How likely an address-wide response is to hurt real people.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Waf;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Support\Ip;

/**
 * The firewall answers a volume spike from one address with a ban. An address is not always one person: a shop's
 * customers sit behind an office, a mobile carrier or a proxy, and a spike from it may include someone who is signed in
 * or has just paid. This class turns what the firewall already knows about the address into one number, the IMPACT of an
 * address-wide response, so the ban can be replaced by a throttle when real customers are probably behind it (KAN-217,
 * slice C of docs/42).
 *
 * Pure PHP with no WordPress function, so the pre-WordPress firewall and the WordPress-side code run the same rule.
 * The inputs are facts the plugin can prove, never claims the visitor makes:
 *
 *  - a valid proven-visitor pass on THIS request (an HMAC cookie only a signed-in user is given). A pass is not tied to an
 *    address, so on its own it is NOT enough: an account anyone can register could hand its pass to a botnet. It counts as
 *    "high" only together with a signed-in user already seen from THIS address;
 *  - signed-in users seen from the address lately (written when a pass is renewed, at most every few hours per user);
 *  - an order placed from the address lately (written when WooCommerce finishes a checkout);
 *  - a verified crawler (confirmed by its operator's published addresses or by reverse DNS).
 *
 * The score never makes a spike harmless by itself: a spike far beyond the burst limit is still banned, and a ban stays
 * what it is for an address with no such facts.
 */
final class Impact {

	/** A valid pass on this request. Below the default bar on purpose: see the class docblock. */
	public const POINTS_PASS = 30;

	/** One signed-in user seen from this address lately. */
	public const POINTS_ONE_USER = 20;

	/** Three or more signed-in users seen from this address lately (an office or a carrier). */
	public const POINTS_MANY_USERS = 35;

	/** An order was placed from this address lately. */
	public const POINTS_CUSTOMER = 40;

	/** A verified crawler. */
	public const POINTS_CRAWLER = 60;

	/** Users seen from one address at which "many" starts. */
	public const MANY_USERS = 3;

	/**
	 * The impact score, 0 to 100.
	 *
	 * @param bool $pass       A valid proven-visitor pass came with the request.
	 * @param int  $seen_users Different signed-in users seen from the address lately.
	 * @param bool $customer   An order was placed from the address lately.
	 * @param bool $crawler    The visitor is a verified crawler.
	 * @return int
	 */
	public static function score( bool $pass, int $seen_users, bool $customer, bool $crawler ): int {
		$score = 0;
		if ( $pass ) {
			$score += self::POINTS_PASS;
		}
		if ( $seen_users >= self::MANY_USERS ) {
			$score += self::POINTS_MANY_USERS;
		} elseif ( $seen_users >= 1 ) {
			$score += self::POINTS_ONE_USER;
		}
		if ( $customer ) {
			$score += self::POINTS_CUSTOMER;
		}
		if ( $crawler ) {
			$score += self::POINTS_CRAWLER;
		}
		return min( 100, $score );
	}

	/**
	 * Whether a burst should be answered with a throttle instead of a ban: real customers are probably behind the address,
	 * and the burst is not so far past the limit that availability itself is at stake.
	 *
	 * @param int $impact          {@see score()}.
	 * @param int $impact_high     Score from which the impact counts as high.
	 * @param int $count           Requests the address made inside the window.
	 * @param int $burst           The burst limit.
	 * @param int $hard_multiplier A burst of this many times the limit is banned whatever the impact.
	 */
	public static function throttle_instead_of_ban( int $impact, int $impact_high, int $count, int $burst, int $hard_multiplier ): bool {
		if ( $impact < $impact_high ) {
			return false;
		}
		return $count < max( 1, $burst ) * max( 2, $hard_multiplier );
	}

	/**
	 * How the burst shield answers a burst, with the browser check (slice D of docs/42) in the ladder between the throttle
	 * and the ban.
	 *
	 * Actions: `ban`; `throttle` (the address gets the tight rate, this request is answered 429); `challenge` (this request
	 * gets the browser-check page, nothing else changes); `let_through` (the visitor has answered the check: the address
	 * gets the tight rate and this request is served).
	 *
	 * A burst of `hard_multiplier` times the limit is banned whatever else is known. Below it: an address with high impact is
	 * throttled; with medium impact it is asked the browser check when the request is a page view and throttled when it is
	 * not; with low impact it is banned, as it always was. A visitor who has answered the check is treated as at least high.
	 *
	 * In `shadow` mode the action is the one the shield always took (`throttle` for high impact, else `ban`), and `would` says
	 * what `on` would have done when that differs, so the owner can see the effect before switching it on. In `off` mode the
	 * action is that same one and `would` is empty.
	 *
	 * @param int    $impact          {@see score()}.
	 * @param int    $impact_medium   Score from which the impact counts as medium.
	 * @param int    $impact_high     Score from which the impact counts as high.
	 * @param int    $count           Requests the address made inside the window.
	 * @param int    $burst           The burst limit.
	 * @param int    $hard_multiplier A burst of this many times the limit is banned whatever the impact.
	 * @param bool   $navigation      The request is a page view a browser makes ({@see Challenge::is_navigation()}).
	 * @param bool   $challenged      The visitor has answered the browser check ({@see Challenge::check()}).
	 * @param string $mode            `off`, `shadow` or `on`.
	 * @return array{action:string, would:string}
	 */
	public static function burst_plan( int $impact, int $impact_medium, int $impact_high, int $count, int $burst, int $hard_multiplier, bool $navigation, bool $challenged, string $mode ): array {
		$hard   = $count >= max( 1, $burst ) * max( 2, $hard_multiplier );
		$legacy = ( ! $hard && $impact >= $impact_high ) ? 'throttle' : 'ban';
		if ( 'on' !== $mode && 'shadow' !== $mode ) {
			return array( 'action' => $legacy, 'would' => '' );
		}
		if ( $hard ) {
			$full = 'ban';
		} elseif ( $challenged && 'on' === $mode ) {
			$full = 'let_through';
		} elseif ( $impact >= $impact_high ) {
			$full = 'throttle';
		} elseif ( $impact >= $impact_medium ) {
			$full = $navigation ? 'challenge' : 'throttle';
		} else {
			$full = 'ban';
		}
		if ( 'on' === $mode ) {
			return array( 'action' => $full, 'would' => '' );
		}
		return array( 'action' => $legacy, 'would' => $full !== $legacy ? $full : '' );
	}

	/**
	 * The key an address is stored under: a keyed hash, never the address.
	 *
	 * @param string $ip  Client address.
	 * @param string $key Site key (the proven-visitor key).
	 */
	public static function address_key( string $ip, string $key ): string {
		return substr( hash_hmac( 'sha256', Ip::canonical( $ip ), $key ), 0, 12 );
	}
}
