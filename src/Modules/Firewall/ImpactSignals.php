<?php
/**
 * Remembers which addresses real customers have been seen behind.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Firewall;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Core\Settings;
use LoyalSecurity\Support\Ip;
use LoyalSecurity\Waf\FileStore;
use LoyalSecurity\Waf\Impact;

/**
 * The burst shield throttles an address in place of banning it when real customers are probably behind it (see
 * {@see \LoyalSecurity\Waf\Impact}). The facts it reads are written here, from two moments that already happen and so add
 * nothing to an ordinary request:
 *
 *  - a signed-in user is given or renewed their proven-visitor pass (at most every few hours per user): the address is
 *    remembered as one a signed-in user was seen from, with the user;
 *  - a WooCommerce order is PAID: the address the checkout came from (carried on the order from the moment it was placed,
 *    because a payment gateway's callback comes from the gateway, not from the customer) is remembered as one an order came
 *    from. An order that was only placed counts for nothing: a card-testing bot places many orders that are never paid.
 *
 * Only a keyed hash of the address is ever stored (never the address, never the order or the user's name), for a short
 * time (a day for visits, 30 days for orders by default), in a capped file in the plugin's private storage; "delete data" on
 * uninstall removes it with the rest of the storage. The order carries the same hash (not the address) from checkout until
 * it is counted, and the hash is deleted from the order at that moment, so a paid order keeps nothing of this. An address
 * that cannot be told from others (unresolved, or behind a proxy the plugin is not set up to trust) is never remembered: it
 * is not an identity.
 */
final class ImpactSignals {

	/**
	 * Hook the two moments. Registered whatever the setting says: each handler checks it, so switching the feature on or off
	 * needs no reload.
	 */
	public static function register_hooks(): void {
		add_action( 'loyalsec_pass_issued', array( __CLASS__, 'on_pass' ), 10, 1 );
		// The address is written on the order when it is placed, and counted when the order is paid.
		add_action( 'woocommerce_checkout_order_processed', array( __CLASS__, 'on_order_placed' ), 10, 1 );
		add_action( 'woocommerce_store_api_checkout_order_processed', array( __CLASS__, 'on_order_placed' ), 10, 1 );
		add_action( 'woocommerce_payment_complete', array( __CLASS__, 'on_order_paid' ), 10, 1 );
		add_action( 'woocommerce_order_status_processing', array( __CLASS__, 'on_order_paid' ), 10, 1 );
		add_action( 'woocommerce_order_status_completed', array( __CLASS__, 'on_order_paid' ), 10, 1 );
	}

	/**
	 * A signed-in user was given (or renewed) their pass: remember the address.
	 *
	 * @param int $user_id The user.
	 */
	public static function on_pass( $user_id ): void {
		self::note( 'seen', (int) $user_id, 'impact_seen_hours', HOUR_IN_SECONDS );
	}

	/** Order meta carrying the KEYED HASH of the address the checkout came from, from the order being placed until it is counted. */
	public const ORDER_META = '_loyalsec_checkout_addr';

	/** The meta an earlier build of this release candidate wrote with the address itself: read once, turned into the hash, deleted. */
	private const LEGACY_ORDER_META = '_loyalsec_checkout_ip';

	/**
	 * An order was placed (not yet paid): write the keyed hash of the address it came from on the order. Nothing is written
	 * when the feature is switched off, or when the address is not an identity.
	 *
	 * @param mixed $order Order id (checkout) or order (Store API).
	 */
	public static function on_order_placed( $order ): void {
		try {
			$order = self::order( $order );
			$ip    = self::visitor_ip();
			$key   = TrustCookie::key();
			if ( null === $order || '' === $ip || '' === $key || ! self::enabled() ) {
				return;
			}
			$order->update_meta_data( self::ORDER_META, Impact::address_key( $ip, $key ) );
			$order->save();
		} catch ( \Throwable $e ) {
			unset( $e );
		}
	}

	/**
	 * An order was paid: remember the address it was placed from, then take the hash off the order (the order keeps nothing
	 * of this once it is counted, and the three hooks that mean "paid" can all fire for one order without counting it twice).
	 *
	 * @param mixed $order Order id.
	 */
	public static function on_order_paid( $order ): void {
		try {
			$order = self::order( $order );
			if ( null === $order || ! $order->is_paid() ) {
				return;
			}
			$id     = (string) $order->get_meta( self::ORDER_META );
			$legacy = (string) $order->get_meta( self::LEGACY_ORDER_META );
			if ( '' === $id && '' !== $legacy && '' !== Ip::canonical( $legacy ) && '' !== TrustCookie::key() ) {
				$id = Impact::address_key( $legacy, TrustCookie::key() );
			}
			if ( '' === $id && '' === $legacy ) {
				return;
			}
			if ( '' !== $id ) {
				self::note_hashed( 'cust', $id, 'impact_customer_days', DAY_IN_SECONDS );
			}
			$order->delete_meta_data( self::ORDER_META );
			$order->delete_meta_data( self::LEGACY_ORDER_META );
			$order->save();
		} catch ( \Throwable $e ) {
			unset( $e );
		}
	}

	/**
	 * Whether the feature is switched on in the Free settings.
	 */
	private static function enabled(): bool {
		$settings = \LoyalSecurity\Plugin::instance()->container()->make( 'settings' );
		return (bool) $settings->get( 'firewall', 'response_scaling_enabled', true );
	}

	/**
	 * Write one fact under an address that is already a keyed hash.
	 *
	 * @param string $kind  `seen` or `cust`.
	 * @param string $id    The keyed hash of the address.
	 * @param string $limit The FirewallLimits key holding how long to remember it.
	 * @param int    $unit  Seconds in one unit of that limit.
	 */
	private static function note_hashed( string $kind, string $id, string $limit, int $unit ): void {
		try {
			if ( ! self::enabled() ) {
				return;
			}
			$dir = BanStore::storage_dir();
			if ( '' === $dir || 1 !== preg_match( '/^[a-f0-9]{12}$/', $id ) ) {
				return;
			}
			$settings = \LoyalSecurity\Plugin::instance()->container()->make( 'settings' );
			( new FileStore( $dir ) )->impact_note_id( $kind, $id, FirewallLimits::get( $settings, $limit ) * $unit );
		} catch ( \Throwable $e ) {
			unset( $e ); // Remembering is never worth breaking a checkout.
		}
	}

	/**
	 * The order object for an id or an order.
	 *
	 * @param mixed $order Order id or order.
	 * @return object|null
	 */
	private static function order( $order ) {
		if ( is_object( $order ) && method_exists( $order, 'get_meta' ) ) {
			return $order;
		}
		return is_numeric( $order ) && function_exists( 'wc_get_order' ) ? ( wc_get_order( (int) $order ) ?: null ) : null;
	}

	/**
	 * The address of the current visitor when it is an identity (not unresolved, not behind a proxy nobody trusts), else ''.
	 */
	private static function visitor_ip(): string {
		$settings = \LoyalSecurity\Plugin::instance()->container()->make( 'settings' );
		$ip       = ( new IpResolver( $settings ) )->current();
		return '' === $ip || '0.0.0.0' === $ip || Ip::behind_unknown_proxy( $ip, $_SERVER ) ? '' : $ip; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- read only as a whole by the proxy check.
	}

	/**
	 * Write one fact about the current visitor's address.
	 *
	 * @param string $kind  `seen` or `cust`.
	 * @param int    $user  User id for `seen`.
	 * @param string $limit The FirewallLimits key holding how long to remember it.
	 * @param int    $unit  Seconds in one unit of that limit.
	 * @param string $at    The address ('' = the current visitor's).
	 */
	private static function note( string $kind, int $user, string $limit, int $unit, string $at = '' ): void {
		try {
			$plugin = \LoyalSecurity\Plugin::instance();
			/** @var Settings $settings */
			$settings = $plugin->container()->make( 'settings' );
			if ( ! $settings->get( 'firewall', 'response_scaling_enabled', true ) ) {
				return;
			}
			$ip = '' !== $at ? $at : self::visitor_ip(); // An address is an identity only when it is not unresolved or behind a proxy nobody trusts.
			if ( '' === $ip ) {
				return;
			}
			$key = TrustCookie::key();
			$dir = BanStore::storage_dir();
			if ( '' === $key || '' === $dir ) {
				return;
			}
			( new FileStore( $dir ) )->impact_note( $kind, $ip, $key, FirewallLimits::get( $settings, $limit ) * $unit, $user );
		} catch ( \Throwable $e ) {
			unset( $e ); // Remembering is never worth breaking a sign-in or a checkout.
		}
	}
}
