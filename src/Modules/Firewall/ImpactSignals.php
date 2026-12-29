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
		// The address is written on the order while the checkout builds it, before WooCommerce saves it (no save of its own),
		// and checked once the order is placed (a save only when the first moment was missed); counted when the order is paid.
		add_action( 'woocommerce_checkout_create_order', array( __CLASS__, 'on_order_building' ), 10, 1 );
		add_action( 'woocommerce_store_api_checkout_update_order_from_request', array( __CLASS__, 'on_order_building' ), 10, 1 );
		add_action( 'woocommerce_checkout_order_processed', array( __CLASS__, 'on_order_placed' ), 10, 3 );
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
	 * Order meta carrying the keyed hash of the /64 network of an IPv6 address, written next to ORDER_META while checkout
	 * protection counts ({@see CheckoutGuard::group_key()}); taken off the order with ORDER_META.
	 */
	public const ORDER_NET_META = '_loyalsec_checkout_net';

	/**
	 * Order meta saying the order came through a proxy or CDN edge the plugin was not told to trust, so its address hash is the
	 * edge's, shared by every visitor behind it (or the client sent a forwarding header of its own): checkout protection counts it for
	 * the shop only, never for an address ({@see CheckoutGuard}). Taken off the order with the address hash.
	 */
	public const ORDER_NOID_META = '_loyalsec_checkout_noid';

	/**
	 * Order meta saying the payment was wallet-shaped (see {@see CheckoutGuard::wallet_payment()}), so a decline can be counted
	 * against the wallet exemption's budget. A flag, no personal data. Taken off the order when it is paid.
	 */
	public const ORDER_WALLET_META = '_loyalsec_checkout_wallet';

	/**
	 * An order was placed (not yet paid): make sure it carries the keyed hash of the address it came from. Normally written
	 * while the order was built ({@see on_order_building()}), so nothing is saved here. Nothing is written when neither
	 * feature that reads it is on ({@see order_hash_wanted()}), or when the address is not an identity.
	 *
	 * @param mixed $order  Order id (classic checkout) or order (Store API).
	 * @param mixed $posted Posted data (classic checkout, unused).
	 * @param mixed $object The order (classic checkout).
	 */
	public static function on_order_placed( $order, $posted = null, $object = null ): void {
		unset( $posted );
		try {
			$order = self::order( is_object( $object ) ? $object : $order );
			if ( null !== $order && self::stamp( $order ) ) {
				$order->save(); // Only when the order was not stamped while it was built (an older WooCommerce, another flow).
			}
		} catch ( \Throwable $e ) {
			unset( $e );
		}
	}

	/**
	 * The checkout is building the order (`woocommerce_checkout_create_order`, Store API
	 * `woocommerce_store_api_checkout_update_order_from_request`): stamp it now, so WooCommerce's own save writes the hash.
	 *
	 * @param mixed $order Order.
	 */
	public static function on_order_building( $order ): void {
		try {
			$order = self::order( $order );
			if ( null !== $order ) {
				self::stamp( $order );
			}
		} catch ( \Throwable $e ) {
			unset( $e );
		}
	}

	/**
	 * Put the keyed hash of the current visitor's address on the order (and the /64 hash for IPv6; an older /64 hash is
	 * taken off when the shopper now comes from IPv4), without saving. Returns whether anything changed.
	 *
	 * @param object $order Order.
	 */
	private static function stamp( $order ): bool {
		$ip    = self::visitor_ip();
		$key   = TrustCookie::key();
		$guard = class_exists( CheckoutGuard::class ) && CheckoutGuard::counting();
		if ( '' === $key || ! self::order_hash_wanted() ) {
			return false;
		}
		if ( '' === $ip ) {
			// No address of its own: behind an internal proxy nobody trusted, the order carries no hash, only the mark that the shop
			// counts it (and no address). Unresolved: nothing.
			if ( ! $guard || ! CheckoutGuard::behind_untrusted_proxy() || CheckoutGuard::exempt_visitor( '' ) ) {
				return false;
			}
			$want = array( self::ORDER_NOID_META => '1' );
		} else {
			if ( $guard && CheckoutGuard::exempt_visitor( $ip ) ) {
				return false; // An owner or shop manager (or an allowed address) testing the gateway: their orders are never counted.
			}
			$want = array( self::ORDER_META => Impact::address_key( $ip, $key ) ) + self::guard_meta( $ip, $key );
			if ( $guard && CheckoutGuard::forwarded_by_untrusted_peer( $ip, $_SERVER ) ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- read only as a whole by the proxy check.
				$want[ self::ORDER_NOID_META ] = '1'; // The edge's address, not a visitor's: the burst shield still reads the hash, the checkout guard counts it for the shop only.
			}
		}
		if ( $guard && method_exists( $order, 'get_payment_method' ) && CheckoutGuard::wallet_payment( (string) $order->get_payment_method() ) ) {
			$want[ self::ORDER_WALLET_META ] = '1';
		}
		$changed = false;
		foreach ( $want as $meta_key => $value ) {
			if ( (string) $order->get_meta( $meta_key ) !== $value ) {
				$order->update_meta_data( $meta_key, $value );
				$changed = true;
			}
		}
		if ( ! isset( $want[ self::ORDER_NET_META ] ) && '' !== (string) $order->get_meta( self::ORDER_NET_META ) ) {
			$order->delete_meta_data( self::ORDER_NET_META ); // Dual stack: this attempt came over IPv4.
			$changed = true;
		}
		if ( ! isset( $want[ self::ORDER_NOID_META ] ) && '' !== (string) $order->get_meta( self::ORDER_NOID_META ) ) {
			$order->delete_meta_data( self::ORDER_NOID_META ); // A later attempt came through a resolved address.
			$changed = true;
		}
		if ( ! isset( $want[ self::ORDER_WALLET_META ] ) && '' !== (string) $order->get_meta( self::ORDER_WALLET_META ) ) {
			$order->delete_meta_data( self::ORDER_WALLET_META );
			$changed = true;
		}
		return $changed;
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
			$raw    = (string) $order->get_meta( self::ORDER_META );
			$id     = $raw;
			$legacy = (string) $order->get_meta( self::LEGACY_ORDER_META );
			if ( '' === $id && '' !== $legacy && '' !== Ip::canonical( $legacy ) && '' !== TrustCookie::key() ) {
				$id = Impact::address_key( $legacy, TrustCookie::key() );
			}
			if ( '' === $id && '' === $legacy ) {
				if ( '' !== (string) $order->get_meta( self::ORDER_NOID_META ) && class_exists( CheckoutGuard::class ) ) {
					// No address of its own (no hash on the order): counted for the shop only, then the marks come off.
					CheckoutGuard::on_paid( $order );
					$order->delete_meta_data( self::ORDER_NOID_META );
					$order->delete_meta_data( self::ORDER_WALLET_META );
					$order->delete_meta_data( CheckoutGuard::PAID_META );
					$order->save();
				}
				return;
			}
			if ( '' !== $raw && class_exists( CheckoutGuard::class ) ) {
				CheckoutGuard::on_paid( $order ); // Counted once: the hash leaves the order just below.
			}
			if ( '' !== $id ) {
				// Remembered while either feature reads it: the burst shield (response scaling) or checkout protection, whose
				// budgets double for an address real customers paid from.
				self::note_hashed( 'cust', $id, 'impact_customer_days', DAY_IN_SECONDS, true );
			}
			$order->delete_meta_data( self::ORDER_META );
			$order->delete_meta_data( self::LEGACY_ORDER_META );
			$order->delete_meta_data( self::ORDER_NET_META );
			$order->delete_meta_data( self::ORDER_NOID_META );
			$order->delete_meta_data( self::ORDER_WALLET_META );
			if ( class_exists( CheckoutGuard::class ) ) {
				$order->delete_meta_data( CheckoutGuard::PAID_META ); // Counted; the order keeps nothing of it.
			}
			$order->save();
		} catch ( \Throwable $e ) {
			unset( $e );
		}
	}

	/**
	 * Whether the address hash is written on an order: while protecting real customers is on (this class), or while
	 * checkout protection counts (KAN-289, {@see CheckoutGuard}). The `cust` fact itself is only remembered while this
	 * class's own feature is on ({@see note_hashed()}).
	 */
	public static function order_hash_wanted(): bool {
		return self::enabled() || ( class_exists( CheckoutGuard::class ) && CheckoutGuard::counting() );
	}

	/**
	 * The order meta checkout protection adds to the address hash (the /64 hash of an IPv6 address), if any.
	 *
	 * @param string $ip  Client address.
	 * @param string $key Site key.
	 * @return array<string, string>
	 */
	private static function guard_meta( string $ip, string $key ): array {
		return class_exists( CheckoutGuard::class ) ? CheckoutGuard::extra_order_meta( $ip, $key ) : array();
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
	 * @param bool   $for_checkout Also when checkout protection counts (the paid-order fact).
	 */
	private static function note_hashed( string $kind, string $id, string $limit, int $unit, bool $for_checkout = false ): void {
		try {
			if ( ! self::enabled() && ! ( $for_checkout && class_exists( CheckoutGuard::class ) && CheckoutGuard::counting() ) ) {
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
