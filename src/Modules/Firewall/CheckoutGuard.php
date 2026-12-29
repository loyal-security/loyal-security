<?php
/**
 * Checkout protection: the payment outcomes of WooCommerce checkouts, counted per address and shop-wide.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Firewall;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Modules\Auth\BrowserPass;
use LoyalSecurity\Support\Ip;
use LoyalSecurity\Waf\Challenge;
use LoyalSecurity\Waf\FileStore;
use LoyalSecurity\Waf\Impact;
use LoyalSecurity\Waf\RequestContext;

/**
 * A card-testing run is many payment attempts, most of them declined, spread over as many addresses as the attacker has.
 * Every other limit of the firewall counts requests per address, so a slow run passes them all. This class counts what the
 * firewall cannot see: the PAYMENT OUTCOMES of WooCommerce checkouts (slice 1 of docs/46, KAN-289).
 *
 *  - attempt: a payment about to be taken by a card gateway: the classic checkout (`woocommerce_checkout_order_processed`),
 *    the Store API / Blocks checkout and its order-pay route (`woocommerce_store_api_checkout_order_processed`), and the
 *    classic order-pay page (`woocommerce_before_pay_action`). A typo in the postcode never gets this far. Payment methods
 *    without a card (bank transfer, cheque, cash on delivery; filter `loyalsec_checkout_guard_cardless_methods`) are not
 *    counted at all: nobody can test a card with them;
 *  - failed: the order moved to `failed` (a decline), counted under the address the order was placed from, which the order
 *    carries as a keyed hash (a gateway's callback comes from the gateway, not from the customer). The classic checkout and
 *    both order-pay routes resume a failed order without changing its status, so a second decline is failed -> failed and
 *    no hook fires: such a retry is settled at the end of the request ({@see settle_resumed()});
 *  - paid: the order was paid ({@see ImpactSignals::on_order_paid()}) or put on hold by its gateway (an authorised card
 *    waiting to be captured): counted once per order.
 *
 * Only orders made by a shopper at the checkout count (`created_via` `checkout` or `store-api`) and only when the address
 * is an identity: never a subscription renewal, an admin, POS or REST-key order, never for an address that is unresolved or
 * behind a proxy nobody trusts (such a request, or one adding a forwarding header of its own, counts for the SHOP only and is
 * asked for the check during a brake, but no address is counted or paused for it), and never a trusted visitor: an administrator or editor the firewall trusts, a shop manager,
 * or an address on the allowed-IP list ({@see exempt_visitor()}; an owner testing the gateway never trips anything).
 * A refused form is not a payment: the classic order-pay page is counted only once the terms box and the payment method
 * pass WooCommerce's checks, and a repeated decline of a failed order only when a gateway acted on the order.
 *
 * Per address (IPv4, or the /64 of an IPv6 address, where one customer gets a whole block): attempts and paid orders in
 * 30 minutes, failures and the different billing emails among them in 60 minutes. Shop-wide: attempts, paid orders and the
 * addresses with a decline in 30 minutes, plus attempts and paid orders per hour, rolled into an eight-day history by the
 * hourly clean-up ({@see roll_history()}), never on a checkout.
 *
 * The rule an address would be paused by (the owner's rule: target attacks, never a customer who mistypes a card a few
 * times) is one of: (a) 8 failures from at least 5 different billing emails (not for an address with a known customer), (b) 10 failures, (c) 20 UNPAID attempts, all
 * settings with floors ({@see FirewallLimits}), doubled for an address money was paid from lately and for a signed-in
 * customer who has paid money before (never a free order, nor cash on delivery or bank transfer until it is completed). The
 * shop-wide brake: unpaid attempts in 30 minutes of at least max( 10, 4 x the usual
 * unpaid attempts at this hour ), that are also at least half of all attempts, with declines from at least
 * {@see BRAKE_MIN_ADDRESSES} different addresses (one address alone is a matter for the pause, never for the brake).
 *
 * In `shadow` (the default) nothing is refused: a crossing writes `woo.checkout.would_pause` / `woo.checkout.would_brake` to
 * the security log (at most once per pause length since the last report for an address, once per brake length for the
 * shop). In `on` an address that crosses a rule is PAUSED for `checkout_pause_minutes` (KAN-290): its card payments are
 * refused at validation, before WooCommerce makes or resumes an order and before any gateway runs (classic checkout
 * {@see on_checkout_process()}, classic order-pay {@see on_pay_action()}, Store API checkout and order-pay
 * {@see on_rest_pre_dispatch()}; the cart checkout inside its route, {@see on_store_api_gate()}), with a polite message saying when to try again; `woo.checkout.paused` is written once per
 * pause. A refused payment is not an attempt and does not extend the pause. Never refused: a payment method without a card,
 * a trusted visitor ({@see exempt_visitor()}), whatever a shop exempts (filter `loyalsec_checkout_guard_pause_exempt`), and
 * anything at all when something fails. Nothing here ever bans: a pause is checkout-only and ends by itself.
 *
 * In `on` the shop-wide BRAKE starts too (KAN-290): for `checkout_brake_minutes` a guest paying by card must pass the
 * plugin's own browser check first, which the checkout page shows to a guest without a pass ({@see on_template_redirect()};
 * no captcha and no third-party script). A payment without a pass is told to reload the page, and the refusal itself makes
 * sure the check comes, wherever the shopper paid from ({@see CheckoutPass}: a mark on the browser and a link). Nobody is
 * refused outright: a guest who passes pays as usual, and a refused payment is refused at validation like a
 * paused one (no order, no gateway, not counted). Never asked: paying customers, trusted visitors, addresses money was paid
 * from, proxies nobody trusts, payments without a card or with nothing to pay, renewals and admin invoices, and what
 * the shop exempts. Anything that fails lets the payment through. The brake ends by itself or by the owner
 * ({@see end_brake()}); its start and end are logged once each (`woo.checkout.brake_on` / `brake_off`). The events carry
 * counts and the keyed hash of the address only, never the address, an email, a name, a path or an order number.
 *
 * Storage: the firewall's own rate buckets ({@see FileStore::hit_rate()}, {@see FileStore::hit_distinct()}) under keys of
 * their own (`cg:...`), so nothing in the firewall copy that runs before WordPress changes. Pauses live in one small file of
 * their own in the same private folder ({@see PAUSE_FILE}, keyed hash => end time): a checkout only reads it, and only when
 * it exists; it is written when a pause starts. An ended pause stays in it for {@see FAILURE_WINDOW} more, as long as what was
 * counted before it can still cross a line: until then a new pause needs new evidence ({@see NEW_FAILURES}). Counts are plain counters; the
 * two sets where being different is the point (billing emails per address, addresses with a decline) have small caps, as
 * they share their files with the query-cardinality limiter. No address and no email is
 * stored: both are keyed hashes. Everything is wrapped and fails open: counting is never worth breaking a checkout.
 */
final class CheckoutGuard {

	/** Modes of `firewall.checkout_guard_mode`. */
	public const MODES = array( 'off', 'shadow', 'on' );

	/** Security-log events written by this slice (named here too, so a half-loaded update never needs the new EventCatalog). */
	public const EVENT_WOULD_PAUSE = 'woo.checkout.would_pause';
	public const EVENT_WOULD_BRAKE = 'woo.checkout.would_brake';
	public const EVENT_PAUSED      = 'woo.checkout.paused';
	public const EVENT_PAUSE_FAILED = 'woo.checkout.pause_failed';

	/** The error code of a refused Store API payment (HTTP 429). */
	public const PAUSED_CODE = 'loyalsec_checkout_paused';

	/** The pauses in effect, `keyed hash => end time`, in the firewall's private folder. */
	public const PAUSE_FILE = 'checkout-pauses.json';

	/** Most pauses kept at once (when full, the ones ending soonest go first). */
	public const PAUSE_MAX = 5000;

	/**
	 * The addresses money was paid from (keyed hash => until), in the private folder. The guard's own list: `cust`
	 * ({@see ImpactSignals}) is also written for cash on delivery and free orders, which cost an attacker nothing.
	 */
	public const PAID_FILE = 'checkout-customers.json';

	/** Most such addresses kept (when full, the oldest go first). */
	public const PAID_MAX = 5000;

	/** Most of an account's latest orders looked at to tell whether it ever paid money. */
	private const PAYER_ORDERS = 100;

	/** How long, in seconds, a try to save a card waits for the saved card. */
	private const ADD_METHOD_PENDING_TTL = 600;

	/** @var array<int, bool> Per request: whether an account has paid money. */
	private static array $payers = array();

	/** The shop-wide brake (KAN-290, mode `on`): its start and its end (logged once each), and a check that was let through. */
	public const EVENT_BRAKE_ON       = 'woo.checkout.brake_on';
	public const EVENT_BRAKE_OFF      = 'woo.checkout.brake_off';
	public const EVENT_VERIFY_SKIPPED = 'woo.checkout.verify_skipped';

	/** The error code of a payment refused during a brake because the visitor has no browser-check pass. */
	public const VERIFY_CODE = 'loyalsec_checkout_verify';

	/**
	 * Filter ( bool $ask, array $context ): ask a card payment for the check while no brake runs ({@see verify_until()}).
	 * A constant so that an add-on can tell this build offers it.
	 */
	public const VERIFY_POLICY_FILTER = 'loyalsec_checkout_guard_verify_policy';

	/**
	 * Action ( array $context ): a card payment was refused until the check is done ({@see verify_refusal()}). Page views that
	 * show the check are not refusals.
	 */
	public const VERIFY_REFUSED_ACTION = 'loyalsec_checkout_guard_verify_refused';

	/** The first WooCommerce Stripe version whose UPE gateways require and look up the setup intent they are handed. */
	private const STRIPE_INTENT_VERSION = '8.0.0';

	/** How long, in seconds, a browser asked by that filter stays marked to see the check. */
	private const POLICY_SECONDS = 1800;

	/** @var int Per request: until when the check asked for by the policy filter holds (0: it asked for none). */
	private static int $policy_until = 0;

	/** @var bool Set while the policy filter runs: a callback that comes back here gets no second question. */
	private static bool $in_policy = false;

	/** The running brake, `{ start, until, counts }` (or `{ hold }` for a while after the owner ended one), in the private folder. */
	public const BRAKE_FILE = 'checkout-brake.json';

	/** Non-autoloaded option: hourly history, `hour => [ attempts, paid ]`, written by the hourly clean-up only. */
	public const BASELINE_OPTION = 'loyalsec_checkout_baseline';

	/** Hours of history kept (eight days, so the same hour on the last seven days is always there). */
	public const BASELINE_HOURS = 192;

	/** Windows: attempts and paid orders per address, failures (and their emails) per address, and the shop-wide counters. */
	public const ATTEMPT_WINDOW = 1800;
	public const FAILURE_WINDOW = 3600;
	public const GLOBAL_WINDOW  = 1800;

	/**
	 * What an address that was paused must add, since that pause ended, before the guard pauses it again: declined payments
	 * (rules `identities` and `failures`) or unpaid attempts (rule `attempts`), the lowest lines the settings allow. Without
	 * it the counts from before the pause would turn one mistyped card into another pause. Doubled for known customers.
	 */
	public const NEW_FAILURES = 5;
	public const NEW_ATTEMPTS = 10;

	/** How long an hour's counters stay readable for the hourly roll-up (it may run late). */
	public const HOUR_WINDOW = 10800;

	/**
	 * Most different billing emails remembered per address (the highest `checkout_identities` setting). The distinct sets
	 * share their bucket files with the firewall's query-cardinality limiter, and a set's cap decides how many entries its
	 * file keeps ({@see FileStore::hit_distinct()}): every cap here stays below the limiter's own (120), so a file keeps at
	 * least as many entries as the limiter keeps for itself and neither side crowds the other out.
	 */
	public const IDENTITY_CAP = 50;

	/** Most addresses with a decline remembered shop-wide in a window (the brake needs {@see BRAKE_MIN_ADDRESSES}). */
	public const ADDRESS_CAP = 20;

	/** Order meta set when an order is counted as paid, so an order put on hold and then paid is counted once. */
	public const PAID_META = '_loyalsec_checkout_paid_counted';

	/**
	 * What is known about a payment that resumed a failed order (see {@see $resumed}): saves of the order mean nothing yet
	 * (the Store API, until its gateways are about to run), the next save is WooCommerce's own (the classic order-pay page
	 * saves the payment method before the gateway checks its fields), armed (the next save or order note is the gateway's),
	 * or the gateway did act on the order in this request.
	 */
	private const WATCH_IGNORE  = -1;
	private const WATCH_WAIT    = 0;
	private const WATCH_ARMED   = 1;
	private const WATCH_REACHED = 2;

	/** The brake needs declines from at least this many different addresses. */
	public const BRAKE_MIN_ADDRESSES = 5;

	/** A failure on an order older than this is counted only when the order was paid for in this request (not a bulk edit). */
	public const RECENT_ORDER = 3600;

	/** Payment methods without a card, never counted (filter `loyalsec_checkout_guard_cardless_methods`). */
	public const CARDLESS_METHODS = array( 'bacs', 'cheque', 'cod' );

	/** How the orders that count were made: by a shopper at the classic or the Blocks / Store API checkout. */
	private const CREATED_VIA = array( 'checkout', 'store-api' );

	/**
	 * The limits this class reads ({@see FirewallLimits}). Listed here, not taken from the other class: a half-copied update can
	 * leave an older FirewallLimits beside this file, and a limit that is not there must read as "that rule is off", never as 0
	 * (which would pause an address at its first decline).
	 */
	public const LIMIT_KEYS = array(
		'checkout_identity_failures',
		'checkout_identities',
		'checkout_failures',
		'checkout_attempts',
		'checkout_pause_minutes',
		'checkout_brake_floor',
		'checkout_brake_multiplier',
		'checkout_brake_ratio',
		'checkout_brake_minutes',
	);

	/** Length of a pause when the setting cannot be read. */
	private const DEFAULT_PAUSE_MINUTES = 15;

	/**
	 * Hours of history the shop-wide brake needs before it uses its own low line: until then the line is raised
	 * ({@see YOUNG_FLOOR_TIMES}), because a new shop (or one whose gateway leaves many orders unpaid) has no "usual" yet.
	 */
	public const HISTORY_HOURS_NEEDED = 24;

	/** Until the history is {@see HISTORY_HOURS_NEEDED} old, the brake's lowest line is multiplied by this. */
	public const YOUNG_FLOOR_TIMES = 3;

	/**
	 * Payment methods that an express wallet (Apple Pay, Google Pay, a PayPal button) uses from a product or cart page, where the
	 * shopper never loads the checkout page. Wallet-shaped when they are posted from a page that is not the checkout page (filter
	 * `loyalsec_checkout_guard_wallet_methods`). A request that names a wallet type is wallet-shaped whatever the method.
	 */
	public const WALLET_METHODS = array( 'woocommerce_payments', 'stripe', 'ppcp-gateway', 'ppcp-applepay', 'ppcp-googlepay', 'stripe_applepay', 'stripe_googlepay' );

	/**
	 * How many failed wallet-shaped payments an address may have in an hour before wallet-shaped requests from it are treated like
	 * any other (pause and brake apply). `payment_request_type` is sent by the browser, so the exemption cannot be unlimited. A real
	 * wallet buyer's payment rarely fails, and the line is the same size as the pause's own (a handful), so an honest buyer on a quiet
	 * shop never reaches it.
	 */
	public const WALLET_FAILURES_ADDRESS = 5;

	/**
	 * The same for the whole shop in 30 minutes, applied during a brake (a bot that spreads forged wallet claims over many addresses
	 * stays under the per-address line): about the size of the lowest brake line (10, 30 on a shop with no history) for all
	 * addresses together, so a wave of 20 failed wallet payments in 30 minutes is an attack, not wallet buyers.
	 */
	public const WALLET_FAILURES_SHOP = 20;

	/**
	 * How many UNPAID wallet-shaped attempts (attempts minus paid ones) an address may have in 30 minutes before wallet-shaped requests
	 * from it are treated like any other. A gateway that leaves a declined payment pending never reports a failure, so the failures
	 * line alone cannot bound the exemption. An honest wallet buyer pays on the first or the second try (the payment sheet is
	 * authorised on the device, and an abandoned sheet sends no request at all), so 10 unpaid attempts in 30 minutes is far
	 * above any honest buyer on a quiet shop.
	 */
	public const WALLET_UNPAID_ADDRESS = 10;

	/**
	 * The same for the whole shop in 30 minutes, applied during a brake: twice the failures line of the shop, because a payment that
	 * is only unpaid (not failed) is the weaker sign, and an honest crowd of wallet buyers pays, which is subtracted.
	 */
	public const WALLET_UNPAID_SHOP = 40;

	/** Server variables in which a proxy or CDN forwards the visitor's address. */
	private const FORWARD_HEADERS = array( 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP', 'HTTP_FORWARDED', 'HTTP_TRUE_CLIENT_IP', 'HTTP_CF_CONNECTING_IP' );

	/** The `checkout` of a card saved on My account (KAN-306): no cart, no order, no wallet exemption. */
	private const ADD_METHOD = 'add-payment-method';

	/** Transient (per account) of a try that waits for its saved card: the address hash, or `shop` (no address of its own). */
	private const ADD_METHOD_PENDING = 'loyalsec_cg_apm_';

	/**
	 * The try to save a card counted in this request (null: none).
	 *
	 * @var array{ip:string, key:string, user:int}|null
	 */
	private static ?array $adding = null;

	/** Whether the gateway answered this request's setup-intent call with an error. */
	private static bool $intent_failed = false;

	/** The wallet type a Store API checkout request names (set by {@see on_rest_pre_dispatch()}, '' when none). */
	private static string $wallet_type = '';

	/**
	 * The Store API cart checkout of this request, whose answer waits for the route to load the cart (KAN-332): the request,
	 * the method asked for and, once decided, the refusal. Null: nothing waits.
	 *
	 * @var array{request:object, method:string, refusal:array{code:string, message:string, status:int, retry:int}|null}|null
	 */
	private static ?array $gate = null;

	/** Orders of this request whose payment was wallet-shaped (order id => bool), set by {@see on_attempt()}. */
	private static array $wallet_orders = array();

	/** The signature a read of a distinct set records (subtracted from its count). */
	private const READ_SIG = 'read';

	/** Clock override (tests only; null = time()). */
	private static ?int $clock = null;

	/** Store override (tests only). */
	private static ?FileStore $store = null;

	/** Folder of the pause file while a test store is in use ('' = none; tests only). */
	private static string $pause_dir = '';

	/**
	 * Orders paid for in this request (an attempt was counted), `order id => true`: their failure counts whatever their age.
	 *
	 * @var array<int, bool>
	 */
	private static array $attempted = array();

	/**
	 * Payments in this request that resumed an order already marked failed, `order id => WATCH_*`. The classic checkout and
	 * both order-pay routes keep the failed status when they resume an order (the Store API checkout sets it back to pending
	 * first), so a second decline is failed -> failed and `woocommerce_order_status_failed` does not fire;
	 * {@see settle_resumed()} counts it, but only when the gateway is known to have acted on the order in this request (a
	 * form the gateway refused before taking any payment is not a decline).
	 *
	 * @var array<int, int>
	 */
	private static array $resumed = array();

	/**
	 * Orders a trusted visitor paid for in this request (an owner testing the gateway), `order id => true`: their declines
	 * are not counted either.
	 *
	 * @var array<int, bool>
	 */
	private static array $skipped = array();

	/** Whether the hooks that follow a resumed payment are added (once per request). */
	private static bool $watching = false;

	/** Whether {@see settle_resumed()} is counting a repeated decline (its order is not marked failed again). */
	private static bool $settling = false;

	/**
	 * The brake file as read in this request (null: not read yet; empty: no brake).
	 *
	 * @var array<string, mixed>|null
	 */
	private static ?array $brake_memo = null;

	/** Whether a check skipped in this request was noted (logged at most once per request, and once an hour). */
	private static bool $noted = false;

	/**
	 * Hook the attempts, the failure and the hold (WooCommerce only). Registered whatever the mode says: each handler checks
	 * it, so switching it needs no reload. Nothing here runs on a request that is not a payment or an order changing status.
	 */
	public static function register_hooks(): void {
		if ( ! class_exists( 'WooCommerce' ) ) {
			return;
		}
		add_action( 'woocommerce_checkout_order_processed', array( __CLASS__, 'on_classic_attempt' ), 9, 3 );
		add_action( 'woocommerce_store_api_checkout_order_processed', array( __CLASS__, 'on_store_api_attempt' ), 9, 1 );
		add_action( 'woocommerce_before_pay_action', array( __CLASS__, 'on_pay_action' ), 10, 1 );
		add_action( 'woocommerce_order_status_failed', array( __CLASS__, 'on_failed' ), 10, 2 );
		add_action( 'woocommerce_order_status_on-hold', array( __CLASS__, 'on_held' ), 10, 2 );
		// KAN-290: refusing a paused address's payment, at validation only (before an order is made and before any gateway).
		add_action( 'woocommerce_checkout_process', array( __CLASS__, 'on_checkout_process' ), 1, 0 );
		add_filter( 'rest_pre_dispatch', array( __CLASS__, 'on_rest_pre_dispatch' ), 10, 3 );
		// KAN-332: a Store API cart checkout is answered once the route has loaded the cart: before an order is made, and
		// (should a WooCommerce version not fire that) again before the order is counted and before the gateway. The
		// pre-7.2 order action is left alone: hooking it writes a deprecation notice on today's WooCommerce.
		add_action( 'woocommerce_store_api_cart_errors', array( __CLASS__, 'on_store_api_gate' ), 1, 0 );
		add_action( 'woocommerce_store_api_checkout_order_processed', array( __CLASS__, 'on_store_api_gate' ), 1, 0 );
		add_action( 'woocommerce_rest_checkout_process_payment_with_context', array( __CLASS__, 'on_store_api_gate' ), 1, 0 );
		add_filter( 'rest_request_after_callbacks', array( __CLASS__, 'on_rest_after_callbacks' ), 10, 3 );
		// WooCommerce's own Store API limiter (WC 9.8+, off unless the shop enables it): group visitors by OUR resolved address.
		add_filter( 'woocommerce_store_api_rate_limit_id', array( __CLASS__, 'rate_limit_id' ), 10, 1 );
		// KAN-290, the shop-wide brake: the browser check on the checkout page (returns at once while no brake runs).
		add_action( 'template_redirect', array( __CLASS__, 'on_template_redirect' ), 5, 0 );
		// KAN-306, My account > Add payment method: the posted form, and the calls with which Stripe and WooPayments check a
		// card before that form is posted (each before the gateway's own handler).
		add_filter( 'woocommerce_add_payment_method_form_is_valid', array( __CLASS__, 'on_add_method_form' ), 999, 1 );
		add_action( 'wp_ajax_wc_stripe_create_and_confirm_setup_intent', array( __CLASS__, 'on_stripe_setup_intent' ), 1, 0 );
		add_action( 'wp_ajax_create_setup_intent', array( __CLASS__, 'on_wcpay_setup_intent' ), 1, 0 );
		add_action( 'woocommerce_new_payment_token', array( __CLASS__, 'on_token_saved' ), 10, 2 );
	}

	/**
	 * The mode in effect: `off` (nothing counted), `shadow` (counted and reported, nothing refused: the default) or `on`
	 * (counted, and an address that crosses a rule is paused at the checkout, and the shop-wide brake asks guests to verify,
	 * KAN-290). A firewall module that is switched off counts nothing; a firewall in Audit mode only watches.
	 *
	 * @param object|null $settings Anything with `get( module, key, default )` (defaults to the plugin's).
	 */
	public static function mode( $settings = null ): string {
		try {
			$settings = $settings ?? self::settings();
			if ( ! is_object( $settings ) || ! (bool) $settings->get( 'firewall', 'enabled', true ) ) {
				return 'off';
			}
			$mode = $settings->get( 'firewall', 'checkout_guard_mode', 'shadow' );
			$mode = is_string( $mode ) && in_array( $mode, self::MODES, true ) ? $mode : 'shadow';
			// The firewall's Audit mode refuses nothing, and checkout protection is part of the firewall (KAN-307).
			return 'on' === $mode && (bool) $settings->get( 'firewall', 'detection_only', false ) ? 'shadow' : $mode;
		} catch ( \Throwable $e ) {
			unset( $e );
			return 'off';
		}
	}

	/**
	 * Whether checkouts are counted (any mode but `off`). Also decides, with the impact setting, whether the address hash is
	 * written on the order and whether a paying customer's address is remembered ({@see ImpactSignals}).
	 */
	public static function counting(): bool {
		return 'off' !== self::mode();
	}

	/**
	 * The payment methods that take no card (never counted).
	 *
	 * @return string[]
	 */
	public static function cardless_methods(): array {
		$methods = function_exists( 'apply_filters' ) ? apply_filters( 'loyalsec_checkout_guard_cardless_methods', self::CARDLESS_METHODS ) : self::CARDLESS_METHODS;
		return is_array( $methods ) ? array_map( 'strval', $methods ) : self::CARDLESS_METHODS;
	}

	/**
	 * The address an address is counted under: an IPv4 address itself, the /64 network of an IPv6 address (a customer is
	 * usually given a whole /64, so an attacker can rotate inside one freely). Not stored as such: see {@see group_key()}.
	 *
	 * @param string $ip Client address.
	 */
	public static function group_of( string $ip ): string {
		$ip = Ip::canonical( $ip );
		if ( ! Ip::is_valid( $ip ) || false === strpos( $ip, ':' ) ) {
			return $ip; // IPv4 (an IPv4-mapped address is already plain IPv4 here) or not an address.
		}
		$bin = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- validated above.
		if ( false === $bin || 16 !== strlen( $bin ) ) {
			return $ip;
		}
		$net = @inet_ntop( substr( $bin, 0, 8 ) . str_repeat( "\0", 8 ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- packed by inet_pton().
		return false === $net ? $ip : strtolower( $net ) . '/64';
	}

	/**
	 * The keyed hash an address is counted under. For IPv4 it is the hash {@see ImpactSignals} writes on the order
	 * ({@see Impact::address_key()}); for IPv6 the hash of the /64.
	 *
	 * @param string $ip  Client address.
	 * @param string $key Site key.
	 */
	public static function group_key( string $ip, string $key ): string {
		return Impact::address_key( self::group_of( $ip ), $key );
	}

	/**
	 * Extra order meta to write with the address hash: the /64 hash for an IPv6 address (an IPv4 address is counted under the
	 * address hash itself, and then an older /64 hash is taken off the order, {@see ImpactSignals}).
	 *
	 * @param string $ip  Client address.
	 * @param string $key Site key.
	 * @return array<string, string>
	 */
	public static function extra_order_meta( string $ip, string $key ): array {
		if ( '' === $key || ! self::counting() || false === strpos( Ip::canonical( $ip ), ':' ) ) {
			return array();
		}
		$net = self::group_key( $ip, $key );
		return $net !== Impact::address_key( $ip, $key ) ? array( ImpactSignals::ORDER_NET_META => $net ) : array();
	}

	/**
	 * Classic checkout: `woocommerce_checkout_order_processed` passes the order id, the posted data and the order.
	 *
	 * @param mixed $order_id Order id.
	 * @param mixed $posted   Posted data (unused).
	 * @param mixed $order    Order.
	 */
	public static function on_classic_attempt( $order_id, $posted = null, $order = null ): void {
		unset( $posted );
		// The classic checkout validated the form before it made the order: the gateway is called next.
		self::attempt_and_watch( is_object( $order ) ? $order : $order_id, null, self::WATCH_ARMED );
	}

	/**
	 * Store API: the Blocks checkout and the Store API order-pay route both fire `woocommerce_store_api_checkout_order_processed`.
	 *
	 * @param mixed $order Order.
	 */
	public static function on_store_api_attempt( $order ): void {
		// The gateways run later, in `woocommerce_rest_checkout_process_payment_with_context` ({@see on_payment_start()}).
		self::attempt_and_watch( $order, null, self::WATCH_IGNORE );
	}

	/**
	 * Classic order-pay page (`/checkout/order-pay/{id}`): `woocommerce_before_pay_action`. WooCommerce fires it once the order
	 * key and the pay nonce were checked, but BEFORE its own checks of the terms box and the payment method: a form refused
	 * there never reaches a gateway, so it is not counted. The payment method is the one posted (the order still carries the
	 * previous one), and it must be one the shop offers now.
	 *
	 * @param mixed $order Order.
	 */
	public static function on_pay_action( $order ): void {
		try {
			$order = self::order( $order );
			if ( null === $order ) {
				return;
			}
			self::$wallet_type = '';
			$method            = self::posted_pay_method( $order );
			if ( null === $method || ! self::gateway_available( $method ) ) {
				return; // Terms not accepted, no method, or one the shop does not offer: WooCommerce refuses the form.
			}
			$wait = self::refusal( 'order-pay', $method, $order );
			if ( $wait > 0 ) {
				// WooCommerce calls the gateway's process_payment() only while no error notice is queued; this one stays queued
				// and is shown on the order-pay page again. A refused payment is not an attempt.
				self::add_notice( $wait );
				return;
			}
			// During a brake: a guest's check (a refused payment is not an attempt either).
			if ( self::verify_refusal( 'order-pay', $method, $order ) ) {
				self::refuse_order_pay( $order );
				return;
			}
			self::attempt_and_watch( $order, $method, self::WATCH_WAIT );
		} catch ( \Throwable $e ) {
			self::warn( 'pay', $e );
		}
	}

	/**
	 * The payment method of a classic order-pay form that WooCommerce will pass to a gateway, or null when it refuses the form
	 * first (the terms box shown and not ticked, no method posted). The nonce is WooCommerce's (`woocommerce-pay-nonce`, or
	 * `_wpnonce` from an older form); when it cannot be read here, the order's own method.
	 *
	 * @param object $order Order.
	 */
	private static function posted_pay_method( $order ): ?string {
		$nonce = '';
		if ( isset( $_REQUEST['woocommerce-pay-nonce'] ) ) {
			$nonce = sanitize_text_field( wp_unslash( $_REQUEST['woocommerce-pay-nonce'] ) );
		} elseif ( isset( $_REQUEST['_wpnonce'] ) ) {
			$nonce = sanitize_text_field( wp_unslash( $_REQUEST['_wpnonce'] ) );
		}
		if ( '' === $nonce || ! wp_verify_nonce( $nonce, 'woocommerce-pay' ) ) {
			// WooCommerce verified the form before this hook; this copy of its nonce is unreadable, so fall back on the order.
			return method_exists( $order, 'get_payment_method' ) ? (string) $order->get_payment_method() : null;
		}
		if ( ! empty( $_POST['terms-field'] ) && empty( $_POST['terms'] ) ) {
			return null;
		}
		$method = isset( $_POST['payment_method'] ) ? sanitize_text_field( wp_unslash( $_POST['payment_method'] ) ) : '';
		return '' === $method ? null : $method;
	}

	/**
	 * Whether a payment method is one the shop offers now (WooCommerce refuses any other before a gateway runs).
	 *
	 * @param string $method Payment method id.
	 */
	private static function gateway_available( string $method ): bool {
		if ( '' === $method || ! function_exists( 'WC' ) ) {
			return false;
		}
		$wc = WC();
		if ( ! is_object( $wc ) || ! method_exists( $wc, 'payment_gateways' ) ) {
			return false;
		}
		$gateways = $wc->payment_gateways();
		$list     = is_object( $gateways ) && method_exists( $gateways, 'get_available_payment_gateways' ) ? $gateways->get_available_payment_gateways() : array();
		return is_array( $list ) && isset( $list[ $method ] );
	}

	/* ------------------------------------------------------------------ My account > Add payment method (KAN-306) */

	/**
	 * The classic form, `woocommerce_add_payment_method_form_is_valid`: WooCommerce asks it once its nonce passed and before
	 * it calls the gateway. A paused address is told when to try again, a guest of the brake (a signed-in account that never
	 * paid) gets the browser check, and a try that goes ahead is counted.
	 *
	 * @param mixed $valid Whether WooCommerce goes on.
	 * @return mixed
	 */
	public static function on_add_method_form( $valid = true ) {
		try {
			if ( ! $valid ) {
				return $valid;
			}
			$method = isset( $_POST['payment_method'] ) ? sanitize_text_field( wp_unslash( $_POST['payment_method'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- WooCommerce verified it before this filter.
			if ( '' === $method || ! self::add_method_reaches_gateway( $method ) || self::card_already_checked( $method ) ) {
				return $valid;
			}
			$wait = self::refusal( self::ADD_METHOD, $method );
			if ( $wait > 0 ) {
				self::add_notice( $wait );
				return false;
			}
			if ( self::verify_refusal( self::ADD_METHOD, $method ) ) {
				self::refuse_add_method();
				return false;
			}
			if ( self::count_add_method( $method ) && function_exists( 'add_filter' ) ) {
				add_filter( 'woocommerce_add_error', array( __CLASS__, 'on_add_method_error' ), 10, 1 );
			}
		} catch ( \Throwable $e ) {
			self::warn( 'add_method', $e );
		}
		return $valid;
	}

	/**
	 * Whether WooCommerce is about to hand this form to a gateway: an account, a gateway the shop offers that saves cards, and
	 * not inside WooCommerce's own short delay between two tries (it refuses those itself).
	 *
	 * @param string $method Payment method id.
	 */
	private static function add_method_reaches_gateway( string $method ): bool {
		$user = function_exists( 'get_current_user_id' ) ? (int) get_current_user_id() : 0;
		if ( $user <= 0 || ! self::gateway_available( $method ) ) {
			return false;
		}
		$list    = WC()->payment_gateways()->get_available_payment_gateways();
		$gateway = $list[ $method ];
		if ( method_exists( $gateway, 'supports' ) && ! $gateway->supports( 'add_payment_method' ) && ! $gateway->supports( 'tokenization' ) ) {
			return false;
		}
		return ! class_exists( '\WC_Rate_Limiter' ) || ! \WC_Rate_Limiter::retried_too_soon( 'add_payment_method_' . $user );
	}

	/**
	 * Whether the form only hands over a card that Stripe or WooPayments already checked in their own call (which is guarded
	 * and counted there). Refusing or counting it again would turn a card the gateway accepted into an error.
	 *
	 * Decided by the gateway's class, not its id: only these classes of the official plugins require that intent and look it
	 * up. Any other gateway with a similar id, and the gateways of older Stripe versions that do not extend them, take the
	 * posted card whatever else the form carries.
	 *
	 * @param string $method Payment method id.
	 */
	private static function card_already_checked( string $method ): bool {
		$gateway = WC()->payment_gateways()->get_available_payment_gateways()[ $method ] ?? null;
		if ( ( $gateway instanceof \WC_Stripe_UPE_Payment_Gateway || $gateway instanceof \WC_Stripe_UPE_Payment_Method )
			&& defined( 'WC_STRIPE_VERSION' ) && version_compare( (string) constant( 'WC_STRIPE_VERSION' ), self::STRIPE_INTENT_VERSION, '>=' ) ) {
			$field = 'wc-stripe-setup-intent';
		} elseif ( $gateway instanceof \WC_Payment_Gateway_WCPay ) {
			$field = 'wcpay-setup-intent';
		} else {
			return false;
		}
		$intent = isset( $_POST[ $field ] ) ? sanitize_text_field( wp_unslash( $_POST[ $field ] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- WooCommerce verified it before this filter.
		return 1 === preg_match( '/^seti_[A-Za-z0-9_]+$/', $intent );
	}

	/**
	 * The brake's answer to the classic form: back to the page, where the check is shown, and the card is added again. A
	 * posted form cannot be reloaded without posting it again. When that cannot be done, a notice.
	 */
	private static function refuse_add_method(): void {
		$url = function_exists( 'wc_get_endpoint_url' ) && function_exists( 'wc_get_page_permalink' )
			? (string) wc_get_endpoint_url( self::ADD_METHOD, '', wc_get_page_permalink( 'myaccount' ) ) : '';
		self::mark_browser();
		if ( '' !== $url && ! headers_sent() && function_exists( 'wp_safe_redirect' ) && function_exists( 'wc_add_notice' )
			&& wp_safe_redirect( add_query_arg( CheckoutPass::QUERY, CheckoutPass::nonce(), $url ) ) ) {
			wc_add_notice( __( 'Please add your payment method again.', 'loyal-security' ), 'notice' );
			exit;
		}
		self::add_verify_notice( self::arm_check( $url ) );
	}

	/** Stripe's call that checks a card for My account (admin-ajax, signed-in only). */
	public static function on_stripe_setup_intent(): void {
		if ( isset( $_POST['wc-stripe-payment-method'] ) && check_ajax_referer( 'wc_stripe_create_and_confirm_setup_intent_nonce', false, false ) ) {
			self::guard_setup_intent( 'stripe' );
		}
	}

	/** WooPayments' call that checks a card for My account (admin-ajax, signed-in only). */
	public static function on_wcpay_setup_intent(): void {
		if ( isset( $_POST['wcpay-payment-method'] ) && check_ajax_referer( 'wcpay_create_setup_intent_nonce', false, false ) ) {
			self::guard_setup_intent( 'woocommerce_payments' );
		}
	}

	/**
	 * Before a gateway checks a card: refuse it in the shape their scripts show (`data.error.message`), or count it and
	 * watch the answer. Anything that fails leaves the call to the gateway.
	 *
	 * @param string $method Gateway id.
	 */
	private static function guard_setup_intent( string $method ): void {
		try {
			$user = (int) get_current_user_id();
			if ( $user <= 0 || ( class_exists( '\WC_Rate_Limiter' ) && \WC_Rate_Limiter::retried_too_soon( 'add_payment_method_' . $user ) ) ) {
				return; // The gateway refuses it itself.
			}
			$wait    = self::refusal( self::ADD_METHOD, $method );
			$message = $wait > 0 ? wp_strip_all_tags( self::pause_message( $wait ) ) : '';
			if ( '' === $message && self::verify_refusal( self::ADD_METHOD, $method ) ) {
				self::mark_browser();
				$message = self::verify_message(); // A reload shows the check.
			}
			if ( '' !== $message ) {
				wp_send_json_error( array( 'error' => array( 'message' => $message ) ) ); // Ends the request: no gateway.
			}
			if ( self::count_add_method( $method ) ) {
				self::$intent_failed = false;
				ob_start( array( __CLASS__, 'watch_answer' ) );
				add_action( 'shutdown', array( __CLASS__, 'settle_setup_intent' ), 9 ); // After WordPress flushes the buffers.
			}
		} catch ( \Throwable $e ) {
			self::warn( 'add_method', $e );
		}
	}

	/**
	 * Output buffer of a setup-intent call: notes an error answer, changes nothing.
	 *
	 * @param string $output The answer.
	 */
	public static function watch_answer( $output ) {
		if ( false !== strpos( (string) $output, '"success":false' ) ) {
			self::$intent_failed = true;
		}
		return $output;
	}

	/** End of a setup-intent call: an error answer is a decline. */
	public static function settle_setup_intent(): void {
		try {
			if ( self::$intent_failed ) {
				self::$intent_failed = false;
				self::add_method_failed();
			}
		} catch ( \Throwable $e ) {
			self::warn( 'add_method', $e );
		}
	}

	/**
	 * An error notice while the classic form is with its gateway. Only WooCommerce's own "Unable to add payment method"
	 * (the gateway answered `failure`) is taken for a decline: a field the gateway refused is a typo, not a payment.
	 *
	 * @param mixed $message Notice (returned unchanged).
	 * @return mixed
	 */
	public static function on_add_method_error( $message ) {
		try {
			if ( $message === __( 'Unable to add payment method to your account.', 'woocommerce' ) ) { // phpcs:ignore WordPress.WP.I18n.TextDomainMismatch -- WooCommerce's own text, to recognise it.
				self::add_method_failed();
			}
		} catch ( \Throwable $e ) {
			self::warn( 'add_method', $e );
		}
		return $message;
	}

	/**
	 * Count a try to save a card, before the gateway is called.
	 *
	 * @param string $method Gateway id.
	 */
	private static function count_add_method( string $method ): bool {
		if ( ! self::counting() || in_array( $method, self::cardless_methods(), true ) ) {
			return false;
		}
		$ip = self::visitor_ip();
		if ( '' === $ip && ! self::behind_untrusted_proxy() ) {
			return false; // Unresolved: nothing is known.
		}
		if ( self::exempt_visitor( $ip ) ) {
			return false;
		}
		$key   = TrustCookie::key();
		$store = '' !== $key ? self::store() : null;
		if ( null === $store ) {
			return false;
		}
		$user         = (int) get_current_user_id();
		self::$adding = array( 'ip' => $ip, 'key' => $key, 'user' => $user );
		if ( '' === $ip ) {
			self::record_attempt_shop( $store ); // As at the checkout: the shop's counts only.
		} else {
			self::record_attempt( $store, $ip, $key, $user );
		}
		set_transient( self::ADD_METHOD_PENDING . $user, '' === $ip ? 'shop' : self::group_key( $ip, $key ), self::ADD_METHOD_PENDING_TTL );
		return true;
	}

	/** The try counted in this request was declined. The account's email stands for the billing email. */
	private static function add_method_failed(): void {
		$try   = self::$adding;
		$store = null !== $try ? self::store() : null;
		if ( null === $store ) {
			return;
		}
		delete_transient( self::ADD_METHOD_PENDING . $try['user'] );
		$user  = wp_get_current_user();
		$email = self::email_sig( (string) ( $user->user_email ?? '' ), $try['key'] );
		if ( '' === $try['ip'] ) {
			self::record_failure_shop( $store, $try['key'], 0, false, $email );
		} else {
			self::record_failure( $store, self::group_key( $try['ip'], $try['key'] ), $email, $try['ip'], $try['key'], $try['user'] );
		}
		self::$adding = null; // One decline per try.
	}

	/**
	 * A card was saved (`woocommerce_new_payment_token`): the try that waited for it was no unpaid attempt. The card can
	 * arrive in a later request (3-D Secure, or the form Stripe and WooPayments post after their check). Saving a card costs
	 * nothing, so it never counts as a payment, whoever saves it: the try is neutral ({@see record_saved()}).
	 *
	 * @param mixed $token_id Token id.
	 * @param mixed $token    Token.
	 */
	public static function on_token_saved( $token_id, $token = null ): void {
		try {
			if ( ! is_object( $token ) && class_exists( '\WC_Payment_Tokens' ) ) {
				$token = \WC_Payment_Tokens::get( (int) $token_id );
			}
			$user    = is_object( $token ) && method_exists( $token, 'get_user_id' ) ? (int) $token->get_user_id() : 0;
			$pending = $user > 0 && self::counting() ? get_transient( self::ADD_METHOD_PENDING . $user ) : false;
			if ( ! is_string( $pending ) || ( 'shop' !== $pending && ! self::is_hash( $pending ) ) ) {
				return;
			}
			delete_transient( self::ADD_METHOD_PENDING . $user );
			self::$adding = null;
			$store        = self::store();
			if ( null === $store ) {
				return;
			}
			self::record_saved( $store, 'shop' === $pending ? '' : $pending );
		} catch ( \Throwable $e ) {
			self::warn( 'add_method', $e );
		}
	}

	/** Whether this is the signed-in Add payment method page. */
	private static function on_add_method_page(): bool {
		return function_exists( 'is_add_payment_method_page' ) && is_add_payment_method_page()
			&& function_exists( 'is_user_logged_in' ) && is_user_logged_in();
	}

	/**
	 * Whether the signed-in account has a running subscription (its saved card is what renewals are paid with). A cancelled,
	 * expired or never-started one does not count: a sign-up whose payment failed leaves one behind too.
	 */
	private static function subscriber(): bool {
		if ( ! function_exists( 'wcs_user_has_subscription' ) || ! function_exists( 'get_current_user_id' ) ) {
			return false;
		}
		$user = (int) get_current_user_id();
		return $user > 0 && ( wcs_user_has_subscription( $user, '', 'active' ) || wcs_user_has_subscription( $user, '', 'pending-cancel' ) );
	}

	/* ------------------------------------------------------------------ the pause (KAN-290) */

	/**
	 * Classic checkout (`woocommerce_checkout_process`): WooCommerce fires it once its nonce passed and before it validates
	 * the form, makes the order or calls a gateway; an error notice queued here makes it stop before the order is made.
	 */
	public static function on_checkout_process(): void {
		try {
			self::$wallet_type = ''; // The classic form names a wallet in its own fields (read by wallet_payment()), never a Store API request's.
			$method            = self::posted_checkout_method();
			$wait              = self::refusal( 'checkout', $method );
			if ( $wait > 0 ) {
				self::add_notice( $wait );
				return;
			}
			if ( self::verify_refusal( 'checkout', $method ) ) {
				self::add_verify_notice( self::arm_check() );
			}
		} catch ( \Throwable $e ) {
			self::warn( 'refuse', $e );
		}
	}

	/**
	 * The payment method posted to the classic checkout ('' when none, or when WooCommerce's nonce cannot be read here:
	 * WooCommerce refused such a form before this hook).
	 */
	private static function posted_checkout_method(): string {
		$nonce = '';
		if ( isset( $_REQUEST['woocommerce-process-checkout-nonce'] ) ) {
			$nonce = sanitize_text_field( wp_unslash( $_REQUEST['woocommerce-process-checkout-nonce'] ) );
		} elseif ( isset( $_REQUEST['_wpnonce'] ) ) {
			$nonce = sanitize_text_field( wp_unslash( $_REQUEST['_wpnonce'] ) );
		}
		if ( '' === $nonce || ! wp_verify_nonce( $nonce, 'woocommerce-process_checkout' ) ) {
			return '';
		}
		return isset( $_POST['payment_method'] ) ? sanitize_text_field( wp_unslash( $_POST['payment_method'] ) ) : '';
	}

	/**
	 * Store API (`rest_pre_dispatch`): a POST to the order-pay route (`/wc/store/v1/checkout/{id}`) from a paused address is
	 * answered with an error before the route runs. A POST to the cart checkout (`/wc/store/v1/checkout`, the Blocks
	 * checkout) is only noted here: whether it needs a payment is the cart's answer, and the guard never loads the cart
	 * (KAN-332: a load that failed here would leave the route saving an empty one). {@see on_store_api_gate()} answers it
	 * once the route has loaded the cart, before an order is made and before any gateway. Every other request is passed on
	 * untouched after two string checks.
	 *
	 * @param mixed $result  A response another filter already chose (passed on).
	 * @param mixed $server  REST server.
	 * @param mixed $request Request.
	 * @return mixed
	 */
	public static function on_rest_pre_dispatch( $result, $server = null, $request = null ) {
		unset( $server ); // The Retry-After header goes on the response itself (it may be one request of a batch).
		try {
			if ( null !== $result || ! is_object( $request ) || ! method_exists( $request, 'get_method' ) || 'POST' !== $request->get_method() ) {
				return $result;
			}
			$route = (string) $request->get_route();
			// WordPress matches REST routes case-insensitively: so does this.
			if ( false === stripos( $route, '/checkout' ) || 1 !== preg_match( '#^/wc/store(?:/v\d+)?/checkout(?:/(\d+))?/?$#i', $route, $m ) ) {
				return $result;
			}
			$method = $request->get_param( 'payment_method' );
			$method = is_string( $method ) ? sanitize_text_field( $method ) : '';
			$id     = empty( $m[1] ) ? 0 : (int) $m[1];
			self::$wallet_type = self::wallet_type_of( $request );
			self::$gate        = null;
			if ( 0 === $id ) {
				self::$gate = array(
					'request' => $request,
					'method'  => $method,
					'refusal' => null,
				);
				return $result;
			}
			$refusal = self::store_api_refusal( 'store-api-order-pay', $method, $id );
			if ( null === $refusal ) {
				return $result;
			}
			return self::rest_refusal( new \WP_Error( $refusal['code'], $refusal['message'], array( 'status' => $refusal['status'] ) ), $refusal['retry'] );
		} catch ( \Throwable $e ) {
			self::warn( 'refuse', $e );
			return $result;
		}
	}

	/**
	 * What a Store API checkout is refused with, or null when it goes ahead.
	 *
	 * @param string $where  `store-api` or `store-api-order-pay`.
	 * @param string $method Payment method asked for.
	 * @param mixed  $order  Order id (order-pay), else null.
	 * @return array{code:string, message:string, status:int, retry:int}|null
	 */
	private static function store_api_refusal( string $where, string $method, $order ): ?array {
		$wait = self::refusal( $where, $method, $order );
		if ( $wait > 0 ) {
			return array(
				'code'    => self::PAUSED_CODE,
				'message' => self::pause_message( $wait ),
				'status'  => 429,
				'retry'   => $wait,
			);
		}
		// During a brake: a guest's browser check.
		if ( ! self::verify_refusal( $where, $method, $order ) ) {
			return null;
		}
		// 403: the request is refused until the visitor passes the check (not a matter of time, so not 429).
		return array(
			'code'    => self::VERIFY_CODE,
			'message' => self::arm_check(),
			'status'  => 403,
			'retry'   => 0,
		);
	}

	/**
	 * Inside the Store API checkout route, with the cart loaded by WooCommerce: refuses the checkout noted by
	 * {@see on_rest_pre_dispatch()} by throwing the route's own exception, which the route turns into the error response.
	 * The guard asks once; a refusal is thrown again at each later step, so a caller that swallows it pays nothing. Without
	 * that exception class, or when anything fails, the checkout goes ahead.
	 *
	 * @throws \Exception The refusal (a Store API `RouteException`).
	 */
	public static function on_store_api_gate(): void {
		if ( null === self::$gate ) {
			return;
		}
		try {
			$class = '';
			foreach ( array( 'Automattic\\WooCommerce\\StoreApi\\Exceptions\\RouteException', 'Automattic\\WooCommerce\\Blocks\\StoreApi\\Routes\\RouteException' ) as $name ) {
				if ( class_exists( $name ) ) {
					$class = $name;
					break;
				}
			}
			$refusal = '' === $class ? null : ( self::$gate['refusal'] ?? self::store_api_refusal( 'store-api', self::$gate['method'], null ) );
			if ( null === $refusal ) {
				self::$gate = null;
				return;
			}
			self::$gate['refusal'] = $refusal;
			$error                 = new $class( $refusal['code'], $refusal['message'], $refusal['status'] );
		} catch ( \Throwable $e ) {
			self::warn( 'refuse', $e );
			self::$gate = null;
			return;
		}
		throw $error;
	}

	/**
	 * `rest_request_after_callbacks`: the noted checkout is over; a paused address's refusal gets its `Retry-After` header.
	 *
	 * @param mixed $response Response.
	 * @param mixed $handler  Route handler.
	 * @param mixed $request  Request.
	 * @return mixed
	 */
	public static function on_rest_after_callbacks( $response, $handler = null, $request = null ) {
		unset( $handler );
		if ( null === self::$gate || self::$gate['request'] !== $request ) {
			return $response;
		}
		$retry      = (int) ( self::$gate['refusal']['retry'] ?? 0 );
		self::$gate = null;
		if ( $retry > 0 && is_object( $response ) && method_exists( $response, 'header' ) ) {
			$response->header( 'Retry-After', (string) $retry );
		}
		return $response;
	}

	/**
	 * The wallet type a Store API checkout request names (`payment_request_type` in its payment data, which WooPayments and Stripe
	 * send for Apple Pay, Google Pay and their payment-request buttons), or ''.
	 *
	 * @param mixed $request Request.
	 */
	private static function wallet_type_of( $request ): string {
		$type = '';
		$data = is_object( $request ) && method_exists( $request, 'get_param' ) ? $request->get_param( 'payment_data' ) : null;
		if ( is_array( $data ) ) {
			foreach ( $data as $name => $row ) {
				if ( is_array( $row ) && isset( $row['key'] ) && 'payment_request_type' === $row['key'] ) {
					$type = $row['value'] ?? '';
					break;
				}
				if ( 'payment_request_type' === $name ) {
					$type = $row;
					break;
				}
			}
		}
		return self::clean_wallet_type( $type );
	}

	/**
	 * A wallet type as a short plain word, or '' when it is not one.
	 *
	 * @param mixed $type Value.
	 */
	private static function clean_wallet_type( $type ): string {
		$type = is_scalar( $type ) ? strtolower( trim( (string) $type ) ) : '';
		return 1 === preg_match( '/^[a-z0-9_\-]{1,40}$/', $type ) ? $type : '';
	}

	/**
	 * Whether the current payment is an express wallet's (Apple Pay, Google Pay, a PayPal button): never paused and never asked for
	 * the browser check (docs/46 rule 3: the shopper is in the wallet's own payment sheet, where "reload this page" means nothing, and
	 * the page that shows the check was never loaded). It is still counted as an attempt, a decline and a payment. Wallet-shaped:
	 * the request names a wallet type (`payment_request_type`, in the Store API payment data or the posted form), or the payment
	 * method is one of {@see WALLET_METHODS} (filter `loyalsec_checkout_guard_wallet_methods`) posted from another page of the shop
	 * than the checkout page (a request that says nothing about where it came from is not taken for one). Anything that fails: no.
	 *
	 * @param string $method Payment method asked for.
	 */
	public static function wallet_payment( string $method ): bool {
		try {
			$type = self::$wallet_type;
			if ( '' === $type && isset( $_POST['payment_request_type'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- only read to leave a wallet payment alone; nothing is changed.
				$type = self::clean_wallet_type( is_string( $_POST['payment_request_type'] ) ? sanitize_text_field( wp_unslash( $_POST['payment_request_type'] ) ) : '' ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
			}
			if ( '' !== $type ) {
				return true;
			}
			if ( '' === $method || ! CheckoutPass::has_referer() ) {
				return false;
			}
			$list = function_exists( 'apply_filters' ) ? apply_filters( 'loyalsec_checkout_guard_wallet_methods', self::WALLET_METHODS ) : self::WALLET_METHODS;
			if ( ! is_array( $list ) || ! in_array( $method, array_map( 'strval', $list ), true ) ) {
				return false;
			}
			$checkout = function_exists( 'wc_get_checkout_url' ) ? (string) wc_get_checkout_url() : '';
			return '' !== $checkout && CheckoutPass::from_elsewhere( $checkout );
		} catch ( \Throwable $e ) {
			self::warn( 'wallet', $e );
			return false;
		}
	}

	/**
	 * Whether a wallet-shaped payment is left alone by the pause or the brake: it is wallet-shaped ({@see wallet_payment()}) AND
	 * wallet-shaped failures are still few. The request names the wallet itself, so anyone can claim it: the exemption holds
	 * while the address has fewer than {@see WALLET_FAILURES_ADDRESS} failed wallet-shaped payments in the last hour and fewer than
	 * {@see WALLET_UNPAID_ADDRESS} unpaid wallet-shaped attempts in 30 minutes (a gateway that leaves a decline pending never
	 * reports a failure) and, during a brake, the shop fewer than {@see WALLET_FAILURES_SHOP} failures and {@see WALLET_UNPAID_SHOP}
	 * unpaid attempts in 30 minutes. Every path that counts an attempt charges this budget ({@see note_wallet()}). Past a line a
	 * wallet-shaped request is treated like any other. Read only once a pause or a brake was found, so a request that nobody refuses costs nothing. Anything that fails: yes
	 * (the shopper comes first).
	 *
	 * @param string $method Payment method asked for.
	 * @param string $ip     The visitor's address ('' when the request is no identity: only the shop's line applies).
	 * @param bool   $brake  Whether the shop's line applies too (a brake check, not an address pause).
	 */
	private static function wallet_exempt( string $method, string $ip, bool $brake ): bool {
		if ( ! self::wallet_payment( $method ) ) {
			return false;
		}
		try {
			$key   = TrustCookie::key();
			$store = '' !== $key ? self::store() : null;
			if ( null === $store ) {
				return true;
			}
			if ( '' !== $ip ) {
				$gk = self::group_key( $ip, $key );
				if ( self::peek_rate( $store, 'cg:wf|' . $gk, self::FAILURE_WINDOW ) >= self::WALLET_FAILURES_ADDRESS
					|| self::peek_rate( $store, 'cg:wa|' . $gk, self::ATTEMPT_WINDOW ) - self::peek_rate( $store, 'cg:wp|' . $gk, self::ATTEMPT_WINDOW ) >= self::WALLET_UNPAID_ADDRESS ) {
					return false;
				}
			}
			if ( $brake && ( self::peek_rate( $store, 'cg:WF|global', self::GLOBAL_WINDOW ) >= self::WALLET_FAILURES_SHOP
				|| self::peek_rate( $store, 'cg:WA|global', self::GLOBAL_WINDOW ) - self::peek_rate( $store, 'cg:WP|global', self::GLOBAL_WINDOW ) >= self::WALLET_UNPAID_SHOP ) ) {
				return false;
			}
			return true;
		} catch ( \Throwable $e ) {
			self::warn( 'wallet_budget', $e );
			return true;
		}
	}

	/**
	 * A Store API refusal as a response, not the WP_Error itself: inside a batch request core hands the result to
	 * `rest_post_dispatch` callbacks, and some (WP 7.2's connectors) require a WP_REST_Response.
	 *
	 * @param \WP_Error $error       The refusal.
	 * @param int       $retry_after Seconds for a `Retry-After` header (0: none).
	 * @return mixed
	 */
	private static function rest_refusal( \WP_Error $error, int $retry_after ) {
		if ( ! function_exists( 'rest_convert_error_to_response' ) ) {
			return $error;
		}
		$response = rest_convert_error_to_response( $error );
		if ( $retry_after > 0 && is_object( $response ) && method_exists( $response, 'header' ) ) {
			$response->header( 'Retry-After', (string) $retry_after );
		}
		return $response;
	}

	/**
	 * Seconds until the current visitor may pay by card again, or 0 when the payment goes ahead (the usual answer, after one
	 * file check: no pause file, no pause). Only in mode `on`; never for a payment method without a card or with none (no
	 * card, no card testing), never for a trusted visitor, never for what the shop exempts, and never when anything fails.
	 *
	 * Order-pay pays an existing order: it is refused only for an order the shop's checkout made (never a renewal or an
	 * admin's invoice), and only when it still needs a payment; a checkout only when the cart needs one. The order is read
	 * only once a pause was found.
	 *
	 * @param string     $checkout Where: `checkout`, `order-pay`, `store-api` or `store-api-order-pay`.
	 * @param string     $method   The payment method asked for ('' when none).
	 * @param mixed      $order    Order-pay: the order or its id (null for a checkout).
	 */
	public static function refusal( string $checkout, string $method, $order = null ): int {
		try {
			if ( '' === $method || in_array( $method, self::cardless_methods(), true ) || 'on' !== self::mode() ) {
				return 0;
			}
			$file = self::pause_file();
			if ( '' === $file || ! @is_file( $file ) || (int) @filesize( $file ) < 16 ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- stats; nothing may reach a checkout response.
				return 0; // No address is paused (no file, or an emptied one): the common path ends here.
			}
			$ip  = self::visitor_ip();
			$key = '' !== $ip ? TrustCookie::key() : '';
			if ( '' === $key ) {
				return 0; // Not an identity (nothing is counted for it either).
			}
			$wait = self::paused_until( self::group_key( $ip, $key ) ) - self::now();
			if ( $wait <= 0 || self::exempt_visitor( $ip ) || self::proxy_peer( $ip ) ) {
				return 0;
			}
			// A signed-in customer who has paid before is never refused by the pause of an address that many people may share
			// (an office, a school, a carrier): the pause is for the address, and they are known. An express wallet's payment is
			// left alone too (docs/46 rule 3) while wallet-shaped failures stay few; it is still counted.
			// Saving a card has no wallet, no cart and no order: subscribers are left alone there, and the rest does not apply.
			$adding = self::ADD_METHOD === $checkout;
			if ( self::paying_customer_signed_in() || ( $adding ? self::subscriber() : self::wallet_exempt( $method, $ip, false ) ) ) {
				return 0;
			}
			$order_id = 0;
			if ( null !== $order ) {
				$order = self::order( $order ); // Read only now: a pause was found.
				if ( null === $order || ! self::counted_order( $order ) ) {
					return 0; // A renewal, an admin's invoice, or an order that cannot be read: never ours to refuse.
				}
				$order_id = (int) $order->get_id();
			}
			if ( ! $adding && ! self::needs_payment( $order ) ) {
				return 0; // Nothing to pay: no card is taken.
			}
			/**
			 * Whether a payment from a paused address goes ahead anyway (an express wallet the shop trusts, say).
			 *
			 * @param bool                 $exempt  Default false.
			 * @param array<string, mixed> $context `checkout` (where), `payment_method`, `order_id` (order-pay, else 0).
			 */
			$exempt = function_exists( 'apply_filters' ) ? apply_filters(
				'loyalsec_checkout_guard_pause_exempt',
				false,
				array(
					'checkout'       => $checkout,
					'payment_method' => $method,
					'order_id'       => $order_id,
				)
			) : false;
			return true === $exempt ? 0 : $wait;
		} catch ( \Throwable $e ) {
			self::warn( 'refuse', $e );
			return 0;
		}
	}

	/**
	 * Whether the payment needs a payment at all: an order-pay order that still needs paying, a cart with something to pay.
	 * A free order takes no card, so it is never refused. An order that cannot be read needs one (the pause decides).
	 *
	 * The cart is only asked, never loaded (KAN-332): no `wc_load_cart()`, no `get_cart()`, no recalculation. A load that
	 * failed here, swallowed by our catch, would leave WooCommerce saving an empty cart. A cart WooCommerce has not loaded
	 * answers no: the Store API checkout is asked again inside its route ({@see on_store_api_gate()}).
	 *
	 * @param mixed $order Order-pay: the order or its id; null for a checkout (the cart).
	 */
	private static function needs_payment( $order ): bool {
		if ( null !== $order ) {
			$order = self::order( $order );
			return null === $order || ! method_exists( $order, 'needs_payment' ) || (bool) $order->needs_payment();
		}
		$wc   = function_exists( 'WC' ) ? WC() : null;
		$cart = is_object( $wc ) && isset( $wc->cart ) && is_object( $wc->cart ) ? $wc->cart : null;
		return null !== $cart && method_exists( $cart, 'needs_payment' )
			&& function_exists( 'did_action' ) && did_action( 'woocommerce_load_cart_from_session' ) && (bool) $cart->needs_payment();
	}

	/**
	 * Whether a signed-in customer who has paid money before is making this request ({@see paid_money()}).
	 */
	private static function paying_customer_signed_in(): bool {
		return function_exists( 'is_user_logged_in' ) && is_user_logged_in() && function_exists( 'get_current_user_id' )
			&& self::paid_money( (int) get_current_user_id() );
	}

	/**
	 * Whether an account has paid money. WooCommerce's `paying_customer` flag is set by a free order too, so it is confirmed
	 * on the account's latest orders ({@see money_order()}). When there is no order to look at (purged, imported) or the
	 * orders cannot be read, the flag stands: a customer is never lost to a lookup.
	 *
	 * @param int $user Account.
	 */
	private static function paid_money( int $user ): bool {
		if ( $user <= 0 || ! function_exists( 'get_user_meta' ) || ! get_user_meta( $user, 'paying_customer', true ) ) {
			return false;
		}
		if ( isset( self::$payers[ $user ] ) ) {
			return self::$payers[ $user ];
		}
		$paid = true;
		try {
			$orders = function_exists( 'wc_get_orders' ) ? wc_get_orders(
				array(
					'customer_id' => $user,
					'type'        => 'shop_order',
					'limit'       => self::PAYER_ORDERS,
					'orderby'     => 'date',
					'order'       => 'DESC',
				)
			) : array();
			if ( is_array( $orders ) && $orders ) {
				$paid = false;
				foreach ( $orders as $order ) {
					if ( is_object( $order ) && self::money_order( $order ) ) {
						$paid = true;
						break;
					}
				}
			}
		} catch ( \Throwable $e ) {
			self::warn( 'payer', $e );
		}
		self::$payers[ $user ] = $paid;
		return $paid;
	}

	/**
	 * Whether money was paid for an order: it has a total, and it is completed (cash on delivery and bank transfer count from
	 * then), or it was paid (or paid and refunded) by a method that takes the money up front.
	 *
	 * @param object $order Order.
	 */
	private static function money_order( $order ): bool {
		if ( ! self::has_total( $order ) || ! method_exists( $order, 'has_status' ) ) {
			return false;
		}
		return $order->has_status( 'completed' )
			|| ( ! self::cardless( $order, null ) && ( $order->has_status( 'refunded' ) || ( method_exists( $order, 'is_paid' ) && $order->is_paid() ) ) );
	}

	/**
	 * Whether there is anything to pay on an order (a free order is no payment; unknown counts as a payment).
	 *
	 * @param object $order Order.
	 */
	private static function has_total( $order ): bool {
		return ! method_exists( $order, 'get_total' ) || (float) $order->get_total() > 0;
	}

	/**
	 * The paid-address file ('' when there is no private folder).
	 */
	private static function paid_file(): string {
		$dir = null !== self::$store ? self::$pause_dir : BanStore::storage_dir();
		return '' === $dir ? '' : rtrim( $dir, '/\\' ) . '/' . self::PAID_FILE;
	}

	/**
	 * Remember that money was paid from an address, for as long as a paid order is remembered (`impact_customer_days`).
	 *
	 * @param string $gk The keyed hash the address is counted under.
	 */
	private static function remember_paid_address( string $gk ): void {
		$file = self::paid_file();
		if ( '' === $file || ! self::is_hash( $gk ) ) {
			return;
		}
		$until = self::now() + max( 1, FirewallLimits::get( self::settings(), 'impact_customer_days' ) ) * DAY_IN_SECONDS;
		self::rewrite_paid(
			$file,
			static function ( array $data ) use ( $gk, $until ) {
				if ( (int) ( $data[ $gk ] ?? 0 ) > $until - DAY_IN_SECONDS ) {
					return null; // Noted within the last day.
				}
				$data[ $gk ] = $until;
				if ( count( $data ) > self::PAID_MAX ) {
					asort( $data );
					$data = array_slice( $data, -self::PAID_MAX, null, true );
				}
				return $data;
			}
		);
	}

	/**
	 * A locked read-modify-write of the paid-address file, dropping the addresses whose time is up.
	 *
	 * @param string   $file   File.
	 * @param callable $change `array -> array|null`.
	 */
	private static function rewrite_paid( string $file, callable $change ): void {
		self::locked_update(
			$file,
			static function ( array $data ) use ( $change ) {
				$now  = self::now();
				$live = array();
				foreach ( $data as $k => $until ) {
					if ( (int) $until > $now ) {
						$live[ $k ] = (int) $until;
					}
				}
				$new = $change( $live );
				if ( null !== $new ) {
					return $new;
				}
				return count( $live ) !== count( $data ) ? $live : null;
			}
		);
	}

	/**
	 * Whether money was paid from this address lately.
	 *
	 * @param string $ip  Client address.
	 * @param string $key Site key.
	 */
	private static function paid_address( string $ip, string $key ): bool {
		$file = self::paid_file();
		if ( '' === $file || '' === $ip || '' === $key || ! @is_file( $file ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- nothing may reach a checkout response.
			return false;
		}
		$gk  = self::group_key( $ip, $key );
		$raw = @file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents, WordPress.PHP.NoSilencedErrors.Discouraged -- a local file in the plugin's private folder.
		if ( ! is_string( $raw ) || false === strpos( $raw, '"' . $gk . '"' ) ) {
			return false;
		}
		$data = json_decode( $raw, true );
		return is_array( $data ) && (int) ( $data[ $gk ] ?? 0 ) > self::now();
	}

	/**
	 * Whether an address is a proxy the firewall saw forwarding other visitors' addresses without being trusted (the peers
	 * the admin is asked about, {@see ProxyPeerWatch}, KAN-227): pausing it would pause everyone behind it. One read of a
	 * small autoloaded option.
	 *
	 * @param string $ip Address.
	 */
	private static function proxy_peer( string $ip ): bool {
		$ip = Ip::canonical( $ip );
		foreach ( array_keys( self::proxy_peers() ) as $peer ) {
			if ( Ip::canonical( (string) $peer ) === $ip ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether a keyed address hash is that of a recorded untrusted proxy (a pause is about to start: the address itself may
	 * not be known, a gateway's callback carries only the hash). At most {@see ProxyPeerWatch::MAX_PEERS} hashes.
	 *
	 * @param string $gk  The keyed hash the address is counted under.
	 * @param string $key Site key.
	 */
	private static function proxy_peer_key( string $gk, string $key ): bool {
		foreach ( array_keys( self::proxy_peers() ) as $peer ) {
			if ( '' !== $key && self::group_key( (string) $peer, $key ) === $gk ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * The untrusted proxies recorded in the last days (still untrusted: a peer the admin trusted is resolved through and
	 * never is a visitor's address).
	 *
	 * @return array<string, mixed>
	 */
	private static function proxy_peers(): array {
		if ( ! function_exists( 'get_option' ) ) {
			return array();
		}
		$list = get_option( ProxyPeerWatch::OPTION, array() );
		return is_array( $list ) && $list ? ProxyPeerWatch::prune( $list, self::now() ) : array();
	}

	/**
	 * What a refused shopper reads: polite, says when to try again and what else they can do, and nothing about how it was
	 * decided or who is to blame (the address may be an office or a school). It promises nothing it cannot keep: another way
	 * to pay only "if one is offered". The shop can add a contact link with the filter `loyalsec_checkout_guard_contact_url`.
	 *
	 * @param int $seconds Seconds until the pause ends.
	 */
	public static function pause_message( int $seconds ): string {
		$minutes = max( 1, (int) ceil( $seconds / 60 ) );
		$contact = function_exists( 'apply_filters' ) ? apply_filters( 'loyalsec_checkout_guard_contact_url', '' ) : '';
		$contact = is_string( $contact ) && function_exists( 'esc_url' ) ? esc_url( $contact ) : '';
		if ( '' !== $contact ) {
			$text = sprintf(
				/* translators: 1: minutes until the shopper can try to pay again, 2: a link with the words "contact the shop". */
				_n(
					'We can\'t take a card payment from this connection right now. Please try again in about %1$d minute, choose another payment method if one is offered, or %2$s for help.',
					'We can\'t take a card payment from this connection right now. Please try again in about %1$d minutes, choose another payment method if one is offered, or %2$s for help.',
					$minutes,
					'loyal-security'
				),
				$minutes,
				'<a href="' . $contact . '">' . esc_html__( 'contact the shop', 'loyal-security' ) . '</a>'
			);
			return $text;
		}
		return sprintf(
			/* translators: %d: minutes until the shopper can try to pay again. */
			_n(
				'We can\'t take a card payment from this connection right now. Please try again in about %d minute, choose another payment method if one is offered, or contact the shop for help.',
				'We can\'t take a card payment from this connection right now. Please try again in about %d minutes, choose another payment method if one is offered, or contact the shop for help.',
				$minutes,
				'loyal-security'
			),
			$minutes
		);
	}

	/**
	 * Queue the refusal as a WooCommerce error notice (the classic checkout and the order-pay page show it).
	 *
	 * @param int $seconds Seconds until the pause ends.
	 */
	private static function add_notice( int $seconds ): void {
		if ( function_exists( 'wc_add_notice' ) ) {
			wc_add_notice( self::pause_message( $seconds ), 'error', array( 'id' => self::PAUSED_CODE ) );
		}
	}

	/**
	 * When the pause of an address ends (0 when it is not paused). A read of one small file, and only of the part that
	 * matters: an address that is not in it is settled by a text search, without decoding it. An end further away than the
	 * longest pause allowed is not believed (a clock that was wrong when it was written must never make a long pause).
	 *
	 * @param string $gk The keyed hash the address is counted under ({@see group_key()}).
	 */
	public static function paused_until( string $gk ): int {
		$file = self::pause_file();
		if ( '' === $file || ! self::is_hash( $gk ) || ! @is_file( $file ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- nothing may reach a checkout response.
			return 0;
		}
		$raw = @file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents, WordPress.PHP.NoSilencedErrors.Discouraged -- a local file in the plugin's private folder; it may be rewritten or gone by now.
		if ( ! is_string( $raw ) || false === strpos( $raw, '"' . $gk . '"' ) ) {
			return 0;
		}
		$data = json_decode( $raw, true );
		return self::live_until( is_array( $data ) ? ( $data[ $gk ] ?? 0 ) : 0, self::now() );
	}

	/**
	 * Pause card payments from one address (checkout and Add payment method) on behalf of other server code, such as Loyal
	 * Security Pro. The caller is trusted code: no capability is checked here. Nothing happens unless the mode is `on`, and an
	 * address the guard would leave alone is never paused: an allowed address, a proxy, an address this request cannot vouch
	 * for, the address of a trusted user who is making this request, and an address money was paid from lately. The length
	 * is kept inside the range of the pause setting. A pause only: never a ban. Never throws.
	 *
	 * @param string $ip      Visitor address, as the firewall resolves it.
	 * @param int    $minutes Length of the pause.
	 * @return bool Whether a pause started now (false also when the address is paused already).
	 */
	public static function pause_address( string $ip, int $minutes ): bool {
		try {
			if ( 'on' !== self::mode() ) {
				return false;
			}
			$ip    = Ip::canonical( $ip );
			$key   = TrustCookie::key();
			$store = Ip::is_valid( $ip ) && '0.0.0.0' !== $ip && '' !== $key ? self::store() : null;
			if ( null === $store ) {
				return false;
			}
			$gk       = self::group_key( $ip, $key );
			$resolver = new IpResolver( self::settings() );
			if ( FirewallModule::whitelists_address( $ip ) || $resolver->is_proxy( $ip ) || self::proxy_peer( $ip ) || self::proxy_peer_key( $gk, $key ) ) {
				return false;
			}
			if ( Ip::canonical( $resolver->current() ) === $ip && ( self::behind_untrusted_proxy() || self::exempt_visitor( $ip ) ) ) {
				return false; // This request's own address: not one to vouch for, or a trusted user's.
			}
			if ( self::paid_address( $ip, $key ) || self::peek_rate( $store, 'cg:p|' . $gk, self::ATTEMPT_WINDOW ) > 0 ) {
				return false; // Real customers are behind it.
			}
			$counts  = self::address_counts( $ip );
			$minutes = FirewallLimits::clamp( 'checkout_pause_minutes', $minutes );
			if ( self::start_pause( $gk, $minutes ) <= 0 ) {
				return false;
			}
		} catch ( \Throwable $e ) {
			self::warn( 'pause_address', $e );
			return false;
		}
		try {
			self::log(
				self::EVENT_PAUSED,
				array(
					'checkout_rule'     => 'external', // Asked for by other code, not by one of the guard's own lines.
					'declined_payments' => $counts['failures'],
					'billing_emails'    => $counts['emails'],
					'unpaid_attempts'   => $counts['unpaid'],
					'allowance_doubled' => false,
					'pause_minutes'     => $minutes,
					'guard_mode'        => 'on',
					'address_key'       => $gk,
				)
			);
		} catch ( \Throwable $e ) {
			self::warn( 'pause_address', $e ); // The pause holds whether or not it could be logged.
		}
		return true;
	}

	/**
	 * The checkout counters of one address (for IPv6, of its /64), for other server code: counts only. Attempts and unpaid
	 * attempts cover 30 minutes, failures and different billing emails 60. Never throws; zeros when nothing is known.
	 *
	 * @param string $ip Visitor address, as the firewall resolves it.
	 * @return array{attempts:int, failures:int, emails:int, unpaid:int}
	 */
	public static function address_counts( string $ip ): array {
		$out = array( 'attempts' => 0, 'failures' => 0, 'emails' => 0, 'unpaid' => 0 );
		try {
			$ip    = Ip::canonical( $ip );
			$key   = TrustCookie::key();
			$store = Ip::is_valid( $ip ) && '0.0.0.0' !== $ip && '' !== $key ? self::store() : null;
			if ( null === $store ) {
				return $out;
			}
			$gk       = self::group_key( $ip, $key );
			$attempts = self::peek_rate( $store, 'cg:ra|' . $gk, self::ATTEMPT_WINDOW ); // Copies: see record_attempt().
			$settled  = self::peek_rate( $store, 'cg:p|' . $gk, self::ATTEMPT_WINDOW ) + self::peek_rate( $store, 'cg:s|' . $gk, self::ATTEMPT_WINDOW );
			$out      = array(
				'attempts' => $attempts,
				'failures' => self::peek_rate( $store, 'cg:rf|' . $gk, self::FAILURE_WINDOW ),
				'emails'   => self::set_size( $store, 'cg:em|' . $gk, self::IDENTITY_CAP, self::FAILURE_WINDOW ),
				'unpaid'   => max( 0, $attempts - $settled ),
			);
		} catch ( \Throwable $e ) {
			self::warn( 'address_counts', $e );
		}
		return $out;
	}

	/**
	 * A stored pause end that still counts: after now and no further away than the longest pause allowed, else 0.
	 *
	 * @param mixed $until Stored end time.
	 * @param int   $now   Now.
	 */
	private static function live_until( $until, int $now ): int {
		$until = is_numeric( $until ) ? (int) $until : 0;
		return $until > $now && $until <= $now + self::max_pause() ? $until : 0;
	}

	/**
	 * The longest pause the settings allow, in seconds.
	 */
	private static function max_pause(): int {
		return (int) ( FirewallLimits::FIELDS['checkout_pause_minutes'][2] ?? 120 ) * MINUTE_IN_SECONDS;
	}

	/**
	 * Start a pause for an address, unless one is running (a pause is never extended: a late decline of an earlier order, or
	 * a refused payment, does not make it longer). A locked read-modify-write of the pause file, made only when a pause
	 * starts; ended pauses are dropped on the way. Returns 1 when a pause started, 0 when one was running already, -1 when
	 * it could not be stored.
	 *
	 * @param string $gk      The keyed hash the address is counted under.
	 * @param int    $minutes Length of the pause.
	 */
	private static function start_pause( string $gk, int $minutes ): int {
		$file = self::pause_file();
		if ( '' === $file || ! self::is_hash( $gk ) ) {
			return -1;
		}
		$now     = self::now();
		$seconds = min( self::max_pause(), max( 1, $minutes ) * MINUTE_IN_SECONDS );
		return self::rewrite_pauses(
			$file,
			static function ( array $data ) use ( $gk, $now, $seconds ) {
				if ( (int) ( $data[ $gk ] ?? 0 ) > $now ) {
					return null; // Already paused.
				}
				$data[ $gk ] = $now + $seconds;
				if ( count( $data ) > self::PAUSE_MAX ) {
					asort( $data );
					$data = array_slice( $data, -self::PAUSE_MAX, null, true );
				}
				return $data;
			}
		);
	}

	/**
	 * When the address's last pause ended, if that was less than {@see FAILURE_WINDOW} ago; else 0 (never paused, paused right
	 * now, or long enough ago that nothing counted before it is left).
	 *
	 * @param string $gk The keyed hash the address is counted under.
	 */
	private static function pause_ended( string $gk ): int {
		$file = self::pause_file();
		if ( '' === $file || ! @is_file( $file ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- nothing may reach a checkout response.
			return 0;
		}
		$raw = @file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents, WordPress.PHP.NoSilencedErrors.Discouraged -- a local file in the plugin's private folder; it may be rewritten or gone by now.
		if ( ! is_string( $raw ) || false === strpos( $raw, '"' . $gk . '"' ) ) {
			return 0;
		}
		$data  = json_decode( $raw, true );
		$until = is_array( $data ) && is_numeric( $data[ $gk ] ?? null ) ? (int) $data[ $gk ] : 0;
		return self::recently_ended( $until, self::now() ) ? $until : 0;
	}

	/**
	 * Whether a stored end time is that of a pause that ended less than {@see FAILURE_WINDOW} ago.
	 *
	 * @param int $until End time.
	 * @param int $now   Now.
	 */
	private static function recently_ended( int $until, int $now ): bool {
		return $until > 0 && $until <= $now && $now - $until < self::FAILURE_WINDOW;
	}

	/**
	 * Count one decline (`f`), attempt (`a`) or settled try (`q`: paid, saved or free) of an address whose pause ended
	 * lately, apart from the counts that include what came before the pause. Nothing for any other address.
	 *
	 * @param FileStore $store  Counters.
	 * @param string    $gk     The keyed hash the address is counted under.
	 * @param string    $what   `f`, `a` or `q`.
	 * @param int       $window Its window.
	 */
	private static function count_since_pause( FileStore $store, string $gk, string $what, int $window ): void {
		$ended = self::pause_ended( $gk );
		if ( $ended > 0 ) {
			$store->hit_rate( 'cg:n' . $what . '|' . $gk . '|' . $ended, PHP_INT_MAX, $window );
		}
	}

	/**
	 * Whether the guard may pause an address by a rule: always, unless its last pause ended lately and too little has been
	 * counted since ({@see NEW_FAILURES}).
	 *
	 * @param FileStore $store   Counters.
	 * @param string    $gk      The keyed hash the address is counted under.
	 * @param string    $rule    The rule that holds.
	 * @param bool      $doubled Real customers are behind the address.
	 */
	private static function new_evidence( FileStore $store, string $gk, string $rule, bool $doubled ): bool {
		$ended = self::pause_ended( $gk );
		if ( $ended <= 0 ) {
			return true;
		}
		$times = $doubled ? 2 : 1;
		if ( 'attempts' === $rule ) {
			$unpaid = self::peek_rate( $store, 'cg:na|' . $gk . '|' . $ended, self::ATTEMPT_WINDOW ) - self::peek_rate( $store, 'cg:nq|' . $gk . '|' . $ended, self::ATTEMPT_WINDOW );
			return $unpaid >= self::NEW_ATTEMPTS * $times;
		}
		return self::peek_rate( $store, 'cg:nf|' . $gk . '|' . $ended, self::FAILURE_WINDOW ) >= self::NEW_FAILURES * $times;
	}

	/**
	 * Drop ended pauses (the hourly clean-up, whatever the mode and whether WooCommerce is active): an address hash is kept
	 * until {@see FAILURE_WINDOW} after its pause, give or take an hour.
	 */
	public static function prune_pauses(): void {
		try {
			$file = self::pause_file();
			if ( '' !== $file && @is_file( $file ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- a stat.
				self::rewrite_pauses(
					$file,
					static function () {
						return null; // Only the ended ones go.
					}
				);
			}
		} catch ( \Throwable $e ) {
			self::warn( 'prune', $e );
		}
	}

	/**
	 * A locked read-modify-write of the pause file: pauses that ended more than {@see FAILURE_WINDOW} ago (and unbelievable
	 * ones) are dropped first, then `$change` returns
	 * the new list (or null for no change). When no pause is left the file is emptied, never deleted (a request waiting
	 * for the lock would write into a deleted file), and a checkout skips an empty file without reading it. Returns 1 when
	 * `$change` changed something and it was written, 0 when it changed nothing, -1 when the file could not be written.
	 *
	 * @param string   $file   Pause file.
	 * @param callable $change `array -> array|null`.
	 */
	private static function rewrite_pauses( string $file, callable $change ): int {
		$changed = false;
		$result  = self::locked_update(
			$file,
			static function ( array $data ) use ( $change, &$changed ) {
				$now  = self::now();
				$live = array();
				foreach ( $data as $k => $until ) {
					$until = is_numeric( $until ) ? (int) $until : 0;
					if ( self::is_hash( (string) $k ) && ( self::live_until( $until, $now ) > 0 || self::recently_ended( $until, $now ) ) ) {
						$live[ (string) $k ] = $until;
					}
				}
				$new     = $change( $live );
				$changed = null !== $new;
				$out     = $changed ? $new : $live;
				return $changed || count( $out ) !== count( $data ) ? $out : null;
			}
		);
		if ( $result < 0 ) {
			return -1;
		}
		return $changed ? 1 : 0;
	}

	/**
	 * A locked read-modify-write of a small JSON file in the private folder (the pauses, the brake): `$change` gets what is
	 * stored and returns what to store, or null to leave it. Nothing to store empties the file, which is never deleted (a
	 * request waiting for the lock would write into a deleted file). Returns 1 when it wrote, 0 when it left the file as
	 * it was, -1 when the file could not be opened or written.
	 *
	 * @param string   $file   File.
	 * @param callable $change `array -> array|null`.
	 */
	private static function locked_update( string $file, callable $change ): int {
		// phpcs:disable WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors -- a locked update of a small file in the plugin's private folder; WP_Filesystem has no locking.
		$fh = @fopen( $file, 'c+' );
		if ( ! $fh ) {
			return -1;
		}
		@flock( $fh, LOCK_EX );
		$data = json_decode( (string) stream_get_contents( $fh ), true );
		$new  = $change( is_array( $data ) ? $data : array() );
		$ok   = true;
		if ( is_array( $new ) ) {
			$ok = ftruncate( $fh, 0 ) && rewind( $fh ) && ( ! $new || false !== fwrite( $fh, (string) wp_json_encode( (object) $new ) ) );
		}
		@flock( $fh, LOCK_UN );
		fclose( $fh );
		// phpcs:enable
		if ( ! $ok ) {
			return -1;
		}
		return is_array( $new ) ? 1 : 0;
	}

	/**
	 * The pause file ('' when there is no private folder).
	 */
	private static function pause_file(): string {
		$dir = null !== self::$store ? self::$pause_dir : BanStore::storage_dir();
		return '' === $dir ? '' : rtrim( $dir, '/\\' ) . '/' . self::PAUSE_FILE;
	}

	/* ------------------------------------------------------------------ the shop-wide brake (KAN-290) */

	/**
	 * When the running brake ends (0 when none runs). The usual answer, with no brake, costs a file check: the file is absent or
	 * emptied. A brake that has ended is closed here (logged as ended once, under the file's lock) the first time a checkout
	 * notices, or by the hourly clean-up. An end further away than the longest brake allowed is not believed.
	 */
	public static function brake_until(): int {
		try {
			$rec = self::brake_record();
			if ( ! $rec ) {
				return 0;
			}
			$until = is_numeric( $rec['until'] ?? null ) ? (int) $rec['until'] : 0;
			$now   = self::now();
			if ( $until > $now && $until <= $now + self::max_brake() ) {
				return $until;
			}
			if ( $until > 0 ) {
				self::close_brake( 'expired' );
			}
			return 0;
		} catch ( \Throwable $e ) {
			self::warn( 'brake', $e );
			return 0;
		}
	}

	/**
	 * The brake, for the Firewall screen (KAN-290 C3): whether it is in force (a running brake in mode `on`), when it started
	 * and ends, the shop-wide counts that started it and until when a new one cannot start after the owner ended one.
	 * Guests are always checked by the plugin's own browser check.
	 *
	 * @return array{active:bool, started_at:int, ends_at:int, held_until:int, counts:array<string, mixed>, mode:string}
	 */
	public static function brake_state(): array {
		$until = self::brake_until();
		$rec   = self::brake_record();
		$hold  = is_numeric( $rec['hold'] ?? null ) ? (int) $rec['hold'] : 0;
		$mode  = self::mode();
		return array(
			'active'     => $until > 0 && 'on' === $mode,
			'started_at' => $until > 0 && is_numeric( $rec['start'] ?? null ) ? (int) $rec['start'] : 0,
			'ends_at'    => $until,
			'held_until' => $hold > self::now() ? $hold : 0,
			'counts'     => $until > 0 && is_array( $rec['counts'] ?? null ) ? $rec['counts'] : array(),
			'mode'       => $mode,
		);
	}

	/**
	 * End the running brake now (the owner's "End now", KAN-290 C3): logs `woo.checkout.brake_off` with `end_reason: manual`,
	 * and no new brake starts for `checkout_brake_minutes` (the owner judged the run; the counters may still show it). The
	 * caller checks the capability and the nonce. Returns whether a brake was running (one whose time was already up is closed
	 * as expired, with no hold).
	 */
	public static function end_brake(): bool {
		try {
			return self::close_brake( 'manual' );
		} catch ( \Throwable $e ) {
			self::warn( 'brake', $e );
			return false;
		}
	}

	/**
	 * Start the brake unless one is running, or the owner ended one a short while ago. A locked read-modify-write of the brake
	 * file, made only when the brake line is crossed in mode `on`. Returns 1 when it started, 0 when it did not, -1 when it
	 * could not be stored.
	 *
	 * @param array<string, mixed> $context The shop-wide counts that crossed the line.
	 * @param int                  $minutes Length of the brake.
	 */
	private static function start_brake( array $context, int $minutes ): int {
		$now     = self::now();
		$max     = self::max_brake();
		$seconds = min( $max, max( 1, $minutes ) * MINUTE_IN_SECONDS );
		$ended   = null;
		$result  = self::rewrite_brake(
			static function ( array $data ) use ( &$ended, $now, $max, $seconds, $context ) {
				$until = is_numeric( $data['until'] ?? null ) ? (int) $data['until'] : 0;
				$hold  = is_numeric( $data['hold'] ?? null ) ? (int) $data['hold'] : 0;
				if ( ( $until > $now && $until <= $now + $max ) || ( $hold > $now && $hold <= $now + $max ) ) {
					return null; // Running, or ended by the owner a short while ago.
				}
				if ( $until > 0 ) {
					$ended = $data; // Ended, and no checkout noticed yet: logged as ended first.
				}
				return array(
					'start'  => $now,
					'until'  => $now + $seconds,
					'counts' => $context,
				);
			}
		);
		if ( null !== $ended ) {
			self::log_brake_off( $ended, 'expired' );
		}
		return $result;
	}

	/**
	 * Close the brake: an ended one (`expired`), or the running one at the owner's request (`manual`, which also holds off a
	 * new brake for a brake length). A brake whose time is already up is closed as `expired` whatever was asked, with no
	 * hold. Logged once: only the request that finds it in the file under the lock logs it. Returns whether a brake was
	 * closed for the reason asked.
	 *
	 * @param string $reason `expired` or `manual`.
	 */
	private static function close_brake( string $reason ): bool {
		$now    = self::now();
		$max    = self::max_brake();
		$manual = 'manual' === $reason;
		$hold   = $now + min( $max, (int) ( self::limits()['checkout_brake_minutes'] ?? 60 ) * MINUTE_IN_SECONDS );
		$ended  = null;
		$logged = 'expired';
		self::rewrite_brake(
			static function ( array $data ) use ( &$ended, &$logged, $now, $max, $manual, $hold ) {
				$until   = is_numeric( $data['until'] ?? null ) ? (int) $data['until'] : 0;
				$running = $until > $now && $until <= $now + $max;
				if ( $until <= 0 || ( $running && ! $manual ) ) {
					return null; // None to close (another request closed it, or started a new one meanwhile).
				}
				$ended = $data;
				if ( $running ) {
					$logged = 'manual';
					return array( 'hold' => $hold );
				}
				return array();
			}
		);
		if ( null === $ended ) {
			return false;
		}
		self::log_brake_off( $ended, $logged );
		return $logged === $reason;
	}

	/**
	 * Log the end of a brake.
	 *
	 * @param array<string, mixed> $rec    The brake as it was stored.
	 * @param string               $reason `expired` or `manual`.
	 */
	private static function log_brake_off( array $rec, string $reason ): void {
		$start = is_numeric( $rec['start'] ?? null ) ? (int) $rec['start'] : 0;
		$until = is_numeric( $rec['until'] ?? null ) ? (int) $rec['until'] : 0;
		$end   = 'manual' === $reason ? self::now() : min( $until, self::now() );
		self::log(
			self::EVENT_BRAKE_OFF,
			array(
				'end_reason'    => $reason,
				'brake_minutes' => $start > 0 ? max( 0, (int) round( ( $end - $start ) / 60 ) ) : 0,
				'guard_mode'    => self::mode(),
			)
		);
	}

	/**
	 * The hourly clean-up: an ended brake is closed (logged), and an owner's hold that is over is dropped, so the file is
	 * emptied and a checkout skips it on its size.
	 */
	private static function tidy_brake(): void {
		try {
			if ( 0 === self::brake_until() && self::brake_record() ) {
				$now = self::now();
				self::rewrite_brake(
					static function ( array $data ) use ( $now ) {
						$hold = is_numeric( $data['hold'] ?? null ) ? (int) $data['hold'] : 0;
						return ! isset( $data['until'] ) && $hold <= $now ? array() : null;
					}
				);
			}
		} catch ( \Throwable $e ) {
			self::warn( 'brake', $e );
		}
	}

	/**
	 * The brake file as stored (read once per request; empty when there is none or it is emptied: a stat, no read).
	 *
	 * @return array<string, mixed>
	 */
	private static function brake_record(): array {
		if ( null !== self::$brake_memo ) {
			return self::$brake_memo;
		}
		$rec  = array();
		$file = self::brake_file();
		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- stats; nothing may reach a checkout response.
		if ( '' !== $file && @is_file( $file ) && (int) @filesize( $file ) >= 8 ) {
			$raw  = @file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents, WordPress.PHP.NoSilencedErrors.Discouraged -- a local file in the plugin's private folder; it may be rewritten or gone by now.
			$data = is_string( $raw ) ? json_decode( $raw, true ) : null;
			$rec  = is_array( $data ) ? $data : array();
		}
		self::$brake_memo = $rec;
		return $rec;
	}

	/**
	 * A locked read-modify-write of the brake file: `$change` gets what is stored and returns what to store (an empty array
	 * empties the file, which is never deleted) or null for no change. Returns 1 when it wrote, 0 when nothing changed, -1
	 * when the file could not be written.
	 *
	 * @param callable $change `array -> array|null`.
	 */
	private static function rewrite_brake( callable $change ): int {
		$file = self::brake_file();
		if ( '' === $file ) {
			return -1;
		}
		$result           = self::locked_update( $file, $change );
		clearstatcache( true, $file ); // The size just changed: a later check in this request must not see the old one.
		self::$brake_memo = null;
		return $result;
	}

	/**
	 * The brake file ('' when there is no private folder).
	 */
	private static function brake_file(): string {
		$dir = null !== self::$store ? self::$pause_dir : BanStore::storage_dir();
		return '' === $dir ? '' : rtrim( $dir, '/\\' ) . '/' . self::BRAKE_FILE;
	}

	/**
	 * The longest brake the settings allow, in seconds.
	 */
	private static function max_brake(): int {
		return (int) ( FirewallLimits::FIELDS['checkout_brake_minutes'][2] ?? 240 ) * MINUTE_IN_SECONDS;
	}

	/* ------------------------------------------------------------------ the check during a brake (KAN-290) */

	/**
	 * Whether the current payment must be refused because the visitor has no browser-check pass (the shopper is told to
	 * reload the checkout page, which shows the check). False is the usual answer, after one file check. Only in mode `on`
	 * while the brake runs, only for a card payment, and only for a visitor {@see verify_needed()} asks. Anything that fails
	 * lets the payment through.
	 *
	 * @param string $checkout `checkout`, `order-pay`, `store-api` or `store-api-order-pay`.
	 * @param string $method   The payment method asked for ('' when none).
	 * @param mixed  $order    Order-pay: the order or its id (null for a checkout).
	 */
	public static function verify_refusal( string $checkout, string $method, $order = null ): bool {
		try {
			if ( '' === $method || in_array( $method, self::cardless_methods(), true ) || 'on' !== self::mode() ) {
				return false;
			}
			$order_id = is_object( $order ) ? ( method_exists( $order, 'get_id' ) ? (int) $order->get_id() : 0 ) : (int) $order;
			$context  = self::verify_context( $checkout, $method, $order_id );
			if ( self::verify_until( $context ) <= 0 ) {
				return false;
			}
			$context['reason'] = self::brake_until() > 0 ? 'brake' : 'policy';
			if ( ! self::verify_needed( $checkout, $method, $order ) || self::has_pass() || self::use_checkout_pass() ) {
				return false;
			}
		} catch ( \Throwable $e ) {
			self::warn( 'verify', $e );
			return false;
		}
		self::announce_refusal( $context ); // Outside the block above: a listener that fails must not let the payment through.
		return true;
	}

	/**
	 * Tell listeners that a payment was refused for the check. Whatever they do, the refusal stands.
	 *
	 * @param array<string, mixed> $context {@see verify_context()}, and `reason`: `brake` or `policy`.
	 */
	private static function announce_refusal( array $context ): void {
		try {
			if ( function_exists( 'do_action' ) ) {
				/**
				 * A card payment was refused until the browser check is done.
				 *
				 * @param array<string, mixed> $context `checkout` (where), `payment_method`, `order_id` (order-pay, else 0),
				 *                                      `reason` (`brake`: a shop-wide brake runs; `policy`: the
				 *                                      `loyalsec_checkout_guard_verify_policy` filter asked).
				 */
				do_action( 'loyalsec_checkout_guard_verify_refused', $context );
			}
		} catch ( \Throwable $e ) {
			self::warn( 'verify_refused', $e );
		}
	}

	/**
	 * Until when a card payment is asked for the check: the end of the running brake; with no brake, only in mode `on`,
	 * {@see POLICY_SECONDS} from now when the {@see VERIFY_POLICY_FILTER} filter answers exactly true; else 0. Who is excused
	 * stays with {@see verify_needed()}: the filter can ask for the check, never refuse or excuse a payment. Anything that
	 * fails in the filter: 0, the payment goes ahead.
	 *
	 * @param array<string, mixed> $context {@see verify_context()}.
	 */
	private static function verify_until( array $context ): int {
		$until = self::brake_until();
		if ( $until > 0 ) {
			return $until;
		}
		if ( self::$in_policy || 'on' !== self::mode() || ! self::policy_registered() ) {
			return 0;
		}
		self::$in_policy = true;
		try {
			/**
			 * Whether a card payment is asked for the browser check although no shop-wide brake runs. Asked on every card
			 * payment and on views of the checkout and Add payment method pages, so it must be quick. A visitor who has
			 * passed the check is not asked again while the pass holds, whatever the answer.
			 *
			 * @param bool                 $ask     Default false.
			 * @param array<string, mixed> $context `checkout` (where), `payment_method` ('' on a page view), `order_id`.
			 */
			if ( true !== apply_filters( 'loyalsec_checkout_guard_verify_policy', false, $context ) ) {
				return 0;
			}
			self::$policy_until = self::now() + self::POLICY_SECONDS;
			return self::$policy_until;
		} catch ( \Throwable $e ) {
			self::warn( 'policy', $e );
			return 0;
		} finally {
			self::$in_policy = false;
		}
	}

	/** Whether anything listens to the {@see VERIFY_POLICY_FILTER} filter. */
	private static function policy_registered(): bool {
		return function_exists( 'has_filter' ) && false !== has_filter( self::VERIFY_POLICY_FILTER );
	}

	/**
	 * What the check's filters are told.
	 *
	 * @param string $checkout Where (see {@see verify_refusal()}).
	 * @param string $method   Payment method ('' for a page view).
	 * @param int    $order_id Order-pay: the order (else 0).
	 * @return array<string, mixed>
	 */
	private static function verify_context( string $checkout, string $method, int $order_id ): array {
		return array(
			'checkout'       => $checkout,
			'payment_method' => $method,
			'order_id'       => $order_id,
		);
	}

	/** Mark a browser that is asked for the check, until the brake ends (or the policy's time is up). */
	private static function mark_browser(): void {
		CheckoutPass::mark( max( self::brake_until(), self::$policy_until ), self::now() );
	}

	/**
	 * Whether the current visitor is asked to verify (during a brake, or when the policy filter asks). Never: a signed-in customer who has paid before, a
	 * trusted visitor ({@see exempt_visitor()}), an address money was paid from lately (as for the doubled budgets; a
	 * sign-in, a free order or cash on delivery excuses nobody), an order the shop's checkout did
	 * not make (a renewal, an admin's invoice), a cart or an order with nothing to pay, and whatever the shop exempts (filters
	 * `loyalsec_checkout_guard_verify_exempt` and `loyalsec_checkout_guard_pause_exempt`, express wallets say).
	 *
	 * @param string $checkout Where (see {@see verify_refusal()}).
	 * @param string $method   Payment method ('' for a page view: not known yet).
	 * @param mixed  $order    Order-pay: the order or its id (null for a checkout).
	 */
	private static function verify_needed( string $checkout, string $method, $order ): bool {
		$adding = self::ADD_METHOD === $checkout;
		if ( self::paying_customer_signed_in() || ( $adding && self::subscriber() ) ) {
			return false;
		}
		$ip = self::visitor_ip();
		// A visitor the firewall cannot tell from the edge in front of the site (a CDN or load balancer nobody trusted, or a client
		// sending a forwarding header of its own) has no address of its own: it is asked like any guest (a check is no refusal), but
		// nothing about the edge's address can excuse it (every customer behind the edge would be excused by one).
		$anon = '' === $ip && self::behind_untrusted_proxy();
		if ( '' === $ip && ! $anon ) {
			return false; // The address is not known at all.
		}
		if ( ! $adding && '' !== $method && self::wallet_exempt( $method, $ip, true ) ) {
			return false; // An express wallet: its payment sheet cannot show the check (docs/46 rule 3), while wallet failures stay few.
		}
		if ( self::exempt_visitor( $ip ) ) {
			return false;
		}
		if ( ! $anon ) {
			if ( self::proxy_peer( $ip ) ) {
				if ( self::brake_until() > 0 ) { // The event speaks of the brake: a policy's question is not one.
					self::note_skipped();
				}
				return false;
			}
			$key   = TrustCookie::key();
			$store = '' !== $key ? self::store() : null;
			// Not `cust` or `seen` ({@see ImpactSignals}): a free order, cash on delivery or a sign-in writes them.
			if ( self::paid_address( $ip, $key ) ) {
				return false;
			}
		}
		$order_id = 0;
		if ( null !== $order ) {
			$order = self::order( $order );
			if ( null === $order || ! self::counted_order( $order ) ) {
				return false;
			}
			$order_id = (int) $order->get_id();
		}
		if ( ! $adding && ! self::needs_payment( $order ) ) {
			return false;
		}
		if ( ! function_exists( 'apply_filters' ) ) {
			return true;
		}
		$context = self::verify_context( $checkout, $method, $order_id );
		/**
		 * Whether a guest's payment goes ahead during a checkout brake without the check (an express wallet, whose payment
		 * sheet never loads the checkout page that shows it, say). A payment the shop exempts from the pause (`loyalsec_checkout_guard_pause_exempt`)
		 * is exempt from the check too.
		 *
		 * @param bool                 $exempt  Default false.
		 * @param array<string, mixed> $context `checkout` (where), `payment_method` ('' on the checkout page itself), `order_id`.
		 */
		return true !== apply_filters( 'loyalsec_checkout_guard_verify_exempt', false, $context )
			&& true !== apply_filters( 'loyalsec_checkout_guard_pause_exempt', false, $context );
	}

	/**
	 * Whether the firewall sees the visitor through a proxy nobody trusts, or a request that names a client address of its own
	 * (every visitor behind an edge shares the edge's address, and anyone can send a forwarding header). Such a request is no
	 * identity: it is never paused by an address, but it counts for the shop and is asked for the check during a brake.
	 */
	public static function behind_untrusted_proxy(): bool {
		$ip = ( new IpResolver( self::settings() ) )->current();
		return '' !== $ip && '0.0.0.0' !== $ip && ( Ip::behind_unknown_proxy( $ip, $_SERVER ) || self::forwarded_by_untrusted_peer( $ip, $_SERVER ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- read only as a whole by the proxy check.
	}

	/**
	 * Whether the visitor carries a valid browser-check pass (or the answer to a check, turned into a pass and sent back).
	 * The pass is bound to the address and the browser family ({@see Challenge::bind()}).
	 *
	 * @param RequestContext|null $req The request (null: the current one, as much of it as the pass needs).
	 */
	public static function has_pass( ?RequestContext $req = null ): bool {
		$key = TrustCookie::key();
		if ( strlen( $key ) < 32 ) {
			return true; // No key to check a pass with: let it through.
		}
		$req   = $req ?? self::pass_request();
		$check = Challenge::check( $req, $key, self::now() );
		if ( $check['ok'] && '' !== $check['pass'] && ! headers_sent() ) {
			$secure = Challenge::is_https( $req ) || ( function_exists( 'is_ssl' ) && is_ssl() );
			header( Challenge::cookie_line( Challenge::PASS_COOKIE, $check['pass'], $check['expires'], $secure ), false );
			header( Challenge::cookie_line( Challenge::SOLUTION_COOKIE, 'x', self::now() - 3600, $secure, false ), false );
		}
		return $check['ok'];
	}

	/**
	 * Whether this payment goes ahead on a checkout check ({@see CheckoutPass}): counts one of its payments. A solved check
	 * that was not turned into a pass yet counts too: the page loaded after it can come from a page cache, which runs no code.
	 */
	private static function use_checkout_pass(): bool {
		$req   = self::pass_request();
		$key   = TrustCookie::key();
		$store = self::store();
		$id    = CheckoutPass::token_id( CheckoutPass::cookie( CheckoutPass::PASS_COOKIE ), CheckoutPass::bind( $req ), $key, self::now() );
		if ( CheckoutPass::use_once( $store, $id ) ) {
			return true;
		}
		return strlen( $key ) >= 32 && CheckoutPass::use_once( $store, CheckoutPass::redeem( $req, $store, $key, self::now() ) );
	}

	/**
	 * Make sure a refused shopper gets the check: mark the browser and return the message, with its link.
	 *
	 * @param string $page The page to link to when the request does not say which one the shopper is on.
	 */
	private static function arm_check( string $page = '' ): string {
		try {
			self::mark_browser();
			$checkout = function_exists( 'wc_get_checkout_url' ) ? (string) wc_get_checkout_url() : '';
			return self::verify_message( CheckoutPass::link( '' !== $page ? $page : $checkout ), CheckoutPass::from_elsewhere( $checkout ) );
		} catch ( \Throwable $e ) {
			self::warn( 'arm', $e );
			return self::verify_message();
		}
	}

	/**
	 * The classic order-pay page is a posted form: reloading its answer would only post it again. The shopper is sent back to
	 * the pay page instead, where the check is shown, and asked to pay once more. Ends the request. If that cannot be done, an
	 * error notice keeps WooCommerce from calling the gateway.
	 *
	 * @param object $order Order.
	 */
	private static function refuse_order_pay( $order ): void {
		$url = method_exists( $order, 'get_checkout_payment_url' ) ? (string) $order->get_checkout_payment_url() : '';
		self::mark_browser();
		if ( '' !== $url && ! headers_sent() && function_exists( 'wp_safe_redirect' ) && function_exists( 'wc_add_notice' )
			&& wp_safe_redirect( add_query_arg( CheckoutPass::QUERY, CheckoutPass::nonce(), $url ) ) ) {
			wc_add_notice( __( 'Please submit your payment again.', 'loyal-security' ), 'notice' );
			exit;
		}
		self::add_verify_notice( self::arm_check( $url ) );
	}

	/**
	 * The current request as far as a pass needs it: the address, the User-Agent and the two cookies.
	 */
	private static function pass_request(): RequestContext {
		$req             = new RequestContext();
		$req->ip         = ( new IpResolver( self::settings() ) )->current();
		$req->user_agent = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : ''; // Only reduced to a browser family.
		foreach ( array( Challenge::PASS_COOKIE, Challenge::SOLUTION_COOKIE ) as $name ) {
			if ( isset( $_COOKIE[ $name ] ) && is_string( $_COOKIE[ $name ] ) ) {
				$req->cookie[ $name ] = sanitize_text_field( wp_unslash( $_COOKIE[ $name ] ) );
			}
		}
		return $req;
	}

	/**
	 * Log, at most once an hour, that a check was let through: the visitor comes through a proxy nobody trusts.
	 */
	private static function note_skipped(): void {
		if ( self::$noted ) {
			return;
		}
		self::$noted = true;
		$store       = self::store();
		if ( null !== $store && self::may_report( $store, 'cg:v|untrusted_proxy', HOUR_IN_SECONDS ) ) {
			self::log(
				self::EVENT_VERIFY_SKIPPED,
				array(
					'skip_reason' => 'untrusted_proxy',
					'guard_mode'  => 'on',
				)
			);
		}
	}

	/**
	 * What a refused shopper reads: polite, and nothing about how it was decided. On the checkout page a reload brings the
	 * check; anywhere else it does not, so the message names the checkout page (some places, wallet sheets among them, show it
	 * as plain text) and carries the link.
	 *
	 * @param string $link      An address that shows the check ('' for none).
	 * @param bool   $elsewhere Whether the payment came from a page other than the checkout page.
	 */
	public static function verify_message( string $link = '', bool $elsewhere = false ): string {
		$anchor = static fn( string $words ): string => '<a href="' . esc_url( $link ) . '">' . $words . '</a>';
		$linked = '' !== $link && function_exists( 'esc_url' );
		if ( $elsewhere ) {
			if ( ! $linked ) {
				return __( 'A quick browser check is needed before you can pay. Please go to the shop\'s checkout page and try again.', 'loyal-security' );
			}
			return sprintf(
				/* translators: %s: a link with the words "do the quick check". */
				__( 'A quick browser check is needed before you can pay. Please %s, then try again.', 'loyal-security' ),
				$anchor( esc_html__( 'do the quick check', 'loyal-security' ) )
			);
		}
		$text = __( 'Please reload this page to continue.', 'loyal-security' );
		return $linked ? $text . ' ' . $anchor( esc_html__( 'If this message comes back, continue here.', 'loyal-security' ) ) : $text;
	}

	/**
	 * Queue the refusal as a WooCommerce error notice.
	 *
	 * @param string $message See {@see verify_message()}.
	 */
	private static function add_verify_notice( string $message ): void {
		if ( function_exists( 'wc_add_notice' ) ) {
			wc_add_notice( $message, 'error', array( 'id' => self::VERIFY_CODE ) );
		}
	}

	/**
	 * Where the current page is a checkout a shopper pays on: `[ 'checkout', null ]`, `[ 'order-pay', order id ]`, or null
	 * (another page, the thank-you page, a checkout endpoint without payment).
	 *
	 * @return array{0:string, 1:int|null}|null
	 */
	private static function checkout_page(): ?array {
		if ( self::on_add_method_page() ) {
			return array( self::ADD_METHOD, null );
		}
		if ( ! self::on_checkout_page() ) {
			return null;
		}
		if ( function_exists( 'is_wc_endpoint_url' ) && is_wc_endpoint_url( 'order-pay' ) ) {
			$id = function_exists( 'get_query_var' ) ? absint( get_query_var( 'order-pay' ) ) : 0;
			return $id > 0 ? array( 'order-pay', $id ) : null;
		}
		if ( function_exists( 'is_wc_endpoint_url' ) && is_wc_endpoint_url() ) {
			return null;
		}
		return array( 'checkout', null );
	}

	/**
	 * Whether the shop offers a payment method that takes a card now (a shop with only bank transfer or cash on delivery
	 * has nothing to check). Unknown means yes.
	 */
	private static function card_offered(): bool {
		$wc       = function_exists( 'WC' ) ? WC() : null;
		$gateways = is_object( $wc ) && method_exists( $wc, 'payment_gateways' ) ? $wc->payment_gateways() : null;
		$list     = is_object( $gateways ) && method_exists( $gateways, 'get_available_payment_gateways' ) ? $gateways->get_available_payment_gateways() : null;
		if ( ! is_array( $list ) ) {
			return true;
		}
		return (bool) array_diff( array_map( 'strval', array_keys( $list ) ), self::cardless_methods() );
	}

	/** Whether the page being opened is the shop's checkout page (its order-pay step too, not the thank-you page). */
	private static function on_checkout_page(): bool {
		$id = function_exists( 'wc_get_page_id' ) ? (int) wc_get_page_id( 'checkout' ) : 0;
		if ( $id <= 0 || ! function_exists( 'is_page' ) || ! is_page( $id ) ) {
			return false;
		}
		return ! function_exists( 'is_wc_endpoint_url' ) || ! is_wc_endpoint_url( 'order-received' );
	}

	/**
	 * A page view during a brake (`template_redirect`): a guest who would be asked and has no pass gets the browser-check page
	 * instead ({@see FirewallModule::browser_check_page()}, no third-party script); it reloads the page by itself. Sent as 200
	 * (never stored, not indexed): some hosts and CDNs replace a 503 with an error page of their own, and the shopper would
	 * never see the check.
	 */
	public static function on_template_redirect(): void {
		try {
			$req = self::browser_check_due();
			if ( null !== $req && method_exists( FirewallModule::class, 'browser_check_page' ) ) {
				// Sent with a cookie: caches leave an answer that sets one alone.
				self::mark_browser();
				FirewallModule::browser_check_page( $req, self::browser_check_words(), CheckoutPass::bind( $req ), 200 );
			}
		} catch ( \Throwable $e ) {
			self::warn( 'check', $e );
		}
	}

	/**
	 * The request when the current page view must get the browser check, else null: mode `on`, a brake running (or the
	 * policy filter asking, {@see verify_until()}), a browser's page view, no usable pass yet, and one of two places. No other page ever shows it, whatever cookie the browser sends: an
	 * edge told to store every page would hand it to everyone.
	 *
	 *  - the address of a link in a refusal ({@see CheckoutPass::linked()});
	 *  - the shop's checkout page: for a browser that was refused a payment (whatever its cart holds), and for a guest who is
	 *    asked anyway.
	 *
	 * A right answer from the check page is turned into the pass here.
	 *
	 * @return RequestContext|null
	 */
	public static function browser_check_due(): ?RequestContext {
		if ( 'on' !== self::mode() ) {
			return null;
		}
		// The brake is only looked up for a link or the checkout page: other page views do no more than before.
		$linked = CheckoutPass::linked();
		if ( ! $linked && ! self::on_checkout_page() && ! self::on_add_method_page() ) {
			return null;
		}
		$brake = self::brake_until() > 0;
		if ( ! $brake && ! self::policy_registered() ) {
			return null;
		}
		$asked = $linked || CheckoutPass::marked();
		$page  = $asked ? null : self::checkout_page();
		if ( ! $asked && ( null === $page || ! self::card_offered() ) ) {
			return null;
		}
		if ( ! $brake ) {
			if ( $asked ) {
				// Refused a payment (or following the link of a refusal): the check is shown whatever the filter says about a
				// page view, which names no payment method. Otherwise the payment would be refused again and again.
				if ( self::paying_customer_signed_in() ) {
					return null;
				}
				self::$policy_until = self::now() + self::POLICY_SECONDS;
			} elseif ( self::verify_until( self::verify_context( $page[0], '', (int) $page[1] ) ) <= 0 ) {
				return null;
			}
		}
		[ $trust, $ranges ] = ( new IpResolver( self::settings() ) )->trust();
		$req                = RequestContext::capture( $trust, $ranges, true );
		$key                = TrustCookie::key();
		// Not Challenge::is_navigation(): that one leaves out any address containing "/feed" or "/sitemap".
		if ( ! BrowserPass::is_page_view( $req ) || strlen( $key ) < 32 ) {
			return null;
		}
		$store = self::store();
		$id    = CheckoutPass::token_id( CheckoutPass::cookie( CheckoutPass::PASS_COOKIE ), CheckoutPass::bind( $req ), $key, self::now() );
		if ( CheckoutPass::has_uses_left( $store, $id ) ) {
			CheckoutPass::unmark();
			return null;
		}
		if ( '' !== CheckoutPass::redeem( $req, $store, $key, self::now() ) ) {
			return null;
		}
		// A refused browser is asked even with a pass tied to its address: the payment did not accept that one.
		if ( ! $asked && ( ! self::verify_needed( $page[0], '', $page[1] ) || self::has_pass( $req ) ) ) {
			return null;
		}
		return $req;
	}

	/**
	 * The words of the browser check on the checkout (the rest are the firewall's own).
	 *
	 * @return array<string, string>
	 */
	private static function browser_check_words(): array {
		return array(
			'title'    => __( 'Checking your browser', 'loyal-security' ),
			'lead'     => self::on_add_method_page()
				? __( 'Before you add your payment method, your browser is being checked. It takes a second and the page loads on its own.', 'loyal-security' )
				: __( 'Before you pay, your browser is being checked. It takes a second and the page loads on its own.', 'loyal-security' ),
			// The three words a shopper reads when the check cannot finish: each says what to do, and that the shop can be asked
			// (another way to pay only "if one is offered": nothing is promised that the shop may not have).
			'nojs'     => __( 'Please turn on JavaScript to continue. If you cannot, choose another payment method if one is offered, or contact the shop for help.', 'loyal-security' ),
			'nocookie' => __( 'Your browser is not keeping cookies, so the check cannot finish. Please allow cookies for this site and reload the page, choose another payment method if one is offered, or contact the shop for help.', 'loyal-security' ),
			'slow'     => __( 'This is taking longer than expected. Please reload the page, choose another payment method if one is offered, or contact the shop for help.', 'loyal-security' ),
		);
	}

	/**
	 * WooCommerce's Store API limiter (`woocommerce_store_api_rate_limit_id`, WC 9.8+; the shop enables the limiter itself):
	 * a guest is grouped by OUR resolved address, as a keyed hash, when the firewall resolved it through a proxy it trusts
	 * (WooCommerce would otherwise see the proxy, or a header anyone can send). Otherwise, for a signed-in user, or when
	 * anything fails, WooCommerce's own id is kept.
	 *
	 * @param mixed $id WooCommerce's id (the user id, or a hash of the address it sees).
	 * @return mixed
	 */
	public static function rate_limit_id( $id ) {
		try {
			if ( ! is_string( $id ) || ! self::counting() || ( function_exists( 'is_user_logged_in' ) && is_user_logged_in() ) ) {
				return $id;
			}
			$resolver = new IpResolver( self::settings() );
			if ( ! $resolver->trust()[0] ) {
				return $id; // No proxy is trusted: WooCommerce sees the same address we do.
			}
			$ip     = self::visitor_ip();
			$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? Ip::canonical( sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) ) : '';
			$key    = '' !== $ip ? TrustCookie::key() : '';
			if ( '' === $key || ! Ip::is_valid( $ip ) || Ip::canonical( $ip ) === $remote ) {
				return $id; // Unresolved, behind an unknown proxy, or a direct visitor (WooCommerce's own id is right).
			}
			return 'ls' . substr( hash_hmac( 'sha256', 'wc-limit|' . self::group_of( $ip ), $key ), 0, 30 );
		} catch ( \Throwable $e ) {
			self::warn( 'limit', $e );
			return $id;
		}
	}

	/**
	 * Count an attempt, and remember an order that is resumed while it is already failed (see {@see $resumed}).
	 *
	 * @param mixed       $order  Order or order id.
	 * @param string|null $method Payment method (null: the order's).
	 * @param int         $state  WATCH_* the payment starts in.
	 */
	private static function attempt_and_watch( $order, ?string $method, int $state ): void {
		try {
			$order = self::order( $order );
			if ( null === $order || ! self::on_attempt( $order, $method ) || ! method_exists( $order, 'has_status' ) || ! $order->has_status( 'failed' ) ) {
				return;
			}
			// A retry of a declined order: if this payment is declined too, no status change will say so.
			self::$resumed[ (int) $order->get_id() ] = $state;
			if ( ! self::$watching && function_exists( 'add_action' ) ) {
				self::$watching = true;
				add_filter( 'woocommerce_payment_successful_result', array( __CLASS__, 'on_successful_result' ), 10, 2 );
				add_action( 'woocommerce_rest_checkout_process_payment_with_context', array( __CLASS__, 'on_payment_start' ), 998, 1 );
				add_action( 'woocommerce_rest_checkout_process_payment_with_context', array( __CLASS__, 'on_payment_result' ), 1000, 2 );
				add_action( 'woocommerce_after_order_object_save', array( __CLASS__, 'on_order_saved' ), 10, 1 );
				add_action( 'woocommerce_order_note_added', array( __CLASS__, 'on_note_added' ), 10, 2 );
				add_action( 'shutdown', array( __CLASS__, 'settle_resumed' ), 9 );
			}
		} catch ( \Throwable $e ) {
			self::warn( 'attempt', $e );
		}
	}

	/**
	 * Store API: the legacy gateways are about to run (WooCommerce's own handler is at 999, and checks the gateway's fields
	 * first): from here on, a save of the order or an order note is the gateway's.
	 *
	 * @param mixed $context Payment context (carries the order).
	 */
	public static function on_payment_start( $context ): void {
		$order = self::context_order( $context );
		$id    = null !== $order ? (int) $order->get_id() : 0;
		if ( isset( self::$resumed[ $id ] ) && self::$resumed[ $id ] < self::WATCH_ARMED ) {
			self::$resumed[ $id ] = self::WATCH_ARMED;
		}
	}

	/**
	 * The order of a Store API payment context (WooCommerce's PaymentContext keeps it protected behind `__get()`, so
	 * `isset()` cannot see it).
	 *
	 * @param mixed $context Payment context.
	 * @return object|null
	 */
	private static function context_order( $context ) {
		if ( ! is_object( $context ) ) {
			return null;
		}
		try {
			$order = $context->order;
		} catch ( \Throwable $e ) {
			unset( $e );
			return null;
		}
		return is_object( $order ) && method_exists( $order, 'get_id' ) ? $order : null;
	}

	/**
	 * A resumed order was saved: the first save of the classic order-pay page is WooCommerce's (the payment method), any save
	 * once armed is the gateway's (a decline sets the order failed again).
	 *
	 * @param mixed $order Order.
	 */
	public static function on_order_saved( $order ): void {
		$id = is_object( $order ) && method_exists( $order, 'get_id' ) ? (int) $order->get_id() : 0;
		if ( ! isset( self::$resumed[ $id ] ) ) {
			return;
		}
		if ( self::WATCH_WAIT === self::$resumed[ $id ] ) {
			self::$resumed[ $id ] = self::WATCH_ARMED;
		} elseif ( self::WATCH_ARMED === self::$resumed[ $id ] ) {
			self::$resumed[ $id ] = self::WATCH_REACHED;
		}
	}

	/**
	 * A note was added to a resumed order once armed: the gateway's (a decline note).
	 *
	 * @param mixed $note_id Note id (unused).
	 * @param mixed $order   Order.
	 */
	public static function on_note_added( $note_id, $order = null ): void {
		unset( $note_id );
		$id = is_object( $order ) && method_exists( $order, 'get_id' ) ? (int) $order->get_id() : 0;
		if ( isset( self::$resumed[ $id ] ) && self::WATCH_ARMED === self::$resumed[ $id ] ) {
			self::$resumed[ $id ] = self::WATCH_REACHED;
		}
	}

	/**
	 * Classic checkout and order-pay: the gateway accepted the order (paid, or sent the shopper on to pay, 3-D Secure for
	 * one): not a decline.
	 *
	 * @param mixed $result   Payment result (returned unchanged).
	 * @param mixed $order_id Order id.
	 * @return mixed
	 */
	public static function on_successful_result( $result, $order_id = 0 ) {
		unset( self::$resumed[ (int) $order_id ] );
		return $result;
	}

	/**
	 * Store API (checkout and order-pay): after every gateway ran (`woocommerce_rest_checkout_process_payment_with_context`,
	 * the legacy gateways at 999; a legacy gateway's decline or refused fields throw before this). A success, or a payment
	 * still in progress, is not a decline; a failure or an error reported here came from a gateway.
	 *
	 * @param mixed $context Payment context (carries the order).
	 * @param mixed $result  Payment result.
	 */
	public static function on_payment_result( $context, $result = null ): void {
		try {
			$order  = self::context_order( $context );
			$status = is_object( $result ) && method_exists( $result, 'get_status' ) ? (string) $result->get_status() : '';
			if ( ! is_object( $order ) || ! method_exists( $order, 'get_id' ) ) {
				return;
			}
			$id = (int) $order->get_id();
			if ( in_array( $status, array( 'success', 'pending' ), true ) ) {
				unset( self::$resumed[ $id ] );
			} elseif ( isset( self::$resumed[ $id ] ) && in_array( $status, array( 'failure', 'error' ), true ) ) {
				self::$resumed[ $id ] = self::WATCH_REACHED;
			}
		} catch ( \Throwable $e ) {
			self::warn( 'result', $e );
		}
	}

	/**
	 * End of a payment that resumed a failed order: a gateway acted on the order in this request, the order is still failed
	 * and the gateway did not accept it, so this payment was declined again. Counted like any decline (one order load, only
	 * on such a retry). A payment no gateway acted on (its fields refused, the order locked by another request) is not.
	 */
	public static function settle_resumed(): void {
		$resumed       = self::$resumed;
		self::$resumed = array();
		foreach ( $resumed as $order_id => $state ) {
			if ( self::WATCH_REACHED !== $state ) {
				continue;
			}
			try {
				$order = self::order( (int) $order_id );
				if ( null !== $order && $order->has_status( 'failed' ) && ! $order->is_paid() ) {
					self::$settling = true;
					self::on_failed( (int) $order_id, $order );
				}
			} catch ( \Throwable $e ) {
				self::warn( 'resume', $e );
			} finally {
				self::$settling = false;
			}
		}
	}

	/**
	 * A payment is about to be taken: count an attempt for the address and for the shop, and see whether the address or the
	 * shop crossed a line. Returns whether the attempt was counted.
	 *
	 * @param mixed       $order  Order or order id.
	 * @param string|null $method Payment method (null: the order's).
	 */
	public static function on_attempt( $order, ?string $method = null ): bool {
		try {
			$order = self::order( $order );
			if ( null === $order || ! self::counting() || ! self::counted_order( $order ) || self::cardless( $order, $method ) ) {
				return false;
			}
			$ip = self::visitor_ip();
			if ( '' !== $ip && self::exempt_visitor( $ip ) ) {
				self::$skipped[ (int) $order->get_id() ] = true; // An owner testing the gateway: never counted.
				return false;
			}
			if ( '' === $ip ) {
				// No address of its own (see behind_untrusted_proxy()): counted for the SHOP only, so a client that adds a forwarding
				// header cannot keep its card testing out of the brake. Never counted for, or paused by, the edge's address.
				if ( ! self::behind_untrusted_proxy() ) {
					return false; // Unresolved: nothing is known.
				}
				if ( self::exempt_visitor( '' ) ) {
					self::$skipped[ (int) $order->get_id() ] = true;
					return false;
				}
				$key   = TrustCookie::key();
				$store = '' !== $key ? self::store() : null;
				if ( null === $store ) {
					return false;
				}
				self::$attempted[ (int) $order->get_id() ] = true;
				self::note_wallet( $order, $method, $store, '' );
				self::record_attempt_shop( $store );
				return true;
			}
			$key   = TrustCookie::key();
			$store = '' !== $key ? self::store() : null;
			if ( null === $store ) {
				return false; // No storage: nothing is counted.
			}
			self::$attempted[ (int) $order->get_id() ] = true;
			self::note_wallet( $order, $method, $store, self::group_key( $ip, $key ) );
			self::record_attempt( $store, $ip, $key, self::customer_id( $order ) );
			return true;
		} catch ( \Throwable $e ) {
			self::warn( 'attempt', $e );
			return false;
		}
	}

	/**
	 * An order was declined (`woocommerce_order_status_failed`, which passes the id and the order).
	 *
	 * @param mixed $order_id Order id.
	 * @param mixed $order    Order.
	 */
	public static function on_failed( $order_id, $order = null ): void {
		try {
			$order = self::order( is_object( $order ) ? $order : $order_id );
			if ( null === $order || ! self::counting() || ! self::counted_order( $order ) || self::cardless( $order, null ) ) {
				return;
			}
			$id      = (int) $order->get_id();
			unset( self::$resumed[ $id ] ); // Counted here: not again at the end of the request.
			if ( isset( self::$skipped[ $id ] ) ) {
				return; // A trusted visitor's payment in this request.
			}
			// An old order marked failed is an admin's bulk edit (or a very late callback), not a payment in this request.
			if ( ! isset( self::$attempted[ $id ] ) && ! self::$settling && self::age( $order ) > self::RECENT_ORDER ) {
				return;
			}
			$hash   = (string) $order->get_meta( ImpactSignals::ORDER_META );
			$noid   = self::no_identity( $order );
			$wallet = isset( self::$wallet_orders[ $id ] ) ? self::$wallet_orders[ $id ] : '1' === (string) $order->get_meta( ImpactSignals::ORDER_WALLET_META );
			if ( ! $noid && ! self::is_hash( $hash ) ) {
				return; // Not placed through a counted checkout: not ours to count.
			}
			$net   = (string) $order->get_meta( ImpactSignals::ORDER_NET_META );
			$key   = TrustCookie::key();
			$store = '' !== $key ? self::store() : null;
			if ( null === $store ) {
				return;
			}
			if ( $noid ) {
				self::record_failure_shop( $store, $key, $id, $wallet, self::email_sig( (string) $order->get_billing_email(), $key ) ); // The shop's counts only: no address of its own to count for.
				return;
			}
			// The visitor is the customer when the decline came back while they waited (the usual case); a gateway's later
			// callback comes from elsewhere, and then the facts about the customer's address cannot be looked up.
			$visitor = self::visitor_ip();
			$ip      = '' !== $visitor && Impact::address_key( $visitor, $key ) === $hash ? $visitor : '';
			$gk = self::is_hash( $net ) ? $net : $hash;
			self::record_failure( $store, $gk, self::email_sig( (string) $order->get_billing_email(), $key ), $ip, $key, self::customer_id( $order ) );
			if ( $wallet ) {
				self::record_wallet_failure( $store, $gk ); // The wallet exemption is bounded by these ({@see wallet_exempt()}).
			}
		} catch ( \Throwable $e ) {
			self::warn( 'failed', $e );
		}
	}

	/**
	 * The gateway put an order on hold (a card authorised and waiting to be captured): not unpaid.
	 *
	 * @param mixed $order_id Order id.
	 * @param mixed $order    Order.
	 */
	public static function on_held( $order_id, $order = null ): void {
		self::on_paid( is_object( $order ) ? $order : $order_id, true );
	}

	/**
	 * An order that carries the address hash was paid (called by {@see ImpactSignals::on_order_paid()} before it takes the
	 * hash and this mark off the order, and saves it) or put on hold (the mark is saved here: the hash stays until the order
	 * is paid). Counted once per order, however many of these moments it goes through.
	 *
	 * @param mixed $order   Order or order id.
	 * @param bool  $persist Save the mark now (on hold; the paid path saves the order itself).
	 */
	public static function on_paid( $order, bool $persist = false ): void {
		try {
			$order = self::order( $order );
			if ( null === $order || ! self::counting() || ! self::counted_order( $order ) || self::cardless( $order, null ) ) {
				return;
			}
			$hash  = (string) $order->get_meta( ImpactSignals::ORDER_META );
			$net   = (string) $order->get_meta( ImpactSignals::ORDER_NET_META );
			$noid  = self::no_identity( $order );
			// Money was paid (not only authorised, not a free order): remember the address. Before the count's own mark: an order
			// that was on hold first gets here again once it is paid.
			if ( ! $noid && self::is_hash( $hash ) && self::has_total( $order ) && method_exists( $order, 'is_paid' ) && $order->is_paid() ) {
				self::remember_paid_address( self::is_hash( $net ) ? $net : $hash );
			}
			$store = ( $noid || self::is_hash( $hash ) ) && '' === (string) $order->get_meta( self::PAID_META ) ? self::store() : null;
			if ( null === $store ) {
				return; // Not ours, or counted already (on hold, then paid).
			}
			$oid    = (int) $order->get_id();
			$wallet = isset( self::$wallet_orders[ $oid ] ) ? self::$wallet_orders[ $oid ] : '1' === (string) $order->get_meta( ImpactSignals::ORDER_WALLET_META );
			if ( ! self::has_total( $order ) ) {
				// A free order (a free trial's card check, say) is no payment: neutral, like a saved card.
				self::record_saved( $store, $noid ? '' : ( self::is_hash( $net ) ? $net : $hash ) );
			} elseif ( $noid ) {
				self::record_paid_shop( $store ); // The shop's count only.
			} else {
				self::record_paid( $store, self::is_hash( $net ) ? $net : $hash );
			}
			if ( $wallet ) {
				// A paid wallet payment is taken off the wallet budget's unpaid attempts ({@see wallet_exempt()}).
				$store->hit_rate( 'cg:WP|global', PHP_INT_MAX, self::GLOBAL_WINDOW );
				if ( ! $noid ) {
					$store->hit_rate( 'cg:wp|' . ( self::is_hash( $net ) ? $net : $hash ), PHP_INT_MAX, self::ATTEMPT_WINDOW );
				}
			}
			$order->update_meta_data( self::PAID_META, '1' );
			if ( $persist && method_exists( $order, 'save_meta_data' ) ) {
				$order->save_meta_data();
			}
		} catch ( \Throwable $e ) {
			self::warn( 'paid', $e );
		}
	}

	/**
	 * Count one paid order: plain counters (counted twice, an order would only make a pause or the brake LESS likely; the
	 * order's mark, {@see PAID_META}, keeps it to once).
	 *
	 * @param FileStore $store Counters.
	 * @param string    $gk    The keyed hash the address is counted under.
	 */
	public static function record_paid( FileStore $store, string $gk ): void {
		$store->hit_rate( 'cg:P|global', PHP_INT_MAX, self::GLOBAL_WINDOW );
		$store->hit_rate( 'cg:p|' . $gk, PHP_INT_MAX, self::ATTEMPT_WINDOW );
		self::count_since_pause( $store, $gk, 'q', self::ATTEMPT_WINDOW );
		$store->hit_rate( 'cg:Hp|' . intdiv( self::now(), HOUR_IN_SECONDS ), PHP_INT_MAX, self::HOUR_WINDOW );
	}

	/**
	 * A try that ended well without money (a saved card, a free order): it is taken off the attempts, as if it had not
	 * happened. It is not a paid order, so it neither lowers the brake's unpaid share nor makes the address a known
	 * customer's. The hour's history gets it as settled, so that such tries do not raise the shop's usual unpaid count.
	 *
	 * @param FileStore $store Counters.
	 * @param string    $gk    The keyed hash the address is counted under ('' for a request with no address of its own).
	 */
	public static function record_saved( FileStore $store, string $gk ): void {
		$store->hit_rate( 'cg:S|global', PHP_INT_MAX, self::GLOBAL_WINDOW );
		if ( '' === $gk ) {
			$store->hit_rate( 'cg:pn|global', PHP_INT_MAX, self::GLOBAL_WINDOW ); // Read only by the report on such requests.
		} else {
			$store->hit_rate( 'cg:s|' . $gk, PHP_INT_MAX, self::ATTEMPT_WINDOW );
			self::count_since_pause( $store, $gk, 'q', self::ATTEMPT_WINDOW );
		}
		$store->hit_rate( 'cg:Hp|' . intdiv( self::now(), HOUR_IN_SECONDS ), PHP_INT_MAX, self::HOUR_WINDOW );
	}

	/**
	 * A wallet-shaped attempt: mark the order (so a decline or a payment reported later, by another request, is charged to the
	 * wallet budget too, {@see wallet_exempt()}) and count the attempt for the address and the shop. Every path that counts an
	 * attempt comes here (classic checkout, Store API, classic and Store API order-pay), so the claim cannot be made where it
	 * is not charged. The mark is set from THIS request and taken off when this request is not wallet-shaped.
	 *
	 * @param object    $order  Order.
	 * @param ?string   $method Payment method of the request (null: the order's own).
	 * @param FileStore $store  Counters.
	 * @param string    $gk     The keyed hash the address is counted under ('' for a request with no address of its own).
	 */
	private static function note_wallet( $order, ?string $method, FileStore $store, string $gk ): void {
		try {
			$id     = (int) $order->get_id();
			$method = null !== $method ? $method : ( method_exists( $order, 'get_payment_method' ) ? (string) $order->get_payment_method() : '' );
			$wallet = self::wallet_payment( $method );
			self::$wallet_orders[ $id ] = $wallet;
			$marked = '1' === (string) $order->get_meta( ImpactSignals::ORDER_WALLET_META );
			if ( $wallet !== $marked && method_exists( $order, 'update_meta_data' ) && method_exists( $order, 'delete_meta_data' ) ) {
				if ( $wallet ) {
					$order->update_meta_data( ImpactSignals::ORDER_WALLET_META, '1' );
				} else {
					$order->delete_meta_data( ImpactSignals::ORDER_WALLET_META );
				}
				if ( $id > 0 && method_exists( $order, 'save_meta_data' ) ) {
					$order->save_meta_data();
				}
			}
			if ( $wallet ) {
				$store->hit_rate( 'cg:WA|global', PHP_INT_MAX, self::GLOBAL_WINDOW );
				if ( '' !== $gk ) {
					$store->hit_rate( 'cg:wa|' . $gk, PHP_INT_MAX, self::ATTEMPT_WINDOW );
				}
			}
		} catch ( \Throwable $e ) {
			self::warn( 'wallet_note', $e );
		}
	}

	/**
	 * Count one attempt of a request that has no address of its own: the shop's counters only (attempts, the hour's history), plus
	 * one member of the shop's set of addresses with a decline (a gateway that leaves a decline pending never reports a failure, and
	 * a client behind a forged header or an edge nobody trusts is one address as far as can be told: each attempt is a member; what
	 * keeps a crowd of paying customers from starting a brake is the brake's own conditions, the unpaid floor and the unpaid
	 * share, which the paid orders lower), then see whether the shop crossed the brake line. Never an address counter, so nothing
	 * about it can pause the edge's address. The owner gets the report that such requests are not paused when the shop's unpaid
	 * ones reach the pause's attempts line.
	 *
	 * @param FileStore $store Counters.
	 * @return array{shop_attempts:int, brake:bool}
	 */
	public static function record_attempt_shop( FileStore $store ): array {
		$shop = (int) $store->hit_rate( 'cg:A|global', PHP_INT_MAX, self::GLOBAL_WINDOW )['count'];
		$store->hit_rate( 'cg:H|' . intdiv( self::now(), HOUR_IN_SECONDS ), PHP_INT_MAX, self::HOUR_WINDOW );
		$store->hit_distinct( 'cg:D|global', self::anon_member(), self::ADDRESS_CAP, self::GLOBAL_WINDOW );
		$mine   = (int) $store->hit_rate( 'cg:an|global', PHP_INT_MAX, self::GLOBAL_WINDOW )['count'];
		$limits = self::limits();
		$line   = (int) ( $limits['checkout_attempts'] ?? 0 );
		if ( $line > 0 && $mine >= $line && $mine - self::peek_rate( $store, 'cg:pn|global', self::GLOBAL_WINDOW ) >= $line ) {
			self::report_untrusted_peer( $store, $limits, 'attempts', array( 'unpaid_attempts' => $mine ) );
		}
		return array(
			'shop_attempts' => $shop,
			'brake'         => self::check_brake( $store, $shop, $limits ),
		);
	}

	/**
	 * A member for a set that must hold each event once: random, never repeating under a steady stream (a count or a sequence in a
	 * sliding window stops changing, and new events would hash to a member that is already there).
	 */
	private static function anon_member(): string {
		try {
			return bin2hex( random_bytes( 6 ) );
		} catch ( \Throwable $e ) {
			unset( $e );
			return substr( md5( uniqid( (string) wp_rand(), true ) ), 0, 12 );
		}
	}

	/**
	 * The owner's one report that requests with no address of their own (an edge or a forged header nobody trusts) reached a pause
	 * line and were not paused: set Trusted proxies. Once per pause length at most.
	 *
	 * @param FileStore            $store  Counters.
	 * @param array<string, int>   $limits {@see limits()}.
	 * @param string               $rule   `failures` or `attempts`.
	 * @param array<string, int>   $counts The counts to show.
	 */
	private static function report_untrusted_peer( FileStore $store, array $limits, string $rule, array $counts ): void {
		if ( self::may_report( $store, 'cg:wn|global', self::pause_minutes( $limits ) * 60 ) ) {
			self::log(
				self::EVENT_WOULD_PAUSE,
				array( 'checkout_rule' => $rule ) + $counts + array(
					'not_paused'        => 'untrusted_proxy',
					'allowance_doubled' => false,
					'pause_minutes'     => self::pause_minutes( $limits ),
					'guard_mode'        => self::mode(),
				)
			);
		}
	}

	/**
	 * Count one failure of a request that has no address of its own: the shop's set of addresses with a decline gets a random
	 * member for THIS failure (one cart and one billing email would be one member however often it is declined). That cannot
	 * refuse anybody: the brake needs the unpaid floor, most of the shop's attempts unpaid, and 5 members, and what it does is a
	 * browser check. When the shop's declines of such requests reach the pause's own failures line one report says so (see
	 * {@see report_untrusted_peer()}). For a wallet-shaped payment the shop's wallet failures are counted too.
	 *
	 * @param FileStore $store     Counters.
	 * @param string    $key       Site key (kept for callers).
	 * @param int       $order_id  The order (kept for callers).
	 * @param bool      $wallet    Whether the payment was wallet-shaped.
	 * @param string    $email_sig Keyed hash of the billing email (kept for callers).
	 */
	public static function record_failure_shop( FileStore $store, string $key, int $order_id, bool $wallet = false, string $email_sig = '' ): void {
		unset( $key, $order_id, $email_sig );
		$seq = (int) $store->hit_rate( 'cg:fn|global', PHP_INT_MAX, self::GLOBAL_WINDOW )['count'];
		$store->hit_distinct( 'cg:D|global', self::anon_member(), self::ADDRESS_CAP, self::GLOBAL_WINDOW );
		if ( $wallet ) {
			$store->hit_rate( 'cg:WF|global', PHP_INT_MAX, self::GLOBAL_WINDOW );
		}
		$limits = self::limits();
		$line   = (int) ( $limits['checkout_failures'] ?? 0 );
		if ( $line > 0 && $seq >= $line ) {
			self::report_untrusted_peer( $store, $limits, 'failures', array( 'declined_payments' => $seq ) );
		}
	}

	/**
	 * Count one paid order of a request that has no address of its own: the shop's paid count and the hour's, no address.
	 *
	 * @param FileStore $store Counters.
	 */
	public static function record_paid_shop( FileStore $store ): void {
		$store->hit_rate( 'cg:P|global', PHP_INT_MAX, self::GLOBAL_WINDOW );
		$store->hit_rate( 'cg:pn|global', PHP_INT_MAX, self::GLOBAL_WINDOW ); // Subtracted from the unpaid attempts of such requests.
		$store->hit_rate( 'cg:Hp|' . intdiv( self::now(), HOUR_IN_SECONDS ), PHP_INT_MAX, self::HOUR_WINDOW );
	}

	/**
	 * Count one failed wallet-shaped payment for the address and the shop (the lines of {@see wallet_exempt()}).
	 *
	 * @param FileStore $store Counters.
	 * @param string    $gk    The keyed hash the address is counted under.
	 */
	public static function record_wallet_failure( FileStore $store, string $gk ): void {
		$store->hit_rate( 'cg:wf|' . $gk, PHP_INT_MAX, self::FAILURE_WINDOW );
		$store->hit_rate( 'cg:WF|global', PHP_INT_MAX, self::GLOBAL_WINDOW );
	}

	/**
	 * Count one attempt (the request is the customer's own, so the address is known).
	 *
	 * @param FileStore $store    Counters.
	 * @param string    $ip       Client address.
	 * @param string    $key      Site key.
	 * @param int       $customer The order's customer (0 for a guest).
	 * @return array{attempts:int, unpaid:int, shop_attempts:int, rule:string, logged:bool, brake:bool}
	 */
	public static function record_attempt( FileStore $store, string $ip, string $key, int $customer = 0 ): array {
		$gk       = self::group_key( $ip, $key );
		$attempts = (int) $store->hit_rate( 'cg:a|' . $gk, PHP_INT_MAX, self::ATTEMPT_WINDOW )['count'];
		$shop     = (int) $store->hit_rate( 'cg:A|global', PHP_INT_MAX, self::GLOBAL_WINDOW )['count'];
		$store->hit_rate( 'cg:H|' . intdiv( self::now(), HOUR_IN_SECONDS ), PHP_INT_MAX, self::HOUR_WINDOW );
		// A read of a counter is a hit too, so the counters the rules use are never read from outside: address_counts() reads copies.
		$store->hit_rate( 'cg:ra|' . $gk, PHP_INT_MAX, self::ATTEMPT_WINDOW );
		self::count_since_pause( $store, $gk, 'a', self::ATTEMPT_WINDOW );
		$limits = self::limits();
		$out    = array( 'attempts' => $attempts, 'unpaid' => $attempts, 'shop_attempts' => $shop, 'rule' => '', 'logged' => false, 'brake' => false );
		if ( '' !== self::pause_rule( 0, 0, $attempts, $limits, false ) ) {
			// Only now (attempts alone reach the line) are the address's paid and saved counts read: rule (c) counts UNPAID attempts.
			$out['unpaid'] = max( 0, $attempts - self::peek_rate( $store, 'cg:p|' . $gk, self::ATTEMPT_WINDOW ) - self::peek_rate( $store, 'cg:s|' . $gk, self::ATTEMPT_WINDOW ) );
			if ( '' !== self::pause_rule( 0, 0, $out['unpaid'], $limits, false ) ) {
				$doubled     = self::doubled( $ip, $key, $customer );
				$out['rule'] = self::pause_rule( 0, 0, $out['unpaid'], $limits, $doubled );
				if ( '' !== $out['rule'] ) {
					$out['logged'] = self::would_pause( $store, $gk, $out['rule'], array( 'unpaid_attempts' => $out['unpaid'] ), $doubled, $limits );
				}
			}
		}
		$out['brake'] = self::check_brake( $store, $shop, $limits );
		return $out;
	}

	/**
	 * Count one failure under the address the order was placed from: the failures, the billing emails, the shop's set of
	 * addresses with a decline, and the copies of the first two that {@see address_counts()} reads.
	 *
	 * @param FileStore $store    Counters.
	 * @param string    $gk       The keyed hash the address is counted under ({@see group_key()}).
	 * @param string    $email    Keyed hash of the billing email ('' when there is none).
	 * @param string    $ip       The customer's address when this request is theirs, else '' (unknown).
	 * @param string    $key      Site key.
	 * @param int       $customer The order's customer (0 for a guest).
	 * @return array{failures:int, identities:int, rule:string, logged:bool}
	 */
	public static function record_failure( FileStore $store, string $gk, string $email, string $ip, string $key, int $customer = 0 ): array {
		$failures   = (int) $store->hit_rate( 'cg:f|' . $gk, PHP_INT_MAX, self::FAILURE_WINDOW )['count'];
		$identities = '' !== $email ? (int) $store->hit_distinct( 'cg:e|' . $gk, $email, self::IDENTITY_CAP, self::FAILURE_WINDOW )['count'] : 0;
		// The copies address_counts() reads (a read is a hit on a counter and leaves a member in a set).
		$store->hit_rate( 'cg:rf|' . $gk, PHP_INT_MAX, self::FAILURE_WINDOW );
		if ( '' !== $email ) {
			$store->hit_distinct( 'cg:em|' . $gk, $email, self::IDENTITY_CAP, self::FAILURE_WINDOW );
		}
		$store->hit_distinct( 'cg:D|global', $gk, self::ADDRESS_CAP, self::GLOBAL_WINDOW );
		self::count_since_pause( $store, $gk, 'f', self::FAILURE_WINDOW );
		$limits = self::limits();
		$out    = array( 'failures' => $failures, 'identities' => $identities, 'rule' => '', 'logged' => false );
		if ( '' !== self::pause_rule( $failures, $identities, 0, $limits, false ) ) {
			$doubled = self::doubled( $ip, $key, $customer );
			// Many billing emails behind one address is what an office, a school or a carrier looks like as much as a card tester:
			// where customers are known to be (a paid order in the window, a signed-in customer, or the doubled budgets), rule (a) is
			// not applied at all, and the address earns a pause only with the failures (b) or the unpaid attempts (c) of the larger line.
			$known       = $doubled || self::peek_rate( $store, 'cg:p|' . $gk, self::ATTEMPT_WINDOW ) > 0;
			$out['rule'] = self::pause_rule( $failures, $identities, 0, $limits, $doubled, $known );
			if ( '' !== $out['rule'] ) {
				$out['logged'] = self::would_pause(
					$store,
					$gk,
					$out['rule'],
					array(
						'declined_payments' => $failures,
						'billing_emails'    => $identities,
					),
					$doubled,
					$limits
				);
			}
		}
		return $out;
	}

	/**
	 * Which rule an address crosses: `identities` (a: failures from many billing emails), `failures` (b), `attempts` (c:
	 * unpaid attempts), or ''. Pure: the counts and the limits decide. A count that is not known at this moment is passed as 0.
	 *
	 * @param int                $failures   Failures in the last hour.
	 * @param int                $identities Different billing emails among them.
	 * @param int                $unpaid     Unpaid attempts in the last 30 minutes.
	 * @param array<string, int> $limits     {@see limits()}. A limit that is 0 or missing switches its rule off.
	 * @param bool               $doubled    Real customers are behind the address, or a paying customer is signed in.
	 * @param bool               $known      Customers are known to be behind the address (a paid order in the window, or `$doubled`):
	 *                                       rule (a), the many billing emails, is not applied.
	 */
	public static function pause_rule( int $failures, int $identities, int $unpaid, array $limits, bool $doubled, bool $known = false ): string {
		$times = $doubled ? 2 : 1;
		$id_f  = (int) ( $limits['checkout_identity_failures'] ?? 0 );
		$id_n  = (int) ( $limits['checkout_identities'] ?? 0 );
		$fail  = (int) ( $limits['checkout_failures'] ?? 0 );
		$att   = (int) ( $limits['checkout_attempts'] ?? 0 );
		if ( ! $known && $id_f > 0 && $id_n > 0 && $failures >= $id_f * $times && $identities >= $id_n ) {
			return 'identities';
		}
		if ( $fail > 0 && $failures >= $fail * $times ) {
			return 'failures';
		}
		if ( $att > 0 && $unpaid >= $att * $times ) {
			return 'attempts';
		}
		return '';
	}

	/**
	 * The shop-wide brake line: max( floor, multiplier x the usual unpaid attempts in 30 minutes at this hour ).
	 *
	 * @param float              $baseline Usual unpaid attempts in 30 minutes at this hour ({@see baseline_per_window()}).
	 * @param array<string, int> $limits   {@see limits()}.
	 */
	public static function brake_threshold( float $baseline, array $limits ): int {
		return max( $limits['checkout_brake_floor'], (int) ceil( $limits['checkout_brake_multiplier'] * max( 0.0, $baseline ) ) );
	}

	/**
	 * Whether the shop's last 30 minutes look like a card-testing run: enough unpaid attempts, most attempts unpaid, and
	 * declines from several addresses. Unpaid, not failed: some gateways leave a declined order pending.
	 *
	 * @param int $attempts  Attempts in 30 minutes.
	 * @param int $paid      Paid (or held) orders in 30 minutes.
	 * @param int $threshold {@see brake_threshold()}.
	 * @param int $ratio     Least share of unpaid attempts, in percent.
	 * @param int $addresses Different addresses with a decline in 30 minutes.
	 */
	public static function brake_condition( int $attempts, int $paid, int $threshold, int $ratio, int $addresses = self::BRAKE_MIN_ADDRESSES ): bool {
		$unpaid = max( 0, $attempts - $paid );
		return $attempts > 0 && $unpaid >= $threshold && $unpaid * 100 >= $ratio * $attempts && $addresses >= self::BRAKE_MIN_ADDRESSES;
	}

	/**
	 * The usual number of UNPAID attempts in 30 minutes at this hour: the median of the same hour on the last seven days
	 * (only days the history covers), halved (the history is kept per hour). 0 with no history.
	 *
	 * @param array<int|string, mixed> $data History ({@see BASELINE_OPTION}).
	 * @param int                      $now  Unix time.
	 */
	public static function baseline_per_window( array $data, int $now ): float {
		$hours = array();
		foreach ( array_keys( $data ) as $h ) {
			$hours[] = (int) $h;
		}
		if ( ! $hours ) {
			return 0.0;
		}
		$first = min( $hours );
		$hour  = intdiv( $now, HOUR_IN_SECONDS );
		$days  = array();
		for ( $d = 1; $d <= 7; $d++ ) {
			$h = $hour - 24 * $d;
			if ( $h < $first ) {
				break; // Before the history starts: no knowledge, not a quiet hour.
			}
			$row    = $data[ $h ] ?? null;
			$days[] = is_array( $row ) ? max( 0, (int) ( $row[0] ?? 0 ) - (int) ( $row[1] ?? 0 ) ) : 0;
		}
		if ( ! $days ) {
			return 0.0;
		}
		sort( $days );
		$n      = count( $days );
		$median = 1 === $n % 2 ? (float) $days[ intdiv( $n, 2 ) ] : ( $days[ $n / 2 - 1 ] + $days[ $n / 2 ] ) / 2.0;
		return $median / 2.0;
	}

	/**
	 * How many hours the history reaches back (0 with none).
	 *
	 * @param array<int|string, mixed> $data History ({@see BASELINE_OPTION}).
	 * @param int                      $now  Unix time.
	 */
	public static function history_hours( array $data, int $now ): int {
		$first = null;
		foreach ( array_keys( $data ) as $h ) {
			$first = null === $first ? (int) $h : min( $first, (int) $h );
		}
		return null === $first ? 0 : max( 0, intdiv( $now, HOUR_IN_SECONDS ) - $first );
	}

	/**
	 * Roll the closed hours' counters into the eight-day history (the hourly clean-up, {@see FirewallModule::gc()}): one
	 * option read and at most one write an hour, never on a checkout. Hours already in the history are not read again.
	 */
	public static function roll_history(): void {
		try {
			self::prune_pauses(); // Whatever the mode, with or without WooCommerce: a pause file is emptied as its pauses end.
			$paid = self::paid_file();
			if ( '' !== $paid && @is_file( $paid ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- a stat.
				self::rewrite_paid( $paid, static fn() => null ); // Addresses whose time is up are not kept.
			}
			self::tidy_brake(); // Likewise: an ended brake is logged as ended (if no checkout noticed it yet) and its file emptied.
			if ( ! class_exists( 'WooCommerce' ) || ! self::counting() ) {
				return;
			}
			$store = self::store();
			if ( null === $store ) {
				return;
			}
			$data    = get_option( self::BASELINE_OPTION, array() );
			$data    = is_array( $data ) ? $data : array();
			$hour    = intdiv( self::now(), HOUR_IN_SECONDS );
			$changed = false;
			for ( $h = $hour - intdiv( self::HOUR_WINDOW, HOUR_IN_SECONDS ) + 1; $h < $hour; $h++ ) {
				if ( isset( $data[ $h ] ) ) {
					continue;
				}
				// A read is a hit too: one is taken off (the hour is closed, so nothing else lands on it).
				$attempts   = max( 0, (int) $store->hit_rate( 'cg:H|' . $h, PHP_INT_MAX, self::HOUR_WINDOW )['count'] - 1 );
				$paid       = max( 0, (int) $store->hit_rate( 'cg:Hp|' . $h, PHP_INT_MAX, self::HOUR_WINDOW )['count'] - 1 );
				$data[ $h ] = array( $attempts, $paid );
				$changed    = true;
			}
			$oldest = $hour - self::BASELINE_HOURS + 1;
			foreach ( array_keys( $data ) as $h ) {
				if ( (int) $h < $oldest ) {
					unset( $data[ $h ] );
					$changed = true;
				}
			}
			if ( $changed ) {
				ksort( $data );
				update_option( self::BASELINE_OPTION, $data, false );
			}
		} catch ( \Throwable $e ) {
			self::warn( 'history', $e );
		}
	}

	/**
	 * The checkout limits in effect (saved values, then the `loyalsec_firewall_limit` filter, kept inside their ranges).
	 *
	 * @param object|null $settings Anything with `get( module, key, default )` (defaults to the plugin's).
	 * @return array<string, int>
	 */
	public static function limits( $settings = null ): array {
		$settings = $settings ?? self::settings();
		$out      = array_fill_keys( self::LIMIT_KEYS, 0 ); // 0: not there (an older FirewallLimits next to this file): that rule is off.
		foreach ( array_keys( FirewallLimits::FIELDS ) as $k ) {
			if ( 0 === strpos( $k, 'checkout_' ) ) {
				$out[ $k ] = FirewallLimits::get( $settings, $k );
			}
		}
		return $out;
	}

	/**
	 * Keyed hash of a billing email (lower case, trimmed): only used to tell emails apart, never to be read back.
	 *
	 * @param string $email Billing email.
	 * @param string $key   Site key.
	 */
	public static function email_sig( string $email, string $key ): string {
		$email = strtolower( trim( $email ) );
		return '' === $email || '' === $key ? '' : substr( hash_hmac( 'sha256', 'email|' . $email, $key ), 0, 16 );
	}

	/**
	 * Point the counters at another store and fix the clock (tests only; null restores the plugin's storage and time()).
	 * Also forgets this request's orders.
	 *
	 * @param FileStore|null $store     Store.
	 * @param int|null       $now       Unix time.
	 * @param string         $pause_dir Folder of the pause file with that store ('' = no pause can be stored).
	 */
	public static function use_store( ?FileStore $store, ?int $now = null, string $pause_dir = '' ): void {
		self::$store     = $store;
		self::$clock     = $now;
		self::$pause_dir = $pause_dir;
		self::$attempted = array();
		self::$resumed   = array();
		self::$skipped   = array();
		self::$watching  = false;
		self::$noted     = false;
		self::$wallet_type = '';
		self::$wallet_orders = array();
		self::$brake_memo = null;
		self::$payers     = array();
		self::$policy_until = 0;
		if ( null !== $store ) {
			$store->set_clock( $now );
		}
	}

	/* ------------------------------------------------------------------ internals */

	/**
	 * How many members a set holds, without adding one: the read records one fixed signature, taken off again.
	 *
	 * @param FileStore $store  Counters.
	 * @param string    $key    Set.
	 * @param int       $cap    Its cap.
	 * @param int       $window Its window.
	 */
	private static function set_size( FileStore $store, string $key, int $cap, int $window ): int {
		return max( 0, (int) $store->hit_distinct( $key, self::READ_SIG, $cap + 1, $window )['count'] - 1 );
	}

	/**
	 * A plain counter's value without counting this read: a read is a hit too, so every read also hits a read counter of its
	 * own (same window, same moment, so both forget it together), and the reads are taken off. Should the read counter be
	 * evicted first (it is the smaller one), the value only comes out higher: for paid orders, the safe side.
	 *
	 * @param FileStore $store  Counters.
	 * @param string    $key    Counter.
	 * @param int       $window Its window.
	 */
	private static function peek_rate( FileStore $store, string $key, int $window ): int {
		$all   = (int) $store->hit_rate( $key, PHP_INT_MAX, $window )['count'];
		$reads = (int) $store->hit_rate( $key . '|read', PHP_INT_MAX, $window )['count'];
		return max( 0, $all - $reads );
	}

	/**
	 * Whether a report may be written now: at most once per `$secs` since the last report under `$key` (a sliding window that
	 * starts at the report, however long the run goes on). Records the report when it may.
	 *
	 * @param FileStore $store Counters.
	 * @param string    $key   Report key.
	 * @param int       $secs  Seconds between reports.
	 */
	private static function may_report( FileStore $store, string $key, int $secs ): bool {
		// A set of at most one: a new member is recorded only once the last one left the window.
		$sig = 'r' . self::now() . '.' . wp_rand( 0, PHP_INT_MAX );
		return 1 === (int) $store->hit_distinct( $key, $sig, 1, max( 60, $secs ) )['count'];
	}

	/**
	 * The length of a pause in minutes (the default when the setting is not there).
	 *
	 * @param array<string, int> $limits {@see limits()}.
	 */
	private static function pause_minutes( array $limits ): int {
		$minutes = (int) ( $limits['checkout_pause_minutes'] ?? 0 );
		return $minutes > 0 ? $minutes : self::DEFAULT_PAUSE_MINUTES;
	}

	/**
	 * Report a crossing for an address. Returns whether it was written.
	 *
	 * @param FileStore          $store   Counters.
	 * @param string             $gk      Keyed hash of the address.
	 * @param string             $rule    `identities`, `failures` or `attempts`.
	 * @param array<string, int> $counts  The counts known at this moment.
	 * @param bool               $doubled Whether the doubled budgets applied.
	 * @param array<string, int> $limits  {@see limits()}.
	 */
	private static function would_pause( FileStore $store, string $gk, string $rule, array $counts, bool $doubled, array $limits ): bool {
		$on    = 'on' === self::mode();
		$extra = array();
		if ( $on && self::proxy_peer_key( $gk, TrustCookie::key() ) ) {
			// A proxy nobody trusts carries many visitors: pausing it would pause them all. Reported, never paused.
			$on    = false;
			$extra = array( 'not_paused' => 'untrusted_proxy' );
		}
		if ( $on ) {
			if ( ! self::new_evidence( $store, $gk, $rule, $doubled ) ) {
				return false; // Only the counts from before the last pause: a mistyped card does not pause the address again.
			}
			$started = self::start_pause( $gk, self::pause_minutes( $limits ) );
			if ( 0 === $started ) {
				return false; // Paused already (a late decline of an earlier order): nothing new.
			}
			if ( $started < 0 ) {
				// The pause could not be stored (folder not writable?): the owner must know, once an hour at most.
				if ( self::may_report( $store, 'cg:x|global', HOUR_IN_SECONDS ) ) {
					self::log(
						self::EVENT_PAUSE_FAILED,
						array(
							'checkout_rule' => $rule,
							'guard_mode'    => 'on',
						)
					);
				}
				return false;
			}
		}
		if ( ! self::may_report( $store, 'cg:w|' . $gk, self::pause_minutes( $limits ) * 60 ) ) {
			return false; // Reported less than a pause length ago (or the store cannot count: then say nothing).
		}
		self::log(
			$on ? self::EVENT_PAUSED : self::EVENT_WOULD_PAUSE,
			array( 'checkout_rule' => $rule ) + $counts + $extra + array(
				'allowance_doubled' => $doubled,
				'pause_minutes'     => self::pause_minutes( $limits ),
				'guard_mode'        => self::mode(),
				'address_key'       => $gk,
			)
		);
		return true;
	}

	/**
	 * The shop-wide brake, only looked at once the attempts alone reach the line (the paid count, the addresses and the
	 * history are read only then). Returns whether a `would_brake` was written.
	 *
	 * @param FileStore          $store    Counters.
	 * @param int                $attempts Shop-wide attempts in 30 minutes, this one included.
	 * @param array<string, int> $limits   {@see limits()}.
	 */
	private static function check_brake( FileStore $store, int $attempts, array $limits ): bool {
		$floor = (int) ( $limits['checkout_brake_floor'] ?? 0 );
		if ( $floor <= 0 || (int) ( $limits['checkout_brake_ratio'] ?? 0 ) <= 0 || (int) ( $limits['checkout_brake_multiplier'] ?? 0 ) <= 0 ) {
			return false; // A limit that is not there (a half-copied update) switches the brake off, never on.
		}
		if ( $attempts < $floor ) {
			return false;
		}
		$history   = get_option( self::BASELINE_OPTION, array() );
		$history   = is_array( $history ) ? $history : array();
		$baseline  = self::baseline_per_window( $history, self::now() );
		$threshold = self::brake_threshold( $baseline, $limits );
		if ( self::history_hours( $history, self::now() ) < self::HISTORY_HOURS_NEEDED ) {
			// A shop with no history yet has no "usual": a gateway that leaves many orders unpaid would look like an attack. The
			// lowest line is raised until a day of history exists.
			$threshold = max( $threshold, $floor * self::YOUNG_FLOOR_TIMES );
		}
		if ( $attempts < $threshold ) {
			return false; // Unpaid attempts cannot be more than all attempts.
		}
		// Tries that ended in a saved card are not part of the picture at all ({@see record_saved()}).
		$attempts = max( 0, $attempts - self::peek_rate( $store, 'cg:S|global', self::GLOBAL_WINDOW ) );
		$paid     = self::peek_rate( $store, 'cg:P|global', self::GLOBAL_WINDOW );
		if ( ! self::brake_condition( $attempts, $paid, $threshold, $limits['checkout_brake_ratio'] ) ) {
			return false;
		}
		$addresses = self::set_size( $store, 'cg:D|global', self::ADDRESS_CAP, self::GLOBAL_WINDOW );
		if ( $addresses < self::BRAKE_MIN_ADDRESSES ) {
			return false; // One address (or a few) is a matter for the pause, never for the whole shop.
		}
		$context = array(
			'all_attempts'      => $attempts,
			'paid_orders'       => $paid,
			'unpaid_attempts'   => max( 0, $attempts - $paid ),
			'decline_addresses' => $addresses,
			'brake_threshold'   => $threshold,
			'usual_unpaid'      => round( $baseline, 1 ),
			'brake_minutes'     => (int) ( $limits['checkout_brake_minutes'] ?? 60 ),
			'guard_mode'        => self::mode(),
		);
		if ( 'on' === $context['guard_mode'] ) {
			// KAN-290: the brake starts (once: a running brake is never extended, and none starts for a while after the owner
			// ended one). The file is the dedupe: no report slot is used, so switching back to shadow reports at once.
			$started = self::start_brake( $context, (int) ( $limits['checkout_brake_minutes'] ?? 60 ) );
			if ( $started > 0 ) {
				self::log( self::EVENT_BRAKE_ON, $context );
				return true;
			}
			if ( $started < 0 && self::may_report( $store, 'cg:x|global', HOUR_IN_SECONDS ) ) {
				self::log(
					self::EVENT_PAUSE_FAILED,
					array(
						'checkout_rule' => 'brake',
						'guard_mode'    => 'on',
					)
				);
			}
			return false;
		}
		if ( ! self::may_report( $store, 'cg:b|global', (int) ( $limits['checkout_brake_minutes'] ?? 60 ) * 60 ) ) {
			return false;
		}
		self::log( self::EVENT_WOULD_BRAKE, $context );
		return true;
	}

	/**
	 * Whether the doubled budgets apply: a customer who has paid money before, or an address money was paid from lately
	 * ({@see remember_paid_address()}). When the address is not known in this
	 * request (a gateway's later callback) the customer gets the benefit of the doubt. Read only when a line is crossed.
	 *
	 * @param string    $ip       Client address, '' when unknown.
	 * @param string    $key      Site key.
	 * @param int       $customer The order's customer (0 for a guest).
	 */
	private static function doubled( string $ip, string $key, int $customer ): bool {
		if ( self::paid_money( $customer ) ) {
			return true;
		}
		if ( '' === $ip ) {
			return true;
		}
		return self::paid_address( $ip, $key );
	}

	/**
	 * Write an event to the security log without this request's address, path or browser: it is about an address (as a
	 * keyed hash) or about the shop, and the request may be a gateway's callback.
	 *
	 * @param string               $type    Event type.
	 * @param array<string, mixed> $context Counts and the keyed hash.
	 */
	private static function log( string $type, array $context ): void {
		$logger = \LoyalSecurity\Plugin::instance()->container()->make( 'logger' );
		if ( is_object( $logger ) && method_exists( $logger, 'write_summary' ) ) {
			$logger->write_summary(
				array(
					'type'    => $type,
					'ip'      => '',
					'ts'      => gmdate( 'Y-m-d H:i:s', self::now() ),
					'context' => $context,
				)
			);
		}
	}

	/**
	 * Note a handler that failed open (debug log only; the checkout goes on).
	 *
	 * @param string     $where Handler.
	 * @param \Throwable $e     What went wrong.
	 */
	private static function warn( string $where, \Throwable $e ): void {
		try {
			\LoyalSecurity\Support\Debug::log( 'checkout guard (' . $where . ') skipped: ' . $e->getMessage() );
		} catch ( \Throwable $ignored ) {
			unset( $ignored ); // Logging is never worth breaking a checkout either.
		}
	}

	/**
	 * Whether checkout protection leaves the current visitor alone (the owner's decision, KAN-289): a trusted user while the
	 * firewall trusts them (administrators and editors, `whitelist_admins`), a shop manager (`manage_woocommerce`), or an
	 * address on the allowed-IP list (manual or added automatically for an administrator). An owner testing the gateway with
	 * cards that decline never trips anything; the order they place carries no address hash either ({@see ImpactSignals}).
	 *
	 * @param string $ip The visitor's address.
	 */
	public static function exempt_visitor( string $ip ): bool {
		try {
			if ( function_exists( 'current_user_can' ) ) {
				if ( current_user_can( 'manage_woocommerce' ) ) {
					return true;
				}
				$settings = self::settings();
				if ( is_object( $settings ) && (bool) $settings->get( 'firewall', 'whitelist_admins', true ) && FirewallModule::is_trusted_user() ) {
					return true;
				}
			}
			return '' !== $ip && FirewallModule::whitelists_address( $ip );
		} catch ( \Throwable $e ) {
			self::warn( 'exempt', $e );
			return false;
		}
	}

	/**
	 * Whether an order was made by a shopper at the checkout (never a renewal, an admin, POS or REST order).
	 *
	 * @param object $order Order.
	 */
	private static function counted_order( $order ): bool {
		return method_exists( $order, 'get_created_via' ) && in_array( (string) $order->get_created_via(), self::CREATED_VIA, true );
	}

	/**
	 * Whether the payment takes no card (bank transfer, cheque, cash on delivery, or what the filter adds).
	 *
	 * @param object      $order  Order.
	 * @param string|null $method Payment method (null: the order's).
	 */
	private static function cardless( $order, ?string $method ): bool {
		$method = $method ?? ( method_exists( $order, 'get_payment_method' ) ? (string) $order->get_payment_method() : '' );
		return '' !== $method && in_array( $method, self::cardless_methods(), true );
	}

	/**
	 * Seconds since the order was created (0 when unknown).
	 *
	 * @param object $order Order.
	 */
	private static function age( $order ): int {
		$created = method_exists( $order, 'get_date_created' ) ? $order->get_date_created() : null;
		return is_object( $created ) && method_exists( $created, 'getTimestamp' ) ? max( 0, self::now() - (int) $created->getTimestamp() ) : 0;
	}

	/**
	 * The order's customer (0 for a guest).
	 *
	 * @param object $order Order.
	 */
	private static function customer_id( $order ): int {
		return method_exists( $order, 'get_customer_id' ) ? (int) $order->get_customer_id() : 0;
	}

	/**
	 * Whether the order was placed through a proxy or CDN edge the plugin does not trust: its address hash is the edge's, shared
	 * by every visitor behind it, so nothing is counted for it ({@see forwarded_by_untrusted_peer()}).
	 *
	 * @param object $order Order.
	 */
	private static function no_identity( $order ): bool {
		return '1' === (string) $order->get_meta( ImpactSignals::ORDER_NOID_META );
	}

	/**
	 * Whether a value is an address hash ({@see Impact::address_key()}).
	 *
	 * @param string $value Value.
	 */
	private static function is_hash( string $value ): bool {
		return 1 === preg_match( '/^[a-f0-9]{12}$/', $value );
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
	 * The address of the current visitor when it is an identity (not unresolved, not behind a proxy nobody trusts), else ''
	 * (the rule of {@see ImpactSignals}).
	 */
	private static function visitor_ip(): string {
		$ip = ( new IpResolver( self::settings() ) )->current();
		return self::unresolved( $ip ) ? '' : $ip;
	}

	/**
	 * Whether an address the firewall resolved is no identity: unresolved, or the address of a proxy nobody told the plugin
	 * to trust (see {@see behind_unknown_proxy()} and {@see forwarded_by_untrusted_peer()}). Such a request is counted for the shop
	 * only ({@see record_attempt_shop()}), never for an address.
	 *
	 * @param string $ip The resolved address.
	 */
	private static function unresolved( string $ip ): bool {
		return '' === $ip || '0.0.0.0' === $ip || Ip::behind_unknown_proxy( $ip, $_SERVER ) || self::forwarded_by_untrusted_peer( $ip, $_SERVER ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- read only as a whole by the proxy check.
	}

	/**
	 * Whether the request names a visitor address in a forwarding header (X-Forwarded-For, X-Real-IP, Forwarded, True-Client-IP,
	 * CF-Connecting-IP) that the firewall did NOT believe, because the peer is not a proxy it trusts, and the header names an
	 * address other than the peer's own. Behind a CDN or load balancer that is not in Trusted proxies, the peer is the edge
	 * (a public address: {@see Ip::behind_unknown_proxy()} only knows internal ones), and every visitor would share one
	 * address: five honest customers declining twice would pause the card for all of them. Such a request is not an
	 * identity: it is never paused by an address (the peer's, or the claimed one: anyone can claim any), but it is counted for the
	 * SHOP and asked for the check during a brake like any guest (a client adding a header of its own must not keep a card-testing
	 * run out of the brake). A request that carries no such header, or whose header only repeats the peer's own address (a server that already put the visitor's address in
	 * REMOTE_ADDR), or whose address was resolved from a header by a trusted proxy or Cloudflare, is.
	 *
	 * @param string               $resolved The address the firewall resolved for the request.
	 * @param array<string, mixed> $server   Server variables.
	 */
	public static function forwarded_by_untrusted_peer( string $resolved, array $server ): bool {
		try {
			$remote = Ip::canonical( trim( (string) ( $server['REMOTE_ADDR'] ?? '' ) ) );
			if ( '' === $resolved || '' === $remote || Ip::canonical( $resolved ) !== $remote ) {
				return false; // The firewall believed a header (a trusted proxy or Cloudflare): a real visitor address, or no peer to judge.
			}
			foreach ( self::FORWARD_HEADERS as $name ) {
				$value = $server[ $name ] ?? '';
				if ( ! is_string( $value ) || '' === trim( $value ) ) {
					continue;
				}
				// A header that names no address at all (`Forwarded: proto=https`, a value that is no address) tells nothing about a
				// visitor: it must not turn the pause off for every request a front end adds it to.
				$named = array_filter(
					self::forwarded_addresses( $name, $value ),
					static function ( $address ) {
						return false !== filter_var( $address, FILTER_VALIDATE_IP );
					}
				);
				if ( array() !== $named && ! in_array( $remote, $named, true ) ) {
					return true;
				}
			}
			return false;
		} catch ( \Throwable $e ) {
			self::warn( 'forwarded', $e );
			return false;
		}
	}

	/**
	 * The addresses a forwarding header names, in the plain form {@see Ip::canonical()} gives (an entry that is not an address
	 * stays as it was written, so it never equals the peer).
	 *
	 * @param string $name  Server variable name.
	 * @param string $value Its value.
	 * @return string[]
	 */
	private static function forwarded_addresses( string $name, string $value ): array {
		$parts = array();
		if ( 'HTTP_FORWARDED' === $name ) {
			// RFC 7239: `for=192.0.2.60;proto=http, for="[2001:db8::17]:4711"`.
			if ( preg_match_all( '/(?:^|[;,\s])for=([^;,\s]+)/i', $value, $m ) ) {
				$parts = $m[1];
			}
		} else {
			$parts = explode( ',', $value );
		}
		$out = array();
		foreach ( array_slice( $parts, 0, 20 ) as $part ) {
			$out[] = Ip::canonical( Ip::strip_port( trim( (string) $part, " \t\"" ) ) );
		}
		return $out;
	}

	/**
	 * The counters (the firewall's private storage), or null when there is none.
	 */
	private static function store(): ?FileStore {
		if ( null !== self::$store ) {
			return self::$store;
		}
		$dir = BanStore::storage_dir();
		return '' === $dir ? null : new FileStore( $dir );
	}

	/**
	 * The plugin's settings.
	 *
	 * @return object
	 */
	private static function settings() {
		return \LoyalSecurity\Plugin::instance()->container()->make( 'settings' );
	}

	/**
	 * Now.
	 */
	private static function now(): int {
		return self::$clock ?? time();
	}
}
