<?php
/**
 * Firewall REST controller — bans, stats, live activity.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Rest\Controllers;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Rest\AbstractController;
use LoyalSecurity\Modules\Firewall\BanStore;
use LoyalSecurity\Modules\Firewall\BotBlocker;
use LoyalSecurity\Modules\Firewall\BotRangeBrowser;
use LoyalSecurity\Modules\Firewall\BotTrust;
use LoyalSecurity\Modules\Firewall\CheckoutGuard;
use LoyalSecurity\Modules\Firewall\LoginStuffing;
use LoyalSecurity\Modules\Auth\Captcha;
use LoyalSecurity\Modules\Firewall\IpResolver;
use LoyalSecurity\Modules\Firewall\ProxyPeerWatch;
use LoyalSecurity\Modules\Firewall\CompetitorImporter;
use LoyalSecurity\Modules\Firewall\CustomBotRules;
use LoyalSecurity\Modules\Firewall\CustomVirtualPatches;
use LoyalSecurity\Modules\Firewall\DdosCapacity;
use LoyalSecurity\Modules\Firewall\FirewallModule;
use LoyalSecurity\Modules\Firewall\FirewallLimits;
use LoyalSecurity\Modules\Firewall\WebServerBan;
use LoyalSecurity\Waf\BotSignatures;
use LoyalSecurity\Modules\Audit\Logger;
use LoyalSecurity\Modules\Audit\EventCatalog;
use LoyalSecurity\Modules\Scanner\ScannerModule;
use LoyalSecurity\Plugin;
use LoyalSecurity\Support\Ip;
use WP_Error;
use WP_REST_Request;

/**
 * Exposes ban management and firewall activity to the dashboard.
 */
class FirewallController extends AbstractController {

	public function register_routes(): void {
		$ns = $this->namespace();

		// Filter campaigns (KAN-206): the busiest filtered pages with their client fingerprints, and
		// the campaign rules (add, change mode or renew, remove).
		register_rest_route(
			$ns,
			'/firewall/campaigns',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'campaigns' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);
		register_rest_route(
			$ns,
			'/firewall/campaign-rules',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'add_campaign_rule' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);
		register_rest_route(
			$ns,
			'/firewall/campaign-rules/update',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'update_campaign_rule' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);
		register_rest_route(
			$ns,
			'/firewall/campaign-rules/delete',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'delete_campaign_rule' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);

		// Checkout protection (KAN-290): what the Firewall screen's card shows, and the owner's "End now" for the shop-wide
		// brake. The mode and the limits are saved through /settings/firewall like every other firewall setting.
		register_rest_route(
			$ns,
			'/firewall/checkout',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'checkout_status' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);
		register_rest_route(
			$ns,
			'/firewall/login-stuffing',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'login_stuffing_status' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);
		register_rest_route(
			$ns,
			'/firewall/checkout/end-brake',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'end_checkout_brake' ),
				'permission_callback' => array( $this, 'permission_check_nonce' ),
			)
		);

		register_rest_route(
			$ns,
			'/firewall/bans',
			array(
				array(
					'methods'             => 'GET',
					'callback'            => array( $this, 'list_bans' ),
					'permission_callback' => array( $this, 'permission_check' ),
				),
				array(
					'methods'             => 'POST',
					'callback'            => array( $this, 'add_ban' ),
					'permission_callback' => array( $this, 'permission_check' ),
				),
			)
		);

		register_rest_route(
			$ns,
			'/firewall/bans/delete',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'remove_ban' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);

		// Reputation-feed bans (KAN-156): "Allow" lifts a feed ban and keeps it off for good (the next
		// feed refresh would otherwise ban it again); the second route takes an entry off that list.
		register_rest_route(
			$ns,
			'/firewall/bans/allow',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'allow_feed_ban' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);

		register_rest_route(
			$ns,
			'/firewall/bans/allow/delete',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'disallow_feed_ban' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);

		register_rest_route(
			$ns,
			'/firewall/stats',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'stats' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);

		// Auto-drafted virtual-patch suggestions (see PatchSuggester). Review actions
		// (approve/reject/submit_cloud) reuse the existing POST /scan/findings/patch endpoint —
		// this only needs a listing route scoped to findings that actually carry a suggestion.
		register_rest_route(
			$ns,
			'/firewall/patch-suggestions',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'patch_suggestions' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);

		// Diagnostic: live DB state vs. what's actually on disk in prepend/waf-config.php right
		// now (including whatever OPcache currently has cached for it) — see
		// FirewallModule::debug_virtual_patch_state().
		register_rest_route(
			$ns,
			'/firewall/patch-debug',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'patch_debug' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);

		// Active virtual patches (approved suggestions + anything added by hand) — management
		// list distinct from /firewall/patch-suggestions, which is the pending-review queue.
		register_rest_route(
			$ns,
			'/firewall/virtual-patches',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'virtual_patches' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);

		register_rest_route(
			$ns,
			'/firewall/virtual-patches/toggle',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'toggle_virtual_patch' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);

		register_rest_route(
			$ns,
			'/firewall/virtual-patches/delete',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'delete_virtual_patch' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);

		// Bot rules (verified/trusted + blocked) — merged builtin + site-local list, same
		// builtin/local two-tier pattern as virtual patches above.
		register_rest_route(
			$ns,
			'/firewall/bot-rules',
			array(
				array(
					'methods'             => 'GET',
					'callback'            => array( $this, 'bot_rules' ),
					'permission_callback' => array( $this, 'permission_check' ),
				),
				array(
					'methods'             => 'POST',
					'callback'            => array( $this, 'add_bot_rule' ),
					'permission_callback' => array( $this, 'permission_check' ),
				),
			)
		);

		register_rest_route(
			$ns,
			'/firewall/bot-rules/toggle',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'toggle_bot_rule' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);

		register_rest_route(
			$ns,
			'/firewall/bot-rules/delete',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'delete_bot_rule' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);

		register_rest_route(
			$ns,
			'/firewall/bot-rules/rate-limit',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'set_bot_rate_limit' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);

		// The published IP ranges a built-in bot is verified against, one filtered page at a time (KAN-152).
		register_rest_route(
			$ns,
			'/firewall/bot-ranges',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'bot_ranges' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);

		register_rest_route(
			$ns,
			'/firewall/import/detect',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'import_detect' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);
		register_rest_route(
			$ns,
			'/firewall/import/run',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'import_run' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);
		// Spec-aware DDoS burst-shield recommendation for this server, plus warnings about the
		// values currently saved. Drives the "Recommended for your server" hint in the UI.
		register_rest_route(
			$ns,
			'/firewall/ddos-advice',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'ddos_advice' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);
		register_rest_route(
			$ns,
			'/firewall/ddos-apply-recommended',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'ddos_apply_recommended' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);
	}

	/**
	 * The capability, and the REST nonce checked here as well (WordPress checks it for cookie sign-ins; this route also
	 * refuses a request that reached it any other way without one).
	 *
	 * @param WP_REST_Request $request Request.
	 * @return bool|WP_Error
	 */
	public function permission_check_nonce( $request ) {
		$allowed = $this->permission_check();
		if ( true !== $allowed ) {
			return $allowed;
		}
		$nonce = (string) $request->get_header( 'x_wp_nonce' );
		if ( '' === $nonce || ! wp_verify_nonce( $nonce, 'wp_rest' ) ) {
			return $this->fail( 'loyalsec_bad_nonce', __( 'Your session has expired. Reload the page and try again.', 'loyal-security' ), 403 );
		}
		return true;
	}

	/**
	 * What the "Checkout protection" card shows (KAN-290). `woocommerce` false = no card.
	 */
	public function checkout_status( WP_REST_Request $request ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter
		if ( ! class_exists( 'WooCommerce' ) || ! class_exists( CheckoutGuard::class ) ) {
			return $this->ok( array( 'woocommerce' => false ) );
		}
		$settings = $this->settings();
		$saved    = $settings->get( 'firewall', 'checkout_guard_mode', 'shadow' );
		return $this->ok(
			array(
				'woocommerce'   => true,
				// The saved choice, and what is in effect (off while the firewall itself is switched off).
				'mode'          => in_array( $saved, CheckoutGuard::MODES, true ) ? $saved : 'shadow',
				'effective'     => CheckoutGuard::mode( $settings ),
				'brake'         => CheckoutGuard::brake_state(),
				'counts'        => $this->checkout_counts(),
				'wc_rate_limit' => self::wc_checkout_rate_limit(),
				'proxy_peers'   => $this->pending_proxy_peers( $settings ),
			)
		);
	}

	/**
	 * End the running checkout brake (the owner's "End now"). CheckoutGuard logs `woo.checkout.brake_off` (manual).
	 */
	public function end_checkout_brake( WP_REST_Request $request ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter
		if ( ! class_exists( CheckoutGuard::class ) ) {
			return $this->fail( 'loyalsec_checkout_unavailable', __( 'Checkout protection is not available.', 'loyal-security' ), 404 );
		}
		$ended = CheckoutGuard::end_brake();
		return $this->ok(
			array(
				'ended' => $ended,
				'brake' => CheckoutGuard::brake_state(),
			)
		);
	}

	/**
	 * What the "Password guessing across many addresses" card shows.
	 */
	public function login_stuffing_status( WP_REST_Request $request ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter
		global $wpdb;
		$settings = $this->settings();
		$rows     = $wpdb->get_results( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- table name built from $wpdb->prefix, not user input.
			$wpdb->prepare(
				'SELECT event_type, COUNT(*) AS c FROM %i WHERE event_type IN ( %s, %s ) AND created_at > %s GROUP BY event_type',
				$wpdb->prefix . 'loyalsec_events',
				EventCatalog::LOGIN_VERIFY_WOULD,
				EventCatalog::LOGIN_VERIFY_ON,
				gmdate( 'Y-m-d H:i:s', time() - 7 * DAY_IN_SECONDS )
			),
			ARRAY_A
		);
		$counts   = array( 'would_verify' => 0, 'verify_on' => 0 );
		foreach ( (array) $rows as $row ) {
			$counts[ EventCatalog::LOGIN_VERIFY_ON === $row['event_type'] ? 'verify_on' : 'would_verify' ] = (int) $row['c'];
		}
		return $this->ok(
			array(
				'effective' => LoginStuffing::mode( $settings ),
				'counts'    => $counts,
				'ends_at'   => 'on' === LoginStuffing::mode( $settings ) ? LoginStuffing::site_until() : 0,
				'captcha'   => ( new Captcha( $settings ) )->guards_login(),
			)
		);
	}

	/**
	 * Checkout events of the last 7 days, by what they say.
	 *
	 * @return array{would_pause:int, paused:int, would_brake:int, brake_on:int}
	 */
	private function checkout_counts(): array {
		global $wpdb;
		$types = array(
			CheckoutGuard::EVENT_WOULD_PAUSE => 'would_pause',
			CheckoutGuard::EVENT_PAUSED      => 'paused',
			CheckoutGuard::EVENT_WOULD_BRAKE => 'would_brake',
			CheckoutGuard::EVENT_BRAKE_ON    => 'brake_on',
		);
		$out   = array_fill_keys( array_values( $types ), 0 );
		$rows  = $wpdb->get_results( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- table name built from $wpdb->prefix, not user input.
			$wpdb->prepare(
				'SELECT event_type, COUNT(*) AS c FROM %i WHERE event_type IN ( %s, %s, %s, %s ) AND created_at > %s GROUP BY event_type',
				$wpdb->prefix . 'loyalsec_events',
				CheckoutGuard::EVENT_WOULD_PAUSE,
				CheckoutGuard::EVENT_PAUSED,
				CheckoutGuard::EVENT_WOULD_BRAKE,
				CheckoutGuard::EVENT_BRAKE_ON,
				gmdate( 'Y-m-d H:i:s', time() - 7 * DAY_IN_SECONDS )
			),
			ARRAY_A
		);
		foreach ( (array) $rows as $row ) {
			if ( isset( $types[ $row['event_type'] ] ) ) {
				$out[ $types[ $row['event_type'] ] ] = (int) $row['c'];
			}
		}
		return $out;
	}

	/**
	 * Whether WooCommerce's own checkout rate limit is on: `on`, `off`, or `unknown` when this WooCommerce cannot say.
	 */
	private static function wc_checkout_rate_limit(): string {
		try {
			$known = false;
			// The "Rate limit Checkout" feature (WooCommerce > Settings > Advanced > Features).
			if ( class_exists( '\Automattic\WooCommerce\Utilities\FeaturesUtil' ) ) {
				$known = true;
				if ( \Automattic\WooCommerce\Utilities\FeaturesUtil::feature_is_enabled( 'rate_limit_checkout' ) ) {
					return 'on';
				}
			}
			// The general Store API limiter, switched on by a filter: it covers the checkout too.
			if ( is_callable( array( '\Automattic\WooCommerce\StoreApi\Utilities\RateLimits', 'get_options' ) ) ) {
				$known   = true;
				$options = \Automattic\WooCommerce\StoreApi\Utilities\RateLimits::get_options();
				if ( ! empty( $options->enabled ) ) {
					return 'on';
				}
			}
			return $known ? 'off' : 'unknown';
		} catch ( \Throwable $e ) {
			unset( $e );
			return 'unknown';
		}
	}

	/**
	 * Proxies seen lately that are not trusted and not dismissed: what Notices::proxy_peers_notice() lists. Checkout
	 * protection neither pauses nor checks the visitors behind them.
	 *
	 * @param \LoyalSecurity\Core\Settings $settings Settings.
	 * @return string[]
	 */
	private function pending_proxy_peers( $settings ): array {
		$list = get_option( ProxyPeerWatch::OPTION, array() );
		if ( ! is_array( $list ) || array() === $list ) {
			return array();
		}
		$dismissed = get_option( ProxyPeerWatch::DISMISS_OPTION, array() );
		$resolver  = new IpResolver( $settings );
		return array_map( 'strval', array_keys( ProxyPeerWatch::pending( $list, $resolver->trust()[1], is_array( $dismissed ) ? $dismissed : array(), time() ) ) );
	}

	/**
	 * Which other security plugins have detectable IP list data on this site.
	 */
	public function import_detect( WP_REST_Request $request ) {
		return $this->ok( array( 'sources' => ( new CompetitorImporter() )->detect() ) );
	}

	/**
	 * Run the one-time IP allow/block list import from every detected source and report exactly
	 * what was found and applied, per source.
	 */
	public function import_run( WP_REST_Request $request ) {
		return $this->ok( array( 'results' => ( new CompetitorImporter() )->import() ) );
	}

	/**
	 * Spec-aware DDoS burst-shield advice: what the plugin recommends for this server (derived
	 * from detected capacity) and any warnings about the values currently saved. The UI shows the
	 * recommendation beside the fields and an "Apply recommended" action; it never changes a
	 * setting on its own.
	 */
	public function ddos_advice( WP_REST_Request $request ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter
		$capacity  = new DdosCapacity();
		$s         = $this->settings();
		$burst     = FirewallLimits::get( $s, 'ddos_burst' );
		$window    = FirewallLimits::get( $s, 'ddos_window' );
		$ban       = FirewallLimits::get( $s, 'ddos_ban' );

		return $this->ok(
			array(
				'recommended' => $capacity->recommend(),
				'current'     => array(
					'enabled' => (bool) $s->get( 'firewall', 'ddos_enabled', true ),
					'burst'   => $burst,
					'window'  => $window,
					'ban'     => $ban,
				),
				'warnings'    => $capacity->assess( $burst, $window, $ban ),
				// Web-server ban layer: which mode applies here, how many addresses are pushed, the
				// nginx snippet path, and whether a proxy/CDN in front makes the layer ineffective.
				'webserver'   => ( new WebServerBan( $s ) )->status(),
			)
		);
	}

	/**
	 * Apply the spec-aware burst-shield recommendation to the firewall settings (a safe merge —
	 * only the DDoS keys change). Used by the "Apply recommended" action in the dashboard and the
	 * Setup Wizard, so the owner never has to work out the numbers themselves.
	 */
	public function ddos_apply_recommended( WP_REST_Request $request ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter
		$rec = ( new DdosCapacity() )->recommend();
		$this->settings()->update_module(
			'firewall',
			array(
				'ddos_enabled'               => true,
				'ddos_burst'                 => FirewallLimits::clamp( 'ddos_burst', $rec['burst'] ),
				'ddos_window'                => FirewallLimits::clamp( 'ddos_window', $rec['window'] ),
				'ddos_ban'                   => FirewallLimits::clamp( 'ddos_ban', $rec['ban'] ),
				'ddos_escalation_enabled'    => (bool) $rec['escalation_enabled'],
				'ddos_escalation_multiplier' => (int) $rec['escalation_multiplier'],
				'ddos_escalation_cap'        => (int) $rec['escalation_cap'],
				'ddos_escalation_window'     => (int) $rec['escalation_window'],
			)
		);
		return $this->ddos_advice( $request );
	}

	/**
	 * Convenience accessor for the settings repository.
	 */
	private function settings(): \LoyalSecurity\Core\Settings {
		return $this->container->make( 'settings' );
	}

	/**
	 * The dashboard's ban lists. `source_group` picks the list: `site` (default: the bans this site
	 * made itself), `feed` (the IP reputation feed's) or `all`. `search` matches an address (or part
	 * of one, or a range holding it), the reason, the source or the type; `order` (asc|desc) sorts by
	 * ban date (default: newest first; `orderby` is accepted for callers that send it, and only `created_at`
	 * is offered); `per_page` (1-200) and `offset` page. Always answers with the
	 * counts of both lists so the feed button can show its number without a second request.
	 */
	public function list_bans( WP_REST_Request $request ) {
		$store = new BanStore();
		$group = (string) $request->get_param( 'source_group' );
		$page  = $store->query(
			array(
				'group'   => '' === $group ? BanStore::GROUP_SITE : sanitize_key( $group ),
				'search'  => sanitize_text_field( (string) $request->get_param( 'search' ) ),
				'orderby' => sanitize_key( (string) $request->get_param( 'orderby' ) ),
				'order'   => sanitize_key( (string) $request->get_param( 'order' ) ),
				'limit'   => (int) $request->get_param( 'per_page' ) ?: 50,
				'offset'  => (int) $request->get_param( 'offset' ),
			)
		);
		$counts            = $store->group_counts();
		$counts['allowed'] = count( BanStore::feed_exceptions() ); // The allowed list is managed from the feed popup, which must stay reachable while it holds entries.
		$response          = array(
			'items'  => $page['items'],
			'total'  => $page['total'],
			'counts' => $counts,
			'now'    => time(),
		);
		if ( 'feed' === $group ) {
			// The entries the owner allowed, so they can be taken off again.
			$response['exceptions'] = BanStore::feed_exceptions();
		}
		return $this->ok( $response );
	}

	/** Lift a feed ban and keep it off the feed's bans. */
	public function allow_feed_ban( WP_REST_Request $request ) {
		$ip = Ip::canonical_cidr( trim( (string) $request->get_param( 'ip' ) ) );
		$store = new BanStore();
		if ( $store->is_feed_ban( $ip ) && BanStore::feed_exceptions_full( $ip ) ) {
			return $this->fail( 'loyalsec_allowed_list_full', sprintf( /* translators: %d: most entries the allowed list holds. */ __( 'The allowed list is full (%d). Remove one first.', 'loyal-security' ), BanStore::MAX_FEED_EXCEPTIONS ), 409 );
		}
		if ( ! $store->allow_feed_entry( $ip ) ) {
			return $this->fail( 'loyalsec_not_feed_ban', __( 'That address is not one of the IP reputation feed bans.', 'loyal-security' ), 404 );
		}
		$this->logger()->log( EventCatalog::WAF_BAN_REMOVED, array( 'ip' => $ip, 'allowed' => true ) );
		return $this->ok( array( 'allowed' => $ip ) );
	}

	/** Take an address off the allowed list (the next feed refresh bans it again if it is still listed). */
	public function disallow_feed_ban( WP_REST_Request $request ) {
		$ip = Ip::canonical_cidr( trim( (string) $request->get_param( 'ip' ) ) );
		BanStore::disallow_feed_entry( $ip );
		return $this->ok( array( 'exceptions' => BanStore::feed_exceptions() ) );
	}

	public function add_ban( WP_REST_Request $request ) {
		$ip     = trim( (string) $request->get_param( 'ip' ) );
		$reason = (string) ( $request->get_param( 'reason' ) ?: __( 'Manual ban', 'loyal-security' ) );
		$type   = 'permanent' === $request->get_param( 'type' ) ? 'permanent' : 'temporary';
		$ttl    = (int) ( $request->get_param( 'ttl' ) ?: 3600 );
		$cidr   = '';

		if ( 'temporary' === $type && $ttl < 1 ) {
			return $this->fail( 'loyalsec_bad_ttl', __( 'The ban duration must be a positive number of seconds.', 'loyal-security' ), 422 );
		}

		if ( false !== strpos( $ip, '/' ) ) {
			[ $subnet, $bits ] = array_pad( explode( '/', $ip, 2 ), 2, null );
			$max = ( false !== strpos( (string) $subnet, ':' ) ) ? 128 : 32;
			if ( ! Ip::is_valid( (string) $subnet ) || ! ctype_digit( (string) $bits ) || (int) $bits < 0 || (int) $bits > $max ) {
				return $this->fail( 'loyalsec_bad_ip', __( 'Invalid IP address or CIDR range.', 'loyal-security' ), 422 );
			}
			$cidr = Ip::canonical_cidr( $subnet . '/' . (int) $bits );
			$ip   = explode( '/', $cidr, 2 )[0];
		} elseif ( ! Ip::is_valid( $ip ) ) {
			return $this->fail( 'loyalsec_bad_ip', __( 'Invalid IP address or CIDR range.', 'loyal-security' ), 422 );
		} else {
			// Stored, logged and returned in the one spelling every lookup uses.
			$ip = Ip::canonical( $ip );
		}

		$store = new BanStore();
		$ok    = $store->add( $ip, $reason, $type, 'permanent' === $type ? null : $ttl, 'manual', $cidr );
		if ( ! $ok ) {
			return $this->fail( 'loyalsec_ban_failed', __( 'Could not add the ban.', 'loyal-security' ), 500 );
		}

		delete_transient( \LoyalSecurity\Modules\Firewall\RangeSuggester::TRANSIENT ); // A banned range is no longer suggested.
		$this->logger()->log( EventCatalog::WAF_BAN_ADDED, array( 'ip' => $ip, 'type' => $type, 'reason' => $reason ) );
		return $this->ok( array( 'banned' => $ip ) );
	}

	public function remove_ban( WP_REST_Request $request ) {
		$ip = Ip::canonical_cidr( (string) $request->get_param( 'ip' ) ); // Any spelling unbans.
		( new BanStore() )->remove( $ip );
		$this->logger()->log( EventCatalog::WAF_BAN_REMOVED, array( 'ip' => $ip ) );
		return $this->ok( array( 'removed' => $ip ) );
	}

	public function stats( WP_REST_Request $request ) {
		global $wpdb;
		$events = $wpdb->prefix . 'loyalsec_events';
		$since  = gmdate( 'Y-m-d H:i:s', time() - 7 * DAY_IN_SECONDS );

		$by_type = $wpdb->get_results( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- table name built from $wpdb->prefix, not user input.
			$wpdb->prepare(
				"SELECT event_type, COUNT(*) AS c FROM %i WHERE event_type LIKE %s AND created_at > %s GROUP BY event_type ORDER BY c DESC", $events,
				'waf.%',
				$since
			),
			ARRAY_A
		);

		$top_ips = $wpdb->get_results( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- table name built from $wpdb->prefix, not user input.
			$wpdb->prepare(
				"SELECT ip, COUNT(*) AS c FROM %i WHERE event_type LIKE %s AND created_at > %s GROUP BY ip ORDER BY c DESC LIMIT 10", $events,
				'waf.%',
				$since
			),
			ARRAY_A
		);

		// Patch-gap coverage: how many installed plugins are currently shielded by an early
		// virtual patch. Guarded so the firewall stats never fail if ThreatIntel is absent.
		$patch_gap = 0;
		if ( class_exists( \LoyalSecurity\Modules\ThreatIntel\PatchGap::class ) ) {
			try {
				$summary   = ( new \LoyalSecurity\Modules\ThreatIntel\PatchGap() )->summary();
				$patch_gap = (int) ( $summary['count'] ?? 0 );
			} catch ( \Throwable $e ) {
				$patch_gap = 0;
			}
		}

		// What visitors really ask for in filters (KAN-206), for the filter-cap setting. Guarded:
		// the stats must never fail over a missing or unreadable history.
		$filter_usage = null;
		try {
			$filter_usage = \LoyalSecurity\Modules\Firewall\FilterUsage::summary(
				new \LoyalSecurity\Waf\FileStore( BanStore::storage_dir() ),
				\LoyalSecurity\Modules\Firewall\FirewallModule::filter_cap_limit( (int) $this->settings()->get( 'firewall', 'filter_cap_max', 24 ) )
			);
		} catch ( \Throwable $e ) {
			$filter_usage = null;
		}

		// How often the browser check was asked, and how often it would have been (shadow mode), in the last 7 days
		// (KAN-218). Guarded: the stats never fail over this.
		$challenge = array( 'asked' => 0, 'would' => 0 );
		try {
			$row = $wpdb->get_row( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				$wpdb->prepare(
					"SELECT SUM(context LIKE %s) AS asked, SUM(context LIKE %s) AS would FROM %i WHERE event_type = %s AND created_at > %s",
					'%"response":"challenge"%',
					'%"would":"challenge"%',
					$events,
					'waf.ddos',
					$since
				),
				ARRAY_A
			);
			if ( is_array( $row ) ) {
				$challenge = array( 'asked' => (int) $row['asked'], 'would' => (int) $row['would'] );
			}
		} catch ( \Throwable $e ) {
			unset( $e );
		}

		return $this->ok(
			array(
				// On a multisite subsite this is the main site's mode: one firewall copy serves the network.
				'mode'       => \LoyalSecurity\Setup\PrependInstaller::effective_mode(),
				'network_managed' => \LoyalSecurity\Setup\PrependInstaller::is_network_subsite(),
				// Whether the prepend ran on this request, and an activation still being checked.
				'live'       => defined( 'LOYALSEC_WAF_PREPEND' ),
				'activation' => (string) ( \LoyalSecurity\Setup\PrependInstaller::activation_status()['state'] ?? '' ),
				'by_type'    => is_array( $by_type ) ? $by_type : array(),
				'top_ips'    => is_array( $top_ips ) ? $top_ips : array(),
				'patch_gap'  => $patch_gap,
				'filter_usage' => $filter_usage,
				'challenge'    => $challenge,
				// Ranges the owner may want to ban (a suggestion only; the ban itself is the ordinary Add ban request). Cached for ten minutes.
				'range_suggestions' => \LoyalSecurity\Modules\Firewall\RangeSuggester::for_screen( ( new \LoyalSecurity\Modules\Firewall\IpResolver( $this->settings() ) )->current() ),
			)
		);
	}

	/**
	 * Convenience accessor for the audit logger.
	 */
	private function logger(): Logger {
		return $this->container->make( 'logger' );
	}

	/**
	 * List findings that carry an auto-drafted virtual-patch suggestion.
	 */
	public function patch_suggestions( WP_REST_Request $request ) {
		$scanner = Plugin::instance()->module( 'scanner' );
		if ( ! $scanner instanceof ScannerModule ) {
			return $this->ok( array( 'items' => array() ) );
		}
		$status = (string) ( $request->get_param( 'patch_status' ) ?: '' );
		return $this->ok( array( 'items' => $this->mask_paths_in( $scanner->patch_suggestions( $status ), array( 'path' ) ) ) );
	}

	/**
	 * Diagnostic: live DB state vs. what's actually on disk in prepend/waf-config.php right now.
	 */
	public function patch_debug( WP_REST_Request $request ) {
		$firewall = Plugin::instance()->module( 'firewall' );
		if ( ! $firewall instanceof FirewallModule ) {
			return $this->fail( 'loyalsec_firewall_off', __( 'The firewall module is disabled.', 'loyal-security' ), 409 );
		}
		return $this->ok( $firewall->debug_virtual_patch_state() );
	}

	/**
	 * List every virtual patch from every source (local, bundled, and cloud-feed), enabled or
	 * not — the management view, as opposed to /firewall/patch-suggestions' pending-review
	 * queue. Bundled/feed-only rules (never locally suggested) are included here, tagged with
	 * `origin`, so there's something in the dashboard for an admin to disable even when no
	 * local record exists for it — see FirewallModule::list_virtual_patches().
	 */
	public function virtual_patches( WP_REST_Request $request ) {
		$firewall = Plugin::instance()->module( 'firewall' );
		if ( ! $firewall instanceof FirewallModule ) {
			return $this->ok( array( 'items' => ( new CustomVirtualPatches() )->all() ) );
		}
		return $this->ok( array( 'items' => $firewall->list_virtual_patches() ) );
	}

	/**
	 * Filter campaigns (KAN-206): the busiest filtered pages of the last 15 minutes with their client
	 * fingerprints, and every campaign rule with what it matched.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function campaigns( WP_REST_Request $request ) {
		unset( $request );
		$dir = BanStore::storage_dir();
		if ( '' === $dir ) {
			return $this->ok( array( 'minutes' => 15, 'families' => array(), 'rules' => array(), 'learning' => true, 'watch' => false ) );
		}
		$data          = \LoyalSecurity\Modules\Firewall\CampaignWatch::summary( new \LoyalSecurity\Waf\FileStore( $dir ), ( new \LoyalSecurity\Modules\Firewall\CampaignRuleStore() )->all() );
		$data['watch'] = (bool) $this->settings()->get( 'firewall', 'campaign_watch_enabled', true );
		return $this->ok( $data );
	}

	/**
	 * Add a campaign rule (KAN-206). New rules start in shadow mode unless 'enforce' is asked for.
	 *
	 * @param WP_REST_Request $request Request: family, fp, budget, hours, mode, note.
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function add_campaign_rule( WP_REST_Request $request ) {
		$in = array(
			'family' => (string) $request->get_param( 'family' ),
			'fp'     => (string) $request->get_param( 'fp' ),
			'budget' => (int) ( $request->get_param( 'budget' ) ?? 60 ),
			'hours'  => (int) ( $request->get_param( 'hours' ) ?? 6 ),
			'mode'   => (string) ( $request->get_param( 'mode' ) ?? 'shadow' ),
			'note'   => (string) $request->get_param( 'note' ),
			'source' => 'owner',
		);
		list( $rule, $error ) = \LoyalSecurity\Modules\Firewall\CampaignRuleStore::validate( $in );
		if ( null === $rule ) {
			return $this->fail( 'loyalsec_bad_request', $error, 422 );
		}
		$id = ( new \LoyalSecurity\Modules\Firewall\CampaignRuleStore() )->add( $in );
		if ( '' === $id ) {
			return $this->fail( 'loyalsec_full', __( 'There are already 20 live campaign rules. Remove one first.', 'loyal-security' ), 409 );
		}
		$this->logger()->log( EventCatalog::SETTING_CHANGED, array( 'module' => 'firewall', 'keys' => array( 'campaign_rules' ), 'rule' => $id, 'mode' => $rule['mode'] ) );
		return $this->ok( array( 'id' => $id ) );
	}

	/**
	 * Change a campaign rule's mode and/or renew it.
	 *
	 * @param WP_REST_Request $request Request: id, mode, hours.
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function update_campaign_rule( WP_REST_Request $request ) {
		$id    = (string) $request->get_param( 'id' );
		$mode  = (string) $request->get_param( 'mode' );
		$hours = $request->get_param( 'hours' );
		if ( '' === $id || ( '' !== $mode && ! in_array( $mode, \LoyalSecurity\Modules\Firewall\CampaignRuleStore::MODES, true ) ) ) {
			return $this->fail( 'loyalsec_bad_request', __( 'Missing rule id or unknown mode.', 'loyal-security' ), 422 );
		}
		if ( ! ( new \LoyalSecurity\Modules\Firewall\CampaignRuleStore() )->update( $id, $mode, null === $hours ? null : (int) $hours ) ) {
			return $this->fail( 'loyalsec_not_found', __( 'Campaign rule not found.', 'loyal-security' ), 404 );
		}
		$this->logger()->log( EventCatalog::SETTING_CHANGED, array( 'module' => 'firewall', 'keys' => array( 'campaign_rules' ), 'rule' => $id, 'mode' => $mode ) );
		return $this->ok( array( 'id' => $id ) );
	}

	/**
	 * Remove a campaign rule.
	 *
	 * @param WP_REST_Request $request Request: id.
	 * @return \WP_REST_Response|\WP_Error
	 */
	public function delete_campaign_rule( WP_REST_Request $request ) {
		$id = (string) $request->get_param( 'id' );
		if ( '' === $id || ! ( new \LoyalSecurity\Modules\Firewall\CampaignRuleStore() )->delete( $id ) ) {
			return $this->fail( 'loyalsec_not_found', __( 'Campaign rule not found.', 'loyal-security' ), 404 );
		}
		$this->logger()->log( EventCatalog::SETTING_CHANGED, array( 'module' => 'firewall', 'keys' => array( 'campaign_rules' ), 'rule' => $id, 'removed' => true ) );
		return $this->ok( array( 'id' => $id ) );
	}

	/**
	 * Enable/disable a virtual patch without deleting it. Re-syncs prepend/waf-config.php
	 * immediately so Optimized Mode reflects the change on the very next request, same as
	 * ScannerController::finding_patch()'s approve action.
	 *
	 * A rule with a local (CustomVirtualPatches) record toggles there as before. A bundled or
	 * feed-sourced rule with no local record — one this site never locally suggested, e.g. a
	 * curated `patches` feed entry for a plugin it has installed — has nothing to toggle
	 * there, so it goes through FirewallModule::set_virtual_patch_disabled() instead, which
	 * both merged_virtual_patch_rules() and the prepend already honour.
	 */
	public function toggle_virtual_patch( WP_REST_Request $request ) {
		$id      = (string) $request->get_param( 'id' );
		$enabled = (bool) $request->get_param( 'enabled' );
		if ( '' === $id ) {
			return $this->fail( 'loyalsec_bad_request', __( 'Missing rule id.', 'loyal-security' ), 422 );
		}

		$firewall = Plugin::instance()->module( 'firewall' );
		if ( ! $firewall instanceof FirewallModule ) {
			return $this->fail( 'loyalsec_firewall_off', __( 'The firewall module is disabled.', 'loyal-security' ), 409 );
		}

		$custom = new CustomVirtualPatches();
		if ( $custom->exists( $id ) ) {
			$custom->set_enabled( $id, $enabled );
		} elseif ( $firewall->bundled_or_feed_virtual_patch_exists( $id ) ) {
			$firewall->set_virtual_patch_disabled( $id, ! $enabled );
		} else {
			return $this->fail( 'loyalsec_not_found', __( 'Virtual patch not found.', 'loyal-security' ), 404 );
		}

		$firewall->write_waf_config();
		return $this->ok( array( 'id' => $id, 'enabled' => $enabled ) );
	}

	/**
	 * Permanently remove a virtual patch. Re-syncs prepend/waf-config.php immediately, same
	 * reasoning as toggle_virtual_patch().
	 */
	public function delete_virtual_patch( WP_REST_Request $request ) {
		$id = (string) $request->get_param( 'id' );
		if ( '' === $id ) {
			return $this->fail( 'loyalsec_bad_request', __( 'Missing rule id.', 'loyal-security' ), 422 );
		}

		if ( ! ( new CustomVirtualPatches() )->remove( $id ) ) {
			return $this->fail( 'loyalsec_not_found', __( 'Virtual patch not found.', 'loyal-security' ), 404 );
		}

		$firewall = Plugin::instance()->module( 'firewall' );
		if ( $firewall instanceof FirewallModule ) {
			$firewall->write_waf_config();
		}
		return $this->ok( array( 'id' => $id, 'deleted' => true ) );
	}

	/**
	 * Merged bot-rules list: the bundled trusted-crawler baseline (BotSignatures::GOOD_AGENTS)
	 * tagged `origin: builtin`, plus every site-local rule (admin-added or Sentinel-accepted)
	 * tagged `origin: custom`. Builtin malicious-signature/scanner-tool patterns
	 * (BotSignatures::BAD_AGENTS) are deliberately not surfaced here — they're not "bots" in the
	 * sense this list manages, just attack-tool fingerprints.
	 */
	public function bot_rules( WP_REST_Request $request ) {
		$disabled = array_map( 'strtolower', (array) $this->settings()->get( 'firewall', 'disabled_builtin_bots', array() ) );
		$settings = $this->settings();

		// Resolved requests/window this signature actually gets right now — the override if one
		// exists, otherwise the ordinary visitor limit for the AI crawler groups or the shared
		// verified-bot default (BotBlocker::rate_for(), the one the firewall itself uses) — so the UI
		// can show and edit the real effective value per row without duplicating this fallback logic
		// client-side. `rate_tier` says which of the two defaults applies.
		$rate_for = static function ( string $sig ) use ( $settings ) {
			$rate = BotBlocker::rate_for( $settings, $sig );
			return array(
				'rate_limit_requests' => $rate[0],
				'rate_limit_window'   => $rate[1],
				'rate_limit_custom'   => $rate[2],
				'rate_tier'           => BotSignatures::tier_for( $sig ),
			);
		};

		$items = array();
		foreach ( BotSignatures::GOOD_AGENTS as $sig ) {
			$suffixes = BotSignatures::suffixes_for( $sig );
			$group    = BotSignatures::group_for( $sig );
			$ranges   = '' !== $group && BotSignatures::has_ranges( $group );
			$items[]  = array_merge(
				array(
					'id'             => $sig,
					'signature'      => $sig,
					'type'           => 'verified',
					'trusted_suffix' => implode( ', ', $suffixes ),
					'note'           => '',
					'enabled'        => ! in_array( $sig, $disabled, true ),
					'origin'         => 'builtin',
					// How a request claiming this bot can be verified: published IP ranges
					// (instant), forward-confirmed reverse DNS (background), both, or neither.
					'verification'   => self::verification_kind( $ranges, ! empty( $suffixes ) ),
					// Number of published blocks (IPv4 + IPv6) it is verified against: 0 = none published.
					'range_count'    => $ranges ? self::range_count( $group ) : 0,
				),
				$rate_for( $sig )
			);
		}
		foreach ( ( new CustomBotRules() )->all() as $rule ) {
			$rule['origin'] = 'custom';
			if ( 'verified' === ( $rule['type'] ?? '' ) ) {
				$rule = array_merge( $rule, $rate_for( (string) ( $rule['signature'] ?? '' ) ) );
				// A custom rule has no published ranges; only its own trusted suffixes or IP ranges make it
				// verifiable (KAN-153).
				$rule['verification'] = self::verification_kind( (bool) CustomBotRules::ranges_of( $rule ), (bool) CustomBotRules::suffixes_of( $rule ) );
				// Both lists always present, whatever version stored the rule; `trusted_suffix` stays the older text.
				$rule['trusted_suffixes'] = CustomBotRules::suffixes_of( $rule );
				$rule['trusted_ranges']   = CustomBotRules::ranges_of( $rule );
				$rule['trusted_suffix']   = implode( ', ', $rule['trusted_suffixes'] );
			}
			$items[] = $rule;
		}

		return $this->ok( array( 'items' => $items ) );
	}

	/**
	 * How a bot rule can be verified, for the Bot Rules list: `range_dns` (published IP ranges and
	 * reverse DNS), `range`, `dns`, or `none` (recognised and never blocked, but nothing can confirm
	 * a claim, so it never earns the verified-bot rate tier).
	 *
	 * @param bool $has_ranges   Published IP ranges exist for the bot.
	 * @param bool $has_suffixes A trusted reverse-DNS suffix exists for the bot.
	 */
	private static function verification_kind( bool $has_ranges, bool $has_suffixes ): string {
		if ( $has_ranges ) {
			return $has_suffixes ? 'range_dns' : 'range';
		}
		return $has_suffixes ? 'dns' : 'none';
	}

	/**
	 * Set or clear a per-signature rate-limit override — applies to any verified signature,
	 * builtin or custom, since the override lives in a flat `bot_rate_overrides` settings map
	 * keyed by signature rather than inside either bot-rules storage location. Pass `requests`
	 * and `window` to set an override, or omit both (or pass `clear: true`) to remove it and
	 * fall back to the shared bot_verify_requests/window default.
	 */
	public function set_bot_rate_limit( WP_REST_Request $request ) {
		$signature = strtolower( trim( (string) $request->get_param( 'signature' ) ) );
		if ( '' === $signature ) {
			return $this->fail( 'loyalsec_bad_request', __( 'Missing signature.', 'loyal-security' ), 422 );
		}

		$overrides = (array) $this->settings()->get( 'firewall', 'bot_rate_overrides', array() );

		if ( $request->get_param( 'clear' ) ) {
			unset( $overrides[ $signature ] );
		} else {
			$requests = (int) $request->get_param( 'requests' );
			$window   = (int) $request->get_param( 'window' );
			if ( $requests <= 0 || $window <= 0 ) {
				return $this->fail( 'loyalsec_bad_request', __( 'requests and window must both be positive numbers.', 'loyal-security' ), 422 );
			}
			$overrides[ $signature ] = array( 'requests' => $requests, 'window' => $window );
		}

		$this->settings()->update_module( 'firewall', array( 'bot_rate_overrides' => $overrides ) );

		$firewall = Plugin::instance()->module( 'firewall' );
		if ( $firewall instanceof FirewallModule ) {
			$firewall->write_waf_config();
		}
		return $this->ok( array( 'signature' => $signature, 'override' => $overrides[ $signature ] ?? null ) );
	}

	/**
	 * Add (or replace, by signature) a site-local bot rule. `type: verified` with trusted DNS suffixes
	 * (`trusted_suffixes`, see BotVerifier) and/or trusted IP ranges (`trusted_ranges`, matched at once) is
	 * verifiable; without either it's still always trusted (never blocked) but never earns the bonus rate
	 * tier, since nothing confirms the claim — see BotBlocker::verified_bot_signature()'s docblock.
	 */
	public function add_bot_rule( WP_REST_Request $request ) {
		$signature = strtolower( trim( (string) $request->get_param( 'signature' ) ) );
		$type      = (string) $request->get_param( 'type' );
		$note      = sanitize_text_field( (string) $request->get_param( 'note' ) );

		if ( '' === $signature || ! in_array( $type, array( 'verified', 'blocked' ), true ) ) {
			return $this->fail( 'loyalsec_bad_request', __( 'A signature and a valid type (verified or blocked) are required.', 'loyal-security' ), 422 );
		}

		// What the rule trusts (KAN-153): DNS suffixes and IP ranges, each a list, validated here whatever
		// the browser already checked. An older client sends the single `trusted_suffix` text: its entries are
		// read as suffixes, except an IP address or range, which goes to the range list.
		$suffixes = array();
		$ranges   = array();
		if ( 'verified' === $type ) {
			$legacy = $request->get_param( 'trusted_suffix' );
			$parsed = BotTrust::parse(
				$request->get_param( 'trusted_suffixes' ),
				$request->get_param( 'trusted_ranges' ),
				rest_sanitize_boolean( $request->get_param( 'confirm_wide' ) ), // The text "false" is false, not confirmed.
				is_scalar( $legacy ) ? (string) $legacy : null
			);
			if ( ! $parsed['ok'] ) {
				return new WP_Error(
					$parsed['confirmable'] ? 'loyalsec_confirm_wide' : 'loyalsec_invalid_trust',
					(string) $parsed['errors'][0]['message'],
					array(
						'status'      => 422,
						'errors'      => $parsed['errors'],
						'confirmable' => $parsed['confirmable'],
					)
				);
			}
			$suffixes = $parsed['suffixes'];
			$ranges   = $parsed['ranges'];
		}

		$rule = array(
			'id'               => sanitize_title( $signature ),
			'signature'        => $signature,
			'type'             => $type,
			// The older single text field is still written (the suffixes joined), so a reader from before the lists keeps working.
			'trusted_suffix'   => implode( ', ', $suffixes ),
			'trusted_suffixes' => $suffixes,
			'trusted_ranges'   => $ranges,
			'note'             => $note,
			'enabled'          => true,
			'source'           => 'custom',
		);

		( new CustomBotRules() )->add( $rule );

		$firewall = Plugin::instance()->module( 'firewall' );
		if ( $firewall instanceof FirewallModule ) {
			$firewall->write_waf_config();
		}

		$rule['origin'] = 'custom';
		return $this->ok( array( 'item' => $rule ) );
	}

	/**
	 * Number of published blocks (IPv4 and IPv6) of a bot group, for the Bot Rules list.
	 *
	 * @param string $group Group id.
	 */
	private static function range_count( string $group ): int {
		return BotRangeBrowser::counts( $group )['total'];
	}

	/**
	 * The published IP ranges a built-in bot is verified against (the "View ranges" screen): the counts, when
	 * the data was last refreshed, where the operator publishes it, and one filtered page of blocks. Read-only.
	 * `signature` is the bot's token, `search` an IP address (shows the block that holds it) or part of a block,
	 * `offset` / `per_page` the page (at most 200 blocks).
	 */
	public function bot_ranges( WP_REST_Request $request ) {
		$signature = strtolower( trim( (string) $request->get_param( 'signature' ) ) );
		$view      = BotRangeBrowser::for_token(
			$signature,
			(string) $request->get_param( 'search' ),
			(int) $request->get_param( 'offset' ),
			$request->get_param( 'per_page' ) ? (int) $request->get_param( 'per_page' ) : BotRangeBrowser::DEFAULT_PER_PAGE
		);
		if ( null === $view ) {
			return $this->fail( 'loyalsec_not_found', __( 'Not a built-in bot.', 'loyal-security' ), 404 );
		}
		return $this->ok( $view );
	}

	/**
	 * Enable/disable a bot rule without deleting it. A rule with a local (CustomBotRules) record
	 * toggles there. A builtin signature with no local record has nothing to toggle there, so
	 * "disabling" it instead adds/removes it from the `disabled_builtin_bots` settings override —
	 * mirrors toggle_virtual_patch()'s exact builtin-vs-local branching.
	 */
	public function toggle_bot_rule( WP_REST_Request $request ) {
		$id      = (string) $request->get_param( 'id' );
		$enabled = (bool) $request->get_param( 'enabled' );
		if ( '' === $id ) {
			return $this->fail( 'loyalsec_bad_request', __( 'Missing rule id.', 'loyal-security' ), 422 );
		}

		$custom = new CustomBotRules();
		if ( $custom->exists( $id ) ) {
			$custom->set_enabled( $id, $enabled );
		} elseif ( in_array( $id, BotSignatures::GOOD_AGENTS, true ) ) {
			$disabled = array_map( 'strtolower', (array) $this->settings()->get( 'firewall', 'disabled_builtin_bots', array() ) );
			$disabled = array_values( array_diff( $disabled, array( $id ) ) );
			if ( ! $enabled ) {
				$disabled[] = $id;
			}
			$this->settings()->update_module( 'firewall', array( 'disabled_builtin_bots' => $disabled ) );
		} else {
			return $this->fail( 'loyalsec_not_found', __( 'Bot rule not found.', 'loyal-security' ), 404 );
		}

		$firewall = Plugin::instance()->module( 'firewall' );
		if ( $firewall instanceof FirewallModule ) {
			$firewall->write_waf_config();
		}
		return $this->ok( array( 'id' => $id, 'enabled' => $enabled ) );
	}

	/**
	 * Permanently remove a site-local bot rule. Builtin signatures aren't deletable (there's
	 * nothing local to delete) — disable them via toggle_bot_rule() instead.
	 */
	public function delete_bot_rule( WP_REST_Request $request ) {
		$id = (string) $request->get_param( 'id' );
		if ( '' === $id ) {
			return $this->fail( 'loyalsec_bad_request', __( 'Missing rule id.', 'loyal-security' ), 422 );
		}

		if ( ! ( new CustomBotRules() )->remove( $id ) ) {
			return $this->fail( 'loyalsec_not_found', __( 'Bot rule not found (builtin rules can be disabled but not removed).', 'loyal-security' ), 404 );
		}

		$firewall = Plugin::instance()->module( 'firewall' );
		if ( $firewall instanceof FirewallModule ) {
			$firewall->write_waf_config();
		}
		return $this->ok( array( 'id' => $id, 'deleted' => true ) );
	}
}
