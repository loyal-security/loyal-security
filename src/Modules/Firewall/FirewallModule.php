<?php
/**
 * Firewall module — Standard-Mode orchestrator + WAF config management.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Firewall;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Core\AbstractModule;
use LoyalSecurity\Modules\Audit\EventCatalog;
use LoyalSecurity\Modules\Csp\CspLimits;
use LoyalSecurity\Modules\Csp\CspModule;
use LoyalSecurity\Modules\Csp\CspReportSpool;
use LoyalSecurity\Waf\BotSignatures;
use LoyalSecurity\Waf\Kernel;
use LoyalSecurity\Waf\Logger as WafLogger;
use LoyalSecurity\Waf\RequestContext;
use LoyalSecurity\Waf\SignatureSet;
use LoyalSecurity\Waf\VirtualPatch;

/**
 * Coordinates all network-defence engines. In Standard Mode it runs the shared WAF kernel
 * (plus rate-limit, brute-force, DDoS, bot, geo and virtual-patch checks) on `init`. In
 * Optimized Mode the prepend handles request inspection; this module then only manages
 * config, bans, login protection, and reconciles the prepend's event log into the database.
 */
class FirewallModule extends AbstractModule {

	/**
	 * Since 1.5.0, events reconciled from the pre-WordPress firewall's log fire
	 * `loyalsec_event_logged` like every other event. Add-ons that used to read those rows from
	 * the table themselves can check this constant and stop, so nothing is handled twice.
	 */
	public const PREPEND_EVENTS_FIRE_HOOK = true;

	/** Most pre-WordPress events imported into the audit table per run (once a minute). */
	public const RECONCILE_BATCH = 1000;

	/** Seconds one reconcile run may spend importing a backlog. */
	public const RECONCILE_BUDGET = 5.0;

	/** Recurring WP-Cron event that imports pre-WordPress events (every 5 minutes). */
	public const RECONCILE_CRON = 'loyalsec_cron_reconcile_waf';

	private ?BanStore $bans = null;
	private ?IpResolver $ip = null;

	/** Request-scoped cache for is_optimized_active() (null = not yet computed). */
	private ?bool $optimized_active = null;

	/**
	 * Whether this request is a REST call carrying HTTP Basic credentials (an application
	 * password or a WooCommerce API key). WordPress checks those only once the REST API loads,
	 * after `init`, so a block decided on `init` waits for them (see defer_block()).
	 */
	private bool $defer_eligible = false;

	/** A block postponed until the request's credentials are known: [type, context, status]. */
	private ?array $deferred = null;

	public function id(): string {
		return 'firewall';
	}

	public function title(): string {
		return __( 'Firewall & Network Defense', 'loyal-security' );
	}

	public function default_settings(): array {
		return array(
			'enabled'               => true,
			'detection_only'        => false,
			'threshold'             => 12,
			'block_status'          => 403,
			'whitelist_admins'      => true,
			// Automatically add admin IPs to ip_whitelist on login so they can
			// never lock themselves out via DDoS/rate-limit bans.
			'auto_whitelist_admins' => true,
			'trust_proxy'           => false,
			'trusted_proxies'       => array(),
			// Believe Cloudflare's CF-Connecting-IP, but only from Cloudflare's published edge
			// ranges (Ip::CLOUDFLARE_RANGES). Safe on sites not behind Cloudflare: their visitors
			// never connect from those ranges, so nothing changes for them.
			'trust_cloudflare'      => true,
			// Show "IP Geolocation by DB-IP" on the page a visitor sees when a country rule blocks
			// them. Off by default: WordPress.org does not allow credit links on the public site
			// unless the site owner turns them on. DB-IP's licence asks for the link on pages that
			// use its data, so the setting's help explains that (see data/geo/NOTICE.txt).
			'geo_credit_on_block_page' => false,
			'disabled_rules'        => array(),
			'allow_params'          => array(),

			// Per-id override for a bundled/feed virtual-patch rule that has no local
			// (CustomVirtualPatches) record — see FirewallModule::set_virtual_patch_disabled().
			'disabled_virtual_patches' => array(),

			// Rate limiting.
			'rate_limit_enabled'  => true,
			'rate_limit_requests' => 240,
			'rate_limit_window'   => 60,

			// Query-cardinality limiter — catches a bot walking many distinct filter/search
			// combinations on a faceted-search or archive page (WooCommerce, directories), a
			// pattern the plain request-rate limiter above misses since each individual
			// combination might only be requested once. The default threshold is deliberately
			// generous: legitimate faceted-search browsing (a real shopper clicking through a
			// few filters) stays well under it, while enumeration abuse typically produces many
			// times this in the same window. Only page views count: AJAX, REST, form posts,
			// signed-in users and tracking-only query strings (utm_*, gclid, fbclid) do not.
			'query_cardinality_enabled' => true,
			'query_cardinality_max'     => 120,
			'query_cardinality_window'  => 600,

			// Filter cap (KAN-206) — refuses a page view that asks for more filter terms at once
			// than a person ticking boxes would (`?filter_color=red,blue&filter_size=m` asks for
			// 3). It does not care how many addresses a bot spreads over, which is what the
			// per-address limits above cannot see. The default is far above what shoppers use; the
			// settings page shows this site's own usage so the owner can tighten it with data.
			'filter_cap_enabled' => true,
			'filter_cap_max'     => 24,

			// Campaign watch (KAN-206) — counts filtered page views per page and per client
			// fingerprint (what an HTTP library sets, not the address or User-Agent), so the owner
			// (and Sentinel) can see a filter walk spread over many addresses and limit it with a
			// campaign rule. Counting only; nothing is limited until a rule exists.
			'campaign_watch_enabled' => true,

			// Brute force.
			'bruteforce_max'                   => 5,
			'bruteforce_window'                => 600,
			'bruteforce_lockout'               => 1800,
			'bruteforce_escalation_enabled'    => true,
			'bruteforce_escalation_multiplier' => 2,
			'bruteforce_escalation_cap'        => DAY_IN_SECONDS,
			'bruteforce_escalation_window'     => WEEK_IN_SECONDS,

			// DDoS burst shield. Burst/window model legitimate per-IP behaviour (a real browser
			// loads a page with a handful of PHP hits, not dozens a second), so a spike well above
			// it is a flood. Defaults are spec-aware: DdosCapacity tightens them on low-worker
			// hosts so the ban fires before the pool collapses, and never loosens them on large
			// ones (a big machine is not a licence to absorb a flood). Enforced in both modes.
			'ddos_enabled'                     => true,
			// Real customers behind a busy address are throttled, not banned, for a burst (KAN-217); see Waf\Impact.
			'response_scaling_enabled'         => true,
			// The browser check a busy address with medium impact is asked instead of being banned (KAN-218): off, shadow
			// (only counted: the event says what it would have done) or on.
			'challenge_mode'                   => 'shadow',
			// Checkout protection on WooCommerce (KAN-289, see CheckoutGuard): off, shadow (only counted: the log says when an
			// address would have been paused) or on. In this release `on` still only counts; the pause comes with KAN-290.
			'checkout_guard_mode'              => 'shadow',
			// Password guessing spread over many addresses (see LoginStuffing): off, shadow (watch only) or on.
			'login_stuffing_mode'              => 'shadow',
			'ddos_burst'                       => 60,
			'ddos_window'                      => 10,
			'ddos_ban'                         => 900,
			// Temporary escalating ban: a repeat offender inside ddos_escalation_window is banned
			// for base x multiplier^(offences-1), capped at ddos_escalation_cap.
			'ddos_escalation_enabled'          => true,
			'ddos_escalation_multiplier'       => 2,
			'ddos_escalation_cap'              => DAY_IN_SECONDS,
			'ddos_escalation_window'           => WEEK_IN_SECONDS,
			// Also refuse banned addresses at the web server (.htaccess on Apache/LiteSpeed, an
			// include-ready deny snippet on nginx), so a ban costs no PHP worker at all. Opt-in:
			// it writes to the site-root .htaccess (with a self-test and automatic revert).
			'webserver_ban'                    => false,

			// Bots.
			'block_empty_ua'      => false,
			'custom_bad_agents'   => array(),
			// Opt-in: generic HTTP libraries (curl, python-requests, Go) carry payment webhooks
			// and integrations, and SEO crawlers are tools many owners use on their own site.
			'block_http_clients'  => false,
			'block_seo_crawlers'  => false,

			// Verified bots (Googlebot, Bingbot, Facebook's crawler, etc.) — a claimed match is
			// forward-DNS-verified off the request path (see BotVerifier), then earns this more
			// generous rate-limit tier at step 5 instead of the everyday visitor limit above.
			'bot_verify_enabled'  => true,
			'bot_verify_requests' => 600,
			'bot_verify_window'   => 60,
			'bot_verify_ttl_days' => 30,
			// Builtin GOOD_AGENTS signatures the admin has removed trust from (see
			// CustomBotRules for the admin-added layer on top of this bundled baseline) — not
			// deleted, since it's not this site's data to delete, just excluded from the
			// trusted/verified-bot treatment.
			'disabled_builtin_bots' => array(),
			// Per-signature rate-limit overrides — `{ [signature]: {requests, window} }` — for a
			// verified bot that should get a tighter or looser tier than the shared
			// bot_verify_requests/window default. Applies to builtin and custom signatures alike;
			// absence of a key means "use the default". Set from the Bot Rules UI.
			'bot_rate_overrides'    => array(),

			// Public "Protected by" trust badge — opt-in (defaults off) since it's the one thing
			// this module renders on the site's own public-facing pages rather than just
			// wp-admin. Once enabled it defaults to a floating corner widget (no shortcode
			// needed, the same "just appears" pattern as a cookie-consent banner) — floating can
			// be switched off independently to fall back to shortcode-only manual placement. See
			// TrustBadge::render() / maybe_render_floating().
			'trust_badge_enabled'   => false,
			'trust_badge_floating'  => true,
			'trust_badge_position'  => 'bottom-right', // bottom-right | bottom-left.
			'trust_badge_style'     => 'dark', // dark | light — floating widget only; the shortcode has its own per-placement `style` attribute.

			// Geo.
			'geo_mode'            => 'off', // off | allow | block.
			'geo_countries'      => array(),

			// Virtual patching.
			'virtual_patching'    => true,

			// Explicit IP whitelist — these IPs bypass all checks including active bans.
			// Manually managed via the Settings UI; never auto-pruned.
			'ip_whitelist'        => array(),

			// Auto-added admin IPs (auto_whitelist_admins), stored as ip => last-seen epoch so
			// they can be aged out (TTL) and capped. Kept SEPARATE from ip_whitelist so the
			// admin's manual list is never touched by the auto-whitelist bookkeeping, and so this
			// self-maintaining set can't grow without bound. See maybe_whitelist_admin_ip().
			'auto_whitelist_ips'  => array(),

			// AJAX actions the admin has confirmed as legitimate (false-positive suppression).
			'ajax_action_whitelist' => array(),

		) + self::limit_defaults();
	}

	/**
	 * The default of every limit in {@see FirewallLimits}. The settings route only saves a key that exists in the module's
	 * defaults, so a limit missing here cannot be changed from the screen (the save is refused). The ones above that were
	 * always in the array keep their own line; the rest (the customer-protection limits, KAN-217 and KAN-218) come from here,
	 * so a new limit can never be added to the class and forgotten here.
	 *
	 * @return array<string, int>
	 */
	private static function limit_defaults(): array {
		$out = array();
		foreach ( FirewallLimits::FIELDS as $key => $field ) {
			$out[ $key ] = $field[0];
		}
		return $out;
	}

	public function register_hooks(): void {
		// Public "Protected by" trust badge shortcode — always registered (not license/settings
		// gated), same reasoning as BotVerifier's cron: a lightweight, always-available utility.
		( new TrustBadge() )->register_hooks();

		// Which addresses real customers have been seen behind (signed-in visits, orders), so the burst shield can throttle
		// such an address instead of banning it (KAN-217).
		ImpactSignals::register_hooks();
		// Payment outcomes of WooCommerce checkouts per address and shop-wide (card testing), WooCommerce only (KAN-289). A
		// missing file must not take the rest of the firewall's hooks with it.
		if ( class_exists( CheckoutGuard::class ) ) {
			CheckoutGuard::register_hooks();
		}
		PrivacyText::register_hooks();

		// Keep the WAF config file in sync whenever settings change.
		add_action( 'update_option_' . LOYALSEC_OPTION_SETTINGS, array( $this, 'write_waf_config' ) );
		add_action( 'add_option_' . LOYALSEC_OPTION_SETTINGS, array( $this, 'write_waf_config' ) );

		// The exported config also carries an installed-plugins snapshot for the prepend's
		// virtual-patch engine (get_plugins() isn't available pre-WordPress) — refresh it
		// whenever that snapshot could go stale, not just on settings save.
		add_action( 'activated_plugin', array( $this, 'write_waf_config' ) );
		add_action( 'deactivated_plugin', array( $this, 'write_waf_config' ) );
		add_action( 'upgrader_process_complete', array( $this, 'write_waf_config_after_upgrade' ) );

		// Keep the deployed Optimized-Mode bundle (uploads/loyal-security/waf-kernel/) in sync
		// with this plugin's own WAF kernel source whenever it could have changed. `init` is the
		// primary trigger, not these three — see maybe_resync_deployed_kernel()'s docblock for why.
		add_action( 'activated_plugin', array( $this, 'maybe_resync_deployed_kernel' ) );
		add_action( 'deactivated_plugin', array( $this, 'maybe_resync_deployed_kernel' ) );
		add_action( 'upgrader_process_complete', array( $this, 'maybe_resync_deployed_kernel' ) );

		// A synced 'waf' or 'patches' feed dataset doesn't need a config rewrite for its rules
		// (the prepend reads the feed cache file directly at request time), but the config is
		// still regenerated here to keep the installed-plugins snapshot and settings in lockstep
		// with each sync.
		add_action( 'loyalsec_feed_dataset_updated', array( $this, 'maybe_resync_waf_config' ), 10, 2 );

		// Drain pre-WordPress WAF events into the audit table (throttled).
		// The import runs after the response (shutdown) or on WP-Cron, not while a page is built.
		add_action( 'init', array( $this, 'queue_reconcile' ), 99 );
		add_action( self::RECONCILE_CRON, array( $this, 'reconcile_prepend_log' ) );

		// Mark this site's requests to itself (WP-Cron, Site Health, loopback checks) so the
		// firewall can tell them from visitors even when they leave and come back through a
		// CDN or NAT with an address the server cannot see as its own.
		add_filter( 'http_request_args', array( $this, 'mark_loopback_request' ), 10, 2 );

		// Primary trigger for keeping the deployed Optimized-Mode bundle in sync — see
		// maybe_resync_deployed_kernel()'s docblock for why this, not the lifecycle hooks above,
		// is what this project's actual update workflow depends on.
		add_action( 'init', array( $this, 'maybe_resync_deployed_kernel' ) );

		// Next self-test of an Optimized Mode deploy that is not confirmed yet (see
		// PrependInstaller::run_check()).
		add_action( \LoyalSecurity\Setup\PrependInstaller::VERIFY_HOOK, array( $this, 'run_prepend_check' ) );

		// Rate-file GC piggybacks on the ban GC cron.
		add_action( \LoyalSecurity\Core\Cron::GC_BANS, array( $this, 'gc' ) );

		// Campaign rules live in the firewall config (Optimized Mode reads nothing else).
		add_action( 'loyalsec_campaign_rules_changed', array( $this, 'write_waf_config' ) );

		// Web-server ban block (opt-in): mirror the active ban list into .htaccess / an nginx
		// snippet so a banned address is refused before PHP runs. Rebuilt on every ban change and
		// on a settings save (turning the feature on or off); gc() also rebuilds it to drop expiries.
		add_action( 'loyalsec_ban_added', array( $this, 'refresh_webserver_bans' ), 20, 0 );
		add_action( 'loyalsec_ban_removed', array( $this, 'refresh_webserver_bans' ), 20, 0 );
		add_action( 'loyalsec_bans_bulk_written', array( $this, 'refresh_webserver_bans' ), 20, 0 ); // Once after a bulk write (KAN-164).
		add_action( 'update_option_' . LOYALSEC_OPTION_SETTINGS, array( $this, 'refresh_webserver_bans' ), 20, 0 );

		// Auto-whitelist admins on login so they can never lock themselves out.
		add_action( 'wp_login', array( $this, 'maybe_whitelist_admin_ip' ), 10, 2 );
	}

	public function boot(): void {
		$this->bans = new BanStore();
		$this->ip   = new IpResolver( $this->settings() );

		// Login brute-force protection (also gates banned IPs at the auth layer).
		( new BruteForce( $this->settings(), $this->bans, $this->ip, $this->logger() ) )->register_hooks();
		// Password guessing spread over many addresses: watched, and verification asked for a while.
		if ( class_exists( LoginStuffing::class ) ) {
			( new LoginStuffing( $this->settings(), $this->ip, $this->logger() ) )->register_hooks();
		}

		// Background bot-verification cron — unconditional, regardless of WAF mode (see the
		// class docblock: a site running Optimized Mode never executes inspect_request() below,
		// so this is the only place verification can live for every install).
		( new BotVerifier( $this->settings() ) )->register_hooks();

		// Standard-Mode request inspection runs on init (after the current user is known,
		// so trusted admins can be whitelisted). Optimized Mode does this in the prepend.
		if ( ! $this->is_optimized_active() ) {
			add_action( 'init', array( $this, 'inspect_request' ), 1 );
		}

		// Remember untrusted proxies from visitors' requests, not only the admin's (KAN-227).
		add_action( 'init', array( $this, 'observe_proxy_peer' ), 2 );

		// A block on a REST call with Basic credentials waits until WordPress has checked them
		// (both modes: the prepend hands such blocks over the same way).
		add_filter( 'rest_authentication_errors', array( $this, 'resolve_deferred_block' ), 200 );
		add_action( 'wp', array( $this, 'resolve_deferred_block' ), 0 );
		$this->adopt_prepend_deferral();

		// The signed cookie that lets the pre-WordPress firewall recognise trusted users.
		( new TrustCookie( $this->settings() ) )->register_hooks();

		// require_auth virtual-patch rules ("block this route unless authenticated") can only
		// ever be enforced once WordPress knows who's logged in — unlike every other check,
		// that's not something Optimized Mode's pre-WordPress prepend can ever decide for
		// itself, no matter how the prepend evolves (VirtualPatch::evaluate() deliberately
		// skips require_auth rules everywhere — see match_auth_gate()). So this hook is
		// registered unconditionally, in BOTH modes: in Standard Mode inspect_request() never
		// touches these rules either, so this is their only enforcement path there too — not
		// just Optimized Mode's. Cheap when no such rules exist (one early-out array_filter).
		add_action( 'init', array( $this, 'enforce_auth_gate' ), 1 );
	}

	/**
	 * Record this request's peer when it is a proxy that is not trusted ({@see ProxyPeerWatch}).
	 * Fail-open: a problem here must never affect the request.
	 */
	public function observe_proxy_peer(): void {
		try {
			ProxyPeerWatch::observe_request( $this->ip, $this->settings() );
		} catch ( \Throwable $e ) {
			\LoyalSecurity\Support\Debug::log( 'Proxy peer watch failed: ' . $e->getMessage() );
		}
	}

	/**
	 * Whether the Optimized-Mode prepend is deployed AND can actually inspect this request.
	 *
	 * Fail-SAFE: it is not enough for the mode to be 'optimized' and the prepend marker to be
	 * defined — the prepend itself is fail-open, so if its config points at paths that don't
	 * exist on this filesystem (e.g. stale Windows paths copied from a dev box) it silently
	 * passes every request. In that case the prepend defines LOYALSEC_WAF_PREPEND but inspects
	 * nothing; if we also skipped registering the Standard `init` inspector the site would have
	 * ZERO inspection. So we only treat Optimized as active when the prepend's config resolves
	 * to a readable signatures file (and an existing src dir) here. Otherwise we report false,
	 * and boot() registers the Standard inspector as a fallback — the site is never silent.
	 *
	 * Result is cached for the request (one is_readable check).
	 */
	private function is_optimized_active(): bool {
		if ( null !== $this->optimized_active ) {
			return $this->optimized_active;
		}

		$active = false;
		if ( 'optimized' === \LoyalSecurity\Setup\PrependInstaller::local_mode() && defined( 'LOYALSEC_WAF_PREPEND' ) ) {
			$active = $this->prepend_can_inspect();
		}

		$this->optimized_active = $active;
		return $active;
	}

	/**
	 * Verify the prepend's config resolves to inspectable paths on THIS filesystem.
	 *
	 * Reads `prepend/waf-config.php` and confirms its `signatures_file` is readable and its
	 * `src_dir` is a directory — mirroring the prepend's own guard. Any miss (no config,
	 * unreadable, stale paths) means the prepend cannot inspect, so Optimized is not active.
	 */
	private function prepend_can_inspect(): bool {
		$config_file = $this->waf_config_path();
		if ( ! is_readable( $config_file ) ) {
			return false;
		}

		try {
			$config = include $config_file;
		} catch ( \Throwable $e ) {
			return false;
		}

		if ( ! is_array( $config ) ) {
			return false;
		}

		$signatures = isset( $config['signatures_file'] ) ? (string) $config['signatures_file'] : '';
		$src_dir    = isset( $config['src_dir'] ) ? (string) $config['src_dir'] : '';

		return '' !== $signatures && is_readable( $signatures )
			&& '' !== $src_dir && is_dir( $src_dir );
	}

	/* -------------------------- Admin auto-whitelist ---------------------------- */

	/**
	 * When an administrator logs in, remember their current IP (so a DDoS/rate-limit burst can
	 * never lock them out) and lift any active ban on it. The auto-added set is aged out and
	 * capped so it can never grow without bound — unlike the previous implementation, which
	 * appended one permanent entry per admin per (dynamic) IP into ip_whitelist forever, each
	 * bypassing ALL checks including bans, and rewrote the prepend config on every single login.
	 *
	 * @param string   $user_login Username (unused).
	 * @param \WP_User $user       The logged-in user object.
	 */
	public function maybe_whitelist_admin_ip( string $user_login, \WP_User $user ): void {
		if ( ! $this->setting( 'auto_whitelist_admins', true ) ) {
			return;
		}
		if ( ! user_can( $user, 'manage_options' ) ) {
			return;
		}

		$resolver = new IpResolver( $this->settings() );
		$ip       = $resolver->current();
		if ( ! $ip ) {
			return;
		}

		// Always lift any active ban for this IP first (e.g. triggered by a DDoS burst from load
		// tests). Cheap and unconditional — independent of the whitelist bookkeeping below.
		$bans = new BanStore();
		if ( $bans->is_banned( $ip ) ) {
			$bans->remove( $ip, false ); // The plugin's own lift, not the owner's: no evidence about the limit that banned it.
		}

		// Auto-whitelist bookkeeping, gated so the common case (a returning admin from the same
		// IP) does NOT rewrite settings/the prepend config. Persisted only when the set or the
		// (throttled) timestamps actually change.
		// Never allowlist a proxy's address (a Cloudflare edge or a configured trusted proxy):
		// when the real client IP can't be resolved the admin appears as the proxy, and
		// allowlisting it would let every visitor routed through that proxy skip the firewall.
		if ( $resolver->is_proxy( $ip ) || \LoyalSecurity\Support\Ip::behind_unknown_proxy( $ip, \LoyalSecurity\Support\RequestVars::ip_headers() ) ) {
			return;
		}

		$auto    = (array) $this->setting( 'auto_whitelist_ips', array() );
		$ttl     = (int) apply_filters( 'loyalsec_auto_whitelist_ttl', 30 * DAY_IN_SECONDS );
		$cap     = max( 1, (int) apply_filters( 'loyalsec_auto_whitelist_max', 25 ) );
		$now     = time();
		$changed = false;

		if ( ! isset( $auto[ $ip ] ) ) {
			$auto[ $ip ] = $now;
			$changed     = true;
		} elseif ( ( $now - (int) $auto[ $ip ] ) > DAY_IN_SECONDS ) {
			// Refresh the last-seen stamp at most once a day so an active admin's IP never
			// expires, without a settings write on every page-load-triggered login.
			$auto[ $ip ] = $now;
			$changed     = true;
		}

		// Prune entries past the TTL.
		$cutoff = $now - $ttl;
		foreach ( $auto as $k => $ts ) {
			if ( (int) $ts < $cutoff ) {
				unset( $auto[ $k ] );
				$changed = true;
			}
		}

		// Cap to the most-recent N.
		if ( count( $auto ) > $cap ) {
			arsort( $auto );
			$auto    = array_slice( $auto, 0, $cap, true );
			$changed = true;
		}

		if ( $changed ) {
			// Single write; triggers write_waf_config() once via update_option_loyalsec_settings.
			$this->settings()->update_module( 'firewall', array( 'auto_whitelist_ips' => $auto ) );
		}
	}

	/**
	 * Whether the allowed-IP list (manual entries and the auto-added admin addresses) exempts this
	 * visitor, for code outside the module (checkout protection, KAN-289). False while the firewall
	 * module is off. See {@see whitelist_exempts()}.
	 *
	 * @param string $ip Client address as resolved by the plugin.
	 */
	public static function whitelists_address( string $ip ): bool {
		$firewall = \LoyalSecurity\Plugin::instance()->module( 'firewall' );
		return $firewall instanceof self && $firewall->whitelist_exempts( $ip );
	}

	/**
	 * Whether the allowed-IP list (exact entries and CIDR ranges) exempts this visitor.
	 *
	 * Never for an address that is not a real visitor's: the 0.0.0.0 fallback, or the internal
	 * address of a proxy that is not in Trusted proxies (every visitor shares it), so a range
	 * such as 10.0.0.0/16 cannot exempt the whole internet. Same rule as the Optimized Mode prepend.
	 *
	 * @param string $ip Client address as resolved by the plugin.
	 */
	private function whitelist_exempts( string $ip ): bool {
		if ( '' === $ip || '0.0.0.0' === $ip ) {
			return false;
		}
		if ( \LoyalSecurity\Support\Ip::behind_unknown_proxy( $ip, \LoyalSecurity\Support\RequestVars::ip_headers() ) ) {
			return false;
		}
		return \LoyalSecurity\Support\Ip::in_whitelist( $ip, $this->effective_ip_whitelist() );
	}

	/**
	 * The effective IP allowlist honoured by request inspection and baked into the prepend
	 * config: the admin's manual `ip_whitelist` plus every still-valid (non-expired) auto-added
	 * admin IP. Auto entries are filtered by TTL at read time too, so a lapsed one stops being
	 * trusted even before the next login prunes it from storage.
	 *
	 * @return string[]
	 */
	private function effective_ip_whitelist(): array {
		$manual = array_map( 'strval', (array) $this->setting( 'ip_whitelist', array() ) );

		$auto   = (array) $this->setting( 'auto_whitelist_ips', array() );
		$ttl    = (int) apply_filters( 'loyalsec_auto_whitelist_ttl', 30 * DAY_IN_SECONDS );
		$cutoff = time() - $ttl;
		$active = array();
		foreach ( $auto as $ip => $ts ) {
			if ( (int) $ts >= $cutoff ) {
				$active[] = (string) $ip;
			}
		}

		// Drop proxy addresses (Cloudflare edges, configured trusted proxies), including any
		// added before this check existed: each one carries many visitors' traffic, so an
		// allowlisted proxy lets all of them skip the firewall whenever the client IP is unresolved.
		// Entries in the canonical spelling ({@see \LoyalSecurity\Support\Ip::canonical()}), which
		// both modes compare the visitor's canonicalised address against: an allowlisted
		// 2001:DB8::1 must cover a visitor seen as 2001:db8::1.
		$resolver = new IpResolver( $this->settings() );
		$list     = array_filter(
			array_unique( array_map( array( \LoyalSecurity\Support\Ip::class, 'canonical_cidr' ), array_merge( $manual, $active ) ) ),
			static function ( $ip ) use ( $resolver ) {
				$ip = (string) $ip;
				if ( false === strpos( $ip, '/' ) ) {
					return ! $resolver->is_proxy( $ip );
				}
				// A range (KAN-159) that overlaps a proxy or CDN in front of the site is dropped for the same reason.
				return ! BanStore::is_proxy_address( substr( $ip, 0, (int) strpos( $ip, '/' ) ), $ip );
			}
		);
		return array_values( $list );
	}

	/** Header carrying the loopback key on this site's requests to itself. */
	public const LOOPBACK_HEADER = 'X-LoyalSec-Loopback';

	/** Option holding the secret loopback key. */
	private const LOOPBACK_OPTION = 'loyalsec_loopback_key';

	/**
	 * `http_request_args`: add the secret loopback key to requests this site makes to its own
	 * address, and to no other host.
	 *
	 * @param array  $args Request arguments.
	 * @param string $url  Request URL.
	 * @return array
	 */
	public function mark_loopback_request( $args, $url ) {
		if ( ! is_array( $args ) || ! is_string( $url ) ) {
			return $args;
		}
		$host = wp_parse_url( $url, PHP_URL_HOST );
		if ( ! is_string( $host ) || '' === $host ) {
			return $args;
		}
		$own = array_filter(
			array(
				wp_parse_url( home_url(), PHP_URL_HOST ),
				wp_parse_url( site_url(), PHP_URL_HOST ),
			)
		);
		if ( ! in_array( strtolower( $host ), array_map( 'strtolower', $own ), true ) ) {
			return $args;
		}
		if ( ! isset( $args['headers'] ) || ! is_array( $args['headers'] ) ) {
			$args['headers'] = array();
		}
		$args['headers'][ self::LOOPBACK_HEADER ] = $this->loopback_key();
		return $args;
	}

	/**
	 * The secret that marks this site's requests to itself (created on first use).
	 */
	private function loopback_key(): string {
		$key = (string) get_option( self::LOOPBACK_OPTION, '' );
		if ( 32 > strlen( $key ) ) {
			$key = wp_generate_password( 40, false, false );
			update_option( self::LOOPBACK_OPTION, $key, true );
		}
		return $key;
	}

	/**
	 * Whether the current request carries this site's loopback key.
	 */
	private function is_marked_loopback( RequestContext $req ): bool {
		$sent = (string) ( $req->headers[ strtolower( self::LOOPBACK_HEADER ) ] ?? '' );
		return '' !== $sent && hash_equals( $this->loopback_key(), $sent );
	}

	/**
	 * Addresses of this server beyond the ones each request reports itself (SERVER_ADDR), for
	 * setups where loopback requests arrive from another address, such as a public IP behind NAT.
	 *
	 * @return string[]
	 */
	private function server_ips(): array {
		$ips = array();
		foreach ( array( 'SERVER_ADDR', 'LOCAL_ADDR' ) as $key ) {
			$value = \LoyalSecurity\Support\RequestVars::text( $key );
			if ( '' !== $value && \LoyalSecurity\Support\Ip::is_valid( $value ) ) {
				$ips[] = $value;
			}
		}
		/**
		 * Filters the addresses treated as this server, which skip the firewall's rate and
		 * query-cardinality limits (bans and content checks still apply).
		 *
		 * @since 1.5.0
		 *
		 * @param string[] $ips IP addresses.
		 */
		$ips = (array) apply_filters( 'loyalsec_server_ips', $ips );
		return array_values( array_unique( array_filter( array_map( 'strval', $ips ), array( \LoyalSecurity\Support\Ip::class, 'is_valid' ) ) ) );
	}

	/**
	 * The filter cap actually enforced: the stored value kept between 4 and 500, so a mistyped
	 * setting can neither block ordinary shopping nor switch the cap off by accident.
	 *
	 * @param int $value Stored `filter_cap_max`.
	 */
	public static function filter_cap_limit( int $value ): int {
		return max( 4, min( 500, $value ) );
	}

	/**
	 * The campaign part of the firewall config: watch on/off, the pass key, the live rules.
	 *
	 * @return array{watch:bool,key:string,rules:array<int,array<string,mixed>>,known:array<string,string[]>}
	 */
	public function campaign_config(): array {
		$rules = ( new CampaignRuleStore() )->active();
		return array(
			'watch' => (bool) $this->setting( 'campaign_watch_enabled', true ),
			'key'   => TrustCookie::key(),
			'rules' => $rules,
			'known' => CampaignWatch::known( $rules ),
		);
	}

	/* -------------------------- Standard-Mode pipeline -------------------------- */

	/**
	 * Whether this is a command-line run (WP-CLI, a server cron script), not a web request.
	 * PHP_SAPI alone is not enough: WordPress Playground serves web requests through PHP's CLI
	 * SAPI, so checking only that left the firewall switched off there. A real command line
	 * has no HTTP request method.
	 */
	private static function is_command_line(): bool {
		return ( defined( 'WP_CLI' ) && WP_CLI )
			|| ( 'cli' === PHP_SAPI && '' === \LoyalSecurity\Support\RequestVars::text( 'REQUEST_METHOD' ) );
	}

	public function inspect_request(): void {
		if ( self::is_command_line() || wp_doing_cron() ) {
			return;
		}

		// Fail-safe: the WAF kernel classes live in src/Waf/. If those files weren't deployed
		// (e.g. a partial SFTP sync), skip inspection silently rather than fataling the site.
		if ( ! class_exists( RequestContext::class ) ) {
			return;
		}

		// The rest of this method is wrapped fail-open: a security plugin must never be the
		// thing that takes the whole site down. A missing/broken dependency anywhere below
		// (e.g. a partially-deployed src/Waf/ class) now logs and lets the request through
		// instead of fataling every single page load — this exact class of bug (an uncaught
		// Error from a missing class deep in this call chain) previously had no safety net past
		// the RequestContext check above. wp_die() in block()/maybe_block() still terminates the
		// script immediately via exit() either way — that's not a throwable, so it's unaffected.
		try {
			$this->inspect_request_unsafe();
		} catch ( \Throwable $e ) {
			\LoyalSecurity\Support\Debug::log( 'WAF inspection failed, failing open: ' . $e->getMessage() . ' in ' . $e->getFile() . ':' . $e->getLine() );
		}
	}

	/**
	 * The actual inspection pipeline — split out so {@see inspect_request()} can wrap it in a
	 * single fail-open try/catch.
	 */
	private function inspect_request_unsafe(): void {
		$ip    = $this->ip->current();
		$audit = (bool) $this->setting( 'detection_only', false );

		// Explicit IP whitelist bypasses all checks, including active bans (never for an
		// unresolved or proxy-shared address: see whitelist_exempts()).
		if ( $this->whitelist_exempts( $ip ) ) {
			return;
		}

		// Loopback requests (wp_remote_get/post server-to-self — the CSP scanner, backup
		// engine, setup probe, or a third-party plugin's own self-test tool) skip only the
		// *behavioural* checks below (bot/geo/ddos/rate-limit), which are prone to
		// false-positiving on legitimate automated internal callers. They do NOT skip the ban
		// check, virtual patching, or signature inspection: a request carrying an actual
		// malicious payload is just as dangerous bounced through localhost (e.g. an SSRF
		// vulnerability making the server request itself) as one arriving directly from the
		// internet — only the "looks abusive in volume/behaviour" signals are safe to relax for
		// a trusted internal caller. Was previously an unconditional early return, which meant
		// any loopback-originating request — attacker-driven SSRF included — bypassed the WAF
		// entirely.
		$remote_addr = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( (string) $_SERVER['REMOTE_ADDR'] ) ) : '';
		$is_loopback = in_array( $remote_addr, array( '127.0.0.1', '::1' ), true );

		// When the client IP can't be resolved it falls back to the shared sentinel 0.0.0.0.
		// Enforcing IP-keyed checks (bans, rate-limit, DDoS) against that sentinel would pool
		// every unresolved request into ONE bucket — one such request tripping a limit would
		// ban/throttle all of them. Skip the IP-keyed checks for an unresolved IP; the
		// content-based signature + virtual-patch inspection below still runs (it isn't IP-keyed).
		$ip_unresolved = ( '' === $ip || '0.0.0.0' === $ip );
		// Behind a proxy that is not in Trusted proxies every visitor shares the proxy's internal
		// address: that is no more a visitor's address than the sentinel is. (The plugin screens
		// show a notice asking the owner to add the proxy.)
		$ip_unresolved = $ip_unresolved || \LoyalSecurity\Support\Ip::behind_unknown_proxy( $ip, \LoyalSecurity\Support\RequestVars::ip_headers() );

		// Strip WordPress magic-quotes: this runs on `init`, after wp_magic_quotes() has
		// slashed GET/POST/COOKIE and $_SERVER['REQUEST_URI'], so the engine must inspect the
		// un-escaped client bytes or every quote-based payload (e.g. 1' OR '1'='1) bypasses it.
		// The Optimized-Mode prepend runs pre-WordPress on raw input and keeps the default false.
		[ $trust, $ranges ] = ( new IpResolver( $this->settings() ) )->trust();
		$req                = RequestContext::capture( $trust, $ranges, true );

		// Also this server's own address: loopback requests often arrive on it rather than on
		// 127.0.0.1 (and behind a CDN they come back through it with the server's address).
		// Only when the visitor is the direct peer, though: behind a trusted proxy on this server
		// (nginx in front of Apache, Varnish) every visitor arrives from 127.0.0.1, and treating
		// them all as the server itself switched the volume and bot checks off for everyone.
		$server_ips  = $this->server_ips();
		$is_loopback = ( $ip === $remote_addr && ( $is_loopback || $req->from_own_server( $server_ips ) ) )
			|| in_array( $ip, $server_ips, true )
			|| $this->is_marked_loopback( $req );

		// 1) Active bans are always enforced — even in audit mode. Bans represent explicit
		//    admin intent (manual ban or DDoS-shield response), not heuristic detections.
		//    Skipped only for an unresolved IP (would match a ban on the shared 0.0.0.0 sentinel).
		if ( ! $ip_unresolved && $this->bans->is_banned( $ip ) ) {
			$this->block( 'waf.ban.added', array( 'reason' => 'active_ban', 'ip' => $ip ), 403 );
		}

		// Trusted-user bypass for the remaining heuristic checks: administrators, and editors
		// who may post unfiltered HTML anyway (blocking an editor's embed protects nothing).
		if ( $this->setting( 'whitelist_admins', true ) && self::is_trusted_user() ) {
			return;
		}

		// REST calls with Basic credentials (application passwords, WooCommerce API keys) are
		// authenticated after `init`; a block for those waits until the user is known.
		$this->defer_eligible = $this->setting( 'whitelist_admins', true ) && $this->is_basic_auth_rest( $req );

		// Steps 2–7 all route through maybe_block(). In protect mode it calls block() and
		// terminates. In audit (detection_only) mode it logs the hit and returns, so every
		// subsequent check also runs and is logged — giving a complete picture of what would
		// have been blocked on a real request.

		// Steps 2–5 are behavioural/volume heuristics — skipped for loopback-originating
		// requests (see the note above `$is_loopback`) and for an unresolved IP (they all key on
		// the client IP). Steps 6–7 (content-based) always run.
		if ( ! $is_loopback && ! $ip_unresolved ) {
			// 2) Bad bots.
			$bot    = new BotBlocker( $this->settings() );
			$reason = $bot->evaluate( $req->user_agent, $ip );
			if ( $reason ) {
				$this->maybe_block( $audit, EventCatalog::WAF_BOT_BLOCK, array( 'reason' => $reason, 'ip' => $ip, 'user_agent' => $req->user_agent ), 403 );
			}
			// A cached, forward-confirmed verdict for a known-good crawler — never a live DNS
			// lookup (see BotBlocker::verified_bot_signature()) — earns the more generous rate
			// tier at step 5 below instead of the everyday visitor limit.
			$verified_bot = $bot->verified_bot_signature( $req->user_agent, $ip );

			// 3) Geo.
			$geo = new GeoBlocker( $this->settings() );

			$reason = $geo->evaluate( $ip, \LoyalSecurity\Support\RequestVars::geo_headers() );
			if ( $reason ) {
				$this->maybe_block( $audit, EventCatalog::WAF_GEO_BLOCK, array( 'reason' => $reason, 'ip' => $ip ), 403 );
			}

			// 4) DDoS burst.
			$ddos   = new DdosShield( $this->settings(), new RateLimiter(), $this->bans );
			$reason = $ddos->evaluate( $ip, array( 'verified_bot' => (bool) $verified_bot, 'pass' => is_user_logged_in(), 'request' => $req ) );
			if ( $reason ) {
				$ddos_ctx = array( 'reason' => $reason, 'ip' => $ip );
				if ( 0 === strpos( $reason, 'ddos_throttle' ) ) {
					$ddos_ctx['response'] = 'throttle';
				} elseif ( 0 === strpos( $reason, 'ddos_challenge' ) ) {
					$ddos_ctx['response'] = 'challenge';
				}
				if ( isset( $ddos->info['impact'] ) ) {
					$ddos_ctx['impact'] = (int) $ddos->info['impact'];
				}
				if ( ! empty( $ddos->info['would'] ) ) {
					// Shadow mode: the burst was answered as it always was, and this says what the browser check would have done.
					$ddos_ctx['would'] = (string) $ddos->info['would'];
				}
				if ( 0 === strpos( $reason, 'ddos_challenge' ) && ! $audit ) {
					$this->challenge_response( $req, $ddos_ctx );
				}
				$this->maybe_block( $audit, EventCatalog::WAF_DDOS, $ddos_ctx, 429 );
			}

			// 4b) An address the burst shield throttled instead of banning (real customers are probably behind it, KAN-217)
			//     gets a much tighter rate for a while. The option says whether any throttle is running, so a request pays
			//     nothing for this while none is.
			if ( $this->setting( 'response_scaling_enabled', true ) && (int) get_option( DdosShield::THROTTLE_UNTIL_OPTION, 0 ) > time() ) {
				if ( ( new \LoyalSecurity\Waf\FileStore( BanStore::storage_dir() ) )->is_throttled( $ip ) ) {
					$thr = ( new RateLimiter() )->hit( \LoyalSecurity\Support\Ip::canonical( $ip ) . '|thr', FirewallLimits::get( $this->settings(), 'throttle_requests' ), 60 );
					if ( ! empty( $thr['exceeded'] ) ) {
						$this->maybe_block( $audit, EventCatalog::WAF_RATE_LIMIT, array( 'count' => $thr['count'], 'ip' => $ip, 'throttled' => true ), 429 );
					}
				}
			}

			// 5) Steady-state rate limit — verified bots get their own, more generous tier
			//    instead of the everyday visitor limit (previously they got no concession at
			//    all once past step 2, so a legitimate high-crawl-rate Googlebot pass could be
			//    throttled identically to any other visitor).
			if ( $this->setting( 'rate_limit_enabled', true ) ) {
				if ( $verified_bot ) {
					// BotBlocker::rate_for(): a per-signature override (set from the Bot Rules UI)
					// wins — e.g. a custom bot the admin trusts less than Googlebot can get a tighter
					// tier without affecting anyone else's; then the ordinary visitor limit for the AI
					// crawler groups (BotSignatures `tier` normal: verified, but no concession); else the
					// flat bot_verify_requests/window default shared by every verified bot. The
					// Optimized-Mode config bakes the same answer per token (export_bot_rules()).
					list( $rl_limit, $rl_window ) = BotBlocker::rate_for( $this->settings(), $verified_bot );
				} else {
					$rl_limit  = FirewallLimits::get( $this->settings(), 'rate_limit_requests' );
					$rl_window = FirewallLimits::get( $this->settings(), 'rate_limit_window' );
				}
				$rl = ( new RateLimiter() )->hit( $ip, $rl_limit, $rl_window );
				if ( ! empty( $rl['exceeded'] ) ) {
					$this->maybe_block( $audit, EventCatalog::WAF_RATE_LIMIT, array( 'count' => $rl['count'], 'ip' => $ip, 'verified_bot' => $verified_bot ), 429 );
				}
			}

			// 5b) Query-cardinality limiter — distinct filter/search combinations, not request
			// volume (see FileStore::hit_distinct()'s docblock for why this is a separate check
			// from step 5's plain rate limit above).
			if ( $this->setting( 'query_cardinality_enabled', true ) && ! is_user_logged_in() ) {
				$signature = \LoyalSecurity\Waf\QueryCardinality::signature( $req, $this->rest_path_prefix() );
				if ( '' !== $signature ) {
					$qc = ( new \LoyalSecurity\Waf\FileStore( BanStore::storage_dir() ) )->hit_distinct(
						$ip,
						$signature,
						FirewallLimits::get( $this->settings(), 'query_cardinality_max' ),
						FirewallLimits::get( $this->settings(), 'query_cardinality_window' )
					);
					if ( ! empty( $qc['exceeded'] ) ) {
						$this->maybe_block( $audit, EventCatalog::WAF_QUERY_CARDINALITY, array( 'count' => $qc['count'], 'ip' => $ip, 'retry_after' => (int) ( $qc['retry'] ?? 60 ) ), 429 );
					}
				}
			}
		}

		// 5c) Filter cap (KAN-206) — too many filter terms in one page view, whoever sends it. Not
		// keyed on the address, so it also runs when the address is unresolved; signed-in users
		// and this server's own requests are never capped.
		$terms = $is_loopback ? 0 : \LoyalSecurity\Waf\QueryCardinality::filter_terms( $req, $this->rest_path_prefix() );
		if ( $terms > 0 ) {
			$fstore    = new \LoyalSecurity\Waf\FileStore( BanStore::storage_dir() );
			$signed_in = is_user_logged_in();
			$fstore->record_filter_terms( $terms );
			$cap = self::filter_cap_limit( (int) $this->setting( 'filter_cap_max', 24 ) );
			if ( ! $signed_in && $this->setting( 'filter_cap_enabled', true ) && $terms > $cap ) {
				$this->maybe_block( $audit, EventCatalog::WAF_FILTER_CAP, array( 'terms' => $terms, 'max' => $cap, 'ip' => $ip, 'path' => \LoyalSecurity\Waf\FilterCapPage::back_path( $req->path ) ), 403 );
			}

			// 5d) Campaign watch and rules (KAN-206) — filtered page views counted per page and per
			// client fingerprint; a live rule gives the unproven visitors of one page (and one
			// fingerprint) ONE shared budget across all addresses. A signed-in user is never in that
			// budget: each user has a budget of their own (one account shared by a botnet is still one
			// budget). Shadow rules only count what they would limit. A verified crawler (reverse DNS
			// or published ranges, step 2) is left out: its own rate tier already applies.
			$campaign = $this->campaign_config();
			if ( empty( $verified_bot ) && ( ! empty( $campaign['watch'] ) || ! empty( $campaign['rules'] ) ) ) {
				$verdict = \LoyalSecurity\Waf\CampaignRules::evaluate( $fstore, $req, $campaign, $signed_in ? get_current_user_id() : 0, ! $ip_unresolved );
				if ( 'limit' === $verdict['action'] ) {
					$this->maybe_block( $audit, EventCatalog::WAF_CAMPAIGN_LIMIT, array( 'rule' => (string) ( $verdict['rule']['id'] ?? '' ), 'family' => $verdict['family'], 'fingerprint' => $verdict['fingerprint'], 'ip' => $ip, 'retry_after' => 60 ), 429 );
				}
			}
		}

		// 6) Virtual patching — base rules merged with remote feed patches.
		if ( $this->setting( 'virtual_patching', true ) ) {
			$vp   = new VirtualPatch( $this->merged_virtual_patch_rules(), $this->installed_plugins_map() );
			$rule = $vp->evaluate( $req );
			if ( $rule ) {
				$this->maybe_block( $audit, EventCatalog::WAF_VIRTUAL_PATCH, array( 'rule' => $rule, 'ip' => $ip ), 403 );
			}
			// Rate-limit rules: the requests a rule covers are counted per address, and over the rule's
			// budget the address is answered 429 until its window frees up. Not for an unresolved address
			// (every such request would share one counter).
			if ( ! $ip_unresolved ) {
				$rstore = null;
				foreach ( $vp->match_rates( $req ) as $rr ) {
					$rstore = $rstore ?? new \LoyalSecurity\Waf\FileStore( BanStore::storage_dir() );
					$hit    = $rstore->hit_rule_rate( $rr['id'], $ip, $rr['limit'], $rr['window'] );
					if ( $hit['exceeded'] ) {
						$this->maybe_block( $audit, EventCatalog::WAF_RATE_LIMIT, array( 'rule' => $rr['id'], 'count' => $hit['count'], 'limit' => $rr['limit'], 'ip' => $ip, 'retry_after' => min( $rr['window'], 3600 ) ), 429 );
						break;
					}
				}
			}
		}

		// 7) Signature inspection — base ruleset merged with remote feed WAF rules.
		$kernel   = new Kernel(
			$this->merged_signature_set(),
			array(
				'threshold'      => (int) $this->setting( 'threshold', 12 ),
				'disabled_rules' => (array) $this->setting( 'disabled_rules', array() ),
				'allow_params'   => (array) $this->setting( 'allow_params', array() ),
				'site_host'      => $this->site_host(),
			)
		);
		$decision = $kernel->inspect( $req );
		if ( $decision->blocked ) {
			$ctx = array_merge( $decision->to_context(), array( 'ip' => $ip ) );
			$this->maybe_block( $audit, EventCatalog::WAF_BLOCK, $ctx, (int) $this->setting( 'block_status', 403 ) );
		} elseif ( $decision->score > 0 ) {
			/**
			 * An allowed-but-suspicious ("near miss") request: it scored on the WAF but stayed
			 * below the block threshold, so it is being let through. The bypass-telemetry module
			 * subscribes (only when the admin has opted in) to record an anonymized snapshot, so
			 * that if this request later proves to have planted malware we can report exactly what
			 * slipped past the firewall. No-op when nothing is listening.
			 *
			 * @since 1.2.0
			 *
			 * @param RequestContext $req      The captured request.
			 * @param Decision       $decision The WAF decision (score below threshold).
			 */
			do_action( 'loyalsec_waf_near_miss', $req, $decision );
		}
	}

	/**
	 * Enforces require_auth virtual-patch rules — "block this plugin's route unless the
	 * visitor is authenticated" — on every request, in both Standard and Optimized Mode alike.
	 *
	 * This exists as its own always-on hook, separate from inspect_request(), specifically
	 * because it needs `is_user_logged_in()`/`current_user_can()`, which require WordPress to
	 * be booted. The pre-WordPress prepend can never answer that question no matter how it
	 * evolves, so unlike every other virtual-patch rule (content-matched, evaluated pre-boot
	 * by the prepend in Optimized Mode) this class of rule is enforced here, post-boot, for
	 * every request regardless of which mode is otherwise handling everything else — the one
	 * deliberate exception to "Optimized Mode does the WAF work pre-boot."
	 */
	public function enforce_auth_gate(): void {
		if ( self::is_command_line() || wp_doing_cron() ) {
			return;
		}
		if ( ! class_exists( RequestContext::class ) || ! class_exists( VirtualPatch::class ) ) {
			return;
		}
		try {
			$this->enforce_auth_gate_unsafe();
		} catch ( \Throwable $e ) {
			\LoyalSecurity\Support\Debug::log( 'Auth-gate enforcement failed, failing open: ' . $e->getMessage() . ' in ' . $e->getFile() . ':' . $e->getLine() );
		}
	}

	private function enforce_auth_gate_unsafe(): void {
		if ( ! $this->setting( 'virtual_patching', true ) ) {
			return;
		}

		// Explicit IP whitelist bypasses all checks here too, same as inspect_request_unsafe().
		$ip = $this->ip->current();
		if ( $this->whitelist_exempts( $ip ) ) {
			return;
		}

		$rules = array_values( array_filter(
			$this->merged_virtual_patch_rules(),
			static fn( $r ) => is_array( $r ) && ! empty( $r['require_auth'] )
		) );
		if ( ! $rules ) {
			return; // No auth-gated rules configured — skip building a request context at all.
		}

		[ $trust, $ranges ] = ( new IpResolver( $this->settings() ) )->trust();
		$req                = RequestContext::capture( $trust, $ranges, true );
		$rule = ( new VirtualPatch( $rules, $this->installed_plugins_map() ) )->match_auth_gate( $req );
		if ( null === $rule ) {
			return;
		}

		$audit = (bool) $this->setting( 'detection_only', false );
		$this->maybe_block(
			$audit,
			EventCatalog::WAF_VIRTUAL_PATCH,
			array( 'rule' => $rule, 'ip' => $ip, 'reason' => 'unauthenticated_privileged_route' ),
			403
		);
	}

	/**
	 * In protect mode: log and terminate with a block response.
	 * In audit (detection_only) mode: log only, allow the request to continue.
	 *
	 * Active bans always call block() directly — they're explicit admin intent and are
	 * enforced regardless of mode.
	 *
	 * @param bool                 $audit   True when detection_only is enabled.
	 * @param string               $type    EventCatalog event type.
	 * @param array<string, mixed> $context Structured log context.
	 * @param int                  $status  HTTP status code for the block response.
	 */
	private function maybe_block( bool $audit, string $type, array $context, int $status ): void {
		// Extension point for signature/virtual-patch blocks. Fired here — before the dispatch
		// branch — because block() ends the request via wp_die().
		if ( EventCatalog::WAF_BLOCK === $type || EventCatalog::WAF_VIRTUAL_PATCH === $type ) {
			/**
			 * Fires on a WAF signature or virtual-patch block.
			 *
			 * @since 1.2.0
			 *
			 * @param string              $type    EventCatalog event type.
			 * @param array<string,mixed> $context Block context (rule, category, matches…).
			 */
			do_action( 'loyalsec_cloud_reputation_waf', $type, $context );
		}

		if ( $audit ) {
			$this->logger()->log( $type, array_merge( $context, array( 'audit_only' => true ) ) );
			return;
		}
		if ( $this->defer_eligible && in_array( $type, self::DEFERRABLE, true ) ) {
			// The first content or bot decision is held until the Basic credentials are checked;
			// volume limits (rate, DDoS, query) never wait.
			if ( null === $this->deferred ) {
				$this->deferred = array( $type, $context, $status );
			}
			return;
		}
		$this->block( $type, $context, $status );
	}

	/** Block types that can wait for a REST call's Basic credentials to be checked. */
	private const DEFERRABLE = array( EventCatalog::WAF_BLOCK, EventCatalog::WAF_VIRTUAL_PATCH, EventCatalog::WAF_BOT_BLOCK );

	/**
	 * Whether the current user is trusted by the firewall: an administrator, or a user who may
	 * post unfiltered HTML (editors on a single site).
	 */
	public static function is_trusted_user(): bool {
		return current_user_can( 'manage_options' ) || current_user_can( 'unfiltered_html' );
	}

	/**
	 * Whether a request is a REST API call carrying HTTP Basic credentials.
	 *
	 * @param RequestContext $req The request.
	 */
	private function is_basic_auth_rest( RequestContext $req ): bool {
		$auth = (string) ( $req->headers['authorization'] ?? '' );
		if ( 0 !== stripos( $auth, 'basic ' ) && '' === \LoyalSecurity\Support\RequestVars::text( 'PHP_AUTH_USER' ) ) {
			return false;
		}
		return $req->is_rest_request( $this->rest_path_prefix() );
	}

	/**
	 * The REST API's path prefix on this site, e.g. "/wp-json/".
	 */
	private function rest_path_prefix(): string {
		$path = (string) wp_parse_url( get_rest_url(), PHP_URL_PATH );
		return '' === $path ? '/wp-json/' : trailingslashit( $path );
	}

	/**
	 * Settle a block that waited for a REST call's credentials. Runs on `rest_authentication_errors`
	 * (after WordPress has checked application passwords; WooCommerce checks its keys earlier) and,
	 * for a request that never reached the REST API, on `wp`.
	 *
	 * @param mixed $result Authentication result, passed through.
	 * @return mixed
	 */
	public function resolve_deferred_block( $result = null ) {
		if ( null === $this->deferred ) {
			return $result;
		}
		[ $type, $context, $status ] = $this->deferred;
		$this->deferred              = null;
		if ( is_user_logged_in() && self::is_trusted_user() && ! is_wp_error( $result ) ) {
			return $result;
		}
		$this->block( $type, $context, $status );
		return $result;
	}

	/**
	 * Take over a block the Optimized-Mode prepend handed to WordPress because the request was
	 * a REST call with Basic credentials. The prepend records it in a global only it sets.
	 */
	private function adopt_prepend_deferral(): void {
		$handed = $GLOBALS['loyalsec_waf_deferred'] ?? null;
		if ( ! is_array( $handed ) || ! isset( $handed['type'] ) ) {
			return;
		}
		unset( $GLOBALS['loyalsec_waf_deferred'] );
		$type = (string) $handed['type'];
		if ( ! in_array( $type, self::DEFERRABLE, true ) ) {
			return;
		}
		$context        = is_array( $handed['context'] ?? null ) ? $handed['context'] : array();
		$this->deferred = array( $type, array_merge( $context, array( 'via' => 'prepend' ) ), (int) ( $handed['status'] ?? 403 ) );
	}

	/* ----------------------- Signature merge helpers ----------------------- */

	/**
	 * Build a SignatureSet from the base data file merged with any cached remote rules.
	 * Fail-open: if the remote file is missing or corrupt, base rules are used alone.
	 */
	private function merged_signature_set(): SignatureSet {
		$base_file = LOYALSEC_PATH . 'data/waf-signatures.php';
		$base_data = is_file( $base_file ) ? include $base_file : array();
		$base_rules  = isset( $base_data['rules'] ) && is_array( $base_data['rules'] ) ? $base_data['rules'] : array();
		$base_version = isset( $base_data['version'] ) ? (string) $base_data['version'] : '';

		try {
			if ( class_exists( \LoyalSecurity\Modules\ThreatIntel\FeedStore::class ) ) {
				$remote = ( new \LoyalSecurity\Modules\ThreatIntel\FeedStore() )->get_rules( 'waf' );
				if ( is_array( $remote ) && ! empty( $remote ) ) {
					$base_rules = array_merge( $base_rules, $remote );
				}
			}
		} catch ( \Throwable $e ) {
			// Fail open — remote merge is best-effort.
		}

		return new SignatureSet( $base_rules, $base_version );
	}

	/**
	 * Rules shipped with the plugin itself (data/virtual-patches.php) — one of the two sources
	 * bundled_and_feed_virtual_patch_rules() combines and list_virtual_patches() tags 'bundled'.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	private function bundled_virtual_patch_rules(): array {
		$base_file = LOYALSEC_PATH . 'data/virtual-patches.php';
		$base_data = is_file( $base_file ) ? include $base_file : array();
		return isset( $base_data['rules'] ) && is_array( $base_data['rules'] ) ? $base_data['rules'] : array();
	}

	/**
	 * Rules synced down through the ThreatIntel `patches` cloud feed — the other of the two
	 * sources bundled_and_feed_virtual_patch_rules() combines and list_virtual_patches() tags
	 * 'feed'. Fail-open: an absent/corrupt cache yields an empty list, not an error.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	private function feed_virtual_patch_rules(): array {
		try {
			if ( class_exists( \LoyalSecurity\Modules\ThreatIntel\FeedStore::class ) ) {
				$remote = ( new \LoyalSecurity\Modules\ThreatIntel\FeedStore() )->get_rules( 'patches' );
				if ( is_array( $remote ) ) {
					return $remote;
				}
			}
		} catch ( \Throwable $e ) {
			// Fail open.
		}
		return array();
	}

	/**
	 * Raw bundled + cached-remote-feed virtual-patch rules, untouched by local overrides —
	 * used by merged_virtual_patch_rules() (enforcement), which doesn't need to distinguish
	 * the two sources. list_virtual_patches() (management UI) calls the two fetchers above
	 * separately instead, since it needs to tag each rule with which one it came from.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	private function bundled_and_feed_virtual_patch_rules(): array {
		return array_merge( $this->bundled_virtual_patch_rules(), $this->feed_virtual_patch_rules() );
	}

	/**
	 * Index of every local (admin-reviewed) virtual-patch rule by id — the dashboard's source
	 * of truth for enabled/disabled state. Last one wins on an accidental duplicate id within
	 * the local list itself.
	 *
	 * @return array<string, array<string, mixed>>
	 */
	private function local_virtual_patch_rules(): array {
		$local = array();
		foreach ( ( new CustomVirtualPatches() )->all() as $rule ) {
			$id = (string) ( $rule['id'] ?? '' );
			if ( '' !== $id ) {
				$local[ $id ] = $rule;
			}
		}
		return $local;
	}

	/**
	 * Return virtual-patch rules from the base data file merged with any cached remote patches
	 * and this site's local (admin-reviewed) rules — de-duplicated by rule id so the same rule
	 * is never enforced twice, and so a local verdict on an id always wins over a bundled/feed
	 * copy of it. Also honours 'disabled_virtual_patches' — an explicit per-id override for a
	 * bundled/feed rule that was never locally suggested, so has no CustomVirtualPatches record
	 * to toggle instead (see set_virtual_patch_disabled()).
	 *
	 * The local list is the one an admin can actually see and toggle from the dashboard
	 * (Firewall → Virtual Patches), so it must be authoritative for any id it has an opinion
	 * on. Without this, an auto-suggested rule that gets approved locally AND later
	 * redistributed back down through the ThreatIntel `patches` feed (see
	 * PatchSuggester::suggest_auth_gate() / docs/licensekit-patch-suggestions.md — the feed
	 * copy is how other sites running the same vulnerable plugin get the fix too) leaves the
	 * admin with no way to actually turn it off: disabling the local copy only removes that
	 * one entry, while the feed's identical-id copy — invisible in this dashboard, sourced
	 * from a file this class merges in unconditionally — keeps enforcing it. Confirmed live
	 * 2026-07-13: disabling `vp-auto-authgate-*` locally left the site still 403ing every
	 * anonymous visitor because the feed cache carried the same id.
	 *
	 * A purely bundled/feed rule (never locally suggested) has the opposite blind spot: with
	 * no local record at all, there was previously no lever to disable it short of the
	 * site-wide `virtual_patching` master switch. `disabled_virtual_patches` closes that gap.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	private function merged_virtual_patch_rules(): array {
		$base_rules = $this->bundled_and_feed_virtual_patch_rules();
		$local      = $this->local_virtual_patch_rules();

		// Explicit per-id disables — the only lever for a bundled/feed rule that has no local
		// record (an admin can't toggle CustomVirtualPatches for an id it's never heard of).
		$disabled_ids = array_flip( array_map( 'strval', (array) $this->setting( 'disabled_virtual_patches', array() ) ) );

		// A bundled/feed rule whose id the local list already has an opinion on is dropped
		// here — enabled or disabled, the local copy is authoritative and takes its place
		// below, so the two sources never coexist as duplicate entries for the same id. A
		// bundled/feed rule with no local record but an explicit disabled_virtual_patches
		// entry is dropped too.
		$base_rules = array_values( array_filter(
			$base_rules,
			static function ( $rule ) use ( $local, $disabled_ids ) {
				$id = (string) ( $rule['id'] ?? '' );
				return ! isset( $local[ $id ] ) && ! isset( $disabled_ids[ $id ] );
			}
		) );

		// Add back only the ENABLED local rules (and only if not ALSO explicitly disabled by
		// id — belt-and-suspenders against the two mechanisms ever disagreeing on the same
		// id). Disabled ones must stay excluded here too — not just at the UI layer — so a
		// toggle takes effect immediately, for both a purely local rule and one that also
		// exists in the feed cache.
		$base_rules = array_merge(
			$base_rules,
			array_values( array_filter(
				$local,
				static function ( $rule ) use ( $disabled_ids ) {
					return ! empty( $rule['enabled'] ) && ! isset( $disabled_ids[ (string) ( $rule['id'] ?? '' ) ] );
				}
			) )
		);

		return $base_rules;
	}

	/**
	 * Every virtual-patch rule from every source, for the Firewall → Virtual Patches
	 * management UI — unlike merged_virtual_patch_rules() (the enforcement path, which only
	 * returns what's actually active), this returns bundled and feed-sourced rules even when
	 * a local record shadows or explicitly disables them, so the dashboard has something to
	 * show and toggle for a rule an admin never locally suggested.
	 *
	 * Each rule gets an `origin` (`local` | `bundled` | `feed`) and, for bundled/feed rules, a
	 * computed `enabled` (local rules already carry their own from CustomVirtualPatches).
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public function list_virtual_patches(): array {
		$local        = $this->local_virtual_patch_rules();
		$disabled_ids = array_flip( array_map( 'strval', (array) $this->setting( 'disabled_virtual_patches', array() ) ) );

		$items = array();
		foreach ( array( 'bundled' => $this->bundled_virtual_patch_rules(), 'feed' => $this->feed_virtual_patch_rules() ) as $origin => $rules ) {
			foreach ( $rules as $rule ) {
				$id = (string) ( $rule['id'] ?? '' );
				if ( '' === $id || isset( $local[ $id ] ) ) {
					continue; // The local record (below) represents this id instead.
				}
				$rule['origin']  = $origin;
				$rule['enabled'] = ! isset( $disabled_ids[ $id ] );
				$items[]         = $rule;
			}
		}

		foreach ( $local as $rule ) {
			$rule['origin'] = 'local';
			$items[]        = $rule; // 'enabled' already set by CustomVirtualPatches::all().
		}

		return $items;
	}

	/**
	 * Enable/disable a bundled or feed-sourced virtual-patch rule that has no local
	 * (CustomVirtualPatches) record — the only override available for a rule an admin never
	 * locally suggested (see merged_virtual_patch_rules()'s docblock). No-op-safe to call for
	 * any id; validate against list_virtual_patches() first if a 404 is wanted for unknown ids.
	 */
	public function set_virtual_patch_disabled( string $id, bool $disabled ): void {
		$ids = array_values( array_unique( array_map( 'strval', (array) $this->setting( 'disabled_virtual_patches', array() ) ) ) );
		$has = in_array( $id, $ids, true );
		if ( $disabled && ! $has ) {
			$ids[] = $id;
		} elseif ( ! $disabled && $has ) {
			$ids = array_values( array_diff( $ids, array( $id ) ) );
		}
		$this->settings()->set( $this->id(), 'disabled_virtual_patches', $ids );
	}

	/**
	 * Whether a bundled or feed-sourced virtual-patch rule with this id exists (used by
	 * FirewallController::toggle_virtual_patch() to validate an id before accepting a
	 * disabled_virtual_patches override for it).
	 */
	public function bundled_or_feed_virtual_patch_exists( string $id ): bool {
		foreach ( $this->bundled_and_feed_virtual_patch_rules() as $rule ) {
			if ( ( $rule['id'] ?? '' ) === $id ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Map of installed plugin slug => version. `get_plugins()` is WordPress-only, so this can
	 * only run in Standard Mode; the prepend instead reads the snapshot this bakes into
	 * `waf-config.php` at the last {@see write_waf_config()} run.
	 *
	 * @return array<string, string>
	 */
	private function installed_plugins_map(): array {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$map = array();
		foreach ( get_plugins() as $file => $data ) {
			$slug         = dirname( $file );
			$slug         = ( '.' === $slug ) ? basename( $file, '.php' ) : $slug;
			$map[ $slug ] = isset( $data['Version'] ) ? (string) $data['Version'] : '0';
		}
		return $map;
	}

	/**
	 * This site's own hostname, from `home_url()` — the WordPress-configured value, not the
	 * request's Host header (which is client-supplied and must never be trusted for a security
	 * exemption check). Used by 'same_host_exempt' WAF rules; see {@see export_waf_config()}.
	 */
	private function site_host(): string {
		return strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
	}

	/**
	 * Compares the live database state of virtual-patch config against what's actually on disk
	 * in `prepend/waf-config.php` right now — read the exact same way (a plain `include`) the
	 * prepend itself reads it, so a mismatch here is definitive proof of an OPcache-staleness
	 * problem (or a load-balanced/multi-server setup where this server's `opcache_invalidate()`
	 * never reached the server that actually served the attack request) rather than a guess.
	 *
	 * @return array<string, mixed>
	 */
	public function debug_virtual_patch_state(): array {
		// active() to match what export_waf_config() actually bakes onto disk — a disabled
		// rule showing up as "out of sync" here would be a false alarm, not a real gap.
		$live_custom           = ( new CustomVirtualPatches() )->active();
		$live_virtual_patching = (bool) $this->setting( 'virtual_patching', true );
		$live_installed        = $this->installed_plugins_map();

		$path    = $this->waf_config_path();
		$on_disk = array(
			'file_exists'       => is_file( $path ),
			'custom_patches'    => array(),
			'virtual_patching'  => null,
			'installed_plugins' => array(),
		);
		if ( $on_disk['file_exists'] ) {
			try {
				$cfg = include $path;
				if ( is_array( $cfg ) ) {
					$on_disk['custom_patches']    = isset( $cfg['custom_patches'] ) && is_array( $cfg['custom_patches'] ) ? $cfg['custom_patches'] : array();
					$on_disk['virtual_patching']  = isset( $cfg['virtual_patching'] ) ? (bool) $cfg['virtual_patching'] : null;
					$on_disk['installed_plugins'] = isset( $cfg['installed_plugins'] ) && is_array( $cfg['installed_plugins'] ) ? $cfg['installed_plugins'] : array();
				}
			} catch ( \Throwable $e ) {
				$on_disk['error'] = $e->getMessage();
			}
		}

		$live_ids = array_values( array_map( static fn( $r ) => (string) ( $r['id'] ?? '' ), $live_custom ) );
		$disk_ids = array_values( array_map( static fn( $r ) => (string) ( $r['id'] ?? '' ), $on_disk['custom_patches'] ) );
		sort( $live_ids );
		sort( $disk_ids );

		return array(
			'optimized_active'  => $this->is_optimized_active(),
			'file_exists'       => $on_disk['file_exists'],
			'virtual_patching'  => array( 'live' => $live_virtual_patching, 'on_disk' => $on_disk['virtual_patching'] ),
			'custom_patches'    => array(
				'live_count'    => count( $live_custom ),
				'on_disk_count' => count( $on_disk['custom_patches'] ),
				'live_ids'      => $live_ids,
				'on_disk_ids'   => $disk_ids,
				'in_sync'       => $live_ids === $disk_ids,
			),
			'installed_plugins' => array(
				'live_count'    => count( $live_installed ),
				'on_disk_count' => count( $on_disk['installed_plugins'] ),
			),
		);
	}

	/**
	 * Answer a burst with the browser-check page and end the request (slice D of docs/42, KAN-218). The page asks nothing of
	 * a script's fetch: only a page view gets here (see the shield), and a visitor who answers it is served at the tight rate.
	 *
	 * @param \LoyalSecurity\Waf\RequestContext $req     Request.
	 * @param array<string,mixed>                  $context Event context.
	 */
	private function challenge_response( \LoyalSecurity\Waf\RequestContext $req, array $context ): void {
		$this->logger()->log( EventCatalog::WAF_DDOS, $context );
		self::browser_check_page( $req );
	}

	/**
	 * Send the browser-check page and end the request (the page the burst shield answers with, also shown on the WooCommerce
	 * checkout during a checkout brake, KAN-290). Logs nothing: the caller does. The visitor's browser answers it, gets a
	 * pass bound to its address and browser family ({@see \LoyalSecurity\Waf\Challenge::check()}) and reloads the page.
	 *
	 * @param \LoyalSecurity\Waf\RequestContext $req    Request (its address and User-Agent are what the pass is bound to).
	 * @param array<string,string>              $words  Translated words to use instead of {@see challenge_words()}' (same keys).
	 * @param string                            $bind   What the challenge is bound to instead ('' for address and browser).
	 * @param int                               $status HTTP status of the page.
	 */
	public static function browser_check_page( \LoyalSecurity\Waf\RequestContext $req, array $words = array(), string $bind = '', int $status = 503 ): void {
		$page = \LoyalSecurity\Waf\Challenge::page(
			\LoyalSecurity\Waf\Challenge::make_challenge( time(), '' !== $bind ? $bind : \LoyalSecurity\Waf\Challenge::bind( $req ), TrustCookie::key() ),
			\LoyalSecurity\Waf\Challenge::is_https( $req ),
			array_merge( self::challenge_words(), $words )
		);
		if ( 0 === strpos( $bind, 'checkout|' ) && is_string( $page['body'] ) ) {
			// The checkout's check is read on a phone: a margin, so the card does not touch the screen edges (the shared page has none).
			$page['body'] = (string) preg_replace( '~</style>~', 'body{padding:16px;box-sizing:border-box}</style>', $page['body'], 1 );
		}
		// A page-cache plugin must not store the check and show it to the next visitor.
		if ( ! defined( 'DONOTCACHEPAGE' ) ) {
			define( 'DONOTCACHEPAGE', true ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- the constant the page-cache plugins read.
		}
		if ( ! headers_sent() ) {
			// The site's own Content-Security-Policy would block the page's script; the page sets its own.
			header_remove( 'Content-Security-Policy' );
			header_remove( 'Content-Security-Policy-Report-Only' );
			status_header( $status );
			foreach ( array_slice( $page['headers'], 1 ) as $line ) {
				header( $line );
			}
		}
		echo $page['body']; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Challenge::page() escapes every value it prints.
		exit;
	}

	/**
	 * A WordPress locale as an HTML language tag (`de_DE_formal` is `de-DE`, `fr` is `fr`).
	 *
	 * @param string $locale Locale.
	 */
	public static function language_tag( string $locale ): string {
		$parts = explode( '_', $locale );
		$tag   = strtolower( $parts[0] );
		if ( isset( $parts[1] ) && 2 === strlen( $parts[1] ) ) {
			$tag .= '-' . strtoupper( $parts[1] );
		}
		return 1 === preg_match( '/^[a-z]{2,3}(-[A-Z]{2})?$/', $tag ) ? $tag : 'en';
	}

	/**
	 * The words of the browser-check page, in the site's language (also baked into the Optimized-Mode config, where
	 * WordPress is not loaded to translate them).
	 *
	 * @return array<string,string>
	 */
	public static function challenge_words(): array {
		return array(
			'title'    => __( 'Checking your browser', 'loyal-security' ),
			'lead'     => __( 'This site is very busy right now, so your browser is being checked. It takes a second and the page loads on its own.', 'loyal-security' ),
			'nojs'     => __( 'Please enable JavaScript to continue to this site.', 'loyal-security' ),
			'nocookie' => __( 'Your browser is not keeping cookies, so the check cannot finish. Please allow cookies for this site and reload the page.', 'loyal-security' ),
			'slow'     => __( 'This is taking longer than expected. Please reload the page.', 'loyal-security' ),
			// The site's language (not the signed-in user's), as a language tag: de_DE_formal becomes de-DE.
			'lang'     => self::language_tag( (string) get_locale() ),
		);
	}

	/**
	 * Log a block, emit a response, and terminate.
	 *
	 * @param string               $type    Event type.
	 * @param array<string, mixed> $context Context.
	 * @param int                  $status  HTTP status.
	 */
	private function block( string $type, array $context, int $status ): void {
		$this->logger()->log( $type, $context );

		if ( ! headers_sent() ) {
			status_header( $status );
			nocache_headers();
			header( 'X-LoyalSec-WAF: blocked' );
			if ( 429 === $status ) {
				// The query limiter knows when its window frees up; every other 429 waits a minute.
				$retry = isset( $context['retry_after'] ) ? (int) $context['retry_after'] : 60;
				header( 'Retry-After: ' . ( $retry >= 1 && $retry <= 86400 ? $retry : 60 ) );
			}
		}

		// A checkout submit refused by a request limit is told to wait, in the form that checkout reads (KAN-327).
		$this->answer_checkout_wait( $type, $status );

		if ( EventCatalog::WAF_CAMPAIGN_LIMIT === $type ) {
			wp_die(
				wp_kses_post(
					\LoyalSecurity\Waf\Campaign::busy_page(
						array(
							'title' => __( 'This page is very busy', 'loyal-security' ),
							'intro' => __( 'Too many visitors are asking for this page with filters right now. Please wait a minute and try again.', 'loyal-security' ),
						)
					)
				),
				esc_html__( 'This page is very busy', 'loyal-security' ),
				array( 'response' => absint( $status ) )
			);
		}
		if ( EventCatalog::WAF_FILTER_CAP === $type ) {
			// A shopper can land here by ticking too many boxes: say so and offer the way back.
			wp_die(
				wp_kses_post(
					\LoyalSecurity\Waf\FilterCapPage::body(
						(string) ( $context['path'] ?? '/' ),
						(int) ( $context['max'] ?? 0 ),
						array(
							'title' => __( 'Too many filters', 'loyal-security' ),
							/* translators: %d: the most filters this site allows in one page view. */
							'intro' => __( 'This page was asked for with more filters than this site allows at once (%d). Please remove some filters and try again.', 'loyal-security' ),
							'back'  => __( 'Show the page without filters', 'loyal-security' ),
						)
					)
				),
				esc_html__( 'Too many filters', 'loyal-security' ),
				array( 'response' => absint( $status ) )
			);
		}

		$ref    = isset( $context['rule'] ) ? (string) $context['rule'] : ( isset( $context['reason'] ) ? (string) $context['reason'] : 'policy' );
		if ( EventCatalog::WAF_QUERY_CARDINALITY === $type ) {
			$ref = 'query-limit';
		}
		$credit = false;
		if ( 0 === strpos( $ref, 'geo_' ) ) {
			// The visitor's country stays in the log; the page shows only the kind of rule.
			$ref    = (string) strtok( $ref, ':' );
			$credit = (bool) $this->setting( 'geo_credit_on_block_page', false );
		}
		wp_die(
			sprintf(
				'<h1>%s</h1><p>%s</p><p><code>ref: %s</code></p>',
				esc_html__( 'Request blocked', 'loyal-security' ),
				esc_html__( 'This request was blocked by the Loyal Security firewall.', 'loyal-security' ),
				esc_html( $ref )
			) . ( $credit ? '<p><small><a href="' . esc_url( 'https://db-ip.com' ) . '" rel="noopener">' . esc_html__( 'IP Geolocation by DB-IP', 'loyal-security' ) . '</a></small></p>' : '' ),
			esc_html__( 'Request blocked', 'loyal-security' ),
			array( 'response' => absint( $status ) )
		);
	}

	/**
	 * End a refused checkout submit with an answer the checkout can show ({@see CheckoutWait}). Returns for every other
	 * request, and when anything goes wrong, so the refusal page answers as before.
	 *
	 * @param string $type   Event type.
	 * @param int    $status HTTP status.
	 */
	private function answer_checkout_wait( string $type, int $status ): void {
		if ( 429 !== $status || headers_sent() ) {
			return;
		}
		try {
			// phpcs:disable WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput -- only compared with fixed names to choose the form of a refusal; never stored or printed.
			$method = isset( $_SERVER['REQUEST_METHOD'] ) ? (string) $_SERVER['REQUEST_METHOD'] : '';
			$path   = isset( $_SERVER['REQUEST_URI'] ) ? (string) strtok( (string) wp_unslash( $_SERVER['REQUEST_URI'] ), '?' ) : '';
			$kind   = CheckoutWait::kind( $type, $status, $method, $path, wp_unslash( $_GET ), wp_unslash( $_POST ), $this->rest_path_prefix() );
			// phpcs:enable WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput
			$answer = '' === $kind ? null : CheckoutWait::answer( $kind, CheckoutWait::message() );
			if ( null === $answer ) {
				return;
			}
		} catch ( \Throwable $e ) {
			return;
		}
		status_header( $answer['status'] );
		header( 'Content-Type: application/json; charset=utf-8' );
		header( 'Cache-Control: no-store, no-cache, must-revalidate, max-age=0, private' );
		echo $answer['body']; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- JSON from wp_json_encode() of fixed text.
		exit;
	}

	/* ----------------------------- Maintenance ----------------------------- */

	/**
	 * Pull events recorded by the pre-WordPress prepend into the audit table. Throttled to
	 * once per minute to avoid contending on the log file.
	 */
	public function reconcile_prepend_log(): void {
		if ( get_transient( 'loyalsec_waf_reconcile_lock' ) ) {
			return;
		}
		set_transient( 'loyalsec_waf_reconcile_lock', 1, 60 );

		$dir = BanStore::storage_dir();
		if ( ! $dir || ! is_dir( $dir ) ) {
			return;
		}
		// Summaries of throttle windows that closed after a flood stopped (see EventThrottle).
		$this->logger()->flush_throttle();

		$waf_log = new WafLogger( $dir );
		$dropped = $waf_log->take_dropped();
		if ( $dropped > 0 ) {
			// Written without this request's IP and URL: they belong to whoever loaded the page.
			$this->logger()->write_summary(
				array(
					'type'    => EventCatalog::AUDIT_EVENTS_DROPPED,
					'ip'      => '',
					'ts'      => gmdate( 'Y-m-d H:i:s' ),
					'context' => array( 'dropped' => $dropped, 'max_bytes' => WafLogger::MAX_BYTES ),
				)
			);
		}

		// Batches of RECONCILE_BATCH until the file is empty or RECONCILE_BUDGET seconds are
		// spent; anything left stays in the file, in order, for the next run.
		$deadline = microtime( true ) + self::RECONCILE_BUDGET;
		do {
			$events = $waf_log->drain( self::RECONCILE_BATCH );
			$this->import_prepend_events( $events );
		} while ( count( $events ) >= self::RECONCILE_BATCH && microtime( true ) < $deadline );
	}

	/**
	 * Reconcile on WP-Cron and after the response of other requests ({@see queue_reconcile()}),
	 * never in the middle of building a visitor's page.
	 */
	public function queue_reconcile(): void {
		if ( ! wp_next_scheduled( self::RECONCILE_CRON ) ) {
			wp_schedule_event( time() + MINUTE_IN_SECONDS, 'loyalsec_5min', self::RECONCILE_CRON );
		}
		if ( wp_doing_cron() ) {
			$this->reconcile_prepend_log();
			return;
		}
		if ( ! get_transient( 'loyalsec_waf_reconcile_lock' ) ) {
			add_action( 'shutdown', array( $this, 'reconcile_prepend_log' ) );
		}
	}

	/**
	 * Insert pre-WordPress events into the audit table and fire the usual hook for each.
	 *
	 * @param array<int, array<string, mixed>> $events Drained events.
	 */
	private function import_prepend_events( array $events ): void {
		global $wpdb;
		$table = $wpdb->prefix . 'loyalsec_events';
		foreach ( $events as $ev ) {
			$type = isset( $ev['type'] ) ? (string) $ev['type'] : EventCatalog::WAF_BLOCK;
			// The pre-WordPress firewall writes a refused banned address under the old name (see Logger::is_refusal()).
			// Its "N more repeats" summary row has no reason, only the throttle key.
			if ( 'waf.ban.added' === $type && ( 'active_ban' === ( $ev['context']['reason'] ?? '' ) || 'waf.ban.added:active_ban' === ( $ev['context']['throttle_key'] ?? '' ) ) ) {
				$type = 'waf.ban.refused';
			}
			$data = array(
				'event_type'  => $type,
				'severity'    => EventCatalog::default_severity( $type ),
				'user_id'     => 0,
				'ip'          => isset( $ev['ip'] ) ? (string) $ev['ip'] : '',
				'method'      => isset( $ev['method'] ) ? (string) $ev['method'] : '',
				'request_uri' => isset( $ev['uri'] ) ? \LoyalSecurity\Support\RequestUri::strip_cron_token( (string) $ev['uri'] ) : '',
				'user_agent'  => isset( $ev['ua'] ) ? (string) $ev['ua'] : '',
				'context'     => wp_json_encode( array_merge( $ev['context'] ?? array(), array( 'via' => 'prepend' ) ) ),
				'created_at'  => isset( $ev['ts'] ) ? (string) $ev['ts'] : gmdate( 'Y-m-d H:i:s' ),
			);
			$ok = $wpdb->insert( $table, $data ); // phpcs:ignore WordPress.DB
			$id = $ok ? (int) $wpdb->insert_id : 0;
			if ( 0 === $id ) {
				\LoyalSecurity\Support\Debug::log( 'audit row not written for "' . $type . '" (prepend): ' . $wpdb->last_error );
			}

			// The same hook every other event fires through Logger::log(), so alerts, the
			// dashboard and add-ons see blocks made before WordPress loaded too (see
			// PREPEND_EVENTS_FIRE_HOOK). Like Logger::log() it also fires when the audit row could not be
			// written (`$id` 0): the event was already taken out of the prepend log, and an alert or a ban
			// that hangs off it must not be lost because the audit table is unwell.
			/** This action is documented in src/Modules/Audit/Logger.php */
			do_action( 'loyalsec_event_logged', $type, $data, $id );

			// A DDoS burst ban the prepend added lives only in bans.json until now; record it in
			// the authoritative BanStore (DB) so the next DB -> file re-sync preserves it instead
			// of clobbering it. Detection-only rows (audit_only) never banned, so they are skipped.
			if ( EventCatalog::WAF_DDOS === $type && empty( $ev['context']['audit_only'] ) ) {
				$ban_ttl = isset( $ev['context']['ban_ttl'] ) ? (int) $ev['context']['ban_ttl'] : 0;
				$ban_ip  = isset( $ev['ip'] ) ? (string) $ev['ip'] : '';
				if ( '' !== $ban_ip && $ban_ttl > 0 ) {
					$this->bans->add( $ban_ip, __( 'DDoS burst protection', 'loyal-security' ), 'temporary', $ban_ttl, 'ddos' );
				}
			}
		}
	}

	public function gc(): void {
		( new RateLimiter() )->gc();
		$dir = BanStore::storage_dir();
		if ( '' !== $dir ) {
			( new \LoyalSecurity\Waf\FileStore( $dir ) )->gc_bot_verdicts( DAY_IN_SECONDS * max( 1, (int) $this->setting( 'bot_verify_ttl_days', 30 ) ) );
			// What each fingerprint normally sends to each filtered page (KAN-206), so the campaign
			// view can tell a new or jumping one from everyday shoppers.
			try {
				if ( CampaignWatch::update_baseline( new \LoyalSecurity\Waf\FileStore( $dir ), ( new CampaignRuleStore() )->active() ) ) {
					// Optimized Mode reads the reserved pages from the config only.
					$this->write_waf_config();
				}
			} catch ( \Throwable $e ) {
				unset( $e );
			}
		}
		// The closed hours of checkout counting go into checkout protection's eight-day history here, never on a checkout
		// (KAN-289).
		if ( class_exists( CheckoutGuard::class ) ) {
			CheckoutGuard::roll_history();
		}
		// Expired bans leave the web-server block here (the PHP-layer check already ignores them).
		$this->refresh_webserver_bans();
	}

	/**
	 * Rebuild the opt-in web-server ban block ({@see WebServerBan}) from the active ban list.
	 * A no-op write when nothing changed; removes the block when the feature is off.
	 */
	public function refresh_webserver_bans(): void {
		if ( BanStore::in_bulk() ) {
			return; // A bulk write announcing its bans: rebuilt once, on loyalsec_bans_bulk_written.
		}
		( new WebServerBan( $this->settings() ) )->refresh();
	}

	/* --------------------------- WAF config writer -------------------------- */

	/**
	 * The two user-agent lists of the Optimized-Mode config. Both come from BotBlocker::normalise_agents(), the
	 * reading Standard Mode uses, so an entry with spaces, or one of only spaces, behaves the same in both modes.
	 *
	 * @param bool                     $http_clients Block generic HTTP libraries.
	 * @param bool                     $seo_crawlers Block SEO crawlers.
	 * @param array<int|string, mixed> $custom       The owner's "Custom blocked user agents", as saved.
	 * @return array{custom_bad_agents: string[], bad_agents: string[]} The owner's own list, and the union with the built-in groups.
	 */
	public static function bad_agent_lists( bool $http_clients, bool $seo_crawlers, array $custom ): array {
		$own = BotBlocker::normalise_agents( $custom );
		return array(
			'custom_bad_agents' => $own,
			'bad_agents'        => array_values( array_unique( array_merge( BotSignatures::blocked_agents( $http_clients, $seo_crawlers ), $own ) ) ),
		);
	}

	/**
	 * Build the configuration array consumed by the standalone prepend.
	 *
	 * @param string $kernel_dir The firewall copy's release folder the config points at (see
	 *                           WafKernelBundler::sync()); '' for the one the deployed config uses now.
	 * @return array<string, mixed>
	 */
	public function export_waf_config( string $kernel_dir = '' ): array {
		$s               = $this->settings();
		$trust_effective = ( new IpResolver( $s ) )->trust();

		// Paths MUST be derived from this server's runtime constants at write time and
		// normalized to forward slashes (never carried over from another machine — a stale
		// Windows path baked into the deployed config silently fails the prepend open).
		$kernel_dir           = trailingslashit( '' !== $kernel_dir ? $kernel_dir : ( new \LoyalSecurity\Setup\WafKernelBundler() )->live_kernel_dir() );
		$src_dir              = wp_normalize_path( $kernel_dir . 'src' );
		$signatures_file      = wp_normalize_path( $kernel_dir . 'data/waf-signatures.php' );
		$virtual_patches_file = wp_normalize_path( $kernel_dir . 'data/virtual-patches.php' );
		// The randomly named private data folder (see Support\Storage); the prepend never
		// works it out itself, it only reads it from here.
		$storage_dir          = wp_normalize_path( BanStore::storage_dir() );
		$feed_dir             = wp_normalize_path( ( new \LoyalSecurity\Modules\ThreatIntel\FeedStore() )->feed_dir() );

		// Every local rule, enabled or not — see merged_virtual_patch_rules()'s docblock for
		// why the prepend needs the full id list (not just the enabled subset) to correctly
		// suppress a bundled/feed rule that shares an id with a locally-disabled one.
		$custom_patches = ( new CustomVirtualPatches() )->all();

		return array(
			'enabled'              => (bool) $s->get( 'firewall', 'enabled', true ),
			'detection_only'       => (bool) $s->get( 'firewall', 'detection_only', false ),
			'src_dir'              => $src_dir,
			'signatures_file'      => $signatures_file,
			'storage_dir'          => $storage_dir,
			'feed_dir'             => $feed_dir,
			'threshold'            => (int) $s->get( 'firewall', 'threshold', 12 ),
			'block_status'         => (int) $s->get( 'firewall', 'block_status', 403 ),
			'disabled_rules'       => (array) $s->get( 'firewall', 'disabled_rules', array() ),
			'allow_params'         => (array) $s->get( 'firewall', 'allow_params', array() ),
			// Snapshotted here (not read live by the prepend, which runs before WordPress and has
			// no home_url()) so 'same_host_exempt' WAF rules can recognise this site's own
			// same-site redirect URLs without trusting the client-controlled Host header.
			'site_host'            => $this->site_host(),
			// The effective trust (configured proxies plus Cloudflare's ranges when trusted), so
			// the prepend resolves the same client IP as Standard Mode.
			'trust_proxy'          => $trust_effective[0],
			'trusted_proxies'      => $trust_effective[1],
			// Manual allowlist + still-valid auto-added admin IPs (aged/capped) so the prepend
			// honours the same effective set as Standard Mode without unbounded growth.
			'ip_whitelist'         => $this->effective_ip_whitelist(),
			'rate_limit'           => array(
				'enabled' => (bool) $s->get( 'firewall', 'rate_limit_enabled', true ),
				'limit'   => FirewallLimits::get( $s, 'rate_limit_requests' ),
				'window'  => FirewallLimits::get( $s, 'rate_limit_window' ),
			),
			// DDoS burst shield (Optimized Mode): short-window volume spike -> temporary,
			// escalating ban, enforced before WordPress loads. Mirrors Standard Mode's DdosShield
			// so both modes behave identically. The prepend adds the ban to bans.json immediately;
			// import_prepend_events() then records it in the BanStore (DB) so it survives re-sync.
			'ddos'                 => array(
				'enabled'               => (bool) $s->get( 'firewall', 'ddos_enabled', true ),
				'burst'                 => FirewallLimits::get( $s, 'ddos_burst' ),
				'window'                => FirewallLimits::get( $s, 'ddos_window' ),
				'ban'                   => FirewallLimits::get( $s, 'ddos_ban' ),
				'escalation_enabled'    => (bool) $s->get( 'firewall', 'ddos_escalation_enabled', true ),
				'escalation_multiplier' => (int) $s->get( 'firewall', 'ddos_escalation_multiplier', 2 ),
				'escalation_cap'        => (int) $s->get( 'firewall', 'ddos_escalation_cap', DAY_IN_SECONDS ),
				'escalation_window'     => (int) $s->get( 'firewall', 'ddos_escalation_window', WEEK_IN_SECONDS ),
			),
			// Verified-bot rate tier: the prepend only ever READS a cached verdict (never a live
			// DNS lookup — see BotVerifier, which runs this site's only lookup, off the request
			// path, regardless of WAF mode) and queues anything unverified for that cron.
			'bot_verify'           => array(
				'enabled'  => (bool) $s->get( 'firewall', 'bot_verify_enabled', true ),
				'requests' => (int) $s->get( 'firewall', 'bot_verify_requests', 600 ),
				'window'   => (int) $s->get( 'firewall', 'bot_verify_window', 60 ),
				'ttl_days' => (int) $s->get( 'firewall', 'bot_verify_ttl_days', 30 ),
			),
			// Merged bot rules (builtin GOOD_AGENTS minus disabled_builtin_bots, plus every
			// active CustomBotRules entry), fully pre-resolved here — including each trusted
			// signature's effective requests/window (its bot_rate_overrides entry, or the
			// bot_verify default above) — so the prepend never needs to re-run this merge/lookup
			// logic itself, just read the baked result. Mirrors BotBlocker's builtin_claim()/custom_verified_signatures()/
			// custom_blocked_signatures() (Standard Mode's live equivalent of this same merge).
			'bot_rules'            => $this->export_bot_rules(),
			'server_ips'           => $this->server_ips(),
			// This site's requests to itself carry this key (see mark_loopback_request()); the
			// file holding it is never web-readable.
			'loopback_key'         => $this->loopback_key(),
			// Signs the cookie that marks administrators and editors (see TrustCookie), so the
			// prepend gives them the same pass as Standard Mode. Empty when that pass is off.
			'trust_key'            => (bool) $s->get( 'firewall', 'whitelist_admins', true ) ? TrustCookie::key() : '',
			'rest_prefix'          => $this->rest_path_prefix(),
			// CSP violation reports answered by the prepend before WordPress loads (KAN-121).
			'csp_report'           => $this->export_csp_report( $storage_dir ),
			// How the burst shield answers an address real customers are probably behind (KAN-217): the settings, and the key
			// the impact sets are hashed with (empty = the sets are not read, so a burst is banned as before).
			'response'             => array(
				'enabled'         => (bool) $s->get( 'firewall', 'response_scaling_enabled', true ),
				'impact_high'     => FirewallLimits::get( $s, 'impact_high' ),
				'throttle'        => FirewallLimits::get( $s, 'throttle_requests' ),
				'throttle_ttl'    => FirewallLimits::get( $s, 'throttle_minutes' ) * 60,
				'hard_multiplier' => FirewallLimits::get( $s, 'ddos_hard_multiplier' ),
				'key'             => TrustCookie::key(),
				// The browser check (KAN-218): the mode, the medium bar and the page's words.
				'challenge'       => \LoyalSecurity\Waf\Challenge::mode( $s->get( 'firewall', 'challenge_mode', 'shadow' ) ),
				'impact_medium'   => FirewallLimits::get( $s, 'impact_medium' ),
				'challenge_text'  => self::challenge_words(),
			),
			// What a shopper reads when a request limit refuses a checkout submit (KAN-327).
			// This code can still be running after an older release has replaced the files, where the class is gone.
			'checkout_wait_text'   => class_exists( CheckoutWait::class ) ? CheckoutWait::message() : '',
			// Built-in attack-tool signatures plus the opt-in groups and the admin's own list (the union an
			// older firewall copy reads), and the admin's own list again on its own: the prepend never lets
			// a good bot excuse an entry of it, nor an attack tool (see BotBlocker::evaluate()).
			'custom_bad_agents'    => self::bad_agent_lists(
				(bool) $s->get( 'firewall', 'block_http_clients', false ),
				(bool) $s->get( 'firewall', 'block_seo_crawlers', false ),
				(array) $s->get( 'firewall', 'custom_bad_agents', array() )
			)['custom_bad_agents'],
			'bad_agents'           => self::bad_agent_lists(
				(bool) $s->get( 'firewall', 'block_http_clients', false ),
				(bool) $s->get( 'firewall', 'block_seo_crawlers', false ),
				(array) $s->get( 'firewall', 'custom_bad_agents', array() )
			)['bad_agents'],
			'query_cardinality'    => array(
				'enabled' => (bool) $s->get( 'firewall', 'query_cardinality_enabled', true ),
				'max'     => FirewallLimits::get( $s, 'query_cardinality_max' ),
				'window'  => FirewallLimits::get( $s, 'query_cardinality_window' ),
			),
			// Campaign watch and the live campaign rules (KAN-206); the key checks the proven-visitor
			// cookie of signed-in users (see TrustCookie).
			'campaign'             => $this->campaign_config(),
			'filter_cap'           => array(
				'enabled' => (bool) $s->get( 'firewall', 'filter_cap_enabled', true ),
				'max'     => self::filter_cap_limit( (int) $s->get( 'firewall', 'filter_cap_max', 24 ) ),
			),
			// Virtual patching (Optimized Mode): get_plugins() is WordPress-only, so the
			// installed slug => version map is snapshotted here (Standard Mode context) and
			// re-baked every time this config is written — see the write_waf_config() triggers
			// in register_hooks() (settings save, plugin activate/deactivate/upgrade, and each
			// ThreatIntel 'waf'/'patches' feed sync) for how fresh that snapshot stays.
			'virtual_patching'     => (bool) $s->get( 'firewall', 'virtual_patching', true ),
			'virtual_patches_file' => $virtual_patches_file,
			'installed_plugins'    => $this->installed_plugins_map(),
			// Site-local admin-approved patches (see CustomVirtualPatches) — small by nature
			// (a handful of reviewed rules), so inlined directly rather than a separate file.
			// Enabled only: a disabled rule must not ship into the prepend's enforced set.
			'custom_patches'       => array_values( array_filter(
				$custom_patches,
				static fn( $rule ) => ! empty( $rule['enabled'] )
			) ),
			// Every id the local list has an opinion on, enabled or disabled — lets the prepend
			// drop a bundled/feed rule sharing that id before merging 'custom_patches' in, the
			// same dedupe FirewallModule::merged_virtual_patch_rules() does for Standard Mode.
			// Without this, disabling a rule that also exists in the synced `patches` feed (e.g.
			// a locally auto-suggested rule later redistributed back down through it) would be
			// a no-op under Optimized Mode: the feed's identical-id copy would keep enforcing.
			'custom_patch_ids'     => array_values( array_unique( array_filter( array_map(
				static fn( $rule ) => (string) ( $rule['id'] ?? '' ),
				$custom_patches
			) ) ) ),
			// Explicit per-id disables for a bundled/feed rule that has no local record at all
			// (see set_virtual_patch_disabled()) — the prepend excludes these the same way it
			// excludes 'custom_patch_ids', just from a different source of "an admin turned
			// this off".
			'disabled_virtual_patch_ids' => array_values( array_unique( array_map(
				'strval',
				(array) $s->get( 'firewall', 'disabled_virtual_patches', array() )
			) ) ),
		);
	}

	/**
	 * The CSP-report part of the prepend config (KAN-121): whether the prepend answers a browser's CSP report itself,
	 * the endpoint sample (keep 1 in N), the spool folder and the largest body it accepts.
	 *
	 * Enabled exactly when the page header would carry a report-uri: the CSP manager is on, violation logging is on
	 * and the reporting rate is not "never". It is NOT gated on the stored Optimized Mode here: this file is also
	 * written while the site is still in Standard Mode (so it is ready for the switch), and a prepend only exists once
	 * the mode is Optimized. The prepend reports back to the plugin on its own (LOYALSEC_WAF_CSP_REPORT_EARLY, see
	 * CspModule::early_report_active()), so Standard Mode never sees a changed header or endpoint.
	 *
	 * @param string $storage_dir The private storage folder.
	 * @return array{enabled:bool, sample:int, spool_dir:string, max_bytes:int, rate:int, scale:int, keep:int}
	 */
	private function export_csp_report( string $storage_dir ): array {
		$s      = $this->settings();
		$mode   = (string) $s->get( 'csp', 'mode', 'report-only' );
		$sample = 'enforce' === $mode ? 1 : CspModule::normalise_sample( $s->get( 'csp', 'violations_sample', CspModule::SAMPLE_DEFAULT ) );
		$spool  = CspReportSpool::dir_in( $storage_dir );
		return array(
			'enabled'   => '' !== $spool && (bool) $s->get( 'csp', 'enabled', false ) && (bool) $s->get( 'csp', 'violations_log', true ) && $sample > 0,
			'sample'    => max( 1, $sample ),
			'spool_dir' => $spool,
			'max_bytes' => CspLimits::get( 'limit_report_bytes' ),
			// The report limits the prepend applies (KAN-213): reports per address per minute, and the shared allowance.
			'rate'      => CspLimits::get( 'limit_reports_per_minute' ),
			'scale'     => CspLimits::get( 'limit_shared_scale' ),
			'keep'      => CspLimits::get( 'limit_kept_per_5min' ),
		);
	}

	/**
	 * Pre-resolve the merged bot-rules list for export_waf_config() — the Optimized-Mode
	 * equivalent of BotBlocker::builtin_claim()/custom_verified_signatures()/custom_blocked_signatures(), but baked into
	 * a flat structure the prepend can read directly instead of re-deriving at request time
	 * (the prepend has no Settings/CustomBotRules access — everything it needs must already be
	 * in this array).
	 *
	 * Public (not just for export_waf_config()'s own use) so other consumers of the same merged
	 * blocked-signature list — e.g. CloudflareSync's bot-rule push — read one authoritative
	 * source instead of re-deriving the builtin/custom/disabled merge a second time.
	 *
	 * @return array{trusted: array<int, array{signature:string, suffixes: array<string>, ranges?: array<string>, group?: string, custom?: bool, requests: int, window: int}>, blocked: array<int, string>}
	 */
	public function export_bot_rules(): array {
		$s        = $this->settings();
		$disabled = array_map( 'strtolower', (array) $s->get( 'firewall', 'disabled_builtin_bots', array() ) );

		// The same answer as Standard Mode's steady-state step (override, else the ordinary limit for
		// the AI crawler groups, else the verified-bot limit): see BotBlocker::rate_for().
		$rate_for = static function ( string $sig ) use ( $s ): array {
			$rate = BotBlocker::rate_for( $s, $sig );
			return array( $rate[0], $rate[1] );
		};

		$trusted = array();
		foreach ( BotSignatures::GOOD_AGENTS as $sig ) {
			if ( in_array( $sig, $disabled, true ) ) {
				continue;
			}
			list( $requests, $window ) = $rate_for( $sig );
			$trusted[] = array(
				'signature' => $sig,
				'suffixes'  => array_values( BotSignatures::suffixes_for( $sig ) ),
				// Operator id whose published IP ranges (data/bot-ranges.php, shipped in the
				// firewall bundle) verify this signature without DNS; '' for a custom rule.
				'group'     => BotSignatures::group_for( $sig ),
				'requests'  => $requests,
				'window'    => $window,
			);
		}

		$custom  = ( new CustomBotRules() )->active();
		$blocked = array();
		foreach ( $custom as $rule ) {
			$sig = strtolower( (string) ( $rule['signature'] ?? '' ) );
			if ( '' === $sig ) {
				continue;
			}
			if ( 'blocked' === ( $rule['type'] ?? '' ) ) {
				$blocked[] = $sig;
				continue;
			}
			if ( 'verified' !== ( $rule['type'] ?? '' ) ) {
				continue;
			}
			list( $requests, $window ) = $rate_for( $sig );
			$trusted[] = array(
				'signature' => $sig,
				// The owner's own rule: it excuses the opt-in bad-agent groups without proof (built-in
				// bots only do once verified), see BotBlocker::evaluate().
				'custom'    => true,
				// No suffix and no range = not verifiable = never eligible for the bonus tier — same rule
				// as Standard Mode's verified_bot_signature(); empty lists here mean the prepend's
				// read-only check never queues/verifies this one, it's just always allowed (never
				// blocked) via the same 'trusted' membership check. Every suffix is kept (KAN-153);
				// `ranges` (CIDR text) verify an address at once, no DNS.
				'suffixes'  => CustomBotRules::suffixes_of( $rule ),
				'ranges'    => CustomBotRules::ranges_of( $rule ),
				'requests'  => $requests,
				'window'    => $window,
			);
		}

		return array(
			'trusted' => $trusted,
			'blocked' => array_values( array_unique( $blocked ) ),
		);
	}

	/**
	 * Fired on `loyalsec_feed_dataset_updated` after every ThreatIntel sync. Only 'waf' and
	 * 'patches' datasets are relevant to the prepend's config snapshot — 'malware' and 'cve'
	 * are consumed elsewhere and don't need a WAF config rewrite.
	 *
	 * @param string               $dataset One of: waf | malware | patches | cve.
	 * @param array<string, mixed> $rules   Unused here — the prepend reads the feed cache file
	 *                                      directly; this only needs to know *that* a relevant
	 *                                      dataset changed, to keep the config snapshot fresh.
	 */
	public function maybe_resync_waf_config( string $dataset, array $rules = array() ): void {
		if ( in_array( $dataset, array( 'waf', 'patches' ), true ) ) {
			$this->write_waf_config();
		}
	}

	/** Option flag raised when Optimized Mode's config could not be written (stale/drifted). */
	public const CONFIG_STALE_OPTION = 'loyalsec_waf_config_stale';

	/** The version and source fingerprint (see KernelFingerprint::stamp()) the deployed Optimized-Mode bundle was last synced from. */
	public const WAF_KERNEL_VERSION_OPTION = 'loyalsec_waf_kernel_version';

	/** Lock row held while one request resyncs the bundle (see maybe_resync_deployed_kernel()). */
	private const RESYNC_LOCK_OPTION = 'loyalsec_waf_resync_lock';

	/** Seconds after which a resync lock counts as abandoned: well past a deploy's 10 s self-test. */
	private const RESYNC_LOCK_TTL = 120;

	/** When to retry a resync whose bundle could not be written: version, attempts, next_at. */
	private const RESYNC_RETRY_OPTION = 'loyalsec_waf_resync_retry';

	/**
	 * Refreshes tried for a copy that kept disagreeing with the recorded stamp: array( stamp, attempts, at, gave_up )
	 * (see maybe_resync_deployed_kernel() and Admin\Notices::waf_drift_notice()).
	 */
	public const DRIFT_OPTION = 'loyalsec_waf_kernel_drift';

	/** Refreshes of a drifting copy before the plugin gives up and tells the admin. */
	private const DRIFT_MAX_ATTEMPTS = 3;

	/**
	 * Absolute path to the deployed `waf-config.php` — inside the relocated bundle
	 * ({@see \LoyalSecurity\Setup\WafKernelBundler::deploy_dir()}), never inside the plugin
	 * directory (see that class's docblock for why).
	 */
	private function waf_config_path(): string {
		return trailingslashit( ( new \LoyalSecurity\Setup\WafKernelBundler() )->deploy_dir() ) . 'waf-config.php';
	}

	/**
	 * Write the WAF config to the deployed bundle's `waf-config.php`.
	 *
	 * Returns whether the file was actually (re)written. This matters because on a properly
	 * hardened host the plugin directory is often NOT writable by the web user: after the
	 * wizard's initial deploy, every later change that must re-bake this file (an approved
	 * custom virtual patch, a threshold/detection-only change, a refreshed installed-plugins
	 * snapshot) would otherwise fail SILENTLY here — the operator sees success in the dashboard
	 * while Optimized Mode keeps enforcing the old config. When that happens under Optimized
	 * Mode we raise a persistent flag (surfaced by Admin\Notices) instead of failing quietly.
	 *
	 * Takes no arguments on purpose: it is hooked on actions that pass their own.
	 */
	public function write_waf_config(): bool {
		return $this->write_waf_config_for( '' );
	}

	/**
	 * {@see write_waf_config()} right after an update. The code in memory is then not the code on disk (an older release
	 * may just have replaced it), so anything that goes wrong is left for the next request, which rewrites the config.
	 */
	public function write_waf_config_after_upgrade(): void {
		try {
			$this->write_waf_config();
		} catch ( \Throwable $e ) {
			return;
		}
	}

	/**
	 * {@see write_waf_config()} for a given release folder of the firewall copy. WafKernelBundler::sync()
	 * calls it with the folder it has just built: writing this file is the moment the copy switches to it,
	 * with the current settings (KAN-143).
	 *
	 * @param string $kernel_dir Release folder, or '' for the one the deployed config uses now.
	 */
	public function write_waf_config_for( string $kernel_dir ): bool {
		$config = $this->export_waf_config( $kernel_dir );
		$php    = \LoyalSecurity\Setup\WafKernelBundler::config_source( $config );

		$path     = $this->waf_config_path();
		$writable = is_writable( dirname( $path ) ) || ( is_file( $path ) && is_writable( $path ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- read-only pre-flight check, not a write.

		// Replaced by rename, so a request never includes a half-written file (a parse error there lets the
		// request through). The helper also drops the compiled copy: a server running
		// opcache.validate_timestamps=0 otherwise keeps serving the OLD bytecode of this file forever.
		if ( $writable && \LoyalSecurity\Setup\WafKernelBundler::write_config_file( $path, $php ) ) {
			// A previously-flagged stale state is now resolved.
			if ( false !== get_option( self::CONFIG_STALE_OPTION, false ) ) {
				delete_option( self::CONFIG_STALE_OPTION );
			}
			return true;
		}

		// Write needed but couldn't happen. Only a problem when Optimized Mode is the intended
		// enforcement path — in Standard Mode this file is unused, so a non-writable prepend dir
		// is harmless and must not nag the operator. (Checked against the stored preference, not
		// is_optimized_active(): LOYALSEC_WAF_PREPEND is only defined on requests the prepend
		// actually ran, which a settings-save admin request is not.)
		if ( 'optimized' === \LoyalSecurity\Setup\PrependInstaller::local_mode() ) {
			update_option(
				self::CONFIG_STALE_OPTION,
				array(
					'at'   => gmdate( 'Y-m-d H:i:s' ),
					'path' => wp_normalize_path( dirname( $path ) ),
				),
				false
			);
		}
		return false;
	}

	/**
	 * Keep the deployed Optimized-Mode bundle (uploads/loyal-security/waf-kernel/ — see
	 * {@see \LoyalSecurity\Setup\WafKernelBundler}) in sync with this plugin's own WAF kernel
	 * source. Registered on `init` (cheap on the common path: one option string compare) as the
	 * PRIMARY trigger, plus the activate/deactivate/upgrade lifecycle hooks as a faster-reacting
	 * secondary one. Filesystem/redeploy work only happens on an actual version mismatch, and
	 * only when Optimized Mode is enabled — nothing is deployed to keep in sync otherwise.
	 *
	 * `init` has to be the primary trigger because `upgrader_process_complete` only fires for
	 * WordPress's own dashboard "Update now" flow — it never fires when plugin files are updated
	 * by direct copy (FTP, git pull, etc.), which is how this project is actually deployed. Without
	 * an `init`-based check, an already-Optimized site that gets its plugin files replaced this
	 * way would keep its `auto_prepend_file` directive pointed at whatever `prepend/loyalsec-waf.php`
	 * used to be — now deleted — which is a hard PHP fatal on every single request, before this
	 * plugin's own fail-open handling can even run.
	 */
	public function maybe_resync_deployed_kernel(): void {
		// A subsite never owns the firewall copy (KAN-82). A mode left in its options by 1.5.6, which let any
		// site deploy, would make it write a copy of its own and skip its in-WordPress inspection: heal it.
		if ( \LoyalSecurity\Setup\PrependInstaller::is_network_subsite() ) {
			if ( 'standard' !== get_option( 'loyalsec_waf_mode', 'standard' ) ) {
				update_option( 'loyalsec_waf_mode', 'standard' );
			}
			return;
		}
		if ( 'optimized' !== get_option( 'loyalsec_waf_mode', 'standard' ) ) {
			return;
		}
		// The option records what this plugin last wrote. The copy that actually ran on this request
		// declares what it contains: when the two disagree (uploads restored from a backup, a cloned
		// database, files replaced by hand) the option is wrong, so refresh anyway, at most every 10 minutes.
		$drift = false;
		$track = array();
		$stamp = \LoyalSecurity\Setup\KernelFingerprint::stamp();
		if ( get_option( self::WAF_KERNEL_VERSION_OPTION, '' ) === $stamp ) {
			$track = get_option( self::DRIFT_OPTION, false ); // Autoloaded, so reading it costs nothing.
			$track = ( is_array( $track ) && $stamp === ( $track['stamp'] ?? '' ) ) ? $track : array( 'stamp' => $stamp, 'attempts' => 0, 'at' => 0, 'gave_up' => false );
			$differs     = \LoyalSecurity\Setup\KernelFingerprint::loaded_copy_differs();
			$checked_now = false;
			if ( ! $differs && time() - (int) ( $track['checked'] ?? 0 ) >= 600 ) {
				// The bootstrapper that ran is current, but its classes come from the folder the config names. Code of the
				// previous version still in memory (an automatic or bulk update finishing in one process) can write a
				// config pointing back at its own folder after this version switched, and the stamp above still says
				// synced. At most every 10 minutes, check that the config names a release folder of this build.
				$track['checked'] = time();
				$track['pinned']  = ! ( new \LoyalSecurity\Setup\WafKernelBundler() )->config_on_current_release();
				$checked_now      = true;
				update_option( self::DRIFT_OPTION, $track, true );
			}
			if ( ! $differs && empty( $track['pinned'] ) ) {
				// The copy that ran matches (or was not judged): forget earlier drift, so a later one on the same
				// stamp is refreshed again instead of being treated as already given up on. After a repair the
				// config check asked for, only once a later check found the config current: otherwise a config
				// that keeps being pointed back would be repaired every 10 minutes forever, never reaching the cap.
				$resettable = empty( $track['pin_fix'] ) || $checked_now;
				if ( $resettable && defined( 'LOYALSEC_WAF_KERNEL_ISOLATED' ) && ( ! empty( $track['gave_up'] ) || (int) $track['attempts'] > 0 ) ) {
					update_option( self::DRIFT_OPTION, array( 'stamp' => $stamp, 'attempts' => 0, 'at' => 0, 'gave_up' => false, 'checked' => (int) ( $track['checked'] ?? 0 ), 'pinned' => false ), true );
				}
				return;
			}
			// Attempts are counted per stamp. A copy that still differs after a successful refresh is not
			// being read from where this plugin writes it (a directive pointing elsewhere, a host that never
			// re-checks file timestamps), so repeating the refresh every 10 minutes forever helps nobody:
			// stop after a few tries and tell the admin once. An attempt only counts once it really ran
			// (below, after the lock is taken and the copy was written), not when a self-test request, a
			// retry delay or another request holding the lock stops it first.
			// A config found pointing away from this build is repaired at once (the check that found it runs at most
			// every 10 minutes, and the repair restarts that clock); a differing copy waits 10 minutes between tries.
			if ( ! empty( $track['gave_up'] ) || ( $differs && time() - (int) $track['at'] < 600 ) ) {
				return;
			}
			if ( (int) $track['attempts'] >= self::DRIFT_MAX_ATTEMPTS ) {
				$track['gave_up'] = true;
				update_option( self::DRIFT_OPTION, $track, true );
				\LoyalSecurity\Support\Debug::log( 'firewall copy still differs from the recorded stamp after ' . self::DRIFT_MAX_ATTEMPTS . ' refreshes; giving up' );
				return;
			}
			if ( ! $differs ) {
				$track['pin_fix'] = true; // This refresh is the config check's: see the reset above.
			}
			$drift = true;
		}
		// The deploy below self-tests with a request to this site, which boots WordPress, sees
		// the same mismatch and would deploy (and self-test) again, nesting until the first
		// self-test timed out. The request that started the resync finishes it.
		if ( \LoyalSecurity\Setup\PrependInstaller::is_selftest_request() ) {
			return;
		}
		// A bundle that could not be written is retried with a growing delay, not on every request.
		$retry = get_option( self::RESYNC_RETRY_OPTION, array() );
		$retry = ( is_array( $retry ) && LOYALSEC_VERSION === ( $retry['version'] ?? '' ) ) ? $retry : array();
		if ( time() < (int) ( $retry['next_at'] ?? 0 ) ) {
			return;
		}
		// One resync at a time: the first requests after an update arrive together.
		$lock = $this->acquire_resync_lock();
		if ( '' === $lock ) {
			return;
		}

		try {
			// Another request may have finished the resync after this one read the option.
			if ( ! $drift && \LoyalSecurity\Setup\KernelFingerprint::stamp() === \LoyalSecurity\Support\Storage::read_option_uncached( self::WAF_KERNEL_VERSION_OPTION ) ) {
				return;
			}

			// The config is written as part of the switch, with this version's settings, BEFORE the new
			// bootstrapper (KAN-143); when it cannot be written the previous copy stays live and this retries.
			$bundler = new \LoyalSecurity\Setup\WafKernelBundler();
			if ( ! $bundler->sync( array( $this, 'write_waf_config_for' ) ) ) {
				if ( $drift && ! empty( $track['pin_fix'] ) ) {
					// Not repaired: the config check runs again in 10 minutes instead of every request trying now.
					$track['pinned']  = false;
					$track['checked'] = time();
					update_option( self::DRIFT_OPTION, $track, true );
				}
				$attempts = (int) ( $retry['attempts'] ?? 0 ) + 1;
				update_option(
					self::RESYNC_RETRY_OPTION,
					array(
						'version'  => LOYALSEC_VERSION,
						'attempts' => $attempts,
						'next_at'  => time() + min( HOUR_IN_SECONDS, MINUTE_IN_SECONDS * ( 2 ** min( 6, $attempts - 1 ) ) ),
					),
					false
				);
				return;
			}

			// Recorded before the deploy, so nothing that runs while it self-tests starts another.
			update_option( self::WAF_KERNEL_VERSION_OPTION, $stamp, false );
			// The drift record: a refresh that really ran counts as an attempt; a normal resync starts a fresh record
			// for its stamp (the option always exists on an Optimized site afterwards, so the check above is free).
			if ( $drift ) {
				$track['attempts'] = (int) $track['attempts'] + 1;
				$track['at']       = time();
				if ( ! empty( $track['pin_fix'] ) ) {
					// The config was just written onto this build; the next check, 10 minutes on, confirms it held.
					$track['pinned']  = false;
					$track['checked'] = time();
				}
				update_option( self::DRIFT_OPTION, $track, true );
			} else {
				update_option( self::DRIFT_OPTION, array( 'stamp' => $stamp, 'attempts' => 0, 'at' => 0, 'gave_up' => false ), true );
			}
			delete_option( self::RESYNC_RETRY_OPTION );

			// Redeploy the auto_prepend_file directive unconditionally — idempotent (PrependInstaller
			// strips and re-adds its own marked block) and the only way to guarantee an install whose
			// directive still points at an old/removed in-plugin path gets migrated, with the
			// self-test as a safety net against a bad redeploy. Only a server error rolls it back
			// here; a self-test this (possibly busy) request cannot complete, or a .user.ini still
			// cached by PHP, leaves the deploy pending for a later check instead of quietly
			// switching an upgraded site back to Standard Mode.
			( new \LoyalSecurity\Setup\PrependInstaller( new \LoyalSecurity\Setup\ServerProbe() ) )->deploy();
		} finally {
			\LoyalSecurity\Support\Storage::delete_option_if( self::RESYNC_LOCK_OPTION, $lock );
		}
	}

	/**
	 * Take the resync lock: an options row created only if absent, holding "<time>|<token>".
	 * A lock older than RESYNC_LOCK_TTL belongs to a request that died before releasing it and
	 * is taken over with a compare-and-set, so only one request can take it.
	 *
	 * @return string The lock value to release it with, or '' when another request holds it.
	 */
	private function acquire_resync_lock(): string {
		$value   = time() . '|' . wp_generate_password( 12, false );
		$created = \LoyalSecurity\Support\Storage::insert_option_if_absent( self::RESYNC_LOCK_OPTION, $value, false );
		if ( true === $created ) {
			return $value;
		}
		if ( null === $created ) {
			return '';
		}
		$held = \LoyalSecurity\Support\Storage::read_option_uncached( self::RESYNC_LOCK_OPTION );
		if ( null === $held || time() - (int) $held < self::RESYNC_LOCK_TTL ) {
			return '';
		}
		return \LoyalSecurity\Support\Storage::swap_option( self::RESYNC_LOCK_OPTION, $held, $value ) ? $value : '';
	}

	/**
	 * WP-Cron: self-test an Optimized Mode deploy that is waiting for its verdict.
	 */
	public function run_prepend_check(): void {
		( new \LoyalSecurity\Setup\PrependInstaller( new \LoyalSecurity\Setup\ServerProbe() ) )->run_check();
	}
}
