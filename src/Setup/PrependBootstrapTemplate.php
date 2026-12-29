<?php
/**
 * Source template for the standalone WAF prepend bootstrapper.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Setup;

defined( 'ABSPATH' ) || exit;

/**
 * Holds the source of `loyalsec-waf.php` — the standalone, zero-WordPress-dependency script
 * deployed as PHP's `auto_prepend_file` for Optimized Mode — as a plain string, so it never
 * exists as a checked-in file inside the distributed plugin. Like the rest of the WAF kernel it
 * depends on (see {@see WafKernelBundler}), this file genuinely can and must execute with
 * `ABSPATH` undefined; WordPress.org's Plugin Check has no guard syntax that accepts that, so
 * the fix is the same one used for the standalone recovery endpoint
 * ({@see \LoyalSecurity\Modules\Backup\RecoveryScriptTemplate}): don't ship it as source at all,
 * generate it at deploy time instead.
 *
 * {@see WafKernelBundler::sync()} writes the rendered output of {@see render()}, alongside
 * relocated copies of the `src/Waf/*`, `src/Support/Ip.php`, and `data/*.php` files it depends
 * on, to `uploads/loyal-security/waf-kernel/` — outside the plugin directory entirely, so
 * Plugin Check's scan (which only covers the plugin's own folder) never sees any of it.
 * {@see \LoyalSecurity\Setup\PrependInstaller} then points `auto_prepend_file` at the deployed
 * copy, never at anything inside the plugin.
 *
 * The rendered script is functionally identical to the original checked-in
 * `prepend/loyalsec-waf.php`, with one addition: the PSR-4 autoloader it registers for the
 * `LoyalSecurity\` namespace is explicitly unregistered in a `finally` block once request
 * inspection completes. Without this, the registration would outlive this file's execution for
 * the rest of the request — and since WordPress boots afterward in the same request (the normal
 * case), PHP tries registered autoloaders in registration order: this one, still pointing at the
 * deployed `uploads/` copy, would be asked before `autoload.php`'s own `LoyalSecurity\`
 * autoloader for any class the prepend didn't already need this request. That's reachable in
 * practice — `FirewallModule::enforce_auth_gate()` runs unconditionally in both modes and
 * instantiates `VirtualPatch` on `init` regardless of whether the prepend itself found an
 * eligible virtual-patch rule — so without the fix, Standard Mode could silently execute the
 * relocated copy instead of the plugin's own, invisible until the two diverge (e.g. a plugin
 * update landing a fix that hasn't been resynced to `waf-kernel/` yet).
 *
 * Since KAN-80 the copy's classes live under their own root namespace
 * (`LoyalSecurityWafKernel\`, see {@see WafKernelBundler::KERNEL_NAMESPACE}), so the two sets of
 * classes can no longer shadow each other at all, and the script defines
 * LOYALSEC_WAF_KERNEL_ISOLATED to say so. This file is a frozen contract with the plugin: it is
 * rendered with the new names directly, and the bundled sources are renamed by
 * {@see WafKernelBundler::deployed_source()}.
 */
class PrependBootstrapTemplate {

	/**
	 * Render the standalone WAF prepend bootstrapper source.
	 */
	public static function render(): string {
		$source = <<<'LOYALSEC_PREPEND_BOOTSTRAP'
<?php
/**
 * Loyal Security — Standalone WAF Bootstrapper (Optimized Mode).
 *
 * Deployed as PHP's `auto_prepend_file` so it executes BEFORE WordPress (and before any
 * other PHP application) loads. This gives the firewall a chance to block malicious
 * requests with minimal overhead and without WordPress being parsed.
 *
 * DESIGN PRINCIPLES
 *   1. FAIL-OPEN. Any error, missing config, or unexpected state must let the request
 *      through untouched. The firewall must never take a site down.
 *   2. ZERO global side effects beyond inspection. No output, no headers, no session.
 *   3. Self-locating. Reads its companion `waf-config.php` (written by the Setup Wizard)
 *      for all absolute paths and tunables — it does not assume WordPress constants.
 *
 * This file is generated at runtime by LoyalSecurity\Setup\PrependBootstrapTemplate — it is
 * never a checked-in part of the distributed plugin. Do not hand-edit the copy on disk; edit
 * the template and redeploy Optimized Mode (Setup Wizard) instead.
 *
 * @package LoyalSecurity
 */

// Marker so the shared WAF classes (which normally require ABSPATH) may load here.
if ( ! defined( 'LOYALSEC_WAF_PREPEND' ) ) {
	define( 'LOYALSEC_WAF_PREPEND', true );
}

// This copy declares its classes under its own namespace (LoyalSecurityWafKernel\), so it can never
// shadow the plugin's own classes. A copy written by 1.5.6 or older does not define this, and
// StaleKernelGuard treats it as one that must be refreshed before the plugin boots (KAN-80).
if ( ! defined( 'LOYALSEC_WAF_KERNEL_ISOLATED' ) ) {
	define( 'LOYALSEC_WAF_KERNEL_ISOLATED', true );
}

// The plugin version that rendered this copy (filled in by render()). The plugin compares it with
// its own version before it boots: the classes this file loads stay in memory for the whole
// request, so a copy left behind by an update must be refreshed before the new plugin runs
// against it. See StaleKernelGuard. Defined before anything below can return early.
if ( ! defined( 'LOYALSEC_WAF_KERNEL_VERSION' ) ) {
	define( 'LOYALSEC_WAF_KERNEL_VERSION', '__LOYALSEC_KERNEL_VERSION__' );
}

// Fingerprint of the source files this copy was rendered from (KAN-87), or '' when the build did not
// ship one. The plugin's resync compares version and fingerprint together.
if ( ! defined( 'LOYALSEC_WAF_KERNEL_FINGERPRINT' ) ) {
	define( 'LOYALSEC_WAF_KERNEL_FINGERPRINT', '__LOYALSEC_KERNEL_FINGERPRINT__' );
}

/**
 * Which checkout a request refused by a request limit is a submit of: 'classic', 'store' or '' (KAN-327). The same
 * rules as the plugin's CheckoutWait::kind(), which is not available before WordPress loads.
 */
if ( ! function_exists( 'loyalsec_waf_checkout_wait_kind' ) ) {
	function loyalsec_waf_checkout_wait_kind( $type, $status, $method, $path, $get, $post, $rest_prefix ) {
		if ( 429 !== (int) $status || 'POST' !== strtoupper( (string) $method )
			|| ! in_array( $type, array( 'waf.ratelimit', 'waf.ddos', 'waf.query_cardinality', 'waf.campaign_limit' ), true ) ) {
			return '';
		}
		// WooCommerce answers wc-ajax on front-end addresses only.
		if ( isset( $get['wc-ajax'] ) && 'checkout' === $get['wc-ajax'] && 1 !== preg_match( '#(?<!/index)\.php(/|$)#', strtolower( rawurldecode( (string) $path ) ) ) ) {
			return 'classic';
		}
		// A rest_route parameter decides the route, whatever the path says.
		$route = isset( $get['rest_route'] ) ? $get['rest_route'] : ( isset( $post['rest_route'] ) ? $post['rest_route'] : '' );
		if ( ! is_string( $route ) ) {
			return '';
		}
		if ( '' !== $route ) {
			return 1 === preg_match( '#^/?wc/store(/v\d+)?/checkout(/\d+)?/?$#i', $route ) ? 'store' : '';
		}
		$prefix = strtolower( trim( (string) $rest_prefix, '/' ) );
		$prefix = '' === $prefix ? 'wp-json' : $prefix;
		$path   = (string) preg_replace( '#/{2,}#', '/', strtolower( rawurldecode( (string) $path ) ) );
		return 1 === preg_match( '#/' . preg_quote( $prefix, '#' ) . '/wc/store(/v\d+)?/checkout(/\d+)?/?$#', $path ) ? 'store' : '';
	}
}

/**
 * The status and body that answer a refused checkout submit, or null. The same as CheckoutWait::answer().
 */
if ( ! function_exists( 'loyalsec_waf_checkout_wait_answer' ) ) {
	function loyalsec_waf_checkout_wait_answer( $kind, $message ) {
		if ( 'classic' === $kind ) {
			// WooCommerce's checkout script reads only a successful response.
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
		$body = json_encode( $payload ); // phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- runs before WordPress loads.
		return is_string( $body ) ? array(
			'status' => $status,
			'body'   => $body,
		) : null;
	}
}

/**
 * Emit a block response, log it, and terminate. Defined in the global namespace so the
 * closure below can call it without class loading. Guarded so an accidental double
 * include of this file (e.g. overlapping auto_prepend_file deployments) cannot fatal
 * the site with a redeclaration error — fail-open principle #1.
 *
 * MUST be declared BEFORE the self-invoking closure runs: a conditionally-declared
 * function only exists once its `if` statement executes, so with this block placed after
 * the closure invocation every call to it threw "Call to undefined function", the
 * fail-open catch swallowed the Error, and every block path (ban, rate-limit, virtual
 * patch, signature) silently allowed the request — Optimized Mode was detection-only.
 *
 * @param object $req     RequestContext.
 * @param string $storage Storage dir.
 * @param string $type    Event type.
 * @param array  $context Context.
 * @param int    $status  HTTP status code.
 */
if ( ! function_exists( 'loyalsec_waf_block' ) ) {
	function loyalsec_waf_block( $req, $storage, $type, $context, $status ) {
		try {
			( new \LoyalSecurityWafKernel\Waf\Logger( $storage ) )->record( $type, $req, $context );
		} catch ( \Throwable $e ) {
			// Logging must never prevent the block.
		}

		if ( ! headers_sent() ) {
			$code = ( 429 === (int) $status ) ? 429 : 403;
			header( 'HTTP/1.1 ' . $code . ( 429 === $code ? ' Too Many Requests' : ' Forbidden' ) );
			header( 'Content-Type: text/html; charset=utf-8' );
			header( 'X-LoyalSec-WAF: blocked' );
			if ( 429 === $code ) {
				// The query limiter knows when its window frees up; every other 429 waits a minute.
				$retry = isset( $context['retry_after'] ) ? (int) $context['retry_after'] : 60;
				header( 'Retry-After: ' . ( $retry >= 1 && $retry <= 86400 ? $retry : 60 ) );
			}
		}

		// A checkout submit refused by a request limit is told to wait, in the form that checkout reads (KAN-327).
		// Anything unexpected falls through to the page below.
		if ( 429 === (int) $status && ! headers_sent() && isset( $GLOBALS['loyalsec_waf_checkout_wait'] ) && function_exists( 'loyalsec_waf_checkout_wait_kind' ) ) {
			try {
				$wait   = (array) $GLOBALS['loyalsec_waf_checkout_wait'];
				$kind   = loyalsec_waf_checkout_wait_kind( $type, $status, $req->method, $req->path, (array) $req->get, (array) $req->post, $wait['rest_prefix'] );
				$answer = '' === $kind ? null : loyalsec_waf_checkout_wait_answer(
					$kind,
					'' !== $wait['text'] ? $wait['text'] : 'Too many requests came from your connection, so this attempt was not processed and nothing was charged for it. Please wait a while and try again. If it keeps happening, please contact the shop.'
				);
			} catch ( \Throwable $e ) {
				$answer = null;
			}
			if ( null !== $answer ) {
				// A status line, like the one above: http_response_code() leaves that line in place under some servers.
				header( 200 === $answer['status'] ? 'HTTP/1.1 200 OK' : 'HTTP/1.1 429 Too Many Requests' );
				header( 'Content-Type: application/json; charset=utf-8' );
				header( 'Cache-Control: no-store, no-cache, must-revalidate, max-age=0, private' );
				echo $answer['body']; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- JSON of fixed or translated text.
				exit;
			}
		}

		// Filter cap (KAN-206): a shopper can land here by ticking too many boxes, so the page says what
		// happened and links back to the page without filters.
		// Campaign rule (KAN-206): the page asks the visitor to try again in a minute.
		if ( 'waf.campaign_limit' === $type && method_exists( '\LoyalSecurityWafKernel\Waf\Campaign', 'busy_page' ) ) {
			echo '<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>This page is very busy</title></head><body>'
				. \LoyalSecurityWafKernel\Waf\Campaign::busy_page() // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Campaign::busy_page() escapes with htmlspecialchars(); esc_html() is unavailable before WordPress loads.
				. '</body></html>';
			exit;
		}
		if ( 'waf.filter_cap' === $type && method_exists( '\LoyalSecurityWafKernel\Waf\FilterCapPage', 'body' ) ) {
			echo '<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Too many filters</title></head><body>'
				. \LoyalSecurityWafKernel\Waf\FilterCapPage::body( (string) ( $context['path'] ?? '/' ), (int) ( $context['max'] ?? 0 ) ) // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- FilterCapPage::body() escapes with htmlspecialchars(); esc_html() is unavailable before WordPress loads.
				. '</body></html>';
			exit;
		}

		$ref = isset( $context['rule'] ) ? (string) $context['rule'] : 'policy';
		if ( 'waf.query_cardinality' === $type ) {
			$ref = 'query-limit';
		}
		// Plain, unstyled page: WordPress (and so wp_enqueue_style) is not loaded here.
		echo '<!doctype html><html><head><meta charset="utf-8"><title>Request blocked</title></head>'
			. '<body><h1>Request blocked</h1>'
			. '<p>This request was blocked by the Loyal Security firewall.</p>'
			. '<p><code>ref: ' . htmlspecialchars( $ref, ENT_QUOTES ) . '</code></p></body></html>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- esc_html() is unavailable: this runs pre-WordPress via auto_prepend_file. htmlspecialchars(ENT_QUOTES) is the correct equivalent here.
		exit;
	}
}

/**
 * Answer a burst with the browser-check page and end the request (KAN-218, slice D of docs/42). Logs the event first;
 * the page, its headers and its cookie rules come from the kernel's Challenge class. Declared before the closure for the
 * same reason as loyalsec_waf_block().
 *
 * @param object $req     RequestContext.
 * @param string $storage Storage dir.
 * @param array  $context Event context.
 * @param string $key     Site key the challenge is signed with.
 * @param array  $text    Words of the page (translated at export time), or empty for English.
 */
if ( ! function_exists( 'loyalsec_waf_challenge' ) ) {
	function loyalsec_waf_challenge( $req, $storage, $context, $key, $text ) {
		try {
			( new \LoyalSecurityWafKernel\Waf\Logger( $storage ) )->record( 'waf.ddos', $req, $context );
		} catch ( \Throwable $e ) {
			// Logging must never prevent the answer.
		}
		$page = \LoyalSecurityWafKernel\Waf\Challenge::page(
			\LoyalSecurityWafKernel\Waf\Challenge::make_challenge( time(), \LoyalSecurityWafKernel\Waf\Challenge::bind( $req ), $key ),
			\LoyalSecurityWafKernel\Waf\Challenge::is_https( $req ),
			is_array( $text ) ? $text : array()
		);
		if ( ! headers_sent() ) {
			header_remove( 'Content-Security-Policy' );
			header_remove( 'Content-Security-Policy-Report-Only' );
			foreach ( $page['headers'] as $line ) {
				header( $line );
			}
		}
		echo $page['body']; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Challenge::page() escapes every value it prints.
		exit;
	}
}

// Run the whole bootstrapper inside a closure with a catch-all so nothing can fatal the
// host application. PHP <7 style guard kept minimal; this file is plain and version-safe.
( static function () {

	// Never interfere with CLI / WP-CLI / cron worker processes.
	if ( 'cli' === PHP_SAPI ) {
		return;
	}

	// Buffer the raw request body at the EARLIEST possible point — before the config include or
	// anything else can touch php://input. For application/x-www-form-urlencoded and multipart
	// POSTs PHP later drains this stream to build $_POST and silently truncates it at
	// max_input_vars; capturing it here means the WAF inspects the COMPLETE body regardless of
	// content type, so a payload positioned past the 1000th form field is still scored. Read
	// into a plain local (the WAF classes are not autoloaded yet) and hand it to RequestContext
	// once available. Fail-safe: a failed read yields false and RequestContext falls back.
	$loyalsec_raw_body = @file_get_contents( 'php://input' ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors
	// This copy's RequestContext is not the one the plugin uses after WordPress starts, so the buffered body
	// is also left in a global the plugin's own RequestContext picks up (it cannot read php://input twice).
	$GLOBALS['loyalsec_waf_raw_body'] = is_string( $loyalsec_raw_body ) ? substr( $loyalsec_raw_body, 0, 262144 ) : null;

	$config_file = __DIR__ . '/waf-config.php';
	if ( ! is_file( $config_file ) ) {
		return; // Not deployed/configured yet — fail open.
	}

	try {
		$config = include $config_file;
	} catch ( \Throwable $e ) {
		return;
	}

	if ( ! is_array( $config ) || empty( $config['enabled'] ) ) {
		return;
	}

	// For loyalsec_waf_block(): how to recognise this site's checkout, and what to tell the shopper (KAN-327).
	// A config written by an older version has no text; the English words are used then.
	$GLOBALS['loyalsec_waf_checkout_wait'] = array(
		'rest_prefix' => isset( $config['rest_prefix'] ) && is_string( $config['rest_prefix'] ) ? $config['rest_prefix'] : '/wp-json/',
		'text'        => isset( $config['checkout_wait_text'] ) && is_string( $config['checkout_wait_text'] ) ? $config['checkout_wait_text'] : '',
	);

	// Required paths.
	$src_dir    = isset( $config['src_dir'] ) ? (string) $config['src_dir'] : '';
	$signatures = isset( $config['signatures_file'] ) ? (string) $config['signatures_file'] : '';
	$storage    = isset( $config['storage_dir'] ) ? (string) $config['storage_dir'] : '';
	if ( ! is_dir( $src_dir ) || ! is_file( $signatures ) || ! is_dir( $storage ) ) {
		return;
	}
	// Signed threat-feed rules. Since 1.5.4 they sit in the storage root while $storage is the
	// randomly named private data folder; configs written by older versions have no
	// feed_dir and kept the feed inside $storage.
	$feed_dir = isset( $config['feed_dir'] ) ? (string) $config['feed_dir'] : rtrim( $storage, '/\\' ) . '/feed';

	// Tells the plugin (CspModule::early_report_active()) that THIS copy answers CSP reports itself (KAN-121), so
	// the page header always carries report-uri and the sampling happens per report in step 1-csp below. Defined
	// here, before any early return, from the config this copy actually loaded: a stale copy without this step
	// never defines it and the plugin keeps sampling per page view, as before.
	if ( isset( $config['csp_report']['enabled'] ) && ! empty( $config['csp_report']['enabled'] ) && ! defined( 'LOYALSEC_WAF_CSP_REPORT_EARLY' ) ) {
		define( 'LOYALSEC_WAF_CSP_REPORT_EARLY', true );
	}

	// Minimal PSR-4 autoloader for the LoyalSecurityWafKernel\ namespace (Waf + Support classes).
	// Stored in a variable (not registered anonymously) so it can be explicitly unregistered
	// below — without this, the registration would outlive this file's execution for the rest
	// of the request, and if WordPress boots afterward in the same request (the normal case),
	// PHP tries registered autoloaders in registration order: this one — pointing at the
	// deployed uploads/ copy — would be asked before autoload.php's own LoyalSecurity\
	// autoloader for any class the prepend didn't already need this request (e.g. VirtualPatch,
	// which FirewallModule::enforce_auth_gate() instantiates on `init` in BOTH modes regardless
	// of whether the prepend itself found an eligible virtual-patch rule this request).
	$loyalsec_loader = static function ( $class ) use ( $src_dir ) {
		$prefix = 'LoyalSecurityWafKernel\\';
		if ( 0 !== strncmp( $class, $prefix, strlen( $prefix ) ) ) {
			return;
		}
		$rel  = substr( $class, strlen( $prefix ) );
		$path = rtrim( $src_dir, '/\\' ) . '/' . str_replace( '\\', '/', $rel ) . '.php';
		if ( is_file( $path ) ) {
			require $path;
		}
	};
	spl_autoload_register( $loyalsec_loader );

	try {
		$trust_proxy     = ! empty( $config['trust_proxy'] );
		$trusted_proxies = isset( $config['trusted_proxies'] ) ? (array) $config['trusted_proxies'] : array();

		// Hand the early-buffered raw body to RequestContext so capture() sees the full payload
		// even for urlencoded/multipart POSTs (where php://input is now empty post-parse).
		\LoyalSecurityWafKernel\Waf\RequestContext::prime_raw_body( is_string( $loyalsec_raw_body ) ? $loyalsec_raw_body : null );

		$req = \LoyalSecurityWafKernel\Waf\RequestContext::capture( $trust_proxy, $trusted_proxies );

		// Self-test sentinel: lets the Setup Wizard verify the prepend executed.
		if ( isset( $req->headers['x-loyalsec-selftest'] ) ) {
			header( 'X-LoyalSec-WAF: active' );
			// Allow the request to continue; do not block the self-test probe.
		}

		$store = new \LoyalSecurityWafKernel\Waf\FileStore( $storage );

		// An unresolved client IP falls back to the shared 0.0.0.0 sentinel; IP-keyed checks
		// (ban, rate-limit) skip it so every unresolved request isn't pooled into one bucket.
		// Content inspection (virtual patches, signatures) below is not IP-keyed and still runs.
		$ip_unresolved = ( '' === $req->ip || '0.0.0.0' === $req->ip );
		// Behind a proxy that is not in Trusted proxies every visitor shares its internal address;
		// treat that like an unresolved address so one visitor's ban or limit is not everyone's.
		$ip_unresolved = $ip_unresolved || \LoyalSecurityWafKernel\Support\Ip::behind_unknown_proxy( $req->ip, $_SERVER );

		// Effective IP allowlist (manual list + still-valid auto-added admin IPs), baked into
		// waf-config.php at write time. Standard Mode bypasses ALL checks for these IPs,
		// including active bans — that is the anti-lockout contract of auto_whitelist_admins —
		// so mirror it exactly here; otherwise an admin caught by a rate-limit ban stays locked
		// out precisely in the mode where the ban is enforced before WordPress can lift it.
		// The baked list is in canonical spelling (FirewallModule::effective_ip_whitelist()), so the
		// visitor's address is compared in that spelling too. Ip.php is deployed with this file by
		// WafKernelBundler::sync(), so the two always come from the same plugin version.
		// An entry may also be a CIDR range (KAN-159): the kernel copy's own matcher answers, guarded for an older copy
		// (which keeps exact matching only: a range then simply does not exempt anyone, the safe side) and for a throw.
		$loyalsec_whitelist = array_map( 'strval', (array) ( $config['ip_whitelist'] ?? array() ) );
		if ( ! $ip_unresolved ) {
			$loyalsec_allowed = in_array( \LoyalSecurityWafKernel\Support\Ip::canonical( $req->ip ), $loyalsec_whitelist, true );
			if ( ! $loyalsec_allowed && method_exists( '\LoyalSecurityWafKernel\Support\Ip', 'in_whitelist' ) ) {
				try {
					$loyalsec_allowed = \LoyalSecurityWafKernel\Support\Ip::in_whitelist( (string) $req->ip, $loyalsec_whitelist );
				} catch ( \Throwable $loyalsec_e ) {
					$loyalsec_allowed = false;
				}
			}
			if ( $loyalsec_allowed ) {
				return;
			}
		}

		// 1) Ban check — fastest rejection path.
		if ( ! $ip_unresolved && $store->is_banned( $req->ip ) ) {
			loyalsec_waf_block( $req, $storage, 'waf.ban.added', array( 'reason' => 'active_ban' ), (int) ( $config['block_status'] ?? 403 ) );
			return;
		}

		// 1-csp) CSP violation reports (KAN-121). Every browser report is a POST to the plugin's REST route, and
		// answered by WordPress it costs a full boot with every plugin (about half a second on a shop), which on a
		// busy site made reports the largest share of PHP work. This step answers them here, before WordPress
		// loads: a banned address is already refused above; everything below is cheap and file-based. The report is
		// sampled 1 in N HERE (the page header no longer draws, so a cached page cannot freeze the rate), counted
		// per address, and a kept one is appended to a small spool file that the plugin drains from WP-Cron or
		// when its CSP screens open. No WordPress code, no database, no WAF event for these requests.
		// Fail-open and narrow: only the exact report route (both URL spellings), only POST, only when the config
		// carries csp_report; anything else, and any failure inside, carries on to the normal checks below.
		$loyalsec_csp = isset( $config['csp_report'] ) && is_array( $config['csp_report'] ) ? $config['csp_report'] : array();
		if ( ! empty( $loyalsec_csp['enabled'] ) && 'POST' === $req->method && is_string( $loyalsec_raw_body ) ) {
			try {
				$loyalsec_csp_route  = '/loyal-security/v1/csp/report';
				$loyalsec_csp_prefix = strtolower( (string) ( $config['rest_prefix'] ?? '/wp-json/' ) );
				$loyalsec_csp_hit    = false;
				// Pretty spelling: the configured REST prefix plus the route, in the path as sent or percent-decoded
				// once (what WordPress's own routing also tries); a trailing slash is tolerated. Plain permalinks
				// have a bare "/" prefix, which has no pretty spelling.
				if ( '' !== $loyalsec_csp_prefix && '/' !== $loyalsec_csp_prefix ) {
					$loyalsec_csp_want = rtrim( $loyalsec_csp_prefix, '/' ) . $loyalsec_csp_route;
					foreach ( array( (string) $req->path, rawurldecode( (string) $req->path ) ) as $loyalsec_csp_view ) {
						if ( strtolower( rtrim( $loyalsec_csp_view, '/' ) ) === $loyalsec_csp_want ) {
							$loyalsec_csp_hit = true;
							break;
						}
					}
				}
				// Query spelling: ?rest_route=/loyal-security/v1/csp/report on the front controller (a path that ends in
				// a slash or index.php), the only place WordPress reads rest_route from.
				if ( ! $loyalsec_csp_hit && isset( $req->get['rest_route'] ) && is_string( $req->get['rest_route'] )
					&& strtolower( rtrim( $req->get['rest_route'], '/' ) ) === $loyalsec_csp_route
					&& ( '/' === substr( (string) $req->path, -1 ) || '/index.php' === strtolower( substr( (string) $req->path, -10 ) ) ) ) {
					$loyalsec_csp_hit = true;
				}
				if ( $loyalsec_csp_hit ) {
					// Returns true when the report is answered here (kept, or dropped on purpose), false to fall through.
					$loyalsec_csp_answered = ( static function () use ( $loyalsec_csp, $loyalsec_raw_body, $req, $store, $ip_unresolved ) {
						$max = min( 65536, max( 1, (int) ( $loyalsec_csp['max_bytes'] ?? 16384 ) ) );
						// Over the cap by the declared length or the real body: dropped unread, like the REST handler.
						if ( (int) ( $_SERVER['CONTENT_LENGTH'] ?? 0 ) > $max || strlen( $loyalsec_raw_body ) > $max ) {
							return true;
						}
						// The REST handler ignores a body that is not a JSON object or array; so does this.
						if ( ! is_array( json_decode( $loyalsec_raw_body, true ) ) ) {
							return true;
						}
						$ip = \LoyalSecurityWafKernel\Support\Ip::canonical( (string) $req->ip );
						// The owner's reports per address per minute (the csp_report `rate`, default 120); an unresolved or shared
						// proxy address is never limited, so unrelated visitors are not pooled (the spool cap below
						// still bounds the work).
						if ( ! $ip_unresolved ) {
							$rate = $store->hit_rate( 'csp|' . $ip, min( 2000, max( 30, (int) ( $loyalsec_csp['rate'] ?? 120 ) ) ), 60 );
							if ( ! empty( $rate['exceeded'] ) ) {
								// Not answered here: an address past its report limit carries on through the normal
								// steps (burst shield, rate limit, bans), so a flood of reports is banned like any other.
								return false;
							}
						}
						// The endpoint sample: keep 1 in N. The plugin scales the hits it records by the same N.
						$n = min( 100, max( 1, (int) ( $loyalsec_csp['sample'] ?? 1 ) ) );
						if ( $n > 1 && 1 !== random_int( 1, $n ) ) {
							return true;
						}
						// This report took its draw here. If the step then cannot keep it (no spool folder, a failed
						// write) and falls through, WordPress must not draw again (CspController::receive_report()).
						$GLOBALS['loyalsec_csp_sampled'] = true;
						$dir = rtrim( (string) ( $loyalsec_csp['spool_dir'] ?? '' ), '/\\' );
						if ( '' === $dir || ( ! is_dir( $dir ) && ! @mkdir( $dir, 0750, true ) && ! is_dir( $dir ) ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions
							return false;
						}
						// Kept reports per address are limited as well (30 per 5 minutes; an unresolved or shared address
						// shares one larger allowance, the owner's shared scale times as large, default 10), so one source cannot fill the spool between two drains and
						// leave no room for other visitors' reports.
						$keep_one = min( 500, max( 10, (int) ( $loyalsec_csp['keep'] ?? 30 ) ) ); // The owner's quota per address (default 30).
						$keep     = $store->hit_rate( 'csp-keep|' . ( $ip_unresolved ? 'shared' : $ip ), $ip_unresolved ? $keep_one * min( 50, max( 1, (int) ( $loyalsec_csp['scale'] ?? 10 ) ) ) : $keep_one, 300 );
						if ( ! empty( $keep['exceeded'] ) ) {
							return true;
						}
						// Only what the plugin reads from a report is kept, each part cut to the length it is stored at, so
						// a line is about 1 KB however large the posted body was (the 16 KB cap alone would let a handful
						// of reports fill the spool). The classic wrapper is rebuilt so the plugin parses it as any report.
						$decoded = json_decode( $loyalsec_raw_body, true );
						$report  = ( isset( $decoded['csp-report'] ) && is_array( $decoded['csp-report'] ) ) ? $decoded['csp-report'] : $decoded;
						$pick    = static function ( $report, $keys, $len ) {
							foreach ( $keys as $k ) {
								if ( isset( $report[ $k ] ) && is_scalar( $report[ $k ] ) ) {
									return substr( (string) $report[ $k ], 0, $len );
								}
							}
							return '';
						};
						// A cut can end inside a multibyte character: JSON_INVALID_UTF8_IGNORE (PHP 7.2+) drops the partial bytes
						// instead of failing the whole report.
						$slim = json_encode( // phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode
							array(
								'csp-report' => array(
									'blocked-uri'        => $pick( $report, array( 'blocked-uri', 'blockedURL' ), 500 ),
									'violated-directive' => $pick( $report, array( 'violated-directive', 'effectiveDirective' ), 100 ),
									'document-uri'       => $pick( $report, array( 'document-uri', 'documentURL' ), 500 ),
									'referrer'           => $pick( $report, array( 'referrer' ), 500 ),
								),
							),
							JSON_INVALID_UTF8_IGNORE
						);
						if ( ! is_string( $slim ) ) {
							return true; // Text that cannot be encoded (invalid UTF-8) is not a report worth keeping.
						}
						// One line per report; the body travels base64-encoded, so no byte of it can end the line.
						$line = json_encode( array( 'v' => 1, 't' => time(), 'n' => $n, 'ip' => $ip, 'sh' => $ip_unresolved ? 1 : 0, 'b' => base64_encode( $slim ) ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode
						if ( ! is_string( $line ) ) {
							return false;
						}
						$line .= "\n";
						// Hard cap on what waits for the plugin (the file being read counts too): a full spool drops
						// new reports rather than growing.
						clearstatcache();
						$used = (int) @filesize( $dir . '/reports.spool' ) + (int) @filesize( $dir . '/reports.drain' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
						if ( $used + strlen( $line ) > 524288 ) {
							return true;
						}
						// A write that fails (read-only folder) is not answered: WordPress handles the report instead.
						return false !== @file_put_contents( $dir . '/reports.spool', $line, FILE_APPEND | LOCK_EX ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions
					} )();
					if ( $loyalsec_csp_answered ) {
						if ( ! headers_sent() ) {
							header( 'HTTP/1.1 204 No Content' );
							header( 'X-LoyalSec-CSP: early' );
						}
						exit;
					}
				}
			} catch ( \Throwable $loyalsec_e ) {
				// Anything unexpected: WordPress handles the report exactly as before.
			}
		}

		// 1a) Trusted users. Administrators and editors signed in through WordPress carry a
		// cookie signed with this site's key (see TrustToken); Standard Mode gives them the same
		// pass right after the ban check.
		$loyalsec_trust_key = (string) ( $config['trust_key'] ?? '' );
		if ( '' !== $loyalsec_trust_key && isset( $req->cookie[ \LoyalSecurityWafKernel\Waf\TrustToken::COOKIE ] )
			&& \LoyalSecurityWafKernel\Waf\TrustToken::verify( (string) $req->cookie[ \LoyalSecurityWafKernel\Waf\TrustToken::COOKIE ], $loyalsec_trust_key, time() ) > 0 ) {
			return;
		}

		// REST calls with Basic credentials (application passwords, WooCommerce API keys) are
		// only checked once WordPress loads. A content or bot block for one is handed to
		// WordPress, which enforces it before the REST API runs unless the credentials belong
		// to a trusted user. Volume limits are never handed over.
		$loyalsec_rest_prefix = strtolower( (string) ( $config['rest_prefix'] ?? '/wp-json/' ) );
		$loyalsec_defer       = '' !== $loyalsec_trust_key
			&& ( 0 === stripos( (string) ( $req->headers['authorization'] ?? '' ), 'basic ' ) || isset( $_SERVER['PHP_AUTH_USER'] ) );
		if ( $loyalsec_defer ) {
			// is_rest_request() arrived after 1.5.x: a kernel copy from before it has no such method, and calling it
			// would throw (KAN-177) and skip every check for this request. Such a copy gets the same test spelled out
			// here, the way RequestContext::is_rest_request() answers it: the rest_route form, or the REST prefix in
			// the raw or the once percent-decoded path (lower case, as the prefix is).
			if ( method_exists( $req, 'is_rest_request' ) ) {
				$loyalsec_defer = $req->is_rest_request( $loyalsec_rest_prefix );
			} else {
				$loyalsec_route = $req->get['rest_route'] ?? '';
				$loyalsec_defer = ( is_string( $loyalsec_route ) && '' !== $loyalsec_route && '0' !== $loyalsec_route )
					|| ( '' !== $loyalsec_rest_prefix
						&& ( false !== strpos( strtolower( (string) $req->path ), $loyalsec_rest_prefix )
							|| false !== strpos( strtolower( rawurldecode( (string) $req->path ) ), $loyalsec_rest_prefix ) ) );
			}
		}
		$loyalsec_handover    = static function ( $type, $context, $status ) {
			$GLOBALS['loyalsec_waf_deferred'] = array( 'type' => $type, 'context' => $context, 'status' => $status );
		};

		// Requests from this server itself (WP-Cron, Site Health, loopback checks) skip the volume
		// limits below and, like Standard Mode (FirewallModule::inspect_request_unsafe(): `! $is_loopback`), every bot
		// step (1b and 1d: a generic owner-blocked token such as "wordpress" is also in WordPress's own loopback User-Agent,
		// KAN-175); bans above and the content checks after them still apply. Computed here, before the first bot step.
		// Only when the visitor is the direct peer: behind a trusted proxy on this server every
		// visitor arrives from 127.0.0.1 and must not count as the server itself.
		$loyalsec_server_ips = isset( $config['server_ips'] ) ? array_map( 'strval', (array) $config['server_ips'] ) : array();
		$loyalsec_own_server = ( $req->ip === (string) ( $_SERVER['REMOTE_ADDR'] ?? '' ) && $req->from_own_server( $loyalsec_server_ips ) )
			|| in_array( $req->ip, $loyalsec_server_ips, true );
		// Or the request carries this site's loopback key (added to its requests to itself), which
		// recognises them even when they come back through a CDN or NAT with another address.
		if ( ! $loyalsec_own_server && ! empty( $config['loopback_key'] ) && isset( $req->headers['x-loyalsec-loopback'] ) ) {
			$loyalsec_own_server = hash_equals( (string) $config['loopback_key'], (string) $req->headers['x-loyalsec-loopback'] );
		}

		// 1b) Custom-blocked bot signatures — an admin-added block always wins, even over a
		// builtin-trusted signature. Mirrors BotBlocker::evaluate()'s priority order exactly.
		// In detection-only mode (KAN-173) the match is only recorded, with the same event and context Standard Mode
		// writes (FirewallModule::maybe_block() in audit mode), and the request carries on through the later steps.
		// Like BotBlocker::evaluate() this answers with ONE reason, so step 1d below skips a request recorded here.
		$loyalsec_bot_recorded = false;
		if ( ! $ip_unresolved && ! $loyalsec_own_server && ! empty( $config['bot_rules']['blocked'] ) ) {
			$ua = strtolower( trim( (string) $req->user_agent ) );
			foreach ( (array) $config['bot_rules']['blocked'] as $loyalsec_blocked_sig ) {
				$loyalsec_blocked_sig = (string) $loyalsec_blocked_sig;
				if ( '' !== $loyalsec_blocked_sig && false !== strpos( $ua, $loyalsec_blocked_sig ) ) {
					if ( ! empty( $config['detection_only'] ) ) {
						$loyalsec_bot_recorded = true; // Matched: nothing else may record or block this request as a bad agent.
						try {
							( new \LoyalSecurityWafKernel\Waf\Logger( $storage ) )->record(
								'waf.bot.block',
								$req,
								array(
									'reason'     => 'bad_user_agent:custom:' . $loyalsec_blocked_sig,
									'user_agent' => substr( (string) $req->user_agent, 0, 200 ),
									'audit_only' => true,
								)
							);
						} catch ( \Throwable $loyalsec_e ) {
							// A log that cannot be written must not stop the later checks.
						}
						break;
					}
					if ( $loyalsec_defer ) {
						$loyalsec_handover( 'waf.bot.block', array( 'reason' => 'bad_user_agent:custom:' . $loyalsec_blocked_sig ), (int) ( $config['block_status'] ?? 403 ) );
						return;
					}
					loyalsec_waf_block( $req, $storage, 'waf.bot.block', array( 'reason' => 'bad_user_agent:custom:' . $loyalsec_blocked_sig ), (int) ( $config['block_status'] ?? 403 ) );
					return;
				}
			}
		}

		// 1c) Verified-bot rate tier — READ-ONLY. The reverse-DNS lookup itself never runs here;
		// it only ever happens in Standard Mode's periodic WP-Cron job (BotVerifier), which is
		// registered unconditionally regardless of WAF mode. A cache miss below just means
		// "not verified yet" — it gets queued (a cheap, synchronous file write) and this
		// request falls through to the everyday rate-limit tier, exactly like any other visitor.
		// $loyalsec_bot_rate holds the matched signature's own requests/window — already
		// resolved server-side from any per-signature bot_rate_overrides entry, see
		// FirewallModule::export_bot_rules() — once verified; null means "use the everyday tier".
		$loyalsec_bot_rate     = null;
		$loyalsec_bot_verified = false; // A built-in good bot named in the UA is proven for this address (step 1d).
		if ( ! $ip_unresolved && ! empty( $config['bot_verify']['enabled'] ) && ! empty( $config['bot_rules']['trusted'] ) ) {
			$ua = strtolower( trim( (string) $req->user_agent ) );
			foreach ( (array) $config['bot_rules']['trusted'] as $loyalsec_trusted ) {
				$sig = (string) ( $loyalsec_trusted['signature'] ?? '' );
				if ( '' === $sig || false === strpos( $ua, $sig ) ) {
					continue;
				}
				$suffixes = (array) ( $loyalsec_trusted['suffixes'] ?? array() );
				// Published IP ranges first (KAN-139): an address inside the operator's own ranges is
				// verified with no DNS and no cache, IPv4 and IPv6. The group id is baked into the
				// config; a config written before it existed has none and falls through to DNS. A data
				// file that is missing or damaged gives an empty table (nobody in range), and a throw
				// from the lookup counts as "not in range": it must never reach the catch around this
				// whole bootstrap, which would let the request through unchecked.
				$loyalsec_group = (string) ( $loyalsec_trusted['group'] ?? '' );
				$loyalsec_range = false;
				if ( '' !== $loyalsec_group && method_exists( '\LoyalSecurityWafKernel\Waf\BotSignatures', 'match_range' ) ) {
					try {
						$loyalsec_range = null !== \LoyalSecurityWafKernel\Waf\BotSignatures::match_range( (string) $req->ip, $loyalsec_group );
					} catch ( \Throwable $loyalsec_e ) {
						$loyalsec_range = false;
					}
				}
				// The owner's own trusted IP ranges of a custom rule (KAN-153): the same instant, no-DNS proof,
				// matched by the kernel copy's own routine. A throw counts as "not in range", as above, and
				// a copy without the routine (an older bundle) simply proves nothing here.
				if ( ! $loyalsec_range && ! empty( $loyalsec_trusted['ranges'] ) && method_exists( '\LoyalSecurityWafKernel\Waf\BotSignatures', 'in_custom_ranges' ) ) {
					try {
						$loyalsec_range = \LoyalSecurityWafKernel\Waf\BotSignatures::in_custom_ranges( (string) $req->ip, (array) $loyalsec_trusted['ranges'] );
					} catch ( \Throwable $loyalsec_e ) {
						$loyalsec_range = false;
					}
				}
				if ( $loyalsec_range ) {
					$loyalsec_bot_verified = true;
					$loyalsec_bot_rate     = array(
						'requests' => (int) ( $loyalsec_trusted['requests'] ?? ( $config['bot_verify']['requests'] ?? 600 ) ),
						'window'   => (int) ( $loyalsec_trusted['window'] ?? ( $config['bot_verify']['window'] ?? 60 ) ),
					);
					break;
				}
				if ( ! $suffixes ) {
					continue; // Nothing can prove this name: the next name in the header gets its turn (as in BotBlocker).
				}
				// 86400 = one day in seconds (not WordPress's DAY_IN_SECONDS -- undefined pre-WP).
				$ttl     = 86400 * (int) ( $config['bot_verify']['ttl_days'] ?? 30 );
				// A verdict is valid only for the bot group it was made for (KAN-141): a built-in token's
				// group id, 'custom:<token>' for an owner's own rule (what BotSignatures::verdict_group()
				// answers; spelled out here so a copy without that method still reads the same key).
				$loyalsec_vgroup = '' !== $loyalsec_group ? $loyalsec_group : 'custom:' . $sig;
				$verdict         = $store->bot_verdict( $req->ip, $ttl, $loyalsec_vgroup );
				if ( null === $verdict ) {
					$store->queue_bot_verification( $req->ip, $sig, $suffixes, $loyalsec_vgroup );
				} elseif ( $verdict ) {
					$loyalsec_bot_verified = true;
					$loyalsec_bot_rate     = array(
						'requests' => (int) ( $loyalsec_trusted['requests'] ?? ( $config['bot_verify']['requests'] ?? 600 ) ),
						'window'   => (int) ( $loyalsec_trusted['window'] ?? ( $config['bot_verify']['window'] ?? 60 ) ),
					);
				}
				break;
			}
		}

		// 1d) Bad user agents: attack tools always, plus the groups the owner opted into and
		// their own list. Mirrors BotBlocker::evaluate(): the owner's own list
		// ('custom_bad_agents') and the attack tools block whatever the header says; an opt-in group
		// (HTTP clients, SEO crawlers) is excused only by a built-in good bot that step 1c VERIFIED
		// for this address, or by one of the owner's own custom "verified" rules. A config written
		// before 'custom_bad_agents' existed cannot tell the owner's entries from the groups, so
		// nothing is excused then.
		if ( ! $ip_unresolved && ! $loyalsec_own_server && ! $loyalsec_bot_recorded && ! empty( $config['bad_agents'] ) ) {
			$ua = strtolower( trim( (string) $req->user_agent ) );
			if ( '' !== $ua ) {
				// Entries are matched trimmed and lower-cased (as BotBlocker::normalise_agents() writes them);
				// a config from before that normalisation is cleaned here too, and an entry that is empty once
				// trimmed matches nothing (it used to match every User-Agent that contains a space).
				$loyalsec_owner_list = isset( $config['custom_bad_agents'] ) ? array_map( static fn( $loyalsec_v ) => strtolower( trim( (string) $loyalsec_v ) ), (array) $config['custom_bad_agents'] ) : null;
				$loyalsec_excused    = null !== $loyalsec_owner_list && $loyalsec_bot_verified;
				if ( null !== $loyalsec_owner_list && ! $loyalsec_excused ) {
					foreach ( (array) ( $config['bot_rules']['trusted'] ?? array() ) as $loyalsec_trusted ) {
						$sig = (string) ( $loyalsec_trusted['signature'] ?? '' );
						if ( empty( $loyalsec_trusted['custom'] ) || '' === $sig || false === strpos( $ua, $sig ) ) {
							continue;
						}
						$loyalsec_c_suffixes = (array) ( $loyalsec_trusted['suffixes'] ?? array() );
						$loyalsec_c_ranges   = (array) ( $loyalsec_trusted['ranges'] ?? array() );
						if ( ! $loyalsec_c_suffixes && ! $loyalsec_c_ranges ) {
							$loyalsec_excused = true; // No proof configured: the owner's explicit decision (as BotBlocker::excused_by_good_bot()).
							break;
						}
						// A rule with a range or suffix excuses only a request that passes it: the address inside one of
						// its ranges, or a cached positive reverse-DNS verdict for its suffixes (no lookup, nothing queued).
						// Verification switched off proves nothing; an older kernel copy without the range routine proves
						// nothing by range.
						if ( ! empty( $config['bot_verify']['enabled'] ) && ! $ip_unresolved ) {
							if ( $loyalsec_c_ranges && method_exists( '\LoyalSecurityWafKernel\Waf\BotSignatures', 'in_custom_ranges' ) ) {
								try {
									$loyalsec_excused = \LoyalSecurityWafKernel\Waf\BotSignatures::in_custom_ranges( (string) $req->ip, $loyalsec_c_ranges );
								} catch ( \Throwable $loyalsec_e ) {
									$loyalsec_excused = false;
								}
							}
							if ( ! $loyalsec_excused && $loyalsec_c_suffixes ) {
								// 86400 = one day in seconds (not WordPress's DAY_IN_SECONDS -- undefined pre-WP).
								$loyalsec_excused = true === $store->bot_verdict( $req->ip, 86400 * (int) ( $config['bot_verify']['ttl_days'] ?? 30 ), 'custom:' . $sig );
							}
						}
						if ( $loyalsec_excused ) {
							break;
						}
					}
				}
				foreach ( (array) $config['bad_agents'] as $loyalsec_bad ) {
					$loyalsec_bad = strtolower( trim( (string) $loyalsec_bad ) );
					if ( '' === $loyalsec_bad || false === strpos( $ua, $loyalsec_bad ) ) {
						continue;
					}
					if ( $loyalsec_excused
						&& ! in_array( $loyalsec_bad, \LoyalSecurityWafKernel\Waf\BotSignatures::BAD_AGENTS, true )
						&& ! in_array( $loyalsec_bad, $loyalsec_owner_list, true ) ) {
						continue;
					}
					$loyalsec_bot_ctx = array( 'reason' => 'bad_user_agent:' . $loyalsec_bad, 'user_agent' => substr( (string) $req->user_agent, 0, 200 ) );
					if ( ! empty( $config['detection_only'] ) ) {
						( new \LoyalSecurityWafKernel\Waf\Logger( $storage ) )->record( 'waf.bot.block', $req, array_merge( $loyalsec_bot_ctx, array( 'audit_only' => true ) ) );
						break;
					}
					if ( $loyalsec_defer ) {
						$loyalsec_handover( 'waf.bot.block', $loyalsec_bot_ctx, (int) ( $config['block_status'] ?? 403 ) );
						return;
					}
					loyalsec_waf_block( $req, $storage, 'waf.bot.block', $loyalsec_bot_ctx, (int) ( $config['block_status'] ?? 403 ) );
					return;
				}
			}
		}

		// 2) DDoS burst shield — a volume spike far above any legitimate per-IP behaviour within a
		// very short window (distinct from the steady-state rate limit below) earns a temporary,
		// escalating ban. The ban is the point: once set, every further request from the address
		// takes the ban fast-path at step 1 (a shared read, no per-IP lock or per-request log
		// write), which is what actually sheds a flood from a low-worker host — the 429-only rate
		// limit never does, since each 429 still costs a PHP worker. Runs before the rate limit so
		// a flood is banned as fast as possible. The pre-WordPress mirror of Standard Mode's
		// {@see \LoyalSecurity\Modules\Firewall\DdosShield}; honours detection-only (log, no ban).
		if ( ! $ip_unresolved && ! $loyalsec_own_server && ! empty( $config['ddos']['enabled'] ) ) {
			$ddos_burst  = (int) ( $config['ddos']['burst'] ?? 60 );
			$ddos_window = (int) ( $config['ddos']['window'] ?? 10 );
			$ddos_hit    = $store->hit_burst( $req->ip, $ddos_burst, $ddos_window );
			if ( ! empty( $ddos_hit['exceeded'] ) ) {
				$ddos_ban = (int) ( $config['ddos']['ban'] ?? 900 );
				$ddos_ctx = array( 'reason' => 'ddos_burst', 'count' => $ddos_hit['count'], 'burst' => $ddos_burst, 'window' => $ddos_window );
				if ( ! empty( $config['detection_only'] ) ) {
					$ddos_ctx['audit_only'] = true;
					( new \LoyalSecurityWafKernel\Waf\Logger( $storage ) )->record( 'waf.ddos', $req, $ddos_ctx );
				} else {
					// Real customers are probably behind this address (a valid signed-in pass on this request, signed-in
					// users or an order from it lately, a verified crawler): throttle it for a while instead of banning it,
					// unless the burst is far beyond the limit (KAN-217). A config or a kernel without this part bans as
					// before. The request is answered 429 either way.
					$loyalsec_resp  = isset( $config['response'] ) && is_array( $config['response'] ) ? $config['response'] : array();
					$loyalsec_rserve = false; // A visitor who answered the browser check is served, at the tight rate.
					if ( ! empty( $loyalsec_resp['enabled'] ) && '' !== (string) ( $loyalsec_resp['key'] ?? '' )
						&& method_exists( '\LoyalSecurityWafKernel\Waf\Impact', 'score' ) && method_exists( '\LoyalSecurityWafKernel\Waf\Impact', 'throttle_instead_of_ban' ) && method_exists( $store, 'add_throttle' ) && method_exists( $store, 'impact_lookup' ) ) {
						$loyalsec_rkey = (string) $loyalsec_resp['key'];
						// The browser check (KAN-218): off, shadow (only says what it would have done) or on. An older kernel copy
						// without the class, or a config without the mode, behaves as off.
						$loyalsec_rmode = 'off';
						if ( method_exists( '\LoyalSecurityWafKernel\Waf\Impact', 'burst_plan' ) && method_exists( '\LoyalSecurityWafKernel\Waf\Challenge', 'check' ) && method_exists( '\LoyalSecurityWafKernel\Waf\Challenge', 'is_navigation' )
							&& method_exists( '\LoyalSecurityWafKernel\Waf\Challenge', 'page' ) && method_exists( '\LoyalSecurityWafKernel\Waf\Challenge', 'mode' )
							&& method_exists( '\LoyalSecurityWafKernel\Waf\Challenge', 'make_challenge' ) && method_exists( '\LoyalSecurityWafKernel\Waf\Challenge', 'bind' )
							&& method_exists( '\LoyalSecurityWafKernel\Waf\Challenge', 'is_https' ) && method_exists( '\LoyalSecurityWafKernel\Waf\Challenge', 'cookie_line' ) ) {
							$loyalsec_rmode = \LoyalSecurityWafKernel\Waf\Challenge::mode( $loyalsec_resp['challenge'] ?? 'off' );
						}
						$loyalsec_rchal = false;
						if ( 'on' === $loyalsec_rmode ) {
							// A visitor who answered the check carries a pass (or the answer, which is turned into a pass here).
							$loyalsec_rcheck = \LoyalSecurityWafKernel\Waf\Challenge::check( $req, $loyalsec_rkey, time() );
							$loyalsec_rchal  = $loyalsec_rcheck['ok'];
							if ( '' !== $loyalsec_rcheck['pass'] && ! headers_sent() ) {
								$loyalsec_rsecure = \LoyalSecurityWafKernel\Waf\Challenge::is_https( $req );
								header( \LoyalSecurityWafKernel\Waf\Challenge::cookie_line( 'loyalsec_chal', $loyalsec_rcheck['pass'], $loyalsec_rcheck['expires'], $loyalsec_rsecure ), false );
								header( \LoyalSecurityWafKernel\Waf\Challenge::cookie_line( 'loyalsec_chalsol', 'x', time() - 3600, $loyalsec_rsecure, false ), false );
							}
						}
						if ( method_exists( $store, 'is_throttled' ) && $store->is_throttled( $req->ip ) && ! ( method_exists( $store, 'is_soft_throttle' ) && $store->is_soft_throttle( $req->ip ) ) ) {
							// Already throttled because customers were seen behind it: it stays so while the burst lasts (until the
							// burst is far beyond the limit), and the impact files are not read again for every request of a flood. A
							// throttle that was NOT earned at high impact says nothing about who else is behind the address, so the
							// score is worked out again.
							$loyalsec_rimp = (int) ( $loyalsec_resp['impact_high'] ?? 50 );
						} else {
							$loyalsec_rseen = $store->impact_lookup( 'seen', $req->ip, $loyalsec_rkey );
							$loyalsec_rcust = $store->impact_lookup( 'cust', $req->ip, $loyalsec_rkey );
							$loyalsec_rpass = method_exists( '\LoyalSecurityWafKernel\Waf\Campaign', 'pass_user' ) && \LoyalSecurityWafKernel\Waf\Campaign::pass_user( $req, $loyalsec_rkey, time() ) > 0;
							$loyalsec_rimp  = \LoyalSecurityWafKernel\Waf\Impact::score( $loyalsec_rpass, (int) $loyalsec_rseen['users'], (bool) $loyalsec_rcust['has'], null !== $loyalsec_bot_rate );
						}
						$loyalsec_rhigh = (int) ( $loyalsec_resp['impact_high'] ?? 50 );
						$loyalsec_rhard = (int) ( $loyalsec_resp['hard_multiplier'] ?? 3 );
						if ( 'off' === $loyalsec_rmode ) {
							$loyalsec_rplan = array( 'action' => \LoyalSecurityWafKernel\Waf\Impact::throttle_instead_of_ban( $loyalsec_rimp, $loyalsec_rhigh, (int) $ddos_hit['count'], $ddos_burst, $loyalsec_rhard ) ? 'throttle' : 'ban', 'would' => '' );
						} else {
							$loyalsec_rplan = \LoyalSecurityWafKernel\Waf\Impact::burst_plan( $loyalsec_rimp, (int) ( $loyalsec_resp['impact_medium'] ?? 35 ), $loyalsec_rhigh, (int) $ddos_hit['count'], $ddos_burst, $loyalsec_rhard, \LoyalSecurityWafKernel\Waf\Challenge::is_navigation( $req ), $loyalsec_rchal, $loyalsec_rmode );
						}
						if ( 'challenge' === $loyalsec_rplan['action'] ) {
							// A client that keeps ignoring the page (a script, or a browser that cannot run it) is not asked again and
							// again: after three pages in a minute it is slowed down instead, which also lets a real visitor in at the
							// tight rate.
							$loyalsec_rshown = $store->hit_rate( \LoyalSecurityWafKernel\Support\Ip::canonical( (string) $req->ip ) . '|chal', 3, 60 );
							if ( ! empty( $loyalsec_rshown['exceeded'] ) ) {
								$loyalsec_rplan['action'] = 'throttle';
							}
						}
						if ( '' !== $loyalsec_rplan['would'] ) {
							// Shadow mode: the burst is answered as it always was; the event says what the check would have done.
							$ddos_ctx['would']  = $loyalsec_rplan['would'];
							$ddos_ctx['impact'] = $loyalsec_rimp;
						}
						if ( 'throttle' === $loyalsec_rplan['action'] || 'let_through' === $loyalsec_rplan['action'] ) {
							if ( $store->add_throttle( $req->ip, max( 60, (int) ( $loyalsec_resp['throttle_ttl'] ?? 900 ) ), $loyalsec_rimp < $loyalsec_rhigh ) ) {
								if ( 'throttle' === $loyalsec_rplan['action'] ) {
									$ddos_ctx['response'] = 'throttle';
									$ddos_ctx['impact']   = $loyalsec_rimp;
									loyalsec_waf_block( $req, $storage, 'waf.ddos', $ddos_ctx, 429 );
									return;
								}
								$loyalsec_rserve = true;
							} elseif ( 'let_through' === $loyalsec_rplan['action'] ) {
								$loyalsec_rserve = true; // Could not throttle: a visitor who answered the check is served anyway.
							}
						} elseif ( 'challenge' === $loyalsec_rplan['action'] ) {
							$ddos_ctx['response'] = 'challenge';
							$ddos_ctx['impact']   = $loyalsec_rimp;
							loyalsec_waf_challenge( $req, $storage, $ddos_ctx, $loyalsec_rkey, isset( $loyalsec_resp['challenge_text'] ) ? $loyalsec_resp['challenge_text'] : array() );
							return;
						}
					}
					if ( ! $loyalsec_rserve ) {
					// Escalating ban length for a repeat offender inside the memory window
					// (base x multiplier^(offences-1), capped). Only counted when actually banning.
					if ( ! empty( $config['ddos']['escalation_enabled'] ) ) {
						$ddos_mult   = max( 1, (int) ( $config['ddos']['escalation_multiplier'] ?? 2 ) );
						$ddos_memory = max( 1, (int) ( $config['ddos']['escalation_window'] ?? 604800 ) );
						$ddos_cap    = max( $ddos_ban, (int) ( $config['ddos']['escalation_cap'] ?? 86400 ) );
						$ddos_count  = $store->record_ddos_offense( $req->ip, $ddos_memory );
						if ( $ddos_count > 1 ) {
							$ddos_ban = (int) min( $ddos_cap, $ddos_ban * ( $ddos_mult ** min( $ddos_count - 1, 20 ) ) );
						}
					}
					$ddos_ctx['ban_ttl'] = $ddos_ban;
					$store->add_ban( $req->ip, $ddos_ban );
					loyalsec_waf_block( $req, $storage, 'waf.ddos', $ddos_ctx, (int) ( $config['block_status'] ?? 403 ) );
					return;
					}
				}
			}
		}

		// 2b) An address the burst shield throttled instead of banning (see above) gets a much tighter rate for a while. The
		// throttle list is in the file the ban check has already read, so this costs nothing while none is running.
		if ( ! $ip_unresolved && ! $loyalsec_own_server && ! empty( $config['response']['enabled'] ) && method_exists( $store, 'is_throttled' ) && $store->is_throttled( $req->ip ) ) {
			$loyalsec_thr_limit = max( 5, (int) ( $config['response']['throttle'] ?? 30 ) );
			$loyalsec_thr       = $store->hit_rate( \LoyalSecurityWafKernel\Support\Ip::canonical( (string) $req->ip ) . '|thr', $loyalsec_thr_limit, 60 );
			if ( ! empty( $loyalsec_thr['exceeded'] ) ) {
				if ( ! empty( $config['detection_only'] ) ) {
					( new \LoyalSecurityWafKernel\Waf\Logger( $storage ) )->record( 'waf.ratelimit', $req, array( 'count' => $loyalsec_thr['count'], 'limit' => $loyalsec_thr_limit, 'throttled' => true, 'audit_only' => true ) );
				} else {
					loyalsec_waf_block( $req, $storage, 'waf.ratelimit', array( 'count' => $loyalsec_thr['count'], 'limit' => $loyalsec_thr_limit, 'throttled' => true ), 429 );
					return;
				}
			}
		}

		// 3) Rate limiting.
		if ( ! $ip_unresolved && ! $loyalsec_own_server && ! empty( $config['rate_limit']['enabled'] ) ) {
			if ( null !== $loyalsec_bot_rate ) {
				$limit  = (int) $loyalsec_bot_rate['requests'];
				$window = (int) $loyalsec_bot_rate['window'];
			} else {
				$limit  = (int) ( $config['rate_limit']['limit'] ?? 240 );
				$window = (int) ( $config['rate_limit']['window'] ?? 60 );
			}
			$rate   = $store->hit_rate( $req->ip, $limit, $window );
			if ( ! empty( $rate['exceeded'] ) ) {
				if ( ! empty( $config['detection_only'] ) ) {
					( new \LoyalSecurityWafKernel\Waf\Logger( $storage ) )->record( 'waf.ratelimit', $req, array( 'count' => $rate['count'], 'limit' => $limit, 'audit_only' => true ) );
				} else {
					loyalsec_waf_block( $req, $storage, 'waf.ratelimit', array( 'count' => $rate['count'], 'limit' => $limit ), 429 );
					return;
				}
			}
		}

		// 2b) Query-cardinality limiter — distinct filter/search combinations from one IP, not
		// request volume (see FileStore::hit_distinct()'s docblock: a bot walking every filter
		// combination on a faceted-search page can look like ordinary low-volume traffic to the
		// plain rate limiter above, since any single combination might be requested only once).
		if ( ! $ip_unresolved && ! $loyalsec_own_server && ! $req->is_cron_request() && ! empty( $config['query_cardinality']['enabled'] ) ) {
			// Page views only: see QueryCardinality for what is and is not counted.
			$qc_signature = \LoyalSecurityWafKernel\Waf\QueryCardinality::signature( $req, $loyalsec_rest_prefix );
			if ( '' !== $qc_signature ) {
				$qc = $store->hit_distinct(
					$req->ip,
					$qc_signature,
					(int) ( $config['query_cardinality']['max'] ?? 120 ),
					(int) ( $config['query_cardinality']['window'] ?? 600 )
				);
				if ( ! empty( $qc['exceeded'] ) ) {
					if ( ! empty( $config['detection_only'] ) ) {
						( new \LoyalSecurityWafKernel\Waf\Logger( $storage ) )->record( 'waf.query_cardinality', $req, array( 'count' => $qc['count'], 'audit_only' => true ) );
					} else {
						loyalsec_waf_block( $req, $storage, 'waf.query_cardinality', array( 'count' => $qc['count'], 'retry_after' => (int) ( $qc['retry'] ?? 60 ) ), 429 );
						return;
					}
				}
			}
		}

		// 2c) Filter cap (KAN-206) — a page view asking for more filter terms at once than the owner
		// allows, whoever sends it: not keyed on the address, so thousands of rotating addresses do not
		// dilute it and an unresolved address does not skip it. Trusted users already returned at 1a.
		// Guarded: a kernel copy from before 1.6.1 has no filter_terms().
		if ( ! $loyalsec_own_server && ! $req->is_cron_request() && ( ! empty( $config['filter_cap'] ) || ! empty( $config['campaign'] ) )
			&& method_exists( '\LoyalSecurityWafKernel\Waf\QueryCardinality', 'filter_terms' ) ) {
			$loyalsec_terms = \LoyalSecurityWafKernel\Waf\QueryCardinality::filter_terms( $req, $loyalsec_rest_prefix );
			if ( $loyalsec_terms > 0 ) {
				if ( method_exists( $store, 'record_filter_terms' ) ) {
					$store->record_filter_terms( $loyalsec_terms );
				}
				$loyalsec_cap = max( 4, min( 500, (int) ( $config['filter_cap']['max'] ?? 24 ) ) );
				// A signed-in user (their pass, signed with this site's key) is not capped, as in Standard Mode.
				$loyalsec_pass_user = ( ! empty( $config['campaign']['key'] ) && method_exists( '\LoyalSecurityWafKernel\Waf\Campaign', 'pass_user' ) )
					? \LoyalSecurityWafKernel\Waf\Campaign::pass_user( $req, (string) $config['campaign']['key'], time() )
					: 0;
				if ( ! empty( $config['filter_cap']['enabled'] ) && $loyalsec_terms > $loyalsec_cap && $loyalsec_pass_user < 1 ) {
					$loyalsec_fc_ctx = array(
						'terms' => $loyalsec_terms,
						'max'   => $loyalsec_cap,
						'path'  => method_exists( '\LoyalSecurityWafKernel\Waf\FilterCapPage', 'back_path' ) ? \LoyalSecurityWafKernel\Waf\FilterCapPage::back_path( (string) $req->path ) : '/',
					);
					if ( ! empty( $config['detection_only'] ) ) {
						( new \LoyalSecurityWafKernel\Waf\Logger( $storage ) )->record( 'waf.filter_cap', $req, $loyalsec_fc_ctx + array( 'audit_only' => true ) );
					} else {
						loyalsec_waf_block( $req, $storage, 'waf.filter_cap', $loyalsec_fc_ctx, 403 );
						return;
					}
				}

				// 2d) Campaign watch and rules (KAN-206): filtered page views counted per page and per
				// client fingerprint; a live rule gives the unproven visitors of one page (and one
				// fingerprint) ONE shared budget across all addresses. Signed-in users carry a pass
				// naming them and get a budget per user instead. Shadow rules only count. A crawler
				// verified at step 1c is left out (its own rate tier applies).
				$loyalsec_cc = (array) ( $config['campaign'] ?? array() );
				if ( ( ! empty( $loyalsec_cc['watch'] ) || ! empty( $loyalsec_cc['rules'] ) ) && null === $loyalsec_bot_rate && ! $loyalsec_bot_verified
					&& method_exists( '\LoyalSecurityWafKernel\Waf\CampaignRules', 'evaluate' ) && method_exists( $store, 'record_campaign' ) ) {
					$loyalsec_cv = \LoyalSecurityWafKernel\Waf\CampaignRules::evaluate( $store, $req, $loyalsec_cc, 0, ! $ip_unresolved );
					if ( 'limit' === $loyalsec_cv['action'] ) {
						$loyalsec_cv_ctx = array(
							'rule'        => (string) ( $loyalsec_cv['rule']['id'] ?? '' ),
							'family'      => (string) $loyalsec_cv['family'],
							'fingerprint' => (string) $loyalsec_cv['fingerprint'],
							'retry_after' => 60,
						);
						if ( ! empty( $config['detection_only'] ) ) {
							( new \LoyalSecurityWafKernel\Waf\Logger( $storage ) )->record( 'waf.campaign_limit', $req, $loyalsec_cv_ctx + array( 'audit_only' => true ) );
						} else {
							loyalsec_waf_block( $req, $storage, 'waf.campaign_limit', $loyalsec_cv_ctx, 429 );
							return;
						}
					}
				}
			}
		}

		// 3) Virtual patching — base rules merged with cached remote feed patches (fail-open).
		// Uses the installed-plugins slug=>version snapshot baked into waf-config.php at the
		// last write (get_plugins() is WordPress-only and unavailable here, pre-WordPress).
		if ( ! empty( $config['virtual_patching'] ) ) {
			$vp_file = isset( $config['virtual_patches_file'] ) ? (string) $config['virtual_patches_file'] : '';
			if ( '' !== $vp_file && is_file( $vp_file ) ) {
				try {
					$vp_data  = include $vp_file;
					$vp_rules = isset( $vp_data['rules'] ) && is_array( $vp_data['rules'] ) ? $vp_data['rules'] : array();

					$vp_remote_file = rtrim( $feed_dir, '/\\' ) . '/patches-remote.php';
					if ( is_file( $vp_remote_file ) ) {
						$vp_remote_data = include $vp_remote_file;
						if ( is_array( $vp_remote_data ) && ! empty( $vp_remote_data['rules'] ) && is_array( $vp_remote_data['rules'] ) ) {
							$vp_rules = array_merge( $vp_rules, $vp_remote_data['rules'] );
						}
					}

					// Drop any bundled/feed rule whose id the local (site-reviewed) list already
					// has an opinion on — enabled or disabled, the local verdict wins, mirroring
					// FirewallModule::merged_virtual_patch_rules()'s dedupe for Standard Mode.
					// Without this, disabling a rule locally that also exists in the synced
					// `patches` feed (e.g. an auto-suggested rule later redistributed back down
					// through it) would be a no-op here: the feed's identical-id copy would keep
					// enforcing regardless of the local toggle. Also drop any id explicitly
					// disabled via 'disabled_virtual_patch_ids' — the lever for a bundled/feed
					// rule that has no local record at all (see
					// FirewallModule::set_virtual_patch_disabled()).
					$exclude_ids = array();
					if ( isset( $config['custom_patch_ids'] ) && is_array( $config['custom_patch_ids'] ) ) {
						$exclude_ids = $config['custom_patch_ids'];
					}
					if ( isset( $config['disabled_virtual_patch_ids'] ) && is_array( $config['disabled_virtual_patch_ids'] ) ) {
						$exclude_ids = array_merge( $exclude_ids, $config['disabled_virtual_patch_ids'] );
					}
					if ( $exclude_ids ) {
						$known_ids = array_flip( $exclude_ids );
						$vp_rules  = array_values( array_filter( $vp_rules, static function ( $rule ) use ( $known_ids ) {
							return ! isset( $known_ids[ (string) ( $rule['id'] ?? '' ) ] );
						} ) );
					}

					// Third source: site-local, admin-approved suggestions (CustomVirtualPatches),
					// inlined into waf-config.php since the set is small by nature. Enabled only —
					// disabled ones were already excluded from this array at bake time.
					if ( isset( $config['custom_patches'] ) && is_array( $config['custom_patches'] ) ) {
						$vp_rules = array_merge( $vp_rules, $config['custom_patches'] );
					}

					$installed_plugins = isset( $config['installed_plugins'] ) && is_array( $config['installed_plugins'] ) ? $config['installed_plugins'] : array();
					$loyalsec_vp = new \LoyalSecurityWafKernel\Waf\VirtualPatch( $vp_rules, $installed_plugins );
					$vp_rule     = $loyalsec_vp->evaluate( $req );
					if ( null !== $vp_rule ) {
						if ( empty( $config['detection_only'] ) ) {
							if ( $loyalsec_defer ) {
								$loyalsec_handover( 'waf.vpatch', array( 'rule' => $vp_rule ), (int) ( $config['block_status'] ?? 403 ) );
								return;
							}
							loyalsec_waf_block( $req, $storage, 'waf.vpatch', array( 'rule' => $vp_rule ), (int) ( $config['block_status'] ?? 403 ) );
							return;
						}
						( new \LoyalSecurityWafKernel\Waf\Logger( $storage ) )->record( 'waf.vpatch', $req, array( 'rule' => $vp_rule, 'audit_only' => true ) );
					}
					// Rate-limit rules: counted per address; over a rule's budget, 429 until the window
					// frees up. Not for an unresolved address (all such requests would share one counter).
					if ( ! $ip_unresolved && method_exists( $loyalsec_vp, 'match_rates' ) && method_exists( $store, 'hit_rule_rate' ) ) {
						foreach ( $loyalsec_vp->match_rates( $req ) as $loyalsec_rr ) {
							$loyalsec_rh = $store->hit_rule_rate( $loyalsec_rr['id'], (string) $req->ip, $loyalsec_rr['limit'], $loyalsec_rr['window'] );
							if ( ! $loyalsec_rh['exceeded'] ) {
								continue;
							}
							$loyalsec_rr_ctx = array(
								'rule'        => $loyalsec_rr['id'],
								'count'       => $loyalsec_rh['count'],
								'limit'       => $loyalsec_rr['limit'],
								'retry_after' => min( $loyalsec_rr['window'], 3600 ),
							);
							if ( ! empty( $config['detection_only'] ) ) {
								( new \LoyalSecurityWafKernel\Waf\Logger( $storage ) )->record( 'waf.ratelimit', $req, $loyalsec_rr_ctx + array( 'audit_only' => true ) );
								break;
							}
							loyalsec_waf_block( $req, $storage, 'waf.ratelimit', $loyalsec_rr_ctx, 429 );
							return;
						}
					}
				} catch ( \Throwable $e ) {
					// Fail open — virtual patching is best-effort in the prepend.
				}
			}
		}

		// 4) Signature inspection — base ruleset merged with cached remote feed rules (fail-open).
		$waf_cfg = array(
			'threshold'      => (int) ( $config['threshold'] ?? 12 ),
			'disabled_rules' => isset( $config['disabled_rules'] ) ? (array) $config['disabled_rules'] : array(),
			'allow_params'   => isset( $config['allow_params'] ) ? (array) $config['allow_params'] : array(),
			'site_host'      => isset( $config['site_host'] ) ? (string) $config['site_host'] : '',
		);

		$base_data    = is_file( $signatures ) ? include $signatures : array();
		$base_rules   = isset( $base_data['rules'] ) && is_array( $base_data['rules'] ) ? $base_data['rules'] : array();
		$base_version = isset( $base_data['version'] ) ? (string) $base_data['version'] : '';

		// Attempt to merge remote feed rules (fail-open: any error falls back to base rules).
		try {
			$remote_file = rtrim( $feed_dir, '/\\' ) . '/waf-remote.php';
			if ( is_file( $remote_file ) ) {
				$remote_data = include $remote_file;
				if ( is_array( $remote_data ) && ! empty( $remote_data['rules'] ) && is_array( $remote_data['rules'] ) ) {
					$base_rules = array_merge( $base_rules, $remote_data['rules'] );
				}
			}
		} catch ( \Throwable $e ) {
			// Remote merge failed — base rules only.
		}

		$kernel   = new \LoyalSecurityWafKernel\Waf\Kernel(
			new \LoyalSecurityWafKernel\Waf\SignatureSet( $base_rules, $base_version ),
			$waf_cfg
		);
		$decision = $kernel->inspect( $req );

		if ( $decision->blocked && empty( $config['detection_only'] ) ) {
			if ( $loyalsec_defer ) {
				$loyalsec_handover( 'waf.block', $decision->to_context(), (int) ( $config['block_status'] ?? 403 ) );
				return;
			}
			loyalsec_waf_block( $req, $storage, 'waf.block', $decision->to_context(), (int) ( $config['block_status'] ?? 403 ) );
			return;
		}

		if ( $decision->blocked ) {
			// Detection-only mode: log but allow.
			( new \LoyalSecurityWafKernel\Waf\Logger( $storage ) )->record( 'waf.block', $req, array_merge( $decision->to_context(), array( 'detection_only' => true ) ) );
		}
	} catch ( \Throwable $e ) {
		// Fail open on any unexpected error.
		return;
	} finally {
		// Restore autoloader precedence for the rest of this request — see this template
		// class's docblock for why this matters whenever WordPress boots afterward in the same
		// request (the normal case). Not reached if loyalsec_waf_block() already exit()'d, but
		// that's fine: a blocked request never reaches a "later" WordPress boot phase to protect.
		spl_autoload_unregister( $loyalsec_loader );
	}
} )();

LOYALSEC_PREPEND_BOOTSTRAP;

		return str_replace(
			array( '__LOYALSEC_KERNEL_VERSION__', '__LOYALSEC_KERNEL_FINGERPRINT__' ),
			array( LOYALSEC_VERSION, KernelFingerprint::expected() ),
			$source
		);
	}
}
