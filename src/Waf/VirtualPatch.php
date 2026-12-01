<?php
/**
 * Virtual patching engine.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Waf;

defined( 'ABSPATH' ) || exit;

/**
 * Evaluates the request against the virtual-patch ruleset. Rules scoped to a specific
 * plugin slug only fire when that plugin is installed at or below the affected version,
 * keeping false positives low while shielding unpatched vulnerabilities.
 *
 * Part of the WP-free shared kernel: unlike the class this replaced, it does not call
 * `get_plugins()` (a WordPress-only function unavailable to the pre-WordPress prepend) —
 * the installed slug => version map is resolved by the caller (Standard Mode calls
 * `get_plugins()` directly; the prepend reads a snapshot baked into `waf-config.php` at the
 * last `write_waf_config()` run) and passed in.
 */
class VirtualPatch {

	/** Hard cap on the bytes any single patch regex is run against (ReDoS cost bound). */
	const MAX_SCAN_BYTES = 128 * 1024;

	/** Percent-decode passes uri_variants() runs (once, twice, three times encoded). */
	const MAX_DECODE_PASSES = 3;

	/** Most URI spellings uri_variants() returns for one request. */
	const MAX_VARIANTS = 8;

	/** Above this many bytes a URI is only checked raw and fully decoded, to bound cost. */
	const LONG_URI_BYTES = 16 * 1024;

	/**
	 * The `methods` value a rate-limit rule is stored with. A rate-limit rule keeps its real methods
	 * in `rate.methods`; a firewall older than these rules reads every stored rule as a block rule,
	 * and this value never equals a real request method, so such a firewall never matches the rule
	 * (instead of blocking everything it covers).
	 */
	const RATE_METHOD = 'RATE-LIMIT';

	/** Largest budget and window a rate-limit rule may carry. */
	const RATE_MAX_LIMIT  = 100000;
	const RATE_MAX_WINDOW = 86400;

	/** @var array<int, array<string, mixed>> */
	private array $rules;

	/** @var RequestContext|null Request the cached URI spellings belong to. */
	private ?RequestContext $variants_req = null;

	/** @var string URI the cached spellings were built from (guards against a mutated request). */
	private string $variants_uri = '';

	/** @var string[] */
	private array $variants = array();

	/** @var array<string, string> slug => version. */
	private array $installed;

	/**
	 * @param array<int, array<string, mixed>> $rules     Virtual-patch rule set.
	 * @param array<string, string>            $installed Installed plugin slug => version map.
	 */
	public function __construct( array $rules, array $installed = array() ) {
		$this->rules     = $rules;
		$this->installed = $installed;
	}

	/**
	 * @return string|null Matched rule id if blocked, null otherwise.
	 */
	public function evaluate( RequestContext $req ): ?string {
		foreach ( $this->rules as $rule ) {
			// require_auth rules carry no value_regex to test — they're a pure scope+auth
			// gate, and "is this user authenticated" is only answerable once WordPress has
			// booted. Content-matching evaluate() never treats them as a block on its own;
			// see match_auth_gate() for their actual enforcement.
			if ( ! empty( $rule['require_auth'] ) ) {
				continue;
			}
			// Rate-limit rules never block on a match; see match_rates().
			if ( ! empty( $rule['rate'] ) ) {
				continue;
			}
			if ( $this->matches( $rule, $req ) ) {
				return (string) $rule['id'];
			}
		}
		return null;
	}

	/**
	 * Rate-limit rules (`rate` => {limit, window, methods}) whose scope and content match this
	 * request. The caller counts the request against each rule, per address, and answers 429 once a
	 * rule's budget for the window is spent. Pure matching, so it runs in the prepend too.
	 *
	 * @return array<int, array{id:string, limit:int, window:int}>
	 */
	public function match_rates( RequestContext $req ): array {
		$out = array();
		foreach ( $this->rules as $rule ) {
			$rate = $rule['rate'] ?? null;
			if ( ! is_array( $rate ) || ! empty( $rule['require_auth'] ) ) {
				continue;
			}
			$limit  = (int) ( $rate['limit'] ?? 0 );
			$window = (int) ( $rate['window'] ?? 0 );
			if ( $limit < 1 || $window < 1 ) {
				continue;
			}
			$rule['methods'] = array_values( array_map( 'strval', (array) ( $rate['methods'] ?? array() ) ) );
			if ( $this->matches( $rule, $req ) ) {
				$out[] = array(
					'id'     => (string) ( $rule['id'] ?? '' ),
					'limit'  => min( $limit, self::RATE_MAX_LIMIT ),
					'window' => min( $window, self::RATE_MAX_WINDOW ),
				);
			}
		}
		return $out;
	}

	/**
	 * Auth-gated rules: block a scoped path unless the visitor is authenticated (optionally
	 * with a specific capability). Unlike evaluate(), this needs `is_user_logged_in()` /
	 * `current_user_can()`, which require WordPress to be booted — so it can only ever be
	 * enforced in Standard Mode, never the pre-WordPress prepend (see
	 * FirewallModule::enforce_auth_gate(), which always runs on `init` regardless of which
	 * mode is active, precisely so these rules are enforced even when Optimized Mode handles
	 * everything else pre-boot).
	 *
	 * Two physical copies of this class exist when Optimized Mode is deployed: this one (loaded
	 * only by Standard Mode, after WordPress boots) and a relocated copy under
	 * uploads/loyal-security/waf-kernel/ that the prepend loads (see
	 * LoyalSecurity\Setup\WafKernelBundler). Only THIS copy's `match_auth_gate()` is ever called
	 * — the prepend calls `evaluate()` exclusively, which skips `require_auth` rules — so the
	 * relocated copy carries this method but never exercises it. Keep it that way; don't add a
	 * prepend-side caller without also solving the "WordPress isn't booted yet" problem this
	 * method depends on.
	 *
	 * @return string|null Matched rule id, or null if nothing in scope requires a check.
	 */
	public function match_auth_gate( RequestContext $req ): ?string {
		foreach ( $this->rules as $rule ) {
			if ( empty( $rule['require_auth'] ) ) {
				continue;
			}
			if ( ! $this->scope_matches( $rule, $req ) ) {
				continue;
			}
			if ( ! is_user_logged_in() ) {
				return (string) $rule['id'];
			}
			$cap = (string) ( $rule['require_cap'] ?? '' );
			if ( '' !== $cap && ! current_user_can( $cap ) ) {
				return (string) $rule['id'];
			}
		}
		return null;
	}

	/**
	 * @param array<string, mixed> $rule Rule descriptor.
	 */
	private function matches( array $rule, RequestContext $req ): bool {
		if ( ! $this->scope_matches( $rule, $req ) ) {
			return false;
		}

		$path_regex  = (string) ( $rule['path_regex'] ?? '' );
		$value_regex = (string) ( $rule['value_regex'] ?? '' );
		if ( '' === $value_regex ) {
			// Path-only rule already satisfied above.
			return '' !== $path_regex;
		}

		// Specific parameter, or scan all values + body.
		$param = (string) ( $rule['param'] ?? '' );
		if ( '' !== $param ) {
			$haystacks = array();
			if ( isset( $req->get[ $param ] ) && is_scalar( $req->get[ $param ] ) ) {
				$haystacks[] = (string) $req->get[ $param ];
			}
			if ( isset( $req->post[ $param ] ) && is_scalar( $req->post[ $param ] ) ) {
				$haystacks[] = (string) $req->post[ $param ];
			}
			foreach ( $haystacks as $h ) {
				if ( @preg_match( $value_regex, self::cap( $h ) ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors
					return true;
				}
			}
			return false;
		}

		// No specific param: test URI (raw and decoded forms, see uri_variants()) + raw body.
		foreach ( $this->variants( $req ) as $variant ) {
			if ( @preg_match( $value_regex, $variant ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors
				return true;
			}
		}
		return $req->raw_body && @preg_match( $value_regex, self::cap( $req->raw_body ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
	}

	/**
	 * The request URI in every form a rule pattern could have to match.
	 *
	 * The web server and WordPress decode and normalise the URL before routing, so one handler is
	 * reachable under many spellings (percent-encoded characters, encoded twice, dot segments,
	 * repeated or backward slashes, a NUL byte, an absolute-form request target). A pattern checked
	 * only against the raw REQUEST_URI never sees those spellings. This returns, in priority order:
	 *
	 *  1. the raw URI (so every pattern that matched before still matches), then its percent-decoded
	 *     forms: the PATH up to MAX_DECODE_PASSES times, the QUERY once (what PHP does, so a URL
	 *     nested in a query parameter does not newly fall into a path rule's scope);
	 *  2. the same for an absolute-form target (`http://host/path`) with scheme and host removed;
	 *  3. the normalised form of each (see normalise());
	 *  4. the bare path without the query string, with and without a trailing slash, so a rule
	 *     anchored at the end of the path (`...user/list$`) still matches `...user/list/?x=1`;
	 *  5. NUL-byte readings of each form.
	 *
	 * Deliberately NOT done, because it would cause false positives for every rule: case folding and
	 * PATH_INFO stripping. A rule author covers those in the pattern itself (use `/i`, and cover the
	 * `/index.php/` and `rest_route=` spellings) — see docs/10-project-licensekit.md, patches feed.
	 *
	 * Bounded for a per-request, pre-WordPress call: input is capped at MAX_SCAN_BYTES, at most
	 * MAX_DECODE_PASSES decode passes run, and at most MAX_VARIANTS strings are returned.
	 *
	 * Public and static so the rule tests exercise exactly what the engine matches against.
	 *
	 * @param string $uri Raw REQUEST_URI (path and query string).
	 * @return string[] Distinct spellings, raw first.
	 */
	public static function uri_variants( string $uri ): array {
		$uri  = self::cap( $uri );
		$out  = self::decode_chain( $uri );
		$last = $out[ count( $out ) - 1 ];

		// A very long URI gets the cheap treatment (raw and fully decoded only): no default web
		// server accepts one, so this only bounds cost on an unusually configured host.
		$forms = $out;
		if ( strlen( $uri ) > self::LONG_URI_BYTES ) {
			$forms = array_values( array_unique( array( $uri, $last ) ) );
		} else {
			// Absolute-form request target (`GET http://host/path HTTP/1.1`, as proxies send it):
			// the raw form stays first, then the host-less target and its decoded forms replace
			// the host-bearing decoded forms (a host is never part of a path rule).
			$rel = self::strip_authority( $uri );
			if ( $rel !== $uri ) {
				$forms = array_merge( array( $uri ), self::decode_chain( $rel ) );
				$last  = $forms[ count( $forms ) - 1 ];
			}
		}
		// Forms that still carry scheme://host are not normalised or cut to a bare path.
		$paths = array();
		foreach ( $forms as $form ) {
			if ( self::strip_authority( $form ) === $form ) {
				$paths[] = $form;
			}
		}

		$extra = array();
		foreach ( $paths as $form ) {
			$extra[] = self::normalise( $form );
		}
		// Bare path (no query string), with and without its trailing slash, of the first and of the
		// most-decoded host-less form.
		if ( $paths ) {
			foreach ( array_values( array_unique( array( $paths[0], $paths[ count( $paths ) - 1 ] ) ) ) as $form ) {
				$q       = strpos( $form, '?' );
				$path    = self::normalise( false === $q ? $form : substr( $form, 0, $q ) );
				$extra[] = $path;
				$extra[] = self::toggle_slash( $path );
			}
		}
		foreach ( $paths as $form ) {
			if ( false !== strpos( $form, "\0" ) ) {
				// A consumer that stops at the NUL sees only what precedes it; one that drops it
				// sees the rest joined up. Offer both.
				$extra[] = self::normalise( (string) strstr( $form, "\0", true ) );
				$extra[] = self::normalise( str_replace( "\0", '', $form ) );
			}
		}

		$all = $forms;
		foreach ( $extra as $variant ) {
			if ( count( $all ) >= self::MAX_VARIANTS ) {
				break;
			}
			$variant = self::cap( $variant ); // The trailing-slash form can be one byte over the cap.
			if ( '' !== $variant && ! in_array( $variant, $all, true ) ) {
				$all[] = $variant;
			}
		}
		return array_slice( $all, 0, self::MAX_VARIANTS );
	}

	/**
	 * The raw URI followed by its percent-decoded forms: the path decoded up to MAX_DECODE_PASSES
	 * times, the query string decoded once (as PHP builds $_GET from it).
	 *
	 * @param string $uri Path with optional query string.
	 * @return string[] Distinct forms, raw first.
	 */
	private static function decode_chain( string $uri ): array {
		$q    = strpos( $uri, '?' );
		$path = false === $q ? $uri : substr( $uri, 0, $q );
		$qs   = false === $q ? '' : '?' . rawurldecode( substr( $uri, $q + 1 ) );
		$out  = array( $uri );
		for ( $i = 0; $i < self::MAX_DECODE_PASSES; $i++ ) {
			$next    = rawurldecode( $path );
			$changed = $next !== $path;
			$path    = $next;
			$form    = $path . $qs;
			if ( ! in_array( $form, $out, true ) ) {
				$out[] = $form;
			}
			if ( ! $changed ) {
				break; // The query is already decoded once; nothing further to peel.
			}
		}
		return $out;
	}

	/**
	 * The path of a request target exactly as the client sent it: no query string, no fragment, and
	 * the `scheme://host` of an absolute-form target (`GET http://host/path`) removed. Unlike
	 * parse_url() it never mistakes the first segment of `//segment/rest` for a host name (parse_url
	 * drops it, so `//wp-json/wp/v2/users` came out as `/wp/v2/users`) and never gives up on input it
	 * cannot parse. Not decoded and not normalised: callers decide how far to go.
	 *
	 * @param string $uri Raw REQUEST_URI.
	 */
	public static function path_part( string $uri ): string {
		$uri = self::strip_authority( self::cap( $uri ) );
		return substr( $uri, 0, strcspn( $uri, '?#' ) );
	}

	/**
	 * Remove `scheme://authority` from an absolute-form request target; other input is returned as is.
	 *
	 * @param string $uri Request target.
	 */
	private static function strip_authority( string $uri ): string {
		if ( 1 !== preg_match( '#^[A-Za-z][A-Za-z0-9+.\-]*://[^/?\#]*#', $uri, $m ) ) {
			return $uri;
		}
		$rest = substr( $uri, strlen( $m[0] ) );
		if ( '' === $rest || '?' === $rest[0] ) {
			$rest = '/' . $rest;
		}
		return $rest;
	}

	/**
	 * The same path with its trailing slash added or removed ('/' stays '/').
	 *
	 * @param string $path Path without a query string.
	 */
	private static function toggle_slash( string $path ): string {
		if ( '/' === $path ) {
			return $path;
		}
		return '/' === substr( $path, -1 ) ? rtrim( $path, '/' ) : $path . '/';
	}

	/**
	 * Normalise the path part of a URI the way a server resolves it: backslashes become slashes,
	 * repeated slashes collapse, "." segments drop, ".." segments pop (never above the root).
	 * The query string, from the first "?", is left untouched.
	 *
	 * @param string $uri Path with optional query string.
	 */
	public static function normalise( string $uri ): string {
		$q    = strpos( $uri, '?' );
		$path = false === $q ? $uri : substr( $uri, 0, $q );
		$rest = false === $q ? '' : substr( $uri, $q );
		$path = str_replace( '\\', '/', $path );

		$segments = explode( '/', $path );
		$abs      = '' === $segments[0];
		$count    = count( $segments );
		$trailing = in_array( $segments[ $count - 1 ], array( '', '.', '..' ), true ) && $count > 1;
		$stack    = array();
		foreach ( $segments as $segment ) {
			if ( '' === $segment || '.' === $segment ) {
				continue;
			}
			if ( '..' === $segment ) {
				array_pop( $stack );
				continue;
			}
			$stack[] = $segment;
		}

		$clean = ( $abs ? '/' : '' ) . implode( '/', $stack );
		if ( $trailing && $stack ) {
			$clean .= '/';
		}
		return $clean . $rest;
	}

	/**
	 * uri_variants() for this request, computed once however many rules ask.
	 *
	 * @return string[]
	 */
	private function variants( RequestContext $req ): array {
		if ( $this->variants_req !== $req || $this->variants_uri !== $req->uri ) {
			$this->variants_req = $req;
			$this->variants_uri = $req->uri;
			$this->variants     = self::uri_variants( $req->uri );
		}
		return $this->variants;
	}

	/**
	 * Truncate a haystack to MAX_SCAN_BYTES before it is handed to a patch regex, bounding
	 * per-pattern cost on pathological input.
	 */
	private static function cap( string $value ): string {
		return strlen( $value ) > self::MAX_SCAN_BYTES ? substr( $value, 0, self::MAX_SCAN_BYTES ) : $value;
	}

	/**
	 * Method + plugin-scope + path filters shared by both content matching (matches()) and
	 * the auth gate (match_auth_gate()) — the two enforcement modes differ only in what they
	 * do once a request falls within a rule's scope, not in how that scope is determined.
	 *
	 * @param array<string, mixed> $rule Rule descriptor.
	 */
	private function scope_matches( array $rule, RequestContext $req ): bool {
		// Method filter.
		$methods = (array) ( $rule['methods'] ?? array() );
		if ( $methods && ! in_array( $req->method, $methods, true ) ) {
			return false;
		}

		// Plugin-scope filter.
		$slug = (string) ( $rule['slug'] ?? '' );
		if ( '' !== $slug ) {
			if ( ! isset( $this->installed[ $slug ] ) ) {
				return false;
			}
			$max = (string) ( $rule['max_version'] ?? '' );
			if ( '' !== $max && version_compare( $this->installed[ $slug ], $max, '>' ) ) {
				return false; // Already patched.
			}
		}

		// Path filter.
		$path_regex = (string) ( $rule['path_regex'] ?? '' );
		// Matched against the raw URI and its decoded / normalised spellings (uri_variants()), so a
		// percent-encoded or dot-segmented request cannot reach a handler the pattern guards.
		if ( '' !== $path_regex ) {
			$hit = false;
			foreach ( $this->variants( $req ) as $variant ) {
				if ( @preg_match( $path_regex, $variant ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors
					$hit = true;
					break;
				}
			}
			if ( ! $hit ) {
				return false;
			}
		}

		return true;
	}
}
