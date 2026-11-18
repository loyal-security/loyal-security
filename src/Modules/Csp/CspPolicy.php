<?php
/**
 * CSP policy builder with service presets.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Csp;

defined( 'ABSPATH' ) || exit;

/**
 * Builds a Content-Security-Policy header value from a base set of directives,
 * user-enabled service presets, and optional custom directive overrides.
 */
class CspPolicy {

	/** Lazily-loaded, memoized copy of the JSON preset data — see {@see presets()}. */
	private static ?array $presets_cache = null;

	/**
	 * Known third-party service presets, loaded from a static JSON data file rather than a PHP
	 * array literal. Each defines directive additions that make the service work without opening
	 * the policy wider than needed. 'wordpress' is always applied when CSP is active (WP core and
	 * most themes need unsafe-inline for scripts/styles and data: for images).
	 *
	 * @return array<string, array{label:string, always?:bool, color:string, directives:array<string, string[]>}>
	 */
	private static function presets(): array {
		if ( null === self::$presets_cache ) {
			$json  = file_get_contents( LOYALSEC_PATH . 'assets/data/csp-presets.json' );
			$decoded = is_string( $json ) ? json_decode( $json, true ) : null;
			self::$presets_cache = is_array( $decoded ) ? $decoded : array();
		}
		return self::$presets_cache;
	}

	/**
	 * Whether one CSP source expression lets a host through, using the CSP host matching rule:
	 * `*.example.com` matches any subdomain of example.com but NOT example.com itself, a plain
	 * `example.com` matches only that host, and a bare `*` matches every host. The scheme is ignored; a
	 * source with a path or a non-default port is narrower than the host and counts as not covering it.
	 * Keywords and schemes ('self', data:) never match a host.
	 *
	 * @param string $source CSP source expression.
	 * @param string $host   Lower-case host.
	 */
	private static function source_matches( string $source, string $host ): bool {
		$source = strtolower( trim( $source ) );
		if ( '*' === $source ) {
			return true;
		}
		$source = (string) preg_replace( '~^[a-z][a-z0-9+.-]*://~', '', $source );
		// A path (other than "/") or a port other than the default ones is narrower than "this host",
		// so it does not cover every request to the host.
		if ( 1 === preg_match( '~^[^/]*/.+~', $source ) || 1 === preg_match( '~:(?!80$|443$|\*$)[0-9]+(?:/|$)~', $source ) ) {
			return false;
		}
		$source = (string) preg_replace( '~[:/].*$~', '', $source );
		if ( '' === $source ) {
			return false;
		}
		if ( str_starts_with( $source, '*.' ) ) {
			return str_ends_with( $host, substr( $source, 1 ) );
		}
		return $source === $host;
	}

	/**
	 * Whether a preset's own source list for a directive already lets a host through. A preset can be
	 * enabled and still not cover the exact host a browser reported (KAN-183).
	 *
	 * @param string $slug      Preset slug.
	 * @param string $directive Normalised directive name (e.g. connect-src).
	 * @param string $host      Host from the blocked URI.
	 */
	public static function preset_covers( string $slug, string $directive, string $host ): bool {
		$sources = self::presets()[ $slug ]['directives'][ $directive ] ?? null;
		if ( ! is_array( $sources ) || '' === $host ) {
			return false;
		}
		$host = strtolower( $host );
		foreach ( $sources as $source ) {
			if ( self::source_matches( (string) $source, $host ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether the active policy (the always-on presets, the presets the owner selected, and the custom
	 * sources) lets a host through in a directive.
	 *
	 * @param string[]                    $selected_presets  Preset slugs the owner enabled.
	 * @param array<string, string[]>     $custom_directives Custom sources by directive.
	 * @param string                      $directive         Normalised directive name.
	 * @param string                      $host              Host.
	 */
	public static function policy_covers_host( array $selected_presets, array $custom_directives, string $directive, string $host ): bool {
		$host = strtolower( $host );
		if ( '' === $host ) {
			return false;
		}
		foreach ( self::presets() as $slug => $preset ) {
			if ( ( ! empty( $preset['always'] ) || in_array( $slug, $selected_presets, true ) ) && self::preset_covers( (string) $slug, $directive, $host ) ) {
				return true;
			}
		}
		foreach ( (array) ( $custom_directives[ $directive ] ?? array() ) as $source ) {
			if ( is_string( $source ) && self::source_matches( $source, $host ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether a host is one of Google's own country sites (www.google.co.uk, google.com.au ...), taken from
	 * the list Google publishes at https://www.google.com/supported_domains. Used to recognise them as
	 * part of the Google Analytics service (its audience request goes to the visitor's country site, which
	 * no wildcard can express). The list itself is only used to recognise hosts; the few that get added
	 * (see CspController::MAX_AUTO_GOOGLE_HOSTS) become ordinary custom sources.
	 *
	 * @param string $host Host.
	 */
	public static function is_google_country_host( string $host ): bool {
		static $domains = null;
		if ( null === $domains ) {
			$json    = file_get_contents( LOYALSEC_PATH . 'assets/data/google-domains.json' );
			$decoded = is_string( $json ) ? json_decode( $json, true ) : null;
			$domains = is_array( $decoded ) && is_array( $decoded['domains'] ?? null ) ? array_flip( $decoded['domains'] ) : array();
		}
		$host = strtolower( $host );
		if ( str_starts_with( $host, 'www.' ) ) {
			$host = substr( $host, 4 );
		}
		return isset( $domains[ $host ] );
	}

	/** Fetch directives that fall back to default-src when the policy does not define them. */
	private const FETCH_DIRECTIVES = array(
		'child-src', 'connect-src', 'font-src', 'frame-src', 'img-src', 'manifest-src', 'media-src',
		'prefetch-src', 'worker-src',
	);

	/**
	 * Minimum base directives applied to every policy (before presets or customisations).
	 * Deliberately conservative — presets open what's needed; users can add custom sources.
	 */
	private const BASE = array(
		'default-src'     => array( "'self'" ),
		'script-src'      => array( "'self'" ),
		'style-src'       => array( "'self'" ),
		'img-src'         => array( "'self'", 'data:' ),
		'font-src'        => array( "'self'" ),
		'connect-src'     => array( "'self'" ),
		'frame-src'       => array( "'none'" ),
		'frame-ancestors' => array( "'self'" ),
		'object-src'      => array( "'none'" ),
		'base-uri'        => array( "'self'" ),
		'form-action'     => array( "'self'" ),
	);

	/**
	 * Build a CSP header value string from stored settings.
	 *
	 * @param array{ presets: string[], custom_directives: array<string, string[]> } $settings
	 * @param string $nonce  This request's CSP nonce (see CspNonce), applied to script-src only —
	 *                       see the note below on why style-src deliberately does not get one.
	 * @param bool   $strict_eval Drop 'unsafe-eval' from script-src. Unlike the nonce, there is
	 *                       no graceful-degrade path for eval() — this is a real behavior change
	 *                       for any script that calls eval()/new Function(), so it's opt-in
	 *                       rather than always-on.
	 */
	/**
	 * Whether a string is ONE CSP source expression: a quoted keyword/nonce/hash ('self',
	 * 'unsafe-inline', 'sha256-…'), a scheme (https:, data:), `*`, or a host with optional
	 * scheme, port and path. Whitespace, `;` and `,` are never allowed: they would split the
	 * value into several sources or start a new directive.
	 *
	 * @param mixed $value Candidate source.
	 */
	public static function is_valid_source( $value ): bool {
		if ( ! is_string( $value ) || '' === $value || strlen( $value ) > 255 ) {
			return false;
		}
		return 1 === preg_match( "~^(?:'[A-Za-z0-9+/=_-]+'|[a-z][a-z0-9+.-]*:|\\*|(?:[a-z][a-z0-9+.-]*://)?(?:\\*\\.)?[A-Za-z0-9.-]+(?::(?:[0-9]+|\\*))?(?:/[^\\s;,']*)?)$~i", $value );
	}

	/**
	 * Whether a directive name looks like a CSP directive (letters and hyphens only).
	 */
	public static function is_valid_directive( string $directive ): bool {
		return 1 === preg_match( '/^[a-z][a-z-]*$/', $directive );
	}

	public static function build( array $settings, string $nonce = '', bool $strict_eval = false ): string {
		$directives = self::BASE;

		$presets = self::presets();

		// WordPress preset is always merged in when CSP is active.
		$directives = self::merge( $directives, $presets['wordpress']['directives'] );

		foreach ( (array) ( $settings['presets'] ?? array() ) as $slug ) {
			if ( isset( $presets[ $slug ] ) && empty( $presets[ $slug ]['always'] ) ) {
				$directives = self::merge( $directives, $presets[ $slug ]['directives'] );
			}
		}

		// The -elem/-attr variants inherit script-src / style-src, not default-src, and a policy that defines
		// only script-src-elem would drop 'unsafe-inline' and the nonce for every inline script. A stored
		// source for one of them (older versions and some reports use these names) is folded into the parent.
		$fold   = array(
			'script-src-elem' => 'script-src',
			'script-src-attr' => 'script-src',
			'style-src-elem'  => 'style-src',
			'style-src-attr'  => 'style-src',
		);
		$custom = array();
		foreach ( (array) ( $settings['custom_directives'] ?? array() ) as $directive => $values ) {
			if ( is_array( $values ) && self::is_valid_directive( (string) $directive ) ) {
				$target            = $fold[ $directive ] ?? (string) $directive;
				$custom[ $target ] = array_merge( $custom[ $target ] ?? array(), $values );
			}
		}
		// A custom default-src goes first: the directives seeded from it below must see it.
		if ( isset( $custom['default-src'] ) ) {
			$custom = array( 'default-src' => $custom['default-src'] ) + $custom;
		}

		foreach ( $custom as $directive => $values ) {
			// A stored value that is not one valid source (e.g. "a; script-src *") never reaches
			// the header, whichever path stored it.
			$valid = array_values( array_filter( $values, array( self::class, 'is_valid_source' ) ) );
			if ( ! $valid ) {
				continue; // Nothing valid to add: never create (or empty) a directive from an empty list.
			}
			// A fetch directive the policy does not define yet (media-src, manifest-src ...) inherits default-src
			// in the browser. Writing only the added host would replace that inheritance and block the site's own
			// files, so such a directive starts from default-src's sources (KAN-183).
			if ( ! isset( $directives[ $directive ] ) && in_array( $directive, self::FETCH_DIRECTIVES, true ) && ! empty( $directives['default-src'] ) ) {
				$directives[ $directive ] = $directives['default-src'];
			}
			$directives[ $directive ] = self::merge_values( $directives[ $directive ] ?? array(), $valid );
		}

		// script-src only. A nonce/hash source in a directive makes CSP-compliant browsers
		// ignore 'unsafe-inline' for that ENTIRE directive — elements AND attributes alike —
		// and there is no nonce mechanism for attributes (only 'unsafe-hashes' + an exact-value
		// hash per attribute, impractical at WordPress/Gutenberg's scale of dynamic inline
		// style="..." attributes). Adding the nonce to style-src doesn't just fail to protect
		// those attributes, it actively BLOCKS every one of them in Enforce mode — that's not a
		// gap, it's a real regression (confirmed live: broke the homepage's site-title layout,
		// which the theme positions via an inline style attribute). script-src has no equivalent
		// attribute surface in modern WP core (no onclick= handlers), so it's safe there.
		if ( '' !== $nonce && isset( $directives['script-src'] ) ) {
			$directives['script-src'][] = "'nonce-{$nonce}'";
		}

		if ( $strict_eval && isset( $directives['script-src'] ) ) {
			$directives['script-src'] = array_values( array_filter(
				$directives['script-src'],
				static fn( $v ) => "'unsafe-eval'" !== $v
			) );
		}

		$parts = array();
		foreach ( $directives as $directive => $values ) {
			$parts[] = $directive . ' ' . implode( ' ', array_unique( $values ) );
		}
		return implode( '; ', $parts );
	}

	/**
	 * Merge additional directive values into an existing directives map.
	 *
	 * @param array<string, string[]> $base
	 * @param array<string, string[]> $additions
	 * @return array<string, string[]>
	 */
	private static function merge( array $base, array $additions ): array {
		foreach ( $additions as $directive => $values ) {
			$base[ $directive ] = self::merge_values( $base[ $directive ] ?? array(), $values );
		}
		return $base;
	}

	/**
	 * Combine two source-list arrays for a single directive, honouring the CSP rule that
	 * 'none' must be the only token in a directive's value list — a directive carrying
	 * 'none' next to a real source isn't "extra strict", the browser silently ignores the
	 * entire directive (https://www.w3.org/TR/CSP3/#grammardef-serialized-source-list),
	 * which is worse than 'none' alone: it looks locked down in this UI while actually
	 * being unenforced. BASE ships 'frame-src'/'object-src' as ["'none'"] and more than a
	 * dozen presets (Google, Cloudflare, Stripe, PayPal, YouTube, Vimeo, …) add real
	 * frame-src sources on top — 'none' has to lose that fight, not sit alongside it.
	 *
	 * @param string[] $existing
	 * @param string[] $incoming
	 * @return string[]
	 */
	private static function merge_values( array $existing, array $incoming ): array {
		$combined = array_values( array_unique( array_merge( $existing, $incoming ) ) );
		if ( count( $combined ) > 1 ) {
			$combined = array_values( array_filter( $combined, static function ( $v ) {
				return "'none'" !== $v;
			} ) );
		}
		return $combined;
	}

	/**
	 * Return the preset list suitable for the REST API (excludes the hidden 'wordpress' entry).
	 *
	 * @return array<array{ slug: string, label: string, color: string }>
	 */
	public static function presets_list(): array {
		$out = array();
		foreach ( self::presets() as $slug => $data ) {
			if ( ! empty( $data['always'] ) ) {
				continue;
			}
			$out[] = array(
				'slug'  => $slug,
				'label' => $data['label'],
				'color' => $data['color'] ?? '#6b7280',
			);
		}
		return $out;
	}
}
