<?php
/**
 * What to set on the web server so it sends the site's other addresses to the main address itself (the "your server could
 * redirect these addresses" notice): the list of addresses, ready-to-copy Apache and nginx settings.
 *
 * Every host that reaches a snippet is checked here first (a plain host name, a "*." wildcard over one, or an IPv4 address,
 * in its ASCII/punycode form) and anything else is dropped, so nothing a visitor can send, and nothing odd in a stored
 * option, can add a line to a server configuration. A host is also regex-escaped (Apache) or used as a bare server name (nginx).
 * Pure functions: no WordPress calls, so the generator can be tested on its own.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Hardening;

defined( 'ABSPATH' ) || exit;

class ServerRedirectSnippets {

	/** Most addresses listed in one snippet. */
	public const MAX_HOSTS = 50;

	/**
	 * A host the snippets may name: an IPv4 address, or a dotted host name of valid labels with an optional leading "*."; the
	 * last label letters (2-63) or an xn-- (IDN) form. Returns the lower-case ASCII host, or '' when it is not acceptable.
	 *
	 * @param mixed $host Candidate.
	 */
	public static function clean_host( $host ): string {
		if ( ! is_string( $host ) || strlen( $host ) > 1000 ) {
			return '';
		}
		// Any control or white-space character, anywhere (a newline, a tab, a NUL, a space), refuses the host outright.
		if ( 1 === preg_match( '/[\x00-\x20\x7f]/', $host ) ) {
			return '';
		}
		$host = rtrim( strtolower( $host ), '.' );
		if ( '' === $host || strlen( $host ) > 253 ) {
			return '';
		}
		if ( 1 === preg_match( '/[^\x00-\x7f]/', $host ) ) {
			if ( ! function_exists( 'idn_to_ascii' ) ) {
				return '';
			}
			$ascii = defined( 'INTL_IDNA_VARIANT_UTS46' ) ? idn_to_ascii( $host, 0, INTL_IDNA_VARIANT_UTS46 ) : idn_to_ascii( $host );
			if ( ! is_string( $ascii ) || '' === $ascii ) {
				return '';
			}
			$host = rtrim( strtolower( $ascii ), '.' );
			if ( '' === $host || 1 === preg_match( '/[\x00-\x20\x7f-\xff]/', $host ) ) {
				return '';
			}
		}
		// \z (the very end of the text), never $: "$" also matches before a final newline.
		if ( 1 === preg_match( '/^(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}\z/', $host ) ) {
			return $host;
		}
		$name = 0 === strpos( $host, '*.' ) ? substr( $host, 2 ) : $host;
		if ( '' === $name || false === strpos( $name, '.' ) ) {
			return '';
		}
		$labels = explode( '.', $name );
		foreach ( $labels as $label ) {
			if ( 1 !== preg_match( '/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/', $label ) ) {
				return '';
			}
		}
		$tld = (string) end( $labels );
		if ( 1 !== preg_match( '/^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})\z/', $tld ) ) {
			return '';
		}
		return $host;
	}

	/**
	 * Whether a wildcard entry ("*.example.com") also covers the main host (www.example.com is a subdomain of example.com, but
	 * "*.www.example.com" is not the same as it): such a rule must leave the main host alone or it would redirect to itself.
	 *
	 * @param string $host Cleaned host (any kind).
	 * @param string $main Cleaned main host.
	 */
	public static function wildcard_covers( string $host, string $main ): bool {
		if ( 0 !== strpos( $host, '*.' ) || '' === $main ) {
			return false;
		}
		$base = substr( $host, 1 ); // ".example.com"
		return strlen( $main ) > strlen( $base ) && substr( $main, -strlen( $base ) ) === $base;
	}

	/**
	 * The addresses that may be written into a snippet: cleaned, without duplicates, without the main host itself, in the given order.
	 *
	 * @param mixed  $hosts       Candidate list.
	 * @param string $target_host The main host (already cleaned).
	 * @return string[]
	 */
	public static function clean_hosts( $hosts, string $target_host ): array {
		$out = array();
		foreach ( is_array( $hosts ) ? $hosts : array() as $host ) {
			$host = self::clean_host( $host );
			if ( '' !== $host && $host !== $target_host && ! in_array( $host, $out, true ) ) {
				$out[] = $host;
			}
		}
		return array_slice( $out, 0, self::MAX_HOSTS );
	}

	/**
	 * What kind of entry a cleaned host is: 'ip', 'wildcard' (every subdomain of a name) or 'host'.
	 *
	 * @param string $host Cleaned host.
	 */
	public static function kind( string $host ): string {
		if ( 0 === strpos( $host, '*.' ) ) {
			return 'wildcard';
		}
		return false !== filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ? 'ip' : 'host';
	}

	/**
	 * The main address the visitor is sent to: scheme, cleaned host, optional non-default port. Null if the main host is not a plain name
	 * (a bare "localhost" has nothing to redirect from).
	 *
	 * @param string   $scheme 'http' or 'https'.
	 * @param string   $host   Main host.
	 * @param int|null $port   Port when it is not the default one.
	 */
	public static function target_url( string $scheme, string $host, ?int $port ): ?string {
		$host = self::clean_host( $host );
		if ( '' === $host || 0 === strpos( $host, '*.' ) || ! in_array( $scheme, array( 'http', 'https' ), true ) ) {
			return null;
		}
		$port_text = ( null !== $port && $port > 0 && $port < 65536 && ! ( 'https' === $scheme && 443 === $port ) && ! ( 'http' === $scheme && 80 === $port ) ) ? ':' . $port : '';
		return $scheme . '://' . $host . $port_text;
	}

	/**
	 * The Apache (.htaccess) settings: one RewriteCond per address and one permanent redirect that keeps the path and the query.
	 *
	 * @param string[] $hosts  Cleaned hosts (see clean_hosts()).
	 * @param string   $target Main address from target_url().
	 * @param string   $main   Main host; when a wildcard would also match it, the rule is told to leave it alone.
	 */
	public static function apache( array $hosts, string $target, string $main = '' ): string {
		$lines = array(
			'# Loyal Security: send these addresses to ' . $target . ' with a permanent (301) redirect, keeping the page and the query.',
			'# Put this at the top of the .htaccess file in your site\'s main folder, above the "# BEGIN WordPress" block.',
			'<IfModule mod_rewrite.c>',
			'RewriteEngine On',
		);
		// A wildcard that also matches the main host would send the main host to itself: the first condition leaves it alone
		// (conditions are combined with AND, the OR-joined host conditions that follow count as one).
		foreach ( $hosts as $host ) {
			if ( '' !== $main && self::wildcard_covers( $host, $main ) ) {
				$lines[] = 'RewriteCond %{HTTP_HOST} !^' . self::apache_escape( $main ) . '(:[0-9]+)?$ [NC]';
				break;
			}
		}
		$last = count( $hosts ) - 1;
		foreach ( array_values( $hosts ) as $i => $host ) {
			if ( 0 === strpos( $host, '*.' ) ) {
				$pattern = '^[a-z0-9.-]+' . self::apache_escape( substr( $host, 1 ) );
			} else {
				$pattern = '^' . self::apache_escape( $host );
			}
			$lines[] = 'RewriteCond %{HTTP_HOST} ' . $pattern . '(:[0-9]+)?$ [NC' . ( $i < $last ? ',OR' : '' ) . ']';
		}
		$lines[] = 'RewriteRule ^(.*)$ ' . $target . '/$1 [R=301,L]';
		$lines[] = '</IfModule>';
		return implode( "\n", $lines ) . "\n";
	}

	/**
	 * The nginx settings: one server block that answers for these addresses and sends every request on with a permanent redirect.
	 * $request_uri is the path and the query as sent.
	 *
	 * @param string[] $hosts  Cleaned hosts.
	 * @param string   $target Main address from target_url().
	 */
	public static function nginx( array $hosts, string $target ): string {
		$names = implode( ' ', $hosts );
		$lines = array(
			'# Loyal Security: send these addresses to ' . $target . ' with a permanent (301) redirect, keeping the page and the query.',
			'# Add this as a new server block next to the one for your site, then reload nginx. For https, give the block',
			'# (a second one with "listen 443 ssl;") a certificate that covers these addresses.',
			'server {',
			'    listen 80;',
			'    listen [::]:80;',
			'    server_name ' . $names . ';',
			'    return 301 ' . $target . '$request_uri;',
			'}',
		);
		return implode( "\n", $lines ) . "\n";
	}

	/**
	 * Everything the dialog shows, as plain data (the screen renders every value as text).
	 *
	 * @param mixed    $hosts       Addresses the plugin redirects.
	 * @param string   $scheme      Main address scheme.
	 * @param string   $main_host   Main address host.
	 * @param int|null $port        Main address port when not the default.
	 * @param string   $dismiss_url Link that hides the notice (already escaped by the caller), or ''.
	 * @return array<string, mixed>|null Null when there is nothing safe to show.
	 */
	public static function data( $hosts, string $scheme, string $main_host, ?int $port, string $dismiss_url = '' ): ?array {
		$target = self::target_url( $scheme, $main_host, $port );
		if ( null === $target ) {
			return null;
		}
		$main  = self::clean_host( $main_host );
		$clean = self::clean_hosts( $hosts, $main );
		if ( empty( $clean ) ) {
			return null;
		}
		$rows = array();
		foreach ( $clean as $host ) {
			$rows[] = array(
				'from' => $host,
				'kind' => self::kind( $host ),
				'to'   => $target,
				'code' => 301,
			);
		}
		return array(
			'main'        => $main,
			'target'      => $target,
			'rows'        => $rows,
			'apache'      => self::apache( $clean, $target, $main ),
			'nginx'       => self::nginx( $clean, $target ),
			'dismiss_url' => $dismiss_url,
		);
	}

	/**
	 * A host as it must be written inside an Apache regular expression: every character that is not a letter, digit or hyphen is
	 * backslash-escaped (a cleaned host only has dots as such).
	 *
	 * @param string $text Cleaned host or the part after "*".
	 */
	private static function apache_escape( string $text ): string {
		return (string) preg_replace( '/([^a-z0-9-])/', '\\\\$1', $text );
	}
}
