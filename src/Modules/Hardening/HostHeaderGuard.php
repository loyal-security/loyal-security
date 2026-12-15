<?php
/**
 * Host header injection guard.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Hardening;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Modules\Audit\EventCatalog;
use LoyalSecurity\Modules\Audit\Logger;

/**
 * Validates the HTTP Host header on init and redirects to the canonical
 * siteurl if the host does not match — prevents cache-poisoning and
 * password-reset link hijacking via a spoofed Host header.
 *
 * Two kinds of foreign host are the site's own and are redirected without a warning: the www
 * or bare twin of the site's own host (a visitor typed example.com for www.example.com), and the
 * owner's Domain aliases (an old domain, another TLD, a hosting preview name). They still get the
 * same 301 to the canonical host, so the site never renders under them and the protection is
 * unchanged; only the "forged Host header" warning is dropped. Each such host is noted at most
 * once an hour (one option write, one INFO event), which is what the "set this redirect on your
 * server" advice is built from.
 */
class HostHeaderGuard {

	/** Option holding the hosts redirected without a warning: host => first, last, hours, kind. */
	public const SEEN_OPTION = 'loyalsec_host_redirects';

	/** A host is noted at most once in this many seconds. */
	private const SEEN_GAP = HOUR_IN_SECONDS;

	/** Hosts and hours older than this are forgotten. */
	private const SEEN_DAYS = 7;

	/** At most this many hosts are kept. */
	private const SEEN_MAX_HOSTS = 20;

	/** The server-redirect advice appears once a host was seen in this many separate hours. */
	public const ADVICE_HOURS = 3;

	/** At most this many domain aliases are stored. */
	public const MAX_ALIASES = 50;

	private Logger $logger;

	/** @var string[] Normalised domain aliases (lower case, an optional leading "*."). */
	private array $aliases;

	/**
	 * @param Logger   $logger  Audit logger.
	 * @param string[] $aliases Domain aliases from the hardening settings.
	 */
	public function __construct( Logger $logger, array $aliases = array() ) {
		$this->logger  = $logger;
		$this->aliases = self::normalise_aliases( $aliases )['list'];
	}

	public function register(): void {
		add_action( 'init', array( $this, 'validate' ), 0 );
	}

	public function validate(): void {
		// Only real HTTP requests carry a client-chosen Host header. Internal PHP runs (WP-CLI,
		// cron, WordPress Playground's setup steps) have no request URI and nothing to poison.
		$uri = \LoyalSecurity\Support\RequestVars::raw_uri();
		if ( '' === $uri || wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return;
		}

		$request_host = strtolower( trim( sanitize_text_field( wp_unslash( (string) ( $_SERVER['HTTP_HOST'] ?? '' ) ) ) ) );
		$home         = wp_parse_url( home_url() );
		$home_host    = strtolower( (string) ( $home['host'] ?? '' ) );
		$site_host    = strtolower( (string) wp_parse_url( (string) get_option( 'siteurl' ), PHP_URL_HOST ) );

		if ( '' === $request_host || '' === $home_host ) {
			return;
		}

		// Strip port from request host for comparison. Both the site and home hosts are
		// legitimate: they differ when WordPress's files are served from another host.
		$request_bare = preg_replace( '/:\d+$/', '', $request_host );

		// The site's own hosts plus every host WordPress may redirect to: multilingual plugins
		// serving one language per domain (WPML, Polylang) and domain mappers add theirs to
		// `allowed_redirect_hosts`, and redirecting those to the main domain broke them. The
		// site's own hosts are checked first and on their own: some callbacks replace that list
		// instead of adding to it, which turned every request into a redirect to itself.
		if ( in_array( $request_bare, array( $home_host, $site_host ), true ) ) {
			return;
		}
		if ( preg_match( '/^[a-z0-9.-]+$/', $request_bare ) && '' !== wp_validate_redirect( 'http://' . $request_bare . '/', '' ) ) {
			return;
		}

		// Redirect to the canonical host (keeping its port) to prevent password-reset link poisoning.
		$scheme = is_ssl() ? 'https' : 'http';
		$port   = isset( $home['port'] ) ? ':' . (int) $home['port'] : '';
		$target  = $scheme . '://' . $home_host . $port . $uri;
		// The redirect keeps the request as sent; the log gets the cleaned, length-capped copy.
		$log_uri = substr( \LoyalSecurity\Support\RequestVars::uri(), 0, 300 );

		$match = self::match_own( $request_bare, array( $home_host, $site_host ), $this->aliases );
		if ( null !== $match ) {
			$this->note_redirect( $match['key'], $home_host, $log_uri, $match['kind'] );
			wp_safe_redirect( $target, 301 );
			exit;
		}

		$this->logger->log(
			EventCatalog::HOST_INJECTION,
			array(
				'request_host'   => $request_host,
				'canonical_host' => $home_host,
				'uri'            => $log_uri,
			),
			EventCatalog::SEV_WARNING
		);

		wp_safe_redirect( $target, 301 );
		exit;
	}

	/**
	 * Whether a foreign request host belongs to the site: 'twin' when it is one of the site's own
	 * hosts with a leading "www." added or removed, 'alias' when it matches a domain alias, else null.
	 *
	 * @param string   $host      Request host, lower case, without port.
	 * @param string[] $own_hosts The site's home and site hosts.
	 * @param string[] $aliases   Normalised domain aliases.
	 */
	public static function own_variant( string $host, array $own_hosts, array $aliases ): ?string {
		$match = self::match_own( $host, $own_hosts, $aliases );
		return null === $match ? null : $match['kind'];
	}

	/**
	 * Like {@see own_variant()}, plus the key the visit is recorded under: the twin host itself, or
	 * the alias entry that matched (so every subdomain of a "*.example.com" alias shares one key and
	 * the record stays bounded by the owner's own list, whatever hosts a client sends).
	 *
	 * @param string   $host      Request host, lower case, without port.
	 * @param string[] $own_hosts The site's home and site hosts.
	 * @param string[] $aliases   Normalised domain aliases.
	 * @return array{kind: string, key: string}|null
	 */
	public static function match_own( string $host, array $own_hosts, array $aliases ): ?array {
		$host = rtrim( $host, '.' );
		// Only a plain host name can be the site's; anything else stays a forged host.
		if ( '' === $host || strlen( $host ) > 253 || ! preg_match( '/^[a-z0-9.-]+$/', $host ) ) {
			return null;
		}
		foreach ( $own_hosts as $own ) {
			$own = rtrim( (string) $own, '.' );
			// An address has no www twin, and a bare TLD-less name ("localhost") has none either.
			if ( '' === $own || false !== filter_var( $own, FILTER_VALIDATE_IP ) || false === strpos( $own, '.' ) ) {
				continue;
			}
			if ( $host === $own ) {
				return array( 'kind' => 'twin', 'key' => $host ); // Same host with a trailing dot: still the site.
			}
			if ( 0 === strpos( $own, 'www.' ) ) {
				// www home: the bare twin, if it is still a dotted name.
				$bare = substr( $own, 4 );
				if ( $bare === $host && false !== strpos( $bare, '.' ) ) {
					return array( 'kind' => 'twin', 'key' => $host );
				}
			} elseif ( 'www.' . $own === $host ) {
				return array( 'kind' => 'twin', 'key' => $host );
			}
		}
		foreach ( $aliases as $alias ) {
			if ( 0 === strpos( $alias, '*.' ) ) {
				$base = substr( $alias, 1 ); // ".example.com"
				if ( strlen( $host ) > strlen( $base ) && substr( $host, -strlen( $base ) ) === $base ) {
					return array( 'kind' => 'alias', 'key' => $alias );
				}
				continue;
			}
			if ( $alias === $host ) {
				return array( 'kind' => 'alias', 'key' => $alias );
			}
		}
		return null;
	}

	/**
	 * Check and normalise a submitted list of domain aliases. Each entry is a host name (an optional
	 * leading "*." covers its subdomains) or an IPv4 address; a pasted scheme and trailing slash are
	 * dropped, anything else that is not a host (a path, a port, spaces) refuses the whole list.
	 *
	 * @param mixed $entries Submitted list.
	 * @return array{list: string[], error: ?string} The cleaned list, or the first refused entry.
	 */
	public static function normalise_aliases( $entries ): array {
		$list = array();
		foreach ( is_array( $entries ) ? $entries : array() as $entry ) {
			if ( ! is_scalar( $entry ) ) {
				continue;
			}
			$raw  = trim( (string) $entry );
			$host = strtolower( $raw );
			if ( '' === $host ) {
				continue;
			}
			$host = (string) preg_replace( '#^[a-z][a-z0-9+.-]*://#', '', $host );
			$host = rtrim( $host, '/' );
			$host = rtrim( $host, '.' );
			if ( function_exists( 'idn_to_ascii' ) && preg_match( '/[^\x00-\x7f]/', $host ) ) {
				$ascii = defined( 'INTL_IDNA_VARIANT_UTS46' ) ? idn_to_ascii( $host, 0, INTL_IDNA_VARIANT_UTS46 ) : idn_to_ascii( $host );
				$host  = false === $ascii ? $host : strtolower( $ascii );
			}
			if ( ! self::is_alias_host( $host ) ) {
				return array( 'list' => array(), 'error' => $raw );
			}
			if ( ! in_array( $host, $list, true ) ) {
				$list[] = $host;
			}
		}
		return array( 'list' => array_slice( $list, 0, self::MAX_ALIASES ), 'error' => null );
	}

	/**
	 * A storable alias: an IPv4 address, or a dotted host name of valid labels, optionally "*." first.
	 *
	 * @param string $host Lower-case candidate.
	 */
	private static function is_alias_host( string $host ): bool {
		if ( false !== filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			return true;
		}
		$wild = 0 === strpos( $host, '*.' );
		$name = $wild ? substr( $host, 2 ) : $host;
		if ( '' === $name || strlen( $name ) > 253 || false === strpos( $name, '.' ) ) {
			return false;
		}
		// A wildcard over a shared ending such as *.co.uk or *.com.gr would cover everyone's
		// domains under it: refuse the common second-level endings under a country code.
		if ( $wild && preg_match( '/^(?:co|com|net|org|gov|edu|ac|or|ne|go|gob|gv|nic|mil|ltd|plc|sch|nhs|info|biz|gen|firm|ind|nom|web)\.[a-z]{2}$/', $name ) ) {
			return false;
		}
		foreach ( explode( '.', $name ) as $label ) {
			if ( ! preg_match( '/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/', $label ) ) {
				return false;
			}
		}
		// The last label is a TLD: letters (or an xn-- IDN form), never all digits.
		$tld = substr( $name, (int) strrpos( $name, '.' ) + 1 );
		return (bool) preg_match( '/^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/', $tld );
	}

	/**
	 * Note a warning-free redirect: at most once an hour per host, one option write and one INFO
	 * event. Inside that hour the cost is one option read.
	 *
	 * @param string $host      Request host without port.
	 * @param string $canonical Home host it was sent to.
	 * @param string $uri       Request URI.
	 * @param string $kind      'twin' or 'alias'.
	 */
	private function note_redirect( string $host, string $canonical, string $uri, string $kind ): void {
		$seen = get_option( self::SEEN_OPTION, array() );
		$seen = is_array( $seen ) ? $seen : array();
		$now  = time();
		$row  = isset( $seen[ $host ] ) && is_array( $seen[ $host ] ) ? $seen[ $host ] : null;
		if ( null !== $row && $now - (int) ( $row['last'] ?? 0 ) < self::SEEN_GAP ) {
			return;
		}

		$floor = $now - self::SEEN_DAYS * DAY_IN_SECONDS;
		$hours = array();
		foreach ( (array) ( $row['hours'] ?? array() ) as $t ) {
			if ( (int) $t > $floor ) {
				$hours[] = (int) $t;
			}
		}
		$hours[]       = $now;
		$seen[ $host ] = array(
			'first' => (int) ( $row['first'] ?? $now ),
			'last'  => $now,
			'hours' => array_slice( $hours, -( self::SEEN_DAYS * 24 ) ),
			'kind'  => $kind,
		);

		// Forget hosts not seen for a week, and keep the most recent few.
		foreach ( $seen as $h => $r ) {
			if ( ! is_array( $r ) || (int) ( $r['last'] ?? 0 ) <= $floor ) {
				unset( $seen[ $h ] );
			}
		}
		if ( count( $seen ) > self::SEEN_MAX_HOSTS ) {
			uasort(
				$seen,
				static function ( $a, $b ) {
					return (int) $b['last'] <=> (int) $a['last'];
				}
			);
			$seen = array_slice( $seen, 0, self::SEEN_MAX_HOSTS, true );
		}
		update_option( self::SEEN_OPTION, $seen, false );

		$this->logger->log(
			'hardening.host_redirect', // EventCatalog::HOST_CANONICAL_REDIRECT, as a literal: safe next to the 1.6.1 EventCatalog during an update.
			array(
				'request_host'   => $host,
				'canonical_host' => $canonical,
				'uri'            => $uri,
				'kind'           => $kind,
			),
			EventCatalog::SEV_INFO
		);
	}

	/**
	 * Hosts that reached WordPress in at least ADVICE_HOURS separate hours of the last week: the web
	 * server is not redirecting them itself. Newest first.
	 *
	 * @return array<int, array{host: string, kind: string, hours: int, last: int}>
	 */
	public static function hosts_needing_server_redirect(): array {
		$seen  = get_option( self::SEEN_OPTION, array() );
		$floor = time() - self::SEEN_DAYS * DAY_IN_SECONDS;
		$out   = array();
		foreach ( is_array( $seen ) ? $seen : array() as $host => $row ) {
			if ( ! is_array( $row ) ) {
				continue;
			}
			$hours = 0;
			foreach ( (array) ( $row['hours'] ?? array() ) as $t ) {
				$hours += (int) $t > $floor ? 1 : 0;
			}
			if ( $hours >= self::ADVICE_HOURS ) {
				$out[] = array(
					'host'  => (string) $host,
					'kind'  => (string) ( $row['kind'] ?? 'twin' ),
					'hours' => $hours,
					'last'  => (int) ( $row['last'] ?? 0 ),
				);
			}
		}
		usort(
			$out,
			static function ( $a, $b ) {
				return $b['last'] <=> $a['last'];
			}
		);
		return $out;
	}
}
