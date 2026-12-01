<?php
/**
 * Campaign keys: which page a filtered request is for and which client program sent it.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Waf;

defined( 'ABSPATH' ) || exit;

/**
 * A bot that walks a shop's filters from thousands of addresses at a human pace stays under every
 * per-address limit (KAN-206). It still has two things in common across all its requests:
 *
 *  - the page it walks: {@see family()} folds `/product-category/shoes/page/3/` and
 *    `/product-category/bags/` into one `/product-category/*\/`;
 *  - the program sending them: {@see fingerprint()} hashes what an HTTP library sets and a bot
 *    rarely varies (parameter order and encoding as sent, which headers are present, the Accept
 *    values, the protocol). The User-Agent and the address are deliberately left out, so
 *    rotating them changes nothing. Real browsers of one kind share a fingerprint with each other,
 *    which is why a fingerprint is only ever limited when almost none of its traffic is proven
 *    (signed in) and it shows the campaign pattern; that judgement is made outside this class.
 *
 * {@see consistent()} answers whether the headers fit the browser the User-Agent claims, for bots
 * that randomise their fingerprint as well.
 *
 * The proven-visitor pass ({@see pass_user()}) is a cookie signed with the site key that names the
 * WordPress user it was issued to. Campaign rules never put that visitor in the shared budget of
 * unproven visitors; every USER gets one budget of their own instead, so one customer account
 * shared across a botnet (or many passes minted from it) is still one budget.
 *
 * Shared by Standard Mode and the Optimized-Mode prepend: no WordPress functions.
 */
class Campaign {

	/** Cookie carrying the proven-visitor pass. */
	public const PASS_COOKIE = 'loyalsec_pass';

	/** Path segments after which the next segment is a slug that varies (taxonomy archives). */
	private const SLUG_BASES = array(
		'product-category', 'product-tag', 'product-brand', 'product_cat', 'product_tag', 'brand', 'brands',
		'category', 'tag', 'collections', 'collection', 'department', 'producer', 'manufacturer',
	);

	/**
	 * Headers whose presence is part of the fingerprint. Cookie and Referer are left out on purpose:
	 * one real browser sends neither on its first page view and both later, and a bot could change
	 * its fingerprint just by adding any cookie. Optional headers a client can toggle at no cost
	 * (DNT, Cache-Control, Pragma, Priority, TE) are left out too: toggling them would split one bot
	 * into many small fingerprints, and real browsers vary them as well.
	 */
	private const PRESENCE = array(
		'accept', 'accept-language', 'accept-encoding', 'sec-fetch-site', 'sec-fetch-mode', 'sec-fetch-dest',
		'sec-fetch-user', 'sec-ch-ua', 'sec-ch-ua-mobile', 'sec-ch-ua-platform', 'upgrade-insecure-requests',
	);

	/**
	 * The page family of a request: canonical path, lower case, `/page/N/` dropped, numbers as
	 * `{n}`, and everything after a taxonomy base folded to `*`. Always starts and ends with `/`.
	 *
	 * @param RequestContext $req Request.
	 */
	public static function family( RequestContext $req ): string {
		$path  = strtolower( $req->canonical_path() );
		$parts = array_values( array_filter( explode( '/', $path ), static fn( $p ) => '' !== $p ) );
		$out   = array();
		$count = count( $parts );
		for ( $i = 0; $i < $count; $i++ ) {
			$seg = $parts[ $i ];
			if ( 'page' === $seg && isset( $parts[ $i + 1 ] ) && ctype_digit( $parts[ $i + 1 ] ) ) {
				++$i;
				continue;
			}
			if ( in_array( $seg, self::SLUG_BASES, true ) ) {
				$out[] = $seg;
				if ( $i + 1 < $count ) {
					$out[] = '*';
				}
				break;
			}
			$out[] = ctype_digit( $seg ) ? '{n}' : $seg;
			if ( count( $out ) >= 6 ) {
				break;
			}
		}
		$family = '/' . implode( '/', $out ) . ( $out ? '/' : '' );
		return strlen( $family ) > 120 ? '/~' . substr( sha1( $family ), 0, 16 ) . '/' : $family;
	}

	/**
	 * Fingerprint of the client program, 12 hex characters. Leaves out the address and the
	 * User-Agent on purpose.
	 *
	 * @param RequestContext $req Request.
	 */
	public static function fingerprint( RequestContext $req ): string {
		$h     = $req->headers;
		$qs    = (string) substr( $req->uri, (int) strcspn( $req->uri, '?' ) + 1 );
		$names = array();
		if ( '' !== $qs && preg_match_all( '/(?:^|&)([^=&]*)/', $qs, $m ) ) {
			foreach ( $m[1] as $n ) {
				if ( '' !== $n ) {
					$names[] = strtolower( rawurldecode( $n ) );
				}
			}
		}
		$sorted = $names;
		sort( $sorted );
		$order = count( $names ) < 2 ? 'one' : ( $names === $sorted ? 'sorted' : 'free' );
		$comma = false !== stripos( $qs, '%2c' ) ? 'pct' : ( false !== strpos( $qs, ',' ) ? 'raw' : '-' );
		$space = false !== strpos( $qs, '+' ) ? 'plus' : ( false !== strpos( $qs, '%20' ) ? 'pct' : '-' );
		$bits  = '';
		foreach ( self::PRESENCE as $name ) {
			$bits .= isset( $h[ $name ] ) ? '1' : '0';
		}
		$accept = substr( (string) preg_replace( '/\s+/', '', strtolower( (string) ( $h['accept'] ?? '' ) ) ), 0, 80 );
		// Only the language, not the region: en-US and en-GB shoppers are the same kind of client.
		$lang   = strtolower( substr( (string) strtok( (string) ( $h['accept-language'] ?? '' ), ',;-_' ), 0, 3 ) );
		$enc    = array_filter( array_map( static fn( $t ) => strtolower( trim( (string) strtok( $t, ';' ) ) ), explode( ',', (string) ( $h['accept-encoding'] ?? '' ) ) ) );
		sort( $enc );
		$proto = strtoupper( (string) ( $req->server['SERVER_PROTOCOL'] ?? '' ) );
		return substr( sha1( implode( '|', array( $order, $comma, $space, $bits, $accept, substr( $lang, 0, 12 ), implode( ',', $enc ), $proto ) ) ), 0, 12 );
	}

	/**
	 * The browser family the User-Agent claims: chrome (any Chromium browser), firefox, safari,
	 * webview (in-app browsers, which send fewer headers), none (empty) or other.
	 *
	 * Crawlers get no exception here on purpose: a real Googlebot or Bingbot is verified by the
	 * firewall (reverse DNS or published ranges) and never reaches the campaign checks at all, so
	 * only a client that merely CLAIMS to be a crawler is judged here, and it is judged as the
	 * browser its User-Agent names.
	 *
	 * @param string $ua User-Agent.
	 */
	public static function ua_family( string $ua ): string {
		if ( '' === trim( $ua ) ) {
			return 'none';
		}
		if ( preg_match( '/; wv\)|FBAN|FBAV|Instagram|Line\/|MicroMessenger|CriOS|FxiOS|EdgiOS/', $ua ) ) {
			return 'webview';
		}
		if ( preg_match( '#(Chrome|Chromium|Edg|OPR|SamsungBrowser)/\d#', $ua ) ) {
			return 'chrome';
		}
		if ( preg_match( '#Firefox/\d#', $ua ) ) {
			return 'firefox';
		}
		if ( preg_match( '#Version/\d.*Safari/#', $ua ) ) {
			return 'safari';
		}
		return 'other';
	}

	/**
	 * Whether the headers fit the browser the User-Agent claims. Only judged on HTTPS (browsers
	 * leave the `sec-` headers off plain HTTP); anything that does not claim a mainstream browser
	 * counts as consistent, except an empty User-Agent.
	 *
	 * @param RequestContext $req Request.
	 */
	public static function consistent( RequestContext $req ): bool {
		$family = self::ua_family( $req->user_agent );
		if ( 'none' === $family ) {
			return false;
		}
		if ( ! in_array( $family, array( 'chrome', 'firefox', 'safari' ), true ) || ! self::is_https( $req ) ) {
			return true;
		}
		$h = $req->headers;
		if ( 'chrome' === $family ) {
			return isset( $h['sec-ch-ua'] ) && isset( $h['sec-fetch-mode'] );
		}
		if ( 'firefox' === $family ) {
			return isset( $h['sec-fetch-mode'] ) && ! isset( $h['sec-ch-ua'] );
		}
		return ! isset( $h['sec-ch-ua'] );
	}

	/**
	 * Whether the visitor reached the site over HTTPS (here, or at the proxy or CDN in front).
	 *
	 * @param RequestContext $req Request.
	 */
	private static function is_https( RequestContext $req ): bool {
		$s = $req->server;
		if ( ( isset( $s['HTTPS'] ) && '' !== $s['HTTPS'] && 'off' !== strtolower( (string) $s['HTTPS'] ) ) || '443' === (string) ( $s['SERVER_PORT'] ?? '' ) ) {
			return true;
		}
		$proto = strtolower( (string) ( $req->headers['x-forwarded-proto'] ?? '' ) );
		$cf    = (string) ( $req->headers['cf-visitor'] ?? '' );
		return 'https' === $proto || false !== strpos( $cf, 'https' );
	}

	/**
	 * A proven-visitor pass for a user: `p2.<user id>.<expires>.<hmac>`.
	 *
	 * @param int    $user_id WordPress user id (> 0).
	 * @param int    $expires Unix time it stops being valid.
	 * @param string $key     Site secret (32+ characters).
	 */
	public static function make_pass( int $user_id, int $expires, string $key ): string {
		$payload = 'p2.' . $user_id . '.' . $expires;
		return $payload . '.' . hash_hmac( 'sha256', $payload, $key );
	}

	/**
	 * The user a pass string was issued to, when it is valid and unexpired, else 0.
	 *
	 * @param mixed  $token Cookie value.
	 * @param string $key   Site secret.
	 * @param int    $now   Current Unix time.
	 */
	public static function pass_token_user( $token, string $key, int $now ): int {
		if ( ! is_string( $token ) || strlen( $key ) < 32 || strlen( $token ) > 140 ) {
			return 0;
		}
		$parts = explode( '.', $token );
		if ( 4 !== count( $parts ) || 'p2' !== $parts[0] || ! ctype_digit( $parts[1] ) || ! ctype_digit( $parts[2] ) || (int) $parts[2] < $now || (int) $parts[1] < 1 ) {
			return 0;
		}
		return hash_equals( hash_hmac( 'sha256', 'p2.' . $parts[1] . '.' . $parts[2], $key ), $parts[3] ) ? (int) $parts[1] : 0;
	}

	/**
	 * The user whose valid pass the request carries, or 0.
	 *
	 * @param RequestContext $req Request.
	 * @param string         $key Site secret.
	 * @param int            $now Current Unix time.
	 */
	public static function pass_user( RequestContext $req, string $key, int $now ): int {
		return self::pass_token_user( $req->cookie[ self::PASS_COOKIE ] ?? '', $key, $now );
	}

	/**
	 * Body of the page a limited request gets (escaped here).
	 *
	 * @param array<string,string> $text Translated 'title' and 'intro', or empty for English.
	 */
	public static function busy_page( array $text = array() ): string {
		$e = static fn( string $s ): string => htmlspecialchars( $s, ENT_QUOTES, 'UTF-8' );
		return '<h1>' . $e( $text['title'] ?? 'This page is very busy' ) . '</h1>'
			. '<p>' . $e( $text['intro'] ?? 'Too many visitors are asking for this page with filters right now. Please wait a minute and try again.' ) . '</p>';
	}
}
