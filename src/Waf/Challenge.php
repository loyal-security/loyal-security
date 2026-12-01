<?php
/**
 * The browser check the burst shield can answer a busy address with, in place of a ban.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Waf;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Support\Ip;

/**
 * Between "slow this address down" and "ban it" sits a question: is there a browser behind these requests? A page whose
 * script finds a small proof of work (a SHA-256 with four leading zero hex digits: tens of thousands of hashes, about a
 * second in a browser) answers it. Most attack tooling never runs the script and is banned as before; a person sees a
 * "checking your browser" page once, and then is treated as the busy-address visitor they are (KAN-218, slice D of
 * docs/42).
 *
 * Pure PHP with no WordPress function: the pre-WordPress firewall and the WordPress-side shield run the same code.
 *
 * What the page asks is bound to the visitor, so a solution cannot be handed on:
 *
 *  - the challenge ({@see make_challenge()}) is signed with the site key together with the address and the browser family
 *    the User-Agent claims, and is good for ten minutes;
 *  - the pass the visitor is given once the answer is right ({@see make_pass()}) is signed over the same two things and
 *    lasts half an hour. A pass copied to another address, or to another kind of browser, proves nothing.
 *
 * Only a navigation is ever asked ({@see is_navigation()}): a page view a browser makes. A REST call, an AJAX call, a
 * webhook, a feed, a sitemap, a login or an admin request is answered with the throttle instead, never with a page nobody
 * is looking at.
 */
final class Challenge {

	/** Cookie carrying the pass. */
	public const PASS_COOKIE = 'loyalsec_chal';

	/** Cookie the page's script stores its answer in. */
	public const SOLUTION_COOKIE = 'loyalsec_chalsol';

	/** Leading zero hex digits the answer's SHA-256 must have. */
	public const DIFFICULTY = 4;

	/** Seconds a pass lasts. */
	public const PASS_TTL = 1800;

	/** Seconds a challenge may take to be answered. */
	public const CHALLENGE_TTL = 600;

	/** The modes of the challenge: never, only counted ("would have asked"), or asked. */
	public const MODES = array( 'off', 'shadow', 'on' );

	/** Path fragments of requests nobody looks at: they get the throttle, never the page. */
	private const NOT_A_PAGE = array(
		'/wp-json/', '/wp-admin/', '/wp-login.php', '/wp-cron.php', '/xmlrpc.php', '/admin-ajax.php', '/robots.txt',
		'/feed', '/sitemap', '/wp-sitemap', '/.well-known/', '/favicon.ico', '/wp-content/', '/wp-includes/',
	);

	/** Query arguments of requests nobody looks at. */
	private const NOT_A_PAGE_ARGS = array( 'rest_route', 'wc-ajax', 'wc-api', 'doing_wp_cron', 'feed', 'sitemap', 'sitemap-stylesheet' );

	/**
	 * A mode name read from a setting or a config, `off` when it is anything else.
	 *
	 * @param mixed $mode Value.
	 */
	public static function mode( $mode ): string {
		return is_string( $mode ) && in_array( $mode, self::MODES, true ) ? $mode : 'off';
	}

	/**
	 * Whether the request is a page view a browser makes: a GET that accepts HTML, is not marked as a script's fetch and is
	 * not one of the requests nobody looks at.
	 *
	 * @param RequestContext $req Request.
	 */
	public static function is_navigation( RequestContext $req ): bool {
		if ( 'GET' !== strtoupper( $req->method ) ) {
			return false;
		}
		$h = $req->headers;
		if ( false === stripos( (string) ( $h['accept'] ?? '' ), 'text/html' ) || isset( $h['x-requested-with'] ) ) {
			return false;
		}
		// A browser says what it is fetching: a script's fetch, an image, a frame of another site are not page views.
		$mode = strtolower( (string) ( $h['sec-fetch-mode'] ?? 'navigate' ) );
		$dest = strtolower( (string) ( $h['sec-fetch-dest'] ?? 'document' ) );
		if ( 'navigate' !== $mode || 'document' !== $dest ) {
			return false;
		}
		$path = strtolower( $req->canonical_path() );
		foreach ( self::NOT_A_PAGE as $part ) {
			if ( false !== strpos( $path . '/', $part ) ) {
				return false;
			}
		}
		foreach ( self::NOT_A_PAGE_ARGS as $arg ) {
			if ( isset( $req->get[ $arg ] ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * What a challenge and a pass are bound to: the address and the browser family the User-Agent claims.
	 *
	 * @param RequestContext $req Request.
	 */
	public static function bind( RequestContext $req ): string {
		return Ip::canonical( (string) $req->ip ) . '|' . Campaign::ua_family( $req->user_agent );
	}

	/**
	 * A challenge: `<issued>.<hmac>`.
	 *
	 * @param int    $issued Unix time.
	 * @param string $bind   {@see bind()}.
	 * @param string $key    Site secret (32+ characters).
	 */
	public static function make_challenge( int $issued, string $bind, string $key ): string {
		return $issued . '.' . hash_hmac( 'sha256', 'challenge|' . $bind . '|' . $issued, $key );
	}

	/**
	 * A pass: `c1.<expires>.<hmac>`.
	 *
	 * @param int    $expires Unix time it stops being valid.
	 * @param string $bind    {@see bind()}.
	 * @param string $key     Site secret (32+ characters).
	 */
	public static function make_pass( int $expires, string $bind, string $key ): string {
		return 'c1.' . $expires . '.' . hash_hmac( 'sha256', 'pass|' . $bind . '|' . $expires, $key );
	}

	/**
	 * Whether a pass cookie value is genuine, unexpired and bound to this visitor.
	 *
	 * @param mixed  $token Cookie value.
	 * @param string $bind  {@see bind()}.
	 * @param string $key   Site secret.
	 * @param int    $now   Current Unix time.
	 */
	public static function pass_valid( $token, string $bind, string $key, int $now ): bool {
		if ( ! is_string( $token ) || strlen( $key ) < 32 || strlen( $token ) > 100 || 1 !== preg_match( '/^c1\.(\d{10})\.([a-f0-9]{64})$/', $token, $m ) ) {
			return false;
		}
		return (int) $m[1] > $now && hash_equals( hash_hmac( 'sha256', 'pass|' . $bind . '|' . $m[1], $key ), $m[2] );
	}

	/**
	 * Whether the answer the page's script stored is right: a challenge this visitor was given lately, with a counter that
	 * makes its SHA-256 start with the required zeros. The cookie value is `<issued>.<hmac>|<counter>`.
	 *
	 * @param mixed  $raw  Cookie value.
	 * @param string $bind {@see bind()}.
	 * @param string $key  Site secret.
	 * @param int    $now  Current Unix time.
	 */
	public static function solution_valid( $raw, string $bind, string $key, int $now ): bool {
		if ( ! is_string( $raw ) || strlen( $key ) < 32 || strlen( $raw ) > 120 || 1 !== preg_match( '/^(\d{10})\.([a-f0-9]{64})\|(\d{1,12})$/', $raw, $m ) ) {
			return false;
		}
		$issued = (int) $m[1];
		if ( $issued > $now || $now - $issued > self::CHALLENGE_TTL ) {
			return false;
		}
		if ( ! hash_equals( hash_hmac( 'sha256', 'challenge|' . $bind . '|' . $issued, $key ), $m[2] ) ) {
			return false;
		}
		return 0 === strpos( hash( 'sha256', $m[1] . '.' . $m[2] . ':' . $m[3] ), str_repeat( '0', self::DIFFICULTY ) );
	}

	/**
	 * Whether the visitor has answered the challenge: it carries a valid pass, or a right answer that is turned into one.
	 *
	 * @param RequestContext $req Request.
	 * @param string         $key Site secret.
	 * @param int            $now Current Unix time.
	 * @return array{ok:bool, pass:string, expires:int} `pass` is a NEW pass to send (empty when the visitor already had one).
	 */
	public static function check( RequestContext $req, string $key, int $now ): array {
		$none = array( 'ok' => false, 'pass' => '', 'expires' => 0 );
		if ( strlen( $key ) < 32 ) {
			return $none;
		}
		$bind = self::bind( $req );
		if ( self::pass_valid( $req->cookie[ self::PASS_COOKIE ] ?? '', $bind, $key, $now ) ) {
			return array( 'ok' => true, 'pass' => '', 'expires' => 0 );
		}
		if ( self::solution_valid( $req->cookie[ self::SOLUTION_COOKIE ] ?? '', $bind, $key, $now ) ) {
			$expires = $now + self::PASS_TTL;
			return array( 'ok' => true, 'pass' => self::make_pass( $expires, $bind, $key ), 'expires' => $expires );
		}
		return $none;
	}

	/**
	 * A `Set-Cookie` header line.
	 *
	 * @param string $name     Cookie name.
	 * @param string $value    Value (hex, digits, dots and `c1` only: nothing needs encoding).
	 * @param int    $expires  Unix time (in the past to clear it).
	 * @param bool   $secure   Add `Secure`.
	 * @param bool   $httponly Add `HttpOnly`.
	 */
	public static function cookie_line( string $name, string $value, int $expires, bool $secure, bool $httponly = true ): string {
		return 'Set-Cookie: ' . $name . '=' . $value . '; Expires=' . gmdate( 'D, d M Y H:i:s', $expires ) . ' GMT; Max-Age=' . max( 0, $expires - time() ) . '; Path=/; SameSite=Lax' . ( $secure ? '; Secure' : '' ) . ( $httponly ? '; HttpOnly' : '' );
	}

	/**
	 * Whether the visitor reached the site over HTTPS (here, or at the proxy or CDN in front).
	 *
	 * @param RequestContext $req Request.
	 */
	public static function is_https( RequestContext $req ): bool {
		$s = $req->server;
		if ( ( isset( $s['HTTPS'] ) && '' !== $s['HTTPS'] && 'off' !== strtolower( (string) $s['HTTPS'] ) ) || '443' === (string) ( $s['SERVER_PORT'] ?? '' ) ) {
			return true;
		}
		return 'https' === strtolower( (string) ( $req->headers['x-forwarded-proto'] ?? '' ) ) || false !== strpos( (string) ( $req->headers['cf-visitor'] ?? '' ), 'https' );
	}

	/**
	 * The words on the page.
	 *
	 * @param array<string,string> $text Translated `title`, `lead`, `nojs`, `nocookie`, `slow` and `lang`, or empty for English.
	 * @return array<string,string>
	 */
	public static function words( array $text = array() ): array {
		$w = array(
			'title'    => 'Checking your browser',
			'lead'     => 'This site is very busy right now, so your browser is being checked. It takes a second and the page loads on its own.',
			'nojs'     => 'Please enable JavaScript to continue to this site.',
			'nocookie' => 'Your browser is not keeping cookies, so the check cannot finish. Please allow cookies for this site and reload the page.',
			'slow'     => 'This is taking longer than expected. Please reload the page.',
			'lang'     => 'en',
		);
		foreach ( $w as $k => $v ) {
			if ( isset( $text[ $k ] ) && is_string( $text[ $k ] ) && '' !== $text[ $k ] ) {
				$w[ $k ] = substr( $text[ $k ], 0, 400 );
			}
		}
		$w['lang'] = 1 === preg_match( '/^[a-zA-Z]{2,3}(-[a-zA-Z0-9]{2,8})?$/', $w['lang'] ) ? $w['lang'] : 'en';
		return $w;
	}

	/**
	 * The page: the headers to send and the document. The page sets a Content-Security-Policy of its own (the site's would
	 * block its script), asks nothing from other origins and is never cached.
	 *
	 * @param string               $challenge {@see make_challenge()}.
	 * @param bool                 $secure    The cookie it sets carries `Secure`.
	 * @param array<string,string> $text      {@see words()}.
	 * @param string               $nonce     Script nonce (hex); a new one is made when empty.
	 * @return array{headers:string[], body:string}
	 */
	public static function page( string $challenge, bool $secure, array $text = array(), string $nonce = '' ): array {
		$w = self::words( $text );
		$e = static fn( string $s ): string => htmlspecialchars( $s, ENT_QUOTES, 'UTF-8' );
		if ( 1 !== preg_match( '/^[a-f0-9]{16,64}$/', $nonce ) ) {
			$nonce = bin2hex( random_bytes( 12 ) );
		}
		$body = '<!doctype html><html lang="' . $e( $w['lang'] ) . '"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>' . $e( $w['title'] ) . '</title>'
			. '<style>body{margin:0;font:16px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;background:#f4f5f7;color:#1d2327;display:flex;min-height:100vh;align-items:center;justify-content:center}main{max-width:440px;padding:32px;background:#fff;border-radius:12px;box-shadow:0 1px 3px rgba(0,0,0,.08);text-align:center}h1{font-size:20px;margin:0 0 8px}p{margin:0;color:#50575e}.s{width:28px;height:28px;margin:20px auto 0;border:3px solid #dcdcde;border-top-color:#2271b1;border-radius:50%;animation:r 1s linear infinite}@keyframes r{to{transform:rotate(360deg)}}@media (prefers-reduced-motion:reduce){.s{animation:none}}#m,#w{margin-top:16px;color:#8a2424;font-weight:600}#w{visibility:hidden;animation:l 0s 9s forwards}@keyframes l{to{visibility:visible}}</style></head>'
			. '<body><main><h1>' . $e( $w['title'] ) . '</h1><p>' . $e( $w['lead'] ) . '</p><div class="s" aria-hidden="true"></div><p id="m" role="alert" hidden>' . $e( $w['nocookie'] ) . '</p><p id="w">' . $e( $w['slow'] ) . '</p><noscript><p><strong>' . $e( $w['nojs'] ) . '</strong></p></noscript></main>'
			. '<script nonce="' . $nonce . '">' . self::script( $challenge, $secure ) . '</script></body></html>';
		return array(
			'headers' => array(
				'HTTP/1.1 503 Service Unavailable',
				'Retry-After: 5',
				'Cache-Control: no-store, no-cache, must-revalidate, private',
				'X-Robots-Tag: noindex, nofollow',
				// Lets an uptime monitor tell this page from an outage.
				'X-LoyalSec-Challenge: burst',
				'Content-Type: text/html; charset=utf-8',
				"Content-Security-Policy: default-src 'none'; script-src 'nonce-" . $nonce . "'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'",
			),
			'body'    => $body,
		);
	}

	/**
	 * The proof-of-work loop: a compact SHA-256 (it works over plain http too, where WebCrypto is unavailable), searching
	 * for a counter whose digest has the required leading zeros. When the browser keeps no cookie it says so and stops
	 * instead of reloading in a loop.
	 *
	 * @param string $challenge {@see make_challenge()}.
	 * @param bool   $secure    Add `Secure` to the cookie.
	 */
	private static function script( string $challenge, bool $secure ): string {
		$c = json_encode( $challenge );
		$z = json_encode( str_repeat( '0', self::DIFFICULTY ) );
		$n = json_encode( self::SOLUTION_COOKIE );
		$s = $secure ? ';Secure' : '';
		// A nowdoc with placeholders (WordPress.org's checks refuse heredoc syntax).
		$js = <<<'JS'
(function(){
var K=[1116352408,1899447441,3049323471,3921009573,961987163,1508970993,2453635748,2870763221,3624381080,310598401,607225278,1426881987,1925078388,2162078206,2614888103,3248222580,3835390401,4022224774,264347078,604807628,770255983,1249150122,1555081692,1996064986,2554220882,2821834349,2952996808,3210313671,3336571891,3584528711,113926993,338241895,666307205,773529912,1294757372,1396182291,1695183700,1986661051,2177026350,2456956037,2730485921,2820302411,3259730800,3345764771,3516065817,3600352804,4094571909,275423344,430227734,506948616,659060556,883997877,958139571,1322822218,1537002063,1747873779,1955562222,2024104815,2227730452,2361852424,2428436474,2756734187,3204031479,3329325298];
function sha(s){var m=unescape(encodeURIComponent(s)),l=m.length,w=[],i,j;for(i=0;i<l;i++)w[i>>2]|=m.charCodeAt(i)<<(24-(i%4)*8);w[l>>2]|=128<<(24-(l%4)*8);w[((l+8>>6)+1)*16-1]=l*8;
var h=[1779033703,3144134277,1013904242,2773480762,1359893119,2600822924,528734635,1541459225],W=new Array(64);
for(i=0;i<w.length;i+=16){var a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],k=h[7];
for(j=0;j<64;j++){if(j<16)W[j]=w[i+j]|0;else{var x=W[j-15],y=W[j-2];W[j]=(((x>>>7|x<<25)^(x>>>18|x<<14)^(x>>>3))+W[j-7]+((y>>>17|y<<15)^(y>>>19|y<<13)^(y>>>10))+W[j-16])|0;}
var t1=(k+((e>>>6|e<<26)^(e>>>11|e<<21)^(e>>>25|e<<7))+((e&f)^(~e&g))+K[j]+W[j])|0,t2=(((a>>>2|a<<30)^(a>>>13|a<<19)^(a>>>22|a<<10))+((a&b)^(a&c)^(b&c)))|0;
k=g;g=f;f=e;e=(d+t1)|0;d=c;c=b;b=a;a=(t1+t2)|0;}
h[0]=(h[0]+a)|0;h[1]=(h[1]+b)|0;h[2]=(h[2]+c)|0;h[3]=(h[3]+d)|0;h[4]=(h[4]+e)|0;h[5]=(h[5]+f)|0;h[6]=(h[6]+g)|0;h[7]=(h[7]+k)|0;}
var o='';for(i=0;i<8;i++)o+=('00000000'+(h[i]>>>0).toString(16)).slice(-8);return o;}
var C=__CHALLENGE__,Z=__ZEROS__,N=__COOKIE__,n=0;
function step(){for(var i=0;i<4000;i++,n++){if(sha(C+':'+n).indexOf(Z)===0){document.cookie=N+'='+encodeURIComponent(C+'|'+n)+';path=/;max-age=300;SameSite=Lax__SECURE__';
if(document.cookie.indexOf(N+'=')<0){var m=document.getElementById('m');if(m){m.hidden=false;}return;}
location.reload();return;}}setTimeout(step,0);}
step();
})();
JS;
		return str_replace( array( '__CHALLENGE__', '__ZEROS__', '__COOKIE__', '__SECURE__' ), array( $c, $z, $n, $s ), $js );
	}
}
