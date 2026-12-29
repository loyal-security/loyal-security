<?php
/**
 * Custom Login URL — Apache rewrite deployment (with backup, verify, rollback).
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Auth;

defined( 'ABSPATH' ) || exit;

/**
 * Writes the .htaccess rewrite that lets `/<slug>` serve wp-login.php, then confirms it
 * actually works with a live self-test request before the runtime guard starts blocking the
 * original `/wp-login.php` path — mirrors {@see \LoyalSecurity\Setup\PrependInstaller}'s
 * apply → verify → auto-rollback pattern so a server that can't support the rewrite (no
 * mod_rewrite, AllowOverride off) can never leave the site locked out.
 *
 * Deliberately uses native file_get_contents()/file_put_contents() rather than
 * Support\Filesystem/WP_Filesystem: this class prepends to and rewrites the site's root
 * .htaccess, which also carries WordPress's own rewrite rules. A silent failure/behavioural
 * difference from a WP_Filesystem fallback method here breaks all pretty-permalink routing
 * (including the REST API), a far bigger blast radius than the discouraged-function lint
 * finding this trades for. Every read is checked for `false` before use, and apply() refuses
 * to proceed if it can't positively read the existing file.
 *
 * Also trips Plugin Check's `WriteFile.ABSPATHDetected` ("consider wp_upload_dir() instead") —
 * a false positive here specifically: the file being written IS `ABSPATH . '.htaccess'` by
 * definition (that's where Apache looks for it), not an arbitrary generated/user file that could
 * live anywhere. Suppressed inline at each write site rather than restructured.
 */
class LoginUrlInstaller {

	private const MARK_BEGIN = '# BEGIN Loyal Security Login URL';
	private const MARK_END   = '# END Loyal Security Login URL';

	/** The markers this plugin wraps its own blocks in. */
	private const MARKERS = array(
		array( self::MARK_BEGIN, self::MARK_END ),
	);

	/** Header the Nginx rule sends, and the name PHP sees it under (read by LoginUrlGuard). */
	public const ORIGINAL_URI_HEADER = 'X-LoyalSec-Original-Uri';
	public const ORIGINAL_URI_PARAM  = 'HTTP_X_LOYALSEC_ORIGINAL_URI';

	/** File name offered for the downloaded Nginx rules. */
	public const NGINX_FILENAME = 'loyal-security-login-nginx.conf';

	/** The two generated Nginx variants. */
	public const NGINX_VARIANTS = array( 'proxy', 'fastcgi' );

	/** The recovery line, at the top of the rules and in the email. */
	public const RECOVERY_DEFINE = "define( 'LOYALSEC_DISABLE_LOGIN_URL', true );";

	/**
	 * @return array{ok:bool,message:string}
	 */
	public function apply( string $slug ): array {
		$slug = trim( $slug, '/' );
		if ( '' === $slug ) {
			return array( 'ok' => false, 'message' => __( 'A slug is required.', 'loyal-security' ) );
		}

		// Nginx ignores .htaccess, so writing one proves nothing and an unwritable site root
		// must not stop a correctly configured Nginx site. The self-test alone decides: the
		// admin's own server rule has to be live already, or nothing is switched on.
		if ( self::is_nginx() ) {
			$check = $this->verify( $slug );
			if ( ! $check['ok'] ) {
				return array(
					'ok'      => false,
					/* translators: %s: why the self-test failed. */
					'message' => sprintf( __( 'The new address does not work yet, so nothing was changed and /wp-login.php still works. Add the Nginx rules, reload Nginx, then save again. %s', 'loyal-security' ), $check['message'] ),
				);
			}
			return array( 'ok' => true, 'message' => __( 'Custom login URL verified and active.', 'loyal-security' ) );
		}

		$file = \LoyalSecurity\Support\Paths::root() . '.htaccess';
		$dir  = dirname( $file );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- read-only pre-flight check on a server-root path; not a WP_Filesystem-abstracted write.
		if ( ! is_writable( $dir ) && ! ( is_file( $file ) && is_writable( $file ) ) ) {
			return array(
				'ok'      => false,
				'message' => __( '.htaccess is not writable — add the rewrite manually using the Nginx/Apache snippet, or grant write access.', 'loyal-security' ),
			);
		}

		$existing = '';
		if ( is_file( $file ) ) {
			$raw = file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- see class docblock note.
			if ( false === $raw ) {
				return array( 'ok' => false, 'message' => __( 'Could not read the existing .htaccess — refusing to overwrite it blind.', 'loyal-security' ) );
			}
			$existing = $raw;
		}
		$this->backup( $file, $existing );

		$block = self::MARK_BEGIN . "\n"
			. "<IfModule mod_rewrite.c>\n"
			. "RewriteEngine On\n"
			. 'RewriteRule ^' . $slug . '/?$ wp-login.php [QSA,L]' . "\n"
			. "</IfModule>\n"
			. self::MARK_END . "\n";

		// Prepend — same as ServerRules' root block — so it wins over WordPress's own block.
		$content = $block . "\n" . ltrim( $this->strip( $existing ) );

		if ( false === file_put_contents( $file, $content, LOCK_EX ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected -- see class docblock note; this writes the site-root .htaccess itself, which has no wp_upload_dir() alternative location.
			return array( 'ok' => false, 'message' => __( 'Could not write .htaccess.', 'loyal-security' ) );
		}

		$check = $this->verify( $slug );
		if ( ! $check['ok'] ) {
			$this->revert();
			return array(
				'ok'      => false,
				/* translators: %s: why the self-test failed. */
				'message' => sprintf( __( 'Self-test failed — automatically rolled back. %s', 'loyal-security' ), $check['message'] ),
			);
		}

		return array( 'ok' => true, 'message' => __( 'Custom login URL verified and active.', 'loyal-security' ) );
	}

	/**
	 * Remove the rewrite block, restoring the original /wp-login.php as the only entry point.
	 */
	public function revert(): void {
		$file = \LoyalSecurity\Support\Paths::root() . '.htaccess';
		if ( is_file( $file ) ) {
			$raw = file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- see class docblock note.
			if ( false === $raw ) {
				return; // Couldn't read it — refuse to overwrite blind.
			}
			$content = $this->strip( $raw );
			file_put_contents( $file, $content, LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected -- see class docblock note; this writes the site-root .htaccess itself, which has no wp_upload_dir() alternative location.
		}
	}

	public function is_applied(): bool {
		$file = \LoyalSecurity\Support\Paths::root() . '.htaccess';
		if ( ! is_file( $file ) ) {
			return false;
		}
		$raw = file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- see class docblock note.
		return false !== $raw && \LoyalSecurity\Support\Markers::present( $raw, self::MARKERS );
	}

	/**
	 * Confirm the new slug actually serves the login form (not a 404) before the guard starts
	 * blocking the original path. Best-effort: a host that blocks loopback HTTP requests (or a
	 * local dev box on localhost, subject to the SSRF guard) may report a false failure here —
	 * same known limitation as PrependInstaller::verify().
	 *
	 * @return array{ok:bool,message:string}
	 */
	public function verify( string $slug ): array {
		// Single-use token for LoginUrlGuard::answer_probe(): the login page then reports the
		// path the guard will compare with the slug, which catches a rule that serves the form
		// but drops the original address (missing or misnamed X-LoyalSec-Original-Uri).
		$token = wp_generate_password( 32, false );
		set_transient( LoginUrlGuard::PROBE_TRANSIENT, $token, 2 * MINUTE_IN_SECONDS );
		$response = wp_remote_get(
			add_query_arg( LoginUrlGuard::PROBE_ARG, $token, home_url( '/' . $slug ) ),
			array( 'timeout' => 8, 'sslverify' => \LoyalSecurity\Support\Http::local_sslverify(), 'redirection' => 0 )
		);
		delete_transient( LoginUrlGuard::PROBE_TRANSIENT );
		if ( is_wp_error( $response ) ) {
			return array( 'ok' => false, 'message' => $response->get_error_message() );
		}
		$code = (int) wp_remote_retrieve_response_code( $response );
		$body = (string) wp_remote_retrieve_body( $response );
		$looks_like_login = false !== strpos( $body, 'loginform' ) || false !== strpos( $body, 'user_login' );
		if ( 200 !== $code || ! $looks_like_login ) {
			return array(
				'ok'      => false,
				'message' => sprintf( /* translators: %d: HTTP status code */ __( 'Expected the login form at the new URL but got HTTP %d.', 'loyal-security' ), $code ),
			);
		}
		// Fail closed: the guard and this check ship together, so a missing answer means the
		// request never reached wp-login.php through our hook (a page at /<slug> that merely
		// shows a login form, another plugin exiting first on login_init, a proxy stripping
		// response headers…). Switching on then could block /wp-login.php with no way in.
		$seen = wp_remote_retrieve_header( $response, 'x-loyalsec-login-path' ); // LoginUrlGuard::PROBE_HEADER.
		$seen = is_array( $seen ) ? (string) reset( $seen ) : (string) $seen;
		if ( '' === $seen ) {
			return array(
				'ok'      => false,
				'message' => __( 'A login form loads at the new URL, but Loyal Security could not confirm that it is the real wp-login.php answering. Check that the server rule points the new address at wp-login.php (not at a page), that no caching layer or proxy strips response headers for it, and that no other login plugin redirects or ends the request first.', 'loyal-security' ),
			);
		}
		if ( strtolower( trim( $slug, '/' ) ) !== $seen ) {
			return array(
				'ok'      => false,
				'message' => sprintf(
					/* translators: 1: header name, 2: header name as PHP sees it */
					__( 'The login form loads at the new URL, but the original address is not passed on, so sign-ins there would be blocked. Check that the rule sends the %1$s header (FastCGI: %2$s), spelled exactly like that.', 'loyal-security' ),
					self::ORIGINAL_URI_HEADER,
					self::ORIGINAL_URI_PARAM
				),
			);
		}
		// A correct custom location alone is insufficient: the ordinary PHP/proxy locations
		// must replace client-supplied original-URI headers too. Test the path signal even
		// before the guard is enabled, when the original login form is still accessible.
		$token = wp_generate_password( 32, false );
		set_transient( LoginUrlGuard::PROBE_TRANSIENT, $token, 2 * MINUTE_IN_SECONDS );
		$negative = wp_remote_get(
			add_query_arg( LoginUrlGuard::PROBE_ARG, $token, trailingslashit( site_url( '/' ) ) . 'wp-login.php' ),
			array(
				'timeout' => 8, 'sslverify' => \LoyalSecurity\Support\Http::local_sslverify(), 'redirection' => 0,
				'headers' => array( self::ORIGINAL_URI_HEADER => (string) wp_parse_url( home_url( '/' . $slug ), PHP_URL_PATH ) ),
			)
		);
		delete_transient( LoginUrlGuard::PROBE_TRANSIENT );
		$negative_path = is_wp_error( $negative ) ? '' : wp_remote_retrieve_header( $negative, 'x-loyalsec-login-path' );
		$negative_path = is_array( $negative_path ) ? (string) reset( $negative_path ) : (string) $negative_path;
		if ( '' === $negative_path || strtolower( trim( $slug, '/' ) ) === $negative_path ) {
			return array(
				'ok'      => false,
				'message' => __( 'The server did not reject a forged original-address header on wp-login.php. In every public Nginx proxy or PHP location, overwrite X-LoyalSec-Original-Uri with the real request URI, then reload Nginx and try again. Adding it only in the custom-login location is not sufficient.', 'loyal-security' ),
			);
		}
		return array( 'ok' => true, 'message' => __( 'Verified.', 'loyal-security' ) );
	}

	/**
	 * Manual Nginx equivalent (Nginx has no .htaccess).
	 *
	 * A bare `rewrite ... last;` is not sufficient on every Nginx vhost topology: confirmed by
	 * direct testing, some setups (e.g. a CloudPanel-style vhost that proxy_passes to a second
	 * internal server block before fastcgi_pass) genuinely lose the original request path by
	 * the time PHP sees REQUEST_URI, which breaks LoginUrlGuard's slug-vs-direct-hit check —
	 * it would 404 legitimate requests through the slug exactly like it 404s a direct hit on
	 * /wp-login.php. The header line below carries the original path across that gap;
	 * LoginUrlGuard::request_path() prefers it on Nginx. Every other public proxy/FastCGI
	 * location MUST overwrite the same header with its real request URI too, so a visitor
	 * cannot forge the custom path. Server-level inheritance is insufficient when locations
	 * already define their own proxy_set_header/fastcgi_param directives.
	 *
	 * Kept for the save-failure response; returns the complete rules in the variant that
	 * best fits this server ({@see self::nginx_rules()}).
	 */
	public function nginx_snippet( string $slug ): string {
		return $this->nginx_rules( $slug, self::default_nginx_variant() );
	}

	/**
	 * Whether the site is served by Nginx (the web server PHP reports, i.e. the one running
	 * PHP; an Nginx proxy in front of Apache reports Apache, where .htaccess works).
	 */
	public static function is_nginx(): bool {
		return \LoyalSecurity\Support\ServerInfo::is_nginx_family();
	}

	/**
	 * Which variant to show first. A request that came through a local reverse proxy is a
	 * proxy-in-front layout (CloudPanel and similar: public server block -> 127.0.0.1:8080);
	 * anything else is assumed to be a plain PHP-FPM vhost. The user can always switch.
	 *
	 * REMOTE_ADDR is not reliable for this: behind Cloudflare (or any real-IP setup) it holds the
	 * visitor or edge address, not 127.0.0.1, and CloudPanel's PHP block also reports
	 * SERVER_PORT 443. So the decision looks at what the front proxy adds: Varnish's
	 * X-Varnish header; the X-Real-IP plus X-Forwarded-Host pair an Nginx proxy_pass sets (a
	 * CDN alone sends neither); an internal listen port (8080/8081) with a forwarded address; or,
	 * as before, a loopback peer with any forwarding header.
	 */
	public static function default_nginx_variant(): string {
		$remote  = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( (string) $_SERVER['REMOTE_ADDR'] ) ) : '';
		$port    = isset( $_SERVER['SERVER_PORT'] ) ? (int) $_SERVER['SERVER_PORT'] : 0;
		$real_ip = isset( $_SERVER['HTTP_X_REAL_IP'] );
		$fwd_for = isset( $_SERVER['HTTP_X_FORWARDED_FOR'] );
		$fwd_to  = isset( $_SERVER['HTTP_X_FORWARDED_HOST'] );

		$proxied  = $fwd_for || $real_ip || $fwd_to;
		$loopback = in_array( $remote, array( '127.0.0.1', '::1' ), true );
		$local    = isset( $_SERVER['HTTP_X_VARNISH'] )
			|| ( $real_ip && $fwd_to )
			|| ( in_array( $port, array( 8080, 8081 ), true ) && ( $fwd_for || $real_ip ) )
			|| ( $proxied && $loopback );
		return $local ? 'proxy' : 'fastcgi';
	}

	/**
	 * The complete Nginx `location` block for the slug, ready to paste, in one of two variants:
	 * `proxy` (reverse proxy to an internal PHP server block on 127.0.0.1:8080, as CloudPanel
	 * sets sites up) or `fastcgi` (straight to PHP-FPM; the upstream is a placeholder the admin
	 * must replace, chosen so `nginx -t` fails rather than pointing somewhere plausible but wrong).
	 *
	 * The slug and the site paths are reduced to a strict character set here, independently of
	 * the REST validation, so nothing in them can close the block or add a directive.
	 */
	public function nginx_rules( string $slug, string $variant = 'proxy' ): string {
		$slug    = (string) preg_replace( '/[^a-z0-9-]/', '', strtolower( trim( $slug, '/' ) ) );
		$variant = in_array( $variant, self::NGINX_VARIANTS, true ) ? $variant : 'proxy';
		$home    = self::url_path( home_url( '/' ) );
		$site    = self::url_path( site_url( '/' ) ); // '/' is never rewritten by LoginUrlGuard's site_url filter.
		$loc     = $home . $slug;
		$target  = $site . 'wp-login.php';

		$lines = array(
			'# Loyal Security: custom login URL for Nginx (' . $loc . ')',
			"# Recovery: if you ever get locked out, add define( 'LOYALSEC_DISABLE_LOGIN_URL', true ); to wp-config.php to instantly restore /wp-login.php — no database access needed.",
			'#',
			'# 1. Put this block inside the site\'s server { } block (next to its other locations).',
			'#    CloudPanel: edit the site\'s Vhost in the panel. A hand edit to the file under',
			'#    /etc/nginx is overwritten the next time the panel saves the vhost.',
			'# 2. Check and reload Nginx:  nginx -t && systemctl reload nginx',
			'#    (CloudPanel reloads by itself when you save the vhost.)',
			'# 3. Only then save the new login URL in Loyal Security. Until this rule is live,',
			'#    ' . $loc . ' returns 404; the plugin tests it first and will not switch on.',
			'# Keep the ' . self::ORIGINAL_URI_HEADER . ' line exactly as written: the plugin reads it',
			'# to tell this address apart from a direct hit on wp-login.php.',
			'# SECURITY: in EVERY OTHER public proxy/PHP location, overwrite this header too.',
			'# Add the matching line below INSIDE each existing location (not just server { }):',
			'#   proxy_set_header X-LoyalSec-Original-Uri $request_uri;  # proxy_pass locations',
			'#   fastcgi_param HTTP_X_LOYALSEC_ORIGINAL_URI $request_uri;  # direct PHP-FPM locations',
			'# Never forward a client-supplied value. Limit internal backend ports to loopback.',
			'# The plugin verifies that a forged header cannot open the original login path.',
		);

		if ( 'fastcgi' === $variant ) {
			$lines[] = '#';
			$lines[] = '# PHP-FPM variant. REPLACE the fastcgi_pass value with the one your existing';
			$lines[] = '# "location ~ \.php$" block uses (e.g. unix:/run/php/php8.3-fpm.sock or 127.0.0.1:9000).';
			$lines[] = 'location = ' . $loc . ' {';
			$lines[] = '    include fastcgi_params;';
			$lines[] = '    fastcgi_param SCRIPT_FILENAME $document_root' . $target . ';';
			$lines[] = '    fastcgi_param SCRIPT_NAME ' . $target . ';';
			$lines[] = '    fastcgi_param HTTP_X_LOYALSEC_ORIGINAL_URI $request_uri;'; // = ORIGINAL_URI_PARAM; literal so docs/tests/audit-pairs.php sees it.
			$lines[] = '    fastcgi_pass YOUR_PHP_FPM_UPSTREAM; # <-- replace this placeholder';
			$lines[] = '}';
		} else {
			$lines[] = '#';
			$lines[] = '# Reverse-proxy variant (CloudPanel and similar). 127.0.0.1:8080 is the internal server';
			$lines[] = '# block that runs PHP; change it if your existing wp-login.php location uses another.';
			$lines[] = 'location = ' . $loc . ' {';
			$lines[] = '    proxy_set_header Host $host;';
			$lines[] = '    proxy_set_header X-Real-IP $remote_addr;';
			$lines[] = '    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;';
			$lines[] = '    proxy_set_header X-Forwarded-Host $http_host;';
			$lines[] = '    proxy_set_header X-LoyalSec-Original-Uri $request_uri;'; // = ORIGINAL_URI_HEADER; literal so docs/tests/audit-pairs.php sees it.
			$lines[] = '    proxy_pass http://127.0.0.1:8080' . $target . '$is_args$args;';
			$lines[] = '}';
		}

		return implode( "\n", $lines ) . "\n";
	}

	/**
	 * Path part of a site URL, reduced to safe characters, always with leading and trailing slash.
	 */
	private static function url_path( string $url ): string {
		$path = (string) wp_parse_url( $url, PHP_URL_PATH );
		$path = (string) preg_replace( '#[^A-Za-z0-9/._~-]#', '', $path );
		$path = '/' . trim( $path, '/' );
		return '/' === $path ? '/' : $path . '/';
	}

	/**
	 * The confirmation email sent once after a successful save. Plain text; holds no secret.
	 *
	 * @param string $site_name   Site name.
	 * @param string $url         The new login URL.
	 * @param string $slug        The slug.
	 * @param string $nginx_rules The rules the admin exported ('' when not on Nginx).
	 * @return array{subject:string,body:string}
	 */
	public function confirmation_email( string $site_name, string $url, string $slug, string $nginx_rules = '' ): array {
		$path    = '/' . trim( $slug, '/' );
		$snippet = array();
		$parts = array(
			sprintf(
				/* translators: 1: site name, 2: new login URL */
				__( "Loyal Security enabled a custom login URL on %1\$s.\n\nNew login page: %2\$s\n\nThe original /wp-login.php now returns a 404 for the plain login form.", 'loyal-security' ),
				$site_name,
				$url
			),
			__( 'Open the new address in a private (incognito) window first. A browser can keep following an old redirect or a saved bookmark to /wp-login.php.', 'loyal-security' ),
			sprintf(
				/* translators: 1: the line of PHP to add, 2: the wp-config.php line it goes above */
				__( "If you are ever locked out, add this line to wp-config.php, above the line %2\$s, using SFTP, SSH or your host's file manager:\n\n    %1\$s\n\n/wp-login.php then works again at once. No database access is needed. Remove the line to turn the custom login URL back on.", 'loyal-security' ),
				self::RECOVERY_DEFINE,
				"/* That's all, stop editing! */"
			),
		);

		if ( '' !== $nginx_rules ) {
			$parts[] = sprintf(
				/* translators: %s: the custom login path, e.g. /my-login */
				__( 'What can break it: the new address is served by a rule in the Nginx configuration. If that rule is lost (a control-panel save, a server move, a restored config), %s returns 404 while /wp-login.php stays blocked. On CloudPanel, keep the rule in the site\'s vhost in the panel; edits to the file under /etc/nginx are overwritten by the next panel save.', 'loyal-security' ),
				$path
			);
			$parts[] = sprintf(
				/* translators: 1: header name, 2: header name as PHP sees it */
				__( 'If the new address returns 404, check that: the rule below is in the vhost; Nginx was reloaded (nginx -t && systemctl reload nginx, or save the vhost in the panel); the header is named %1$s (FastCGI: %2$s) exactly.', 'loyal-security' ),
				self::ORIGINAL_URI_HEADER,
				self::ORIGINAL_URI_PARAM
			);
			$parts[] = __( 'The Nginx rules for this site:', 'loyal-security' );
			$snippet = array( 'pre' => rtrim( $nginx_rules ) );
		} else {
			$parts[] = sprintf(
				/* translators: %s: the custom login path, e.g. /my-login */
				__( 'What can break it: the new address is served by a rule Loyal Security added to the site\'s .htaccess file. If that rule is removed, %s returns 404 while /wp-login.php stays blocked; use the line above to get back in.', 'loyal-security' ),
				$path
			);
		}

		$blocks = array( array( 'text' => implode( "\n\n", $parts ) ) );
		$body   = implode( "\n\n", $parts ) . "\n";
		if ( $snippet ) {
			$blocks[] = $snippet;
			$body    .= "\n" . $snippet['pre'] . "\n";
		}

		return array(
			'subject' => __( '[Loyal Security] Your custom login URL', 'loyal-security' ),
			'body'    => $body,
			'message' => array( 'title' => __( 'Your custom login URL', 'loyal-security' ), 'blocks' => $blocks ),
		);
	}

	private function backup( string $file, string $content ): void {
		// Stored under wp-content/uploads, never alongside the live .htaccess itself — a
		// same-directory backup of a server-root config file is a predictable-filename
		// plaintext leak on any web server that doesn't specifically deny it. See
		// Filesystem::backup_config_file()'s own docblock for the full reasoning.
		\LoyalSecurity\Support\Filesystem::backup_config_file( $file, $content );
	}

	private function strip( string $content ): string {
		return \LoyalSecurity\Support\Markers::strip( $content, self::MARKERS );
	}
}
