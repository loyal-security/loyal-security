<?php
/**
 * Server rule generation (.htaccess / Nginx).
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Hardening;

defined( 'ABSPATH' ) || exit;

/**
 * Generates and applies hardening directives:
 *   - disable directory browsing,
 *   - block direct access to sensitive files,
 *   - block PHP execution in uploads/ and wp-includes/.
 *
 * On Apache/LiteSpeed the rules are written into marked blocks in .htaccess files; for
 * Nginx (which has no per-directory config) an equivalent snippet is produced for the
 * operator to paste into their server block.
 *
 * Deliberately uses native file_get_contents()/file_put_contents() rather than
 * Support\Filesystem/WP_Filesystem for these specific reads/writes: WP_Filesystem can fall
 * back to FTP/SSH-based methods on some hosts depending on file-ownership detection, and a
 * write through that path silently failing or behaving unexpectedly on the site's root
 * .htaccess is a much bigger blast radius (breaks all pretty-permalink routing, including the
 * REST API) than the discouraged-function lint finding this trades for. write_block()/revert()
 * additionally refuse to write if the existing file couldn't be read, or if doing so would
 * collapse a previously non-trivial file down to just our own block.
 */
class ServerRules {

	private const MARK_BEGIN = '# BEGIN Loyal Security';
	private const MARK_END   = '# END Loyal Security';

	/** The markers this plugin wraps its own blocks in. */
	private const MARKERS = array(
		array( self::MARK_BEGIN, self::MARK_END ),
	);

	/**
	 * Build the root .htaccess hardening block.
	 */
	public function root_block(): string {
		$lines   = array();
		$lines[] = self::MARK_BEGIN;
		$lines[] = '# Disable directory browsing';
		$lines[] = 'Options -Indexes';
		$lines[] = '';
		$lines[] = '# Block access to sensitive files';
		// readme.txt / changelog.* are matched as well as readme.html: every plugin and theme
		// ships a readme.txt stating its exact version, which is what bots fingerprint a site
		// with before picking an exploit. Nothing fetches those files over HTTP.
		$lines[] = '<FilesMatch "(^\.|wp-config\.php|wp-config-sample\.php|readme\.html|readme\.txt|changelog\.(txt|md)|license\.txt|\.(sql|bak|old|swp|orig|log|ini|sh|zip)$)">';
		$lines[] = '  <IfModule mod_authz_core.c>';
		$lines[] = '    Require all denied';
		$lines[] = '  </IfModule>';
		$lines[] = '  <IfModule !mod_authz_core.c>';
		$lines[] = '    Order allow,deny';
		$lines[] = '    Deny from all';
		$lines[] = '  </IfModule>';
		$lines[] = '</FilesMatch>';
		$lines[] = '';
		$lines[] = '# Block the installer scripts once the site is configured';
		$lines[] = '<FilesMatch "^(install|setup-config)\.php$">';
		$lines[] = '  <IfModule mod_authz_core.c>';
		$lines[] = '    Require all denied';
		$lines[] = '  </IfModule>';
		$lines[] = '  <IfModule !mod_authz_core.c>';
		$lines[] = '    Order allow,deny';
		$lines[] = '    Deny from all';
		$lines[] = '  </IfModule>';
		$lines[] = '</FilesMatch>';
		$lines[] = '';
		// <FilesMatch> only ever sees the file name, so "^\." above covers .env and .htaccess
		// but not a request *inside* a dot directory such as /.git/config. That needs a
		// path-based rule, which in .htaccess means mod_alias. Kept inside <IfModule> and
		// backed by the apply() health check, which reverts everything if the site 5xxs
		// (a host with AllowOverride set below FileInfo rejects RedirectMatch).
		$lines[] = '# Block dot directories (.git, .svn), keeping ACME challenges reachable';
		$lines[] = '<IfModule mod_alias.c>';
		$lines[] = '  RedirectMatch 403 "(?i)/\.(?!well-known)"';
		$lines[] = '</IfModule>';
		$lines[] = '';
		$lines[] = '# Block author enumeration via redirect is handled in PHP';
		$lines[] = self::MARK_END;
		return implode( "\n", $lines ) . "\n";
	}

	/**
	 * Build the "no PHP execution here" .htaccess block for uploads/wp-includes.
	 *
	 * @param bool $allow_core_files Keep the two core files in wp-includes/ that are legitimately
	 *                               fetched over HTTP reachable. Never pass true for uploads/,
	 *                               where no PHP file is ever meant to run.
	 */
	public function no_php_block( bool $allow_core_files = false ): string {
		$lines   = array();
		$lines[] = self::MARK_BEGIN;
		if ( $allow_core_files ) {
			// ms-files.php serves uploaded files on legacy subdirectory multisite, and
			// js/tinymce/wp-tinymce.php was the gzipped TinyMCE loader before WordPress 5.x.
			// A blanket deny here breaks image serving and the classic editor on those installs,
			// so both are excluded. php_flag engine off is omitted in this mode as well:
			// .htaccess cannot scope it to a single file, so under mod_php it would switch PHP
			// off for the two exceptions too and they would be served as plain text.
			$lines[] = '<FilesMatch "^(?!ms-files\.php$|wp-tinymce\.php$).*\.(?i:php|phtml|php3|php4|php5|php7|phar|pht)$">';
		} else {
			$lines[] = '<FilesMatch "\.(?i:php|phtml|php3|php4|php5|php7|phar|pht)$">';
		}
		$lines[] = '  <IfModule mod_authz_core.c>';
		$lines[] = '    Require all denied';
		$lines[] = '  </IfModule>';
		$lines[] = '  <IfModule !mod_authz_core.c>';
		$lines[] = '    Deny from all';
		$lines[] = '  </IfModule>';
		$lines[] = '</FilesMatch>';
		if ( ! $allow_core_files ) {
			// php_flag is mod_php only — silently ignored on FastCGI/FPM but causes HTTP 500
			// on some Apache+FPM setups. Wrap so it only fires when mod_php is active.
			$lines[] = '<IfModule mod_php.c>';
			$lines[] = '  php_flag engine off';
			$lines[] = '</IfModule>';
			$lines[] = '<IfModule mod_php7.c>';
			$lines[] = '  php_flag engine off';
			$lines[] = '</IfModule>';
			$lines[] = '<IfModule mod_php8.c>';
			$lines[] = '  php_flag engine off';
			$lines[] = '</IfModule>';
		}
		$lines[] = self::MARK_END;
		return implode( "\n", $lines ) . "\n";
	}

	/**
	 * Apply all server rules (Apache/LiteSpeed). Returns a per-target result.
	 *
	 * @return array<string, bool>
	 */
	public function apply(): array {
		$results = array();

		// Root: prepend our block above the WordPress block.
		$results['root'] = $this->write_block( \LoyalSecurity\Support\Paths::root() . '.htaccess', $this->root_block(), true );

		// uploads/.
		$uploads = wp_upload_dir();
		if ( empty( $uploads['error'] ) ) {
			$results['uploads'] = $this->write_block( trailingslashit( $uploads['basedir'] ) . '.htaccess', $this->no_php_block(), false );
		}

		// wp-includes/.
		$results['wp-includes'] = $this->write_block( \LoyalSecurity\Support\Paths::includes() . '/.htaccess', $this->no_php_block( true ), false );

		// A malformed root block on a host with an unusual AllowOverride/mod_rewrite config can
		// 500 the entire site — the same class of risk LoginUrlInstaller::verify() already
		// guards for the login-URL rewrite. Confirm the site still answers before leaving the
		// new rules in place; auto-revert (all three files) if it doesn't.
		if ( ! empty( $results['root'] ) ) {
			$check = $this->verify();
			if ( ! $check['ok'] ) {
				$this->revert();
				$results['root']  = false;
				$results['error'] = $check['message'];
			}
		}

		return $results;
	}

	/**
	 * Confirm the site still answers (no 5xx) after writing the root .htaccess block.
	 * Best-effort: a host that blocks loopback requests may report a false failure here — same
	 * known limitation noted on {@see \LoyalSecurity\Modules\Auth\LoginUrlInstaller::verify()}.
	 *
	 * @return array{ok:bool,message:string}
	 */
	private function verify(): array {
		$response = wp_remote_get( home_url( '/' ), array( 'timeout' => 8, 'sslverify' => \LoyalSecurity\Support\Http::local_sslverify(), 'redirection' => 0 ) );
		if ( is_wp_error( $response ) ) {
			return array( 'ok' => false, 'message' => $response->get_error_message() );
		}
		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( $code >= 500 ) {
			return array(
				'ok'      => false,
				/* translators: %d: HTTP status code */
				'message' => sprintf( __( 'The site returned HTTP %d after applying server rules.', 'loyal-security' ), $code ),
			);
		}
		return array( 'ok' => true, 'message' => __( 'Verified.', 'loyal-security' ) );
	}

	/**
	 * Remove all applied rules.
	 */
	public function revert(): void {
		$targets = array( \LoyalSecurity\Support\Paths::root() . '.htaccess', \LoyalSecurity\Support\Paths::includes() . '/.htaccess' );
		$uploads = wp_upload_dir();
		if ( empty( $uploads['error'] ) ) {
			$targets[] = trailingslashit( $uploads['basedir'] ) . '.htaccess';
		}
		foreach ( $targets as $file ) {
			if ( is_file( $file ) ) {
				$raw = file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- see class docblock note on why WP_Filesystem is deliberately not used for these files.
				if ( false === $raw ) {
					continue; // Unreadable — never touch a file we can't verify the contents of.
				}
				$content = $this->strip( $raw );
				if ( '' === trim( $content ) ) {
					wp_delete_file( $file );
				} else {
					file_put_contents( $file, $content, LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- see class docblock note.
				}
			}
		}
	}

	/**
	 * Detect whether the root rules are currently applied.
	 */
	public function is_applied(): bool {
		// A marker in .htaccess proves nothing on a server that ignores .htaccess (Nginx etc.):
		// the files are still exposed there, so never report "applied" on those servers.
		return self::htaccess_honoured() && $this->markers_present();
	}

	/**
	 * Whether our marker block is in the root .htaccess, regardless of whether the web server
	 * reads that file. Use {@see is_applied()} for "are the files actually protected".
	 */
	public function markers_present(): bool {
		$file = \LoyalSecurity\Support\Paths::root() . '.htaccess';
		if ( ! is_file( $file ) ) {
			return false;
		}
		$raw = file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- see class docblock note.
		return false !== $raw && \LoyalSecurity\Support\Markers::present( $raw, self::MARKERS );
	}

	/**
	 * Whether the web server reads .htaccess files. False for the Nginx family (Nginx,
	 * OpenResty, Angie, Tengine), Caddy and IIS; Apache, LiteSpeed and unknown servers are
	 * assumed to. Delegates to the shared {@see \LoyalSecurity\Support\ServerInfo}.
	 *
	 * @param string|null $software Override for SERVER_SOFTWARE (tests); null reads the request.
	 */
	public static function htaccess_honoured( ?string $software = null ): bool {
		return \LoyalSecurity\Support\ServerInfo::htaccess_honoured( $software );
	}

	/**
	 * One-line summary of what "Apply all server rules" covers.
	 */
	public static function coverage(): string {
		return __( 'Applies the whole rule set at once: no directory listing; blocks wp-config.php, readme.html, license.txt, the readme.txt and changelog files that disclose each plugin and theme version, and .sql/.bak/.old/.log/.zip files; blocks dot files and dot directories such as .env, .user.ini and .git (ACME challenges stay reachable, so certificate renewal keeps working); blocks the installer scripts (install.php, setup-config.php); and stops PHP running in uploads/ and wp-includes/, apart from the two core files WordPress itself may request there (ms-files.php, wp-tinymce.php).', 'loyal-security' );
	}

	/**
	 * Equivalent Nginx snippet for manual installation.
	 */
	public function nginx_snippet(): string {
		$path     = static function ( string $url ): string {
			return trailingslashit( (string) wp_parse_url( $url, PHP_URL_PATH ) );
		};
		$uploads  = wp_upload_dir( null, false );
		$admin    = preg_quote( $path( admin_url() ), '#' );
		$includes = preg_quote( $path( includes_url() ), '#' );
		$uploaded = preg_quote( $path( (string) ( $uploads['baseurl'] ?? content_url( 'uploads' ) ) ), '#' );

		// Note on ordering: Nginx tries regex locations in the order they appear and uses the
		// first that matches, so this block has to sit ABOVE any wider regex location in the
		// server block (a wp-admin/ proxy rule, a static-asset rule) or the denies below it
		// never run. That is stated next to the snippet in the UI.
		return '# Loyal Security — add to your server block, above any other "location ~" rules' . "\n"
			. self::nginx_storage_rule() . "\n"
			// Dot files and dot directories (.env, .user.ini, .git/config). The previous
			// version folded "\." into the alternation below, where a trailing $ meant it only
			// ever matched a URI ending in a bare dot — i.e. it matched nothing real. ACME
			// challenges stay reachable so certificate renewal keeps working.
			. 'location ~* /\.(?!well-known) { deny all; }' . "\n"
			// readme.txt and changelog.* are included because every plugin and theme ships a
			// readme.txt stating its exact version, which is how bots fingerprint a site before
			// choosing an exploit. Nothing fetches those files over HTTP.
			. 'location ~* /(?:wp-config\.php|readme\.html|readme\.txt|changelog\.(?:txt|md)|license\.txt|.*\.(?:sql|bak|old|swp|orig|log|ini|sh|zip))$ { deny all; }' . "\n"
			. 'location ~* ^' . $admin . '(install|setup-config)\.php$ { deny all; }' . "\n"
			. 'location ~* ^' . $uploaded . '.*\.(?:php|phtml|php[3457]|phar|pht)$ { deny all; }' . "\n"
			// ms-files.php (legacy multisite uploads) and wp-tinymce.php (pre-5.x TinyMCE
			// loader) are the only PHP files under wp-includes/ that are meant to be requested.
			. 'location ~* ^' . $includes . '(?!js/tinymce/wp-tinymce\.php|ms-files\.php).*\.php$ { deny all; }' . "\n"
			. 'autoindex off;' . "\n";
	}

	/**
	 * Nginx rule closing the plugin's storage folder (Nginx ignores its .htaccess). `^~` makes
	 * this prefix match win over regex locations such as the PHP handler. Nothing in the folder
	 * is meant to be fetched over HTTP: the firewall bundle runs as auto_prepend_file.
	 */
	public static function nginx_storage_rule(): string {
		$path = \LoyalSecurity\Support\Storage::root_url_path();
		if ( '' === $path ) {
			$path = trailingslashit( (string) wp_parse_url( content_url( 'uploads' ), PHP_URL_PATH ) ) . \LoyalSecurity\Support\Storage::FOLDER . '/';
		}
		// Nginx matches the decoded URI, so decode, and quote a path with characters that
		// would otherwise end the directive (spaces, braces, semicolons).
		$path = rawurldecode( $path );
		if ( preg_match( '#[^A-Za-z0-9/._~-]#', $path ) ) {
			$path = '"' . addcslashes( $path, '"\\' ) . '"';
		}
		return 'location ^~ ' . $path . ' { deny all; }';
	}

	/**
	 * Write a marked block into a file, optionally prepending (root) vs replacing.
	 */
	private function write_block( string $file, string $block, bool $prepend ): bool {
		$file_exists = is_file( $file );
		$existing    = '';
		if ( $file_exists ) {
			$raw = file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- see class docblock note on why WP_Filesystem is deliberately not used for these files.
			if ( false === $raw ) {
				// The file exists but couldn't be read (permissions, transient I/O error, etc).
				// Refuse to proceed rather than risk writing our block over a truncated/blank
				// version of a file that may contain WordPress's own rewrite rules.
				return false;
			}
			$existing = $raw;
		}
		$cleaned = $this->strip( $existing );

		if ( $prepend ) {
			$content = $block . "\n" . ltrim( $cleaned );
		} else {
			$content = $cleaned . ( '' === trim( $cleaned ) ? '' : "\n" ) . $block;
		}

		// Safety net: never let a previously non-trivial file collapse to (near-)nothing but our
		// own block. If that would happen, something upstream mis-read the file — bail instead
		// of destroying whatever else lived in it (e.g. WordPress's own rewrite rules).
		if ( $file_exists && strlen( trim( $existing ) ) > 40 && strlen( trim( $cleaned ) ) === 0 ) {
			return false;
		}

		$dir = dirname( $file );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- read-only pre-flight check on a server-root path; not a WP_Filesystem-abstracted write.
		if ( ! is_dir( $dir ) || ! is_writable( $dir ) && ! ( is_file( $file ) && is_writable( $file ) ) ) {
			return false;
		}
		return false !== file_put_contents( $file, $content, LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- see class docblock note.
	}

	private function strip( string $content ): string {
		return \LoyalSecurity\Support\Markers::strip( $content, self::MARKERS );
	}
}
