<?php
/**
 * Server rule generation (.htaccess / Nginx).
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Hardening;

defined( 'ABSPATH' ) || exit;

/**
 * Generates and applies hardening directives as separate rule groups, each of which can be
 * switched on and off on its own:
 *   - listing:       disable directory browsing,
 *   - config_files:  wp-config.php / wp-config-sample.php,
 *   - version_files: readme.html, readme.txt, changelog.*, license.txt,
 *   - backups:       .sql/.bak/.old/.swp/.orig/.log/.ini/.sh/.zip files (ZIP files inside the
 *                    uploads folder stay downloadable unless zip_uploads is on as well),
 *   - dotfiles:      dot files and dot directories (.env, .git/…), ACME challenges excepted,
 *   - installer:     wp-admin/install.php and setup-config.php,
 *   - php_uploads:   no PHP in uploads/,
 *   - php_includes:  no PHP in wp-includes/ (two core files excepted),
 *   - zip_uploads:   an option of the backups group: also refuse ZIP files in uploads/.
 *
 * On Apache/LiteSpeed the rules are written into one marked block per .htaccess file (site
 * root, uploads/, wp-includes/), each group introduced by a "# Loyal Security rule: <id>" line.
 * Those lines are the record of what is applied: the state is read back from the files, so it
 * can never disagree with them. A block without such lines was written by 1.6.1 or older, which
 * applied every group at once; it is read as "all groups on" and rewritten once in the grouped
 * form ({@see self::maybe_migrate()}). For Nginx (no per-directory config) an equivalent
 * snippet is produced for the operator to paste into their server block.
 *
 * Deliberately uses native file_get_contents()/file_put_contents() rather than
 * Support\Filesystem/WP_Filesystem for these specific reads/writes: WP_Filesystem can fall
 * back to FTP/SSH-based methods on some hosts depending on file-ownership detection, and a
 * write through that path silently failing or behaving unexpectedly on the site's root
 * .htaccess is a much bigger blast radius (breaks all pretty-permalink routing, including the
 * REST API) than the discouraged-function lint finding this trades for. write_block() and the
 * restore path additionally refuse to write if the existing file couldn't be read, or if doing
 * so would collapse a previously non-trivial file down to just our own block.
 */
class ServerRules {

	private const MARK_BEGIN = '# BEGIN Loyal Security';
	private const MARK_END   = '# END Loyal Security';

	/** Line that introduces one rule group inside a block. */
	private const TAG = '# Loyal Security rule: ';

	/** The markers this plugin wraps its own blocks in. */
	private const MARKERS = array(
		array( self::MARK_BEGIN, self::MARK_END ),
	);

	/** Groups written into the root .htaccess. */
	public const ROOT_GROUPS = array( 'listing', 'config_files', 'version_files', 'backups', 'dotfiles', 'installer' );

	/** Every group "Apply all" switches on. zip_uploads is an option, kept as it is. */
	public const PROTECTIVE_GROUPS = array( 'listing', 'config_files', 'version_files', 'backups', 'dotfiles', 'installer', 'php_uploads', 'php_includes' );

	/** Every group id, in display order. */
	public const GROUPS = array( 'listing', 'config_files', 'version_files', 'backups', 'zip_uploads', 'dotfiles', 'installer', 'php_uploads', 'php_includes' );

	/** Option: the grouped format is in place (or there was nothing to convert). */
	public const FORMAT_OPTION = 'loyalsec_server_rules_format';

	/** Option: time of the last failed conversion, so a failing one is retried once a day. */
	private const FORMAT_RETRY_OPTION = 'loyalsec_server_rules_format_retry';

	/** Current block format. */
	private const FORMAT = '2';

	/** Option holding the change lock ({@see self::lock()}). */
	private const LOCK_OPTION = 'loyalsec_server_rules_lock';

	/** Seconds after which a lock is considered left behind by a crashed request. */
	private const LOCK_TTL = 60;

	/**
	 * Plain-language name and description of each group, for the screen and the scan.
	 *
	 * @return array<string, array{label: string, help: string}>
	 */
	public static function group_info(): array {
		return array(
			'listing'       => array(
				'label' => __( 'No folder listings', 'loyal-security' ),
				'help'  => __( 'A folder without an index page shows an error instead of a list of its files.', 'loyal-security' ),
			),
			'config_files'  => array(
				'label' => __( 'Block wp-config.php', 'loyal-security' ),
				'help'  => __( 'wp-config.php and wp-config-sample.php can never be downloaded, even if PHP stops working.', 'loyal-security' ),
			),
			'version_files' => array(
				'label' => __( 'Block version files', 'loyal-security' ),
				'help'  => __( 'readme.html, license.txt and the readme.txt and changelog files of every plugin and theme, which tell attackers exact versions.', 'loyal-security' ),
			),
			'backups'       => array(
				'label' => __( 'Block backup and archive files', 'loyal-security' ),
				'help'  => __( '.sql, .bak, .old, .swp, .orig, .log, .ini, .sh and .zip files, where stray backups and logs leak data. ZIP files in your media uploads stay downloadable.', 'loyal-security' ),
			),
			'zip_uploads'   => array(
				'label' => __( 'Also block ZIP files in uploads', 'loyal-security' ),
				'help'  => __( 'Off by default, because ZIP files in the uploads folder are usually files you or your shop offer for download. Turn on only if nothing on the site links to a ZIP in uploads.', 'loyal-security' ),
			),
			'dotfiles'      => array(
				'label' => __( 'Block dot files and folders', 'loyal-security' ),
				'help'  => __( '.env, .htaccess, .user.ini, .git and similar. Certificate renewal (.well-known) keeps working.', 'loyal-security' ),
			),
			'installer'     => array(
				'label' => __( 'Block the installer scripts', 'loyal-security' ),
				'help'  => __( 'install.php and setup-config.php in the admin folder, which are only needed when WordPress is first installed.', 'loyal-security' ),
			),
			'php_uploads'   => array(
				'label' => __( 'No PHP in uploads', 'loyal-security' ),
				'help'  => __( 'A PHP file placed in the uploads folder cannot run.', 'loyal-security' ),
			),
			'php_includes'  => array(
				'label' => __( 'No PHP in wp-includes', 'loyal-security' ),
				'help'  => __( 'PHP files in wp-includes cannot be opened directly, apart from the two core files WordPress itself requests there.', 'loyal-security' ),
			),
		);
	}

	/**
	 * Build the root .htaccess hardening block for the given groups (all root groups when null).
	 *
	 * @param string[]|null $groups Groups to include.
	 */
	public function root_block( ?array $groups = null ): string {
		$groups = null === $groups ? self::PROTECTIVE_GROUPS : $groups;
		$lines  = array( self::MARK_BEGIN );

		if ( in_array( 'listing', $groups, true ) ) {
			$lines[] = self::TAG . 'listing';
			$lines[] = 'Options -Indexes';
			$lines[] = '';
		}
		if ( in_array( 'config_files', $groups, true ) ) {
			$lines[] = self::TAG . 'config_files';
			$lines   = array_merge( $lines, self::deny_files( '(wp-config\.php|wp-config-sample\.php)' ) );
		}
		if ( in_array( 'version_files', $groups, true ) ) {
			// readme.txt / changelog.* are matched as well as readme.html: every plugin and theme
			// ships a readme.txt stating its exact version, which is what bots fingerprint a site
			// with before picking an exploit. Nothing fetches those files over HTTP.
			$lines[] = self::TAG . 'version_files';
			$lines   = array_merge( $lines, self::deny_files( '(readme\.html|readme\.txt|changelog\.(txt|md)|license\.txt)' ) );
		}
		if ( in_array( 'backups', $groups, true ) ) {
			$media          = self::uploads_media_pattern();
			$zip_everywhere = in_array( 'zip_uploads', $groups, true ) || null === $media;
			$lines[]        = self::TAG . 'backups';
			if ( $zip_everywhere ) {
				$lines = array_merge( $lines, self::deny_files( '\.(sql|bak|old|swp|orig|log|ini|sh|zip)$' ) );
			} else {
				// ZIP files are refused everywhere except files in the media library (uploads/,
				// its year/month folders and a multisite site's sites/N/ copy of them), which are
				// usually downloads the site offers. Subfolders such as a backup plugin's stay
				// refused. <FilesMatch> keeps this to real files, as in 1.6.1, and <If> (Apache
				// 2.4) adds the path test. It must not be an allow in uploads/.htaccess: Apache
				// applies <FilesMatch> after every folder's own deny, so an allow there would
				// open the protected folders below uploads/ (backups, the plugin's storage).
				// Apache 2.2 has no <If>: ZIP files are refused everywhere there, as in 1.6.1.
				$lines   = array_merge( $lines, self::deny_files( '\.(sql|bak|old|swp|orig|log|ini|sh)$' ) );
				$lines[] = '<IfModule mod_authz_core.c>';
				$lines[] = '  <FilesMatch "(?i)\.zip$">';
				$lines[] = '    <If "%{REQUEST_URI} !~ m#^' . $media . '$#i">';
				$lines[] = '      Require all denied';
				$lines[] = '    </If>';
				$lines[] = '  </FilesMatch>';
				$lines[] = '</IfModule>';
				$lines[] = '<IfModule !mod_authz_core.c>';
				$lines[] = '  <FilesMatch "(?i)\.zip$">';
				$lines[] = '    Order allow,deny';
				$lines[] = '    Deny from all';
				$lines[] = '  </FilesMatch>';
				$lines[] = '</IfModule>';
				$lines[] = '';
			}
			if ( $zip_everywhere ) {
				// Also written when the uploads address cannot be expressed, so the screen shows
				// what is really in force: ZIP files refused in uploads too.
				$lines[] = self::TAG . 'zip_uploads';
				$lines[] = '';
			}
		}
		if ( in_array( 'dotfiles', $groups, true ) ) {
			// <FilesMatch> only ever sees the file name, so "^\." covers .env and .htaccess but not
			// a request *inside* a dot directory such as /.git/config. That needs a path-based
			// rule, which in .htaccess means mod_alias. Kept inside <IfModule> and backed by the
			// apply() health check, which restores the previous files if the site 5xxs (a host
			// with AllowOverride set below FileInfo rejects RedirectMatch).
			$lines[] = self::TAG . 'dotfiles';
			$lines   = array_merge( $lines, self::deny_files( '^\.' ) );
			$lines[] = '<IfModule mod_alias.c>';
			$lines[] = '  RedirectMatch 403 "(?i)/\.(?!well-known)"';
			$lines[] = '</IfModule>';
			$lines[] = '';
		}
		if ( in_array( 'installer', $groups, true ) ) {
			$lines[] = self::TAG . 'installer';
			$lines   = array_merge( $lines, self::deny_files( '^(install|setup-config)\.php$' ) );
		}
		$lines[] = self::MARK_END;
		return implode( "\n", $lines ) . "\n";
	}

	/**
	 * The URL paths of media-library files, as a regex without anchors and without backslashes
	 * or braces (so the same text works inside an Apache <If> expression and an Nginx location):
	 * "/wp-content/uploads/" + optional "sites/N/" + optional "YYYY/MM/" + a file name. Null when
	 * the uploads address cannot be expressed safely, or on LiteSpeed, whose handling of the
	 * Apache 2.4 <If> section the exception relies on is not verified: ZIP files are then refused
	 * everywhere, as in 1.6.1. On multisite the main site's uploads address is used: the root
	 * .htaccess is shared.
	 */
	public static function uploads_media_pattern(): ?string {
		$software = isset( $_SERVER['SERVER_SOFTWARE'] ) ? (string) $_SERVER['SERVER_SOFTWARE'] : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- only searched for a product name.
		if ( false !== stripos( $software, 'litespeed' ) ) {
			return null;
		}
		$switched = false;
		if ( function_exists( 'is_multisite' ) && is_multisite() && ! is_main_site() ) {
			switch_to_blog( get_main_site_id() );
			$switched = true;
		}
		$uploads = wp_upload_dir( null, false );
		if ( $switched ) {
			restore_current_blog();
		}
		if ( ! empty( $uploads['error'] ) ) {
			return null;
		}
		$path = (string) wp_parse_url( (string) ( $uploads['baseurl'] ?? '' ), PHP_URL_PATH );
		$path = '/' . trim( $path, '/' ) . '/';
		$path = '//' === $path ? '/' : $path;
		if ( ! preg_match( '#^[A-Za-z0-9/._~-]+$#', $path ) || '/' === $path ) {
			return null;
		}
		return str_replace( '.', '[.]', $path ) . '(sites/[0-9]+/)?([0-9][0-9][0-9][0-9]/[0-9][0-9]/)?[^/]+';
	}

	/**
	 * Build the uploads/ block (php_uploads), or '' when the group is off.
	 *
	 * @param string[] $groups Groups to include.
	 */
	public function uploads_block( array $groups ): string {
		if ( ! in_array( 'php_uploads', $groups, true ) ) {
			return '';
		}
		return self::MARK_BEGIN . "\n" . self::TAG . 'php_uploads' . "\n" . implode( "\n", $this->no_php_lines( false ) ) . "\n" . self::MARK_END . "\n";
	}

	/**
	 * Build the wp-includes/ block (php_includes), or '' when the group is off.
	 *
	 * @param string[] $groups Groups to include.
	 */
	public function includes_block( array $groups ): string {
		if ( ! in_array( 'php_includes', $groups, true ) ) {
			return '';
		}
		return self::MARK_BEGIN . "\n" . self::TAG . 'php_includes' . "\n" . implode( "\n", $this->no_php_lines( true ) ) . "\n" . self::MARK_END . "\n";
	}

	/**
	 * Build the "no PHP execution here" .htaccess block for uploads/wp-includes.
	 *
	 * @param bool $allow_core_files Keep the two core files in wp-includes/ that are legitimately
	 *                               fetched over HTTP reachable. Never pass true for uploads/,
	 *                               where no PHP file is ever meant to run.
	 */
	public function no_php_block( bool $allow_core_files = false ): string {
		return self::MARK_BEGIN . "\n" . implode( "\n", $this->no_php_lines( $allow_core_files ) ) . "\n" . self::MARK_END . "\n";
	}

	/**
	 * The rules of {@see no_php_block()}, without markers.
	 *
	 * @return string[]
	 */
	private function no_php_lines( bool $allow_core_files ): array {
		$lines = array();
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
		return $lines;
	}

	/**
	 * A <FilesMatch> deny block for both Apache 2.4 and 2.2 access syntax.
	 *
	 * @return string[]
	 */
	private static function deny_files( string $pattern ): array {
		return array(
			'<FilesMatch "' . $pattern . '">',
			'  <IfModule mod_authz_core.c>',
			'    Require all denied',
			'  </IfModule>',
			'  <IfModule !mod_authz_core.c>',
			'    Order allow,deny',
			'    Deny from all',
			'  </IfModule>',
			'</FilesMatch>',
			'',
		);
	}

	/**
	 * Apply exactly the given groups (Apache/LiteSpeed): every group not listed is removed. Null
	 * means "apply all": every protective group, keeping the current zip_uploads choice. The three
	 * files are put back as they were when the site answers 5xx afterwards, or when a file could
	 * not be written. Only one change runs at a time.
	 *
	 * @param string[]|null $groups Groups to have on.
	 * @return array<string, mixed> Per-file write results, 'groups' (what is now applied) and
	 *                              'error' when nothing or not everything was changed.
	 */
	public function apply( ?array $groups = null ): array {
		if ( ! self::lock() ) {
			return array(
				'error'  => __( 'Another change to the server rules is still running. Try again in a minute.', 'loyal-security' ),
				'locked' => true,
				'groups' => $this->applied_groups(),
			);
		}
		try {
			return $this->apply_locked( $groups );
		} finally {
			self::unlock();
		}
	}

	/**
	 * {@see apply()}, with the lock held.
	 *
	 * @param string[]|null $groups Groups to have on.
	 * @return array<string, mixed>
	 */
	private function apply_locked( ?array $groups ): array {
		$had    = $this->applied_groups();
		$legacy = $this->has_legacy_block();
		if ( null === $groups ) {
			$groups = self::PROTECTIVE_GROUPS;
			if ( in_array( 'zip_uploads', $had, true ) ) {
				$groups[] = 'zip_uploads';
			}
		}
		$groups  = array_values( array_intersect( self::GROUPS, $groups ) );
		$targets = $this->targets();
		$before  = array();
		foreach ( $targets as $key => $file ) {
			$before[ $key ] = $this->read( $file );
			if ( false === $before[ $key ] ) {
				// Unreadable: never write over a file whose contents we cannot put back.
				return array( 'error' => __( 'A .htaccess file could not be read, so nothing was changed.', 'loyal-security' ), 'groups' => $had );
			}
		}

		$root_rules = array_intersect( self::ROOT_GROUPS, $groups );
		$blocks     = array(
			'root'        => empty( $root_rules ) ? '' : $this->root_block( $groups ),
			'uploads'     => $this->uploads_block( $groups ),
			'wp-includes' => $this->includes_block( $groups ),
		);

		$results = array();
		$changed = false;
		foreach ( $targets as $key => $file ) {
			$block = $blocks[ $key ];
			if ( '' === $block ) {
				$results[ $key ] = $this->remove_block( $file );
			} else {
				$results[ $key ] = $this->write_block( $file, $block, 'root' === $key );
			}
			$changed = $changed || $this->read( $file ) !== $before[ $key ];
		}

		// Every file must now hold what was asked for; a read-only file would otherwise be
		// reported as done while the old rules stay in force.
		$now = $this->applied_groups();
		if ( self::expected_groups( $groups, isset( $targets['uploads'] ) ) !== $now ) {
			$this->restore( $targets, $before );
			$results['error']  = __( 'A .htaccess file could not be written, so the server rules were left as they were. Check that WordPress can write to it.', 'loyal-security' );
			$results['groups'] = $this->applied_groups();
			return $results;
		}

		// A malformed block on a host with an unusual AllowOverride/mod_rewrite config can 500
		// the entire site — the same class of risk LoginUrlInstaller::verify() already guards for
		// the login-URL rewrite. Confirm the site still answers; if not, put every file back.
		// Taking rules away only ever removes lines, so there a loopback request that cannot be
		// made at all (hosts that block them) is not a reason to put the rules back; a real 5xx is.
		// Rewriting a 1.6.1 block is not that: its replacement uses newer syntax.
		if ( $changed && ! empty( $groups ) ) {
			$check         = $this->verify();
			$removing_only = ! $legacy && array() === array_diff( $groups, $had );
			if ( ! $check['ok'] && ! ( $removing_only && 0 === $check['code'] ) ) {
				$this->restore( $targets, $before );
				$results['error'] = $check['message'];
			}
		}

		$results['groups'] = $this->applied_groups();
		return $results;
	}

	/**
	 * The groups the files should report after writing $groups: zip_uploads only with backups,
	 * and always with it when the uploads address cannot be expressed ({@see root_block()}).
	 *
	 * @param string[] $groups      Requested groups.
	 * @param bool     $has_uploads Whether the uploads folder is one of the targets.
	 * @return string[] In {@see self::GROUPS} order.
	 */
	private static function expected_groups( array $groups, bool $has_uploads ): array {
		if ( ! $has_uploads ) {
			$groups = array_diff( $groups, array( 'php_uploads' ) ); // Nowhere to write it.
		}
		if ( ! in_array( 'backups', $groups, true ) ) {
			$groups = array_diff( $groups, array( 'zip_uploads' ) );
		} elseif ( null === self::uploads_media_pattern() ) {
			$groups[] = 'zip_uploads';
		}
		return array_values( array_intersect( self::GROUPS, array_unique( $groups ) ) );
	}

	/**
	 * Take the change lock: one option row, added atomically. A lock older than LOCK_TTL is a
	 * crashed request's and is taken over.
	 */
	private static function lock(): bool {
		if ( add_option( self::LOCK_OPTION, time(), '', false ) ) {
			return true;
		}
		$since = (int) get_option( self::LOCK_OPTION, 0 );
		if ( $since > time() - self::LOCK_TTL ) {
			return false;
		}
		delete_option( self::LOCK_OPTION );
		return (bool) add_option( self::LOCK_OPTION, time(), '', false );
	}

	private static function unlock(): void {
		delete_option( self::LOCK_OPTION );
	}

	/**
	 * Switch one group on or off, keeping the others as they are.
	 *
	 * @return array<string, mixed> As {@see apply()}.
	 */
	public function set_group( string $group, bool $on ): array {
		if ( ! $on && 'zip_uploads' === $group && null === self::uploads_media_pattern() ) {
			return array(
				'error'  => __( 'On this server ZIP files cannot be allowed in the media library only, so they stay blocked everywhere while backup and archive files are blocked.', 'loyal-security' ),
				'groups' => $this->applied_groups(),
			);
		}
		$groups = $this->applied_groups();
		if ( $on ) {
			$groups[] = $group;
			if ( 'zip_uploads' === $group ) {
				$groups[] = 'backups'; // The option means nothing without the group it belongs to.
			}
		} else {
			$groups = array_diff( $groups, array( $group ) );
			if ( 'backups' === $group ) {
				$groups = array_diff( $groups, array( 'zip_uploads' ) );
			}
		}
		return $this->apply( array_values( array_unique( $groups ) ) );
	}

	/**
	 * Convert blocks written by 1.6.1 and older (every group at once, ZIP files refused in
	 * uploads too) to the grouped form once, keeping every group they had except the ZIP refusal
	 * in uploads, which is now off by default. Runs from wp-admin and the daily clean-up, never on
	 * a visitor's request, because it ends with the loopback health check. A failed conversion
	 * leaves the files as they were and is retried at most once a day.
	 */
	public static function maybe_migrate(): void {
		if ( self::FORMAT === get_option( self::FORMAT_OPTION ) ) {
			return;
		}
		if ( (int) get_option( self::FORMAT_RETRY_OPTION, 0 ) > time() - DAY_IN_SECONDS ) {
			return;
		}
		if ( empty( $_SERVER['SERVER_SOFTWARE'] ) ) {
			// A system cron through WP-CLI does not know the web server, and the rules written
			// depend on it (LiteSpeed): leave it to the next wp-admin page load.
			return;
		}
		$rules = new self();
		if ( ! self::htaccess_honoured() || ! $rules->has_legacy_block() ) {
			update_option( self::FORMAT_OPTION, self::FORMAT, true );
			return;
		}
		$groups = array_values( array_diff( $rules->applied_groups(), array( 'zip_uploads' ) ) );
		$result = $rules->apply( $groups );
		if ( empty( $result['error'] ) ) {
			update_option( self::FORMAT_OPTION, self::FORMAT, true );
			delete_option( self::FORMAT_RETRY_OPTION );
		} elseif ( empty( $result['locked'] ) ) { // A busy lock: simply try on the next run.
			update_option( self::FORMAT_RETRY_OPTION, time(), false );
		}
	}

	/**
	 * Whether any of our blocks was written without group lines (1.6.1 and older).
	 */
	public function has_legacy_block(): bool {
		foreach ( $this->targets() as $file ) {
			$block = $this->our_block( $file );
			if ( null !== $block && false === strpos( $block, self::TAG ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * The groups currently written, read back from the three files. A block without group lines
	 * (1.6.1 and older) counts as every group that file held: all root groups including the ZIP
	 * refusal in uploads, PHP in uploads, PHP in wp-includes.
	 *
	 * @return string[] In {@see self::GROUPS} order.
	 */
	public function applied_groups(): array {
		$found = array();
		foreach ( $this->targets() as $key => $file ) {
			$block = $this->our_block( $file );
			if ( null === $block ) {
				continue;
			}
			if ( false === strpos( $block, self::TAG ) ) {
				if ( 'root' === $key ) {
					$found = array_merge( $found, self::ROOT_GROUPS, array( 'zip_uploads' ) );
				} else {
					$found[] = 'uploads' === $key ? 'php_uploads' : 'php_includes';
				}
				continue;
			}
			if ( preg_match_all( '/^' . preg_quote( self::TAG, '/' ) . '([a-z_]+)[ \t]*\r?$/m', $block, $m ) ) {
				$found = array_merge( $found, $m[1] );
			}
		}
		return array_values( array_intersect( self::GROUPS, array_unique( $found ) ) );
	}

	/**
	 * Whether a group is in force: written, and on a server that reads .htaccess.
	 */
	public function is_group_applied( string $group ): bool {
		return self::htaccess_honoured() && in_array( $group, $this->applied_groups(), true );
	}

	/**
	 * Confirm the site still answers (no 5xx) after writing the blocks.
	 * Best-effort: a host that blocks loopback requests may report a false failure here — same
	 * known limitation noted on {@see \LoyalSecurity\Modules\Auth\LoginUrlInstaller::verify()}.
	 *
	 * @return array{ok:bool,message:string,code:int} code is 0 when no answer came at all.
	 */
	protected function verify(): array {
		$response = wp_remote_get( home_url( '/' ), array( 'timeout' => 8, 'sslverify' => \LoyalSecurity\Support\Http::local_sslverify(), 'redirection' => 0 ) );
		if ( is_wp_error( $response ) ) {
			return array( 'ok' => false, 'message' => $response->get_error_message(), 'code' => 0 );
		}
		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( $code >= 500 ) {
			return array(
				'ok'      => false,
				'code'    => $code,
				/* translators: %d: HTTP status code */
				'message' => sprintf( __( 'The site returned HTTP %d after applying server rules.', 'loyal-security' ), $code ),
			);
		}
		return array( 'ok' => true, 'message' => __( 'Verified.', 'loyal-security' ), 'code' => $code );
	}

	/**
	 * Remove all applied rules.
	 */
	public function revert( bool $force = false ): bool {
		// Deactivation removes the rules whatever else is running.
		$locked = self::lock();
		if ( ! $locked && ! $force ) {
			return false;
		}
		try {
			foreach ( $this->targets() as $file ) {
				$this->remove_block( $file );
			}
		} finally {
			if ( $locked ) {
				self::unlock();
			}
		}
		return true;
	}

	/**
	 * Detect whether any server rule is currently applied.
	 */
	public function is_applied(): bool {
		// A marker in .htaccess proves nothing on a server that ignores .htaccess (Nginx etc.):
		// the files are still exposed there, so never report "applied" on those servers.
		return self::htaccess_honoured() && array() !== $this->applied_groups();
	}

	/**
	 * Whether our marker block is in the root .htaccess, regardless of whether the web server
	 * reads that file. Use {@see is_applied()} for "are the files actually protected".
	 */
	public function markers_present(): bool {
		$raw = $this->read( \LoyalSecurity\Support\Paths::root() . '.htaccess' );
		return is_string( $raw ) && \LoyalSecurity\Support\Markers::present( $raw, self::MARKERS );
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
		return __( 'Applies every rule group at once: no directory listing; blocks wp-config.php, readme.html, license.txt, the readme.txt and changelog files that disclose each plugin and theme version, and .sql/.bak/.old/.log/.zip files (ZIP files in your media uploads stay downloadable); blocks dot files and dot directories such as .env, .user.ini and .git (ACME challenges stay reachable, so certificate renewal keeps working); blocks the installer scripts (install.php, setup-config.php); and stops PHP running in uploads/ and wp-includes/, apart from the two core files WordPress itself may request there (ms-files.php, wp-tinymce.php). Each group can also be switched on and off on its own.', 'loyal-security' );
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
		$media    = self::uploads_media_pattern();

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
			. 'location ~* /(?:wp-config\.php|readme\.html|readme\.txt|changelog\.(?:txt|md)|license\.txt|.*\.(?:sql|bak|old|swp|orig|log|ini|sh))$ { deny all; }' . "\n"
			// ZIP files are refused everywhere except media-library files in uploads/, which are
			// usually downloads the site offers (subfolders such as a backup plugin's stay refused).
			. ( null === $media
				? 'location ~* \.zip$ { deny all; }'
				: 'location ~* ^(?!' . $media . '$).*\.zip$ { deny all; }' ) . "\n"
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
	 * The three files the rules live in.
	 *
	 * @return array<string, string> 'root' | 'uploads' | 'wp-includes' => path.
	 */
	private function targets(): array {
		$targets = array( 'root' => \LoyalSecurity\Support\Paths::root() . '.htaccess' );
		$uploads = wp_upload_dir( null, false );
		if ( empty( $uploads['error'] ) && ! empty( $uploads['basedir'] ) ) {
			$targets['uploads'] = trailingslashit( $uploads['basedir'] ) . '.htaccess';
		}
		$targets['wp-includes'] = \LoyalSecurity\Support\Paths::includes() . '/.htaccess';
		return $targets;
	}

	/**
	 * A file's contents: '' when it does not exist, false when it exists but cannot be read.
	 *
	 * @return string|false
	 */
	private function read( string $file ) {
		if ( ! is_file( $file ) ) {
			return '';
		}
		return file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- see class docblock note on why WP_Filesystem is deliberately not used for these files.
	}

	/**
	 * Our block in a file (between the markers), or null when there is none.
	 */
	private function our_block( string $file ): ?string {
		$raw = $this->read( $file );
		if ( ! is_string( $raw ) || '' === $raw ) {
			return null;
		}
		$pattern = '/^[ \t]*' . preg_quote( self::MARK_BEGIN, '/' ) . '[ \t]*\r?\n(.*?)^[ \t]*' . preg_quote( self::MARK_END, '/' ) . '[ \t]*(?:\r?\n|\z)/ms';
		return preg_match( $pattern, $raw, $m ) ? $m[1] : null;
	}

	/**
	 * Put files back exactly as they were before a failed apply ('' = the file did not exist).
	 *
	 * @param array<string, string> $targets Paths by key.
	 * @param array<string, string> $before  Contents by key.
	 */
	private function restore( array $targets, array $before ): void {
		foreach ( $targets as $key => $file ) {
			$old = $before[ $key ] ?? '';
			if ( $this->read( $file ) === $old ) {
				continue;
			}
			if ( '' === $old ) {
				if ( is_file( $file ) ) {
					wp_delete_file( $file );
				}
				continue;
			}
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- read-only pre-flight check, see write_block().
			if ( is_file( $file ) && ! is_writable( $file ) ) {
				continue; // Nothing was written to it either.
			}
			file_put_contents( $file, $old, LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- see class docblock note.
		}
	}

	/**
	 * Remove our block from one file; delete the file when nothing else is left in it.
	 */
	private function remove_block( string $file ): bool {
		$raw = $this->read( $file );
		if ( false === $raw ) {
			return false; // Unreadable — never touch a file we can't verify the contents of.
		}
		if ( '' === $raw ) {
			return true;
		}
		$content = $this->strip( $raw );
		if ( $content === $raw ) {
			return true;
		}
		if ( 0 === strpos( ltrim( $raw ), self::MARK_BEGIN ) ) {
			// The block was prepended with a blank line after it: take that line away too.
			$content = ltrim( $content, "\r\n" );
		}
		if ( '' === trim( $content ) ) {
			wp_delete_file( $file );
			return true;
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- read-only pre-flight check, see write_block().
		if ( ! is_writable( $file ) ) {
			return false;
		}
		return false !== file_put_contents( $file, $content, LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- see class docblock note.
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
		if ( $file_exists && strlen( trim( $existing ) ) > 40 && strlen( trim( $cleaned ) ) === 0
			&& ! \LoyalSecurity\Support\Markers::present( $existing, self::MARKERS ) ) {
			return false;
		}

		$dir = dirname( $file );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- read-only pre-flight check on a server-root path; not a WP_Filesystem-abstracted write.
		if ( ! is_dir( $dir ) || ( is_file( $file ) ? ! is_writable( $file ) : ! is_writable( $dir ) ) ) {
			return false;
		}
		return false !== file_put_contents( $file, $content, LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- see class docblock note.
	}

	private function strip( string $content ): string {
		return \LoyalSecurity\Support\Markers::strip( $content, self::MARKERS );
	}
}
