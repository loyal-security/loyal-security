<?php
/**
 * Attack-surface / information-disclosure scanner.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Hardening;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Modules\Audit\EventCatalog;
use LoyalSecurity\Modules\Audit\Logger;
use LoyalSecurity\Modules\Firewall\BanStore;
use LoyalSecurity\Plugin;
use LoyalSecurity\Support\Storage;

/**
 * Detects common WordPress recon/information-disclosure vectors (exposed backup files,
 * readme/license version disclosure, a reachable debug.log, and settings that leave
 * XML-RPC/author-enumeration open) and offers a single, explicit fix action per finding.
 * Nothing here is auto-applied — every remediation is a distinct opt-in button dispatched
 * via {@see fix()}.
 */
class ExposureScanner {

	private const OPT_CACHE = 'loyalsec_exposure_findings';

	/** Ids already written to the log and still open. Apart from the cache, which {@see forget()} throws away. */
	private const OPT_REPORTED = 'loyalsec_exposure_reported';

	/** Bump when the meaning of a stored finding changes so older results are re-scanned. */
	// Bumped to 4 in 1.5.4 when check_dotfiles() was added, so a stored result from before it
	// existed is re-scanned rather than shown as a complete report that is missing a check.
	// Bumped to 5 when check_readme_license() started live-probing on a server that ignores
	// .htaccess instead of assuming reachable: an older cached "unverified, assume exposed"
	// result for readme_license is stale and would otherwise sit there until the next manual scan.
	private const CACHE_SCHEMA = 6;

	/** Backup/secret file patterns checked in the web root (non-recursive). */
	private const BACKUP_PATTERNS = array(
		'wp-config.php.bak',
		'wp-config.php.old',
		'wp-config.php.save',
		'wp-config.php.txt',
		'wp-config.php.swp',
		'wp-config.php~',
		'wp-config.zip',
		'wp-config.php.orig',
		'.env',
	);

	private Logger $logger;

	public function __construct( Logger $logger ) {
		$this->logger = $logger;
	}

	/**
	 * Cached results from the last scan (runs an initial scan if none exists yet).
	 *
	 * @return array<string, mixed>
	 */
	/**
	 * Drop the stored results, so the next look rescans: a server rule changed outside a fix.
	 */
	public static function forget(): void {
		delete_option( self::OPT_CACHE );
	}

	public function cached(): array {
		$cache = get_option( self::OPT_CACHE, array() );
		// Results stored by an older version, or while the server looked different, are not
		// trusted: an old "protected" (based on an .htaccess marker) may be wrong on Nginx.
		if ( ! is_array( $cache ) || empty( $cache['items'] )
			|| self::CACHE_SCHEMA !== ( $cache['schema'] ?? 0 )
			|| ServerRules::htaccess_honoured() !== ( $cache['htaccess'] ?? null ) ) {
			return $this->scan();
		}
		return $cache;
	}

	/**
	 * Run every check now, cache, and log newly-critical findings.
	 *
	 * @return array<string, mixed>
	 */
	public function scan(): array {
		$reported = get_option( self::OPT_REPORTED, false );
		if ( ! is_array( $reported ) ) {
			// First scan of this version: what the stored scan showed as exposed was reported by the version before.
			$previous = get_option( self::OPT_CACHE, array() );
			$reported = array();
			foreach ( is_array( $previous ) && isset( $previous['items'] ) ? (array) $previous['items'] : array() as $row ) {
				if ( is_array( $row ) && 'exposed' === ( $row['status'] ?? '' ) ) {
					$reported[] = (string) ( $row['id'] ?? '' );
				}
			}
		}
		$reported = array_fill_keys( $reported, true );
		$open     = array();

		$items = array_merge(
			$this->check_backup_files(),
			array(
				$this->check_readme_license(),
				$this->check_dotfiles(),
				$this->check_installer_scripts(),
				$this->check_debug_log(),
				$this->check_storage_folder(),
				$this->check_xmlrpc(),
				$this->check_author_enum(),
			)
		);

		foreach ( $items as $item ) {
			// "Unverified" is not fixed: a finding reported earlier stays reported until it is seen protected or gone.
			if ( 'unverified' === $item['status'] && isset( $reported[ $item['id'] ] ) ) {
				$open[] = $item['id'];
			}
			if ( 'exposed' !== $item['status'] || $item['severity'] < EventCatalog::SEV_WARNING ) {
				continue;
			}
			$open[] = $item['id'];
			if ( empty( $reported[ $item['id'] ] ) ) {
				$this->logger->log(
					EventCatalog::EXPOSURE_FINDING,
					array( 'id' => $item['id'], 'title' => $item['title'], 'detail' => $item['detail'] ),
					$item['severity']
				);
			}
		}

		$result = array(
			'items'      => $items,
			'scanned_at' => time(),
			'schema'     => self::CACHE_SCHEMA,
			'htaccess'   => ServerRules::htaccess_honoured(),
		);
		update_option( self::OPT_CACHE, $result, false );
		update_option( self::OPT_REPORTED, $open, false );
		return $result;
	}

	/**
	 * Dispatch the fix action for one finding id.
	 *
	 * @return array{ok:bool,message:string}
	 */
	public function fix( string $id, ?HardeningModule $module ): array {
		if ( 0 === strpos( $id, 'backup_file:' ) ) {
			return $this->fix_backup_file( substr( $id, strlen( 'backup_file:' ) ) );
		}

		// Ids from a scan cached by 1.6.1 name the finding, not the rule group.
		$legacy = array(
			'readme_license'    => 'rule:version_files',
			'installer_scripts' => 'rule:installer',
			'dotfiles'          => 'rule:dotfiles',
		);
		$id = $legacy[ $id ] ?? $id;

		// One server-rule group on ("rule:") or off ("unrule:") — never the whole set (KAN-228).
		if ( 0 === strpos( $id, 'rule:' ) || 0 === strpos( $id, 'unrule:' ) ) {
			if ( null === $module ) {
				return array( 'ok' => false, 'message' => __( 'Hardening module is unavailable.', 'loyal-security' ) );
			}
			if ( ! ServerRules::htaccess_honoured() ) {
				return array( 'ok' => false, 'message' => __( "This server ignores .htaccess files, so the rules can't be applied from here. Add the Nginx rules to your server configuration instead.", 'loyal-security' ) );
			}
			$on    = 0 === strpos( $id, 'rule:' );
			$group = substr( $id, strpos( $id, ':' ) + 1 );
			$res   = $module->set_server_rule_group( $group, $on );
			$this->scan(); // Refresh cache so the dashboard reflects the change immediately.
			// set_server_rule_group() carries 'ok' — a failed post-apply health check puts the
			// files back and reports ok:false, which must win over an optimistic message.
			if ( empty( $res['ok'] ) ) {
				$reason = (string) ( $res['result']['error'] ?? '' );
				return array(
					'ok'      => false,
					'message' => '' !== $reason ? $reason : __( 'Could not change the server rules.', 'loyal-security' ),
					'result'  => $res['result'] ?? array(),
				);
			}
			return array(
				'ok'      => true,
				'message' => $on ? __( 'Rule applied.', 'loyal-security' ) : __( 'Rule removed.', 'loyal-security' ),
				'result'  => $res['result'] ?? array(),
			);
		}

		// Undo of a settings-backed fix: switch the protection off again.
		if ( 'unset:xmlrpc' === $id || 'unset:author_enum' === $id ) {
			if ( null === $module ) {
				return array( 'ok' => false, 'message' => __( 'Hardening module is unavailable.', 'loyal-security' ) );
			}
			$key = 'unset:xmlrpc' === $id ? 'disable_xmlrpc' : 'block_author_enum';
			Plugin::instance()->container()->make( 'settings' )->set( 'hardening', $key, false );
			$this->scan();
			return array( 'ok' => true, 'message' => __( 'Setting turned off — applies on the next page load.', 'loyal-security' ) );
		}

		if ( 'debug_log' === $id ) {
			$res = $this->relocate_debug_log();
			$this->scan();
			return $res;
		}

		if ( 'xmlrpc' === $id || 'author_enum' === $id ) {
			if ( null === $module ) {
				return array( 'ok' => false, 'message' => __( 'Hardening module is unavailable.', 'loyal-security' ) );
			}
			$key = 'xmlrpc' === $id ? 'disable_xmlrpc' : 'block_author_enum';
			Plugin::instance()->container()->make( 'settings' )->set( 'hardening', $key, true );
			$this->scan();
			return array( 'ok' => true, 'message' => __( 'Setting enabled — applies on the next page load.', 'loyal-security' ) );
		}

		return array( 'ok' => false, 'message' => __( 'Unknown finding id.', 'loyal-security' ) );
	}

	/* ------------------------------------------------------------------ *
	 * Checks
	 * ------------------------------------------------------------------ */

	/**
	 * @return array<int, array<string, mixed>>
	 */
	private function check_backup_files(): array {
		$items = array();
		foreach ( self::BACKUP_PATTERNS as $rel ) {
			$path = \LoyalSecurity\Support\Paths::root() . $rel;
			if ( ! is_file( $path ) ) {
				continue;
			}

			$reachable = $this->probe_reachable( $rel );

			$items[] = array(
				'id'       => 'backup_file:' . $rel,
				'title'    => sprintf( /* translators: %s: file name */ __( 'Exposed backup/secret file: %s', 'loyal-security' ), $rel ),
				'severity' => EventCatalog::SEV_CRITICAL,
				'status'   => 'exposed',
				'detail'   => true === $reachable
					? __( 'This file exists in the web root and was confirmed publicly downloadable — it can leak database credentials or secret keys. Quarantine it now.', 'loyal-security' )
					: __( 'This file exists in the web root. Its public reachability could not be confirmed, but it should not be there — quarantine it now.', 'loyal-security' ),
				'fix'      => array( 'id' => 'backup_file:' . $rel, 'label' => __( 'Quarantine file', 'loyal-security' ) ),
			);
		}
		return $items;
	}

	/**
	 * @return array<string, mixed>
	 */
	private function check_readme_license(): array {
		$readme  = is_file( \LoyalSecurity\Support\Paths::root() . 'readme.html' );
		$license = is_file( \LoyalSecurity\Support\Paths::root() . 'license.txt' );
		$applied = ( new ServerRules() )->is_group_applied( 'version_files' );
		$title   = __( 'Version disclosure via readme.html / license.txt', 'loyal-security' );

		if ( ! $readme && ! $license ) {
			return array(
				'id'       => 'readme_license',
				'title'    => $title,
				'severity' => EventCatalog::SEV_WARNING,
				'status'   => 'protected',
				'detail'   => __( 'readme.html and license.txt were not found.', 'loyal-security' ),
				'fix'      => null,
				'undo'     => $applied ? self::undo_rule( 'version_files' ) : null,
			);
		}

		if ( $applied ) {
			return array(
				'id'       => 'readme_license',
				'title'    => $title,
				'severity' => EventCatalog::SEV_WARNING,
				'status'   => 'protected',
				'detail'   => __( 'Server rules are applied and block direct access to these files.', 'loyal-security' ),
				'fix'      => null,
				'undo'     => self::undo_rule( 'version_files' ),
			);
		}

		// On Apache (.htaccess honoured) "not applied" alone is proof enough — the file is
		// reachable, no ambiguity, no probe needed. On a server that ignores .htaccess the plugin
		// has never been able to apply a rule here, so "not applied" says nothing either way;
		// check with a live request instead of assuming reachable, the same way check_dotfiles()
		// already does for this exact scenario.
		if ( ServerRules::htaccess_honoured() ) {
			return $this->server_rule_item(
				'readme_license',
				$title,
				EventCatalog::SEV_WARNING,
				__( 'readme.html/license.txt are present and directly reachable, revealing the exact WordPress version to attackers.', 'loyal-security' ),
				'version_files'
			);
		}

		$reachable = array();
		foreach ( array(
			'readme.html'  => $readme,
			'license.txt'  => $license,
		) as $rel => $exists ) {
			if ( $exists && true === $this->probe_reachable( $rel ) ) {
				$reachable[] = $rel;
			}
		}

		if ( empty( $reachable ) ) {
			return array(
				'id'       => 'readme_license',
				'title'    => $title,
				'severity' => EventCatalog::SEV_WARNING,
				'status'   => 'protected',
				'detail'   => __( 'readme.html/license.txt exist, but a live request confirmed they are not publicly reachable — already blocked by something outside this plugin.', 'loyal-security' ),
				'fix'      => null,
			);
		}

		return $this->server_rule_item(
			'readme_license',
			$title,
			EventCatalog::SEV_WARNING,
			sprintf(
				/* translators: %s: comma-separated list of confirmed-reachable file names */
				__( '%s confirmed publicly reachable, revealing the exact WordPress version to attackers.', 'loyal-security' ),
				implode( ', ', $reachable )
			),
			'version_files'
		);
	}

	/**
	 * Dot files and dot directories that belong on disk but must never be served: .user.ini
	 * (reveals auto_prepend_file and other PHP overrides), .htaccess (reveals the rules
	 * themselves, and is readable on every server that ignores it), and leftover version-control
	 * or editor metadata. `.env` is deliberately not listed — it is handled as a critical
	 * "quarantine this file" finding in {@see check_backup_files()} instead of a server rule.
	 *
	 * Unlike the other server-rule checks this one never trusts the marker block: it reports what
	 * is actually fetchable over HTTP. That is on purpose. Up to 1.5.4 the generated dotfile rule
	 * silently matched nothing, and a marker-only check would have called that protected.
	 *
	 * @return array<string, mixed>
	 */
	private function check_dotfiles(): array {
		$title      = __( 'Dot files and dot directories reachable (.user.ini, .git, …)', 'loyal-security' );
		$candidates = array( '.user.ini', '.htaccess', '.git/config', '.git/HEAD', '.svn/entries', '.DS_Store' );
		$root       = \LoyalSecurity\Support\Paths::root();

		$reachable = array();
		foreach ( $candidates as $rel ) {
			if ( ! is_file( $root . $rel ) ) {
				continue;
			}
			if ( true === $this->probe_reachable( $rel ) ) {
				$reachable[] = $rel;
			}
		}

		if ( empty( $reachable ) ) {
			return array(
				'id'       => 'dotfiles',
				'title'    => $title,
				'severity' => EventCatalog::SEV_WARNING,
				'status'   => 'protected',
				'detail'   => __( 'No dot file or dot directory in the site root was publicly readable.', 'loyal-security' ),
				'fix'      => null,
				'undo'     => ( new ServerRules() )->is_group_applied( 'dotfiles' ) ? self::undo_rule( 'dotfiles' ) : null,
			);
		}

		return $this->server_rule_item(
			'dotfiles',
			$title,
			EventCatalog::SEV_WARNING,
			sprintf(
				/* translators: %s: comma-separated list of file paths */
				__( 'These are publicly readable and should not be: %s. They expose server configuration or repository contents.', 'loyal-security' ),
				implode( ', ', $reachable )
			),
			'dotfiles'
		);
	}

	/**
	 * A not-yet-protected server-rule finding. Where the web server reads .htaccess this is
	 * "exposed" with a one-click fix that applies only the rule group behind it. Where it does not (Nginx and
	 * similar) the plugin cannot write or verify the rules, so the status is "unverified", there
	 * is no fix button, and the Nginx snippet is attached to copy into the server config.
	 *
	 * @return array<string, mixed>
	 */
	private function server_rule_item( string $id, string $title, int $severity, string $detail, string $group ): array {
		if ( ! ServerRules::htaccess_honoured() ) {
			return array(
				'id'       => $id,
				'title'    => $title,
				'severity' => $severity,
				'status'   => 'unverified',
				'detail'   => $detail . ' ' . __( "This server ignores .htaccess files, so the plugin can't apply or verify these rules. Add the Nginx rules shown below to your server configuration, then reload Nginx.", 'loyal-security' ),
				'fix'      => null,
				'snippet'  => ( new ServerRules() )->nginx_snippet(),
			);
		}
		return array(
			'id'       => $id,
			'title'    => $title,
			'severity' => $severity,
			'status'   => 'exposed',
			'detail'   => $detail . ' ' . ( ServerRules::group_info()[ $group ]['help'] ?? '' ),
			'fix'      => array( 'id' => 'rule:' . $group, 'label' => ServerRules::group_info()[ $group ]['label'] ?? __( 'Apply', 'loyal-security' ) ),
		);
	}

	/**
	 * The Undo action of a finding protected by one of our rule groups.
	 *
	 * @return array{id: string, label: string}
	 */
	private static function undo_rule( string $group ): array {
		return array( 'id' => 'unrule:' . $group, 'label' => __( 'Undo', 'loyal-security' ) );
	}

	/**
	 * install.php/setup-config.php are inherently guarded by WordPress core once the site is
	 * installed (they refuse to re-run against a configured DB), so this is an always-shown
	 * defense-in-depth advisory rather than a live-probed finding — avoids an unreliable
	 * self-HTTP-request for a scenario core already mitigates in the common case.
	 *
	 * @return array<string, mixed>
	 */
	private function check_installer_scripts(): array {
		$applied = ( new ServerRules() )->is_group_applied( 'installer' );
		$title   = __( 'Installer scripts reachable (wp-admin/install.php, setup-config.php)', 'loyal-security' );
		if ( $applied ) {
			return array(
				'id'       => 'installer_scripts',
				'title'    => $title,
				'severity' => EventCatalog::SEV_NOTICE,
				'status'   => 'protected',
				'detail'   => __( 'Server rules block direct access to the installer scripts.', 'loyal-security' ),
				'fix'      => null,
				'undo'     => self::undo_rule( 'installer' ),
			);
		}
		return $this->server_rule_item(
			'installer_scripts',
			$title,
			EventCatalog::SEV_NOTICE,
			__( 'WordPress core normally refuses to re-run these once installed, but if the database connection ever drops they briefly become live.', 'loyal-security' ),
			'installer'
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	private function check_debug_log(): array {
		$debug_log_on = defined( 'WP_DEBUG_LOG' ) && WP_DEBUG_LOG;
		// Where PHP actually writes the log (WordPress points error_log at it when WP_DEBUG_LOG
		// is on); falls back to WordPress's default location.
		$ini_path     = (string) ini_get( 'error_log' );
		$log_path     = '' !== $ini_path ? wp_normalize_path( $ini_path ) : \LoyalSecurity\Support\Paths::content() . '/debug.log';
		$under_root   = 0 === strpos( $log_path, wp_normalize_path( \LoyalSecurity\Support\Paths::root() ) )
			|| 0 === strpos( $log_path, wp_normalize_path( \LoyalSecurity\Support\Paths::content() ) );
		// relocate_debug_log() moves the log to a random file name inside the randomly named
		// private data folder, which is private on any server. The fixed name 1.5.3 and older
		// used (uploads/loyal-security/debug.log) is a guessable URL wherever the server ignores
		// .htaccess, so it does not count.
		$private      = Storage::is_private_path( $log_path );
		$relocated    = defined( 'WP_DEBUG_LOG' ) && is_string( WP_DEBUG_LOG ) && ( $private || ! $under_root );
		$applied      = ( new ServerRules() )->is_group_applied( 'backups' );
		// A log at a public place is exposed whatever the setting says now: one written before
		// the log was moved, or before debug logging was switched off, is still downloadable.
		$public       = $this->public_debug_logs();
		if ( $public ) {
			$log_path = $public[0];
		}
		$exists = (bool) $public;

		if ( ! $exists || $applied ) {
			return array(
				'id'       => 'debug_log',
				'title'    => __( 'debug.log exposure', 'loyal-security' ),
				'severity' => EventCatalog::SEV_WARNING,
				'status'   => 'protected',
				'detail'   => $relocated
					? __( 'debug.log has been relocated to private, non-web-served storage.', 'loyal-security' )
					: ( $applied
						? __( 'Server rules block direct access to .log files.', 'loyal-security' )
						: __( 'No web-reachable debug.log was found.', 'loyal-security' ) ),
				'fix'      => null,
			);
		}

		return array(
			'id'       => 'debug_log',
			'title'    => __( 'debug.log exposure', 'loyal-security' ),
			'severity' => EventCatalog::SEV_WARNING,
			'status'   => 'exposed',
			'detail'   => sprintf(
				/* translators: %s: path of the log file, relative to the WordPress root. */
				__( '%s exists and is web-reachable — it can contain DB errors, API keys, or other sensitive data printed during debugging. Relocate it to private storage.', 'loyal-security' ),
				(string) ( \LoyalSecurity\Support\Paths::display( $log_path ) ?? 'debug.log' )
			) . ( $relocated ? ' ' . __( 'New entries already go to private storage; this file was left behind.', 'loyal-security' ) : '' )
			  . ( $debug_log_on ? '' : ' ' . __( 'Debug logging is off, but the old file is still there.', 'loyal-security' ) ),
			'fix'      => array( 'id' => 'debug_log', 'label' => __( 'Relocate debug.log', 'loyal-security' ) ),
		);
	}

	/**
	 * Whether the web server serves the plugin's storage folder. Checked by writing a small
	 * random file into the folder and requesting it over HTTP, since only the server's answer
	 * says whether its deny rules (.htaccess on Apache, web.config on IIS, a location rule on
	 * Nginx) are in force.
	 *
	 * @return array<string, mixed>
	 */
	private function check_storage_folder(): array {
		$title     = __( 'Plugin data folder reachable from the web', 'loyal-security' );
		$reachable = $this->probe_storage();

		if ( false === $reachable ) {
			return array(
				'id'       => 'storage_folder',
				'title'    => $title,
				'severity' => EventCatalog::SEV_WARNING,
				'status'   => 'protected',
				'detail'   => __( 'The web server refuses requests for files in the plugin\'s data folder.', 'loyal-security' ),
				'fix'      => null,
			);
		}

		$rule    = ServerRules::nginx_storage_rule();
		$why     = __( 'The firewall\'s ban list and logs, backups and quarantined files are kept in a folder with a random name, so they cannot be found by guessing a web address. Closing the whole folder adds a second layer.', 'loyal-security' );
		$links   = array_filter( array_map( 'strval', (array) get_option( \LoyalSecurity\Core\StorageMigration::LINKS_OPTION, array() ) ) );
		if ( $links ) {
			$why .= ' ' . sprintf(
				/* translators: %s: comma-separated folder or file names. */
				__( 'These entries are symbolic links, so they could not be moved into the random folder and can still be fetched at their usual address until the folder is closed: %s.', 'loyal-security' ),
				implode( ', ', array_map( 'sanitize_file_name', $links ) )
			);
		}
		$howto   = __( 'On Nginx, add this rule to the site\'s server block and reload Nginx. On Apache, allow .htaccess files in the uploads folder (AllowOverride). On IIS, make sure web.config files are honoured.', 'loyal-security' );
		if ( true === $reachable ) {
			return array(
				'id'       => 'storage_folder',
				'title'    => $title,
				'severity' => EventCatalog::SEV_WARNING,
				'status'   => 'exposed',
				'detail'   => __( 'A test file placed in the plugin\'s data folder could be downloaded from the web, so this server ignores the folder\'s deny rules.', 'loyal-security' ) . ' ' . $why . ' ' . $howto,
				'fix'      => null,
				'snippet'  => $rule,
			);
		}

		return array(
			'id'       => 'storage_folder',
			'title'    => $title,
			'severity' => EventCatalog::SEV_WARNING,
			'status'   => 'unverified',
			'detail'   => __( 'The plugin could not check whether its data folder can be downloaded from the web (the test request failed).', 'loyal-security' ) . ' ' . $why . ' ' . $howto,
			'fix'      => null,
			'snippet'  => $rule,
		);
	}

	/**
	 * Write a random canary file into the storage root, request it, delete it.
	 *
	 * @return bool|null True when its contents came back, false when the server refused it
	 *                   (401/403/404/410), null when unknown (no file, request failed, other answer).
	 */
	protected function probe_storage(): ?bool {
		$root = Storage::root();
		$url  = Storage::root_url();
		if ( '' === $root || '' === $url || ! is_dir( $root ) ) {
			return null;
		}
		$token = Storage::random_hex( 16 );
		if ( '' === $token ) {
			return null;
		}
		$name = 'canary-' . $token . '.txt';
		$file = $root . '/' . $name;
		if ( ! \LoyalSecurity\Support\Filesystem::write( $file, $token ) ) {
			return null;
		}
		try {
			$res = wp_remote_get(
				$url . '/' . $name,
				array(
					'timeout'     => 3,
					'redirection' => 0,
					'sslverify'   => \LoyalSecurity\Support\Http::local_sslverify(),
				)
			);
			if ( is_wp_error( $res ) ) {
				return null;
			}
			$code = (int) wp_remote_retrieve_response_code( $res );
			if ( $code >= 200 && $code < 300 ) {
				// A 200 without the token is some other page (a soft 404), not the file.
				return false !== strpos( (string) wp_remote_retrieve_body( $res ), $token ) ? true : null;
			}
			return in_array( $code, array( 401, 403, 404, 410 ), true ) ? false : null;
		} finally {
			\LoyalSecurity\Support\Filesystem::delete( $file );
		}
	}

	/**
	 * @return array<string, mixed>
	 */
	private function check_xmlrpc(): array {
		$disabled = (bool) Plugin::instance()->container()->make( 'settings' )->get( 'hardening', 'disable_xmlrpc', true );
		return array(
			'id'       => 'xmlrpc',
			'title'    => __( 'XML-RPC reachable', 'loyal-security' ),
			'severity' => EventCatalog::SEV_NOTICE,
			'status'   => $disabled ? 'protected' : 'exposed',
			'detail'   => $disabled
				? __( 'XML-RPC is disabled.', 'loyal-security' )
				: __( 'xmlrpc.php is enabled and is a common brute-force amplification target (system.multicall).', 'loyal-security' ),
			'fix'      => $disabled ? null : array( 'id' => 'xmlrpc', 'label' => __( 'Disable XML-RPC', 'loyal-security' ) ),
			'undo'     => $disabled ? array( 'id' => 'unset:xmlrpc', 'label' => __( 'Allow XML-RPC again', 'loyal-security' ) ) : null,
		);
	}

	/**
	 * @return array<string, mixed>
	 */
	private function check_author_enum(): array {
		$blocked = (bool) Plugin::instance()->container()->make( 'settings' )->get( 'hardening', 'block_author_enum', true );
		return array(
			'id'       => 'author_enum',
			'title'    => __( 'Author/username enumeration', 'loyal-security' ),
			'severity' => EventCatalog::SEV_NOTICE,
			'status'   => $blocked ? 'protected' : 'exposed',
			'detail'   => $blocked
				? __( 'Author enumeration (?author=N and the REST users endpoint) is blocked.', 'loyal-security' )
				: __( '?author=N and the REST users endpoint can reveal valid usernames for credential-stuffing/brute-force targeting.', 'loyal-security' ),
			'fix'      => $blocked ? null : array( 'id' => 'author_enum', 'label' => __( 'Block author enumeration', 'loyal-security' ) ),
			'undo'     => $blocked ? array( 'id' => 'unset:author_enum', 'label' => __( 'Allow again', 'loyal-security' ) ) : null,
		);
	}

	/* ------------------------------------------------------------------ *
	 * Fix actions
	 * ------------------------------------------------------------------ */

	/**
	 * @return array{ok:bool,message:string}
	 */
	private function fix_backup_file( string $rel ): array {
		$path = \LoyalSecurity\Support\Paths::root() . $rel;
		if ( ! is_file( $path ) ) {
			return array( 'ok' => true, 'message' => __( 'File is already gone.', 'loyal-security' ) );
		}

		$incident = Plugin::instance()->module( 'incident' );
		if ( ! $incident instanceof \LoyalSecurity\Modules\Incident\IncidentModule ) {
			return array( 'ok' => false, 'message' => __( 'The Incident module is unavailable, so the file cannot be quarantined automatically. Remove it manually via FTP/SSH.', 'loyal-security' ) );
		}

		$res = $incident->quarantine_file( $path, __( 'Exposed backup/secret file (Attack Surface Scan)', 'loyal-security' ) );
		if ( empty( $res['ok'] ) ) {
			return array( 'ok' => false, 'message' => (string) ( $res['message'] ?? __( 'Could not quarantine the file.', 'loyal-security' ) ) );
		}
		return array( 'ok' => true, 'message' => __( 'File quarantined.', 'loyal-security' ) );
	}

	/**
	 * Point WP_DEBUG_LOG at a private, non-web-served path (same storage root used by backups
	 * and bans) via the wp-config constant hardener, instead of leaving it at the default,
	 * web-reachable wp-content/debug.log.
	 *
	 * @return array{ok:bool,message:string}
	 */
	private function relocate_debug_log(): array {
		$storage = BanStore::storage_dir();
		if ( '' === $storage ) {
			return array( 'ok' => false, 'message' => __( 'Could not resolve private storage directory.', 'loyal-security' ) );
		}
		if ( ! wp_mkdir_p( $storage ) ) {
			return array( 'ok' => false, 'message' => __( 'Could not create the private storage directory.', 'loyal-security' ) );
		}
		// Already pointed at the private folder (a log left behind is all that remains): keep
		// that file. Otherwise a random file name in the randomly named folder.
		$current = defined( 'WP_DEBUG_LOG' ) && is_string( WP_DEBUG_LOG ) ? wp_normalize_path( WP_DEBUG_LOG ) : '';
		if ( ! ( defined( 'WP_DEBUG_LOG' ) && WP_DEBUG_LOG ) ) {
			// Logging is off and only an old file is left: move it, and leave wp-config.php
			// alone (defining WP_DEBUG_LOG would switch logging back on).
			$target = Storage::new_debug_log_path();
			if ( '' === $target ) {
				return array( 'ok' => false, 'message' => __( 'Could not resolve private storage directory.', 'loyal-security' ) );
			}
			$res = array( 'ok' => true, 'message' => __( 'The old debug.log was moved to private storage.', 'loyal-security' ) );
		} elseif ( '' !== $current && Storage::is_private_path( $current ) ) {
			$res = array( 'ok' => true, 'message' => __( 'debug.log relocated to private storage.', 'loyal-security' ) );
			$target = $current;
		} else {
			$target = Storage::new_debug_log_path();
			if ( '' === $target ) {
				return array( 'ok' => false, 'message' => __( 'Could not resolve private storage directory.', 'loyal-security' ) );
			}
			$res = ( new ConfigHardener() )->set_debug_log_path( $target );
			if ( empty( $res['ok'] ) ) {
				return $res;
			}
		}

		// The log written so far stays public until it is moved: bring it along.
		foreach ( $this->public_debug_logs() as $old ) {
			if ( ! is_file( $target ) && @rename( $old, $target ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.rename_rename -- same-filesystem move inside wp-content; a failure is reported below.
				continue;
			}
			$data = file_get_contents( $old ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local file.
			if ( false !== $data && false !== file_put_contents( $target, $data, FILE_APPEND | LOCK_EX ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- appending to the private log.
				wp_delete_file( $old );
			}
		}
		if ( $this->public_debug_logs() ) {
			return array( 'ok' => false, 'message' => __( 'The log now goes to private storage, but the old debug.log could not be moved. Delete wp-content/debug.log by hand (FTP, SSH or your host\'s file manager).', 'loyal-security' ) );
		}
		$res['message'] .= ' ' . __( 'It takes effect from the next page load.', 'loyal-security' );
		return $res;
	}

	/**
	 * Debug log files that sit at a public, guessable place: WordPress's default
	 * wp-content/debug.log, and wherever PHP is writing its log now when that is inside the
	 * site but outside the private folder.
	 *
	 * @return string[]
	 */
	private function public_debug_logs(): array {
		$candidates = array( wp_normalize_path( \LoyalSecurity\Support\Paths::content() . '/debug.log' ) );
		$ini_path   = (string) ini_get( 'error_log' );
		if ( '' !== $ini_path ) {
			$candidates[] = wp_normalize_path( $ini_path );
		}
		$root    = wp_normalize_path( \LoyalSecurity\Support\Paths::root() );
		$content = wp_normalize_path( \LoyalSecurity\Support\Paths::content() );
		$out     = array();
		foreach ( array_unique( $candidates ) as $path ) {
			$inside = 0 === strpos( $path, $root ) || 0 === strpos( $path, $content );
			if ( $inside && ! Storage::is_private_path( $path ) && is_file( $path ) ) {
				$out[] = $path;
			}
		}
		return $out;
	}

	/**
	 * Best-effort confirmation that a web-root file is actually publicly downloadable.
	 * Never load-bearing for a finding's severity — filesystem presence alone is already
	 * actionable — this only upgrades the finding's detail text when it succeeds, and fails
	 * closed (returns null = "unknown") on any error, including the SSRF guard blocking a
	 * loopback host on local/dev installs.
	 */
	private function probe_reachable( string $rel ): ?bool {
		$url = home_url( '/' . ltrim( $rel, '/' ) );
		$res = wp_remote_get( $url, array( 'timeout' => 3, 'redirection' => 0, 'sslverify' => \LoyalSecurity\Support\Http::local_sslverify() ) );
		if ( is_wp_error( $res ) ) {
			return null;
		}
		$code = (int) wp_remote_retrieve_response_code( $res );
		return $code >= 200 && $code < 300;
	}
}
