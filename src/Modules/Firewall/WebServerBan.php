<?php
/**
 * Web-server-layer ban enforcement.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Firewall;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Core\Settings;
use LoyalSecurity\Support\Paths;
use LoyalSecurity\Support\ServerInfo;

/**
 * Pushes active bans to the web server so a banned IP is rejected BEFORE PHP or WordPress runs.
 *
 * The in-PHP ban check (both modes) is cheap, but it still has to win a PHP worker for every
 * request — on a low-worker host a flood can exhaust the pool before the ban even gets a turn.
 * A web-server rule is rejected by Apache/LiteSpeed itself, so a banned address never costs a
 * worker at all. That is the difference between surviving a single-source flood and not.
 *
 * Apache/LiteSpeed (.htaccess honoured): a managed block of `Require not ip` (2.4) / `Deny from`
 * (2.2) lines in the site-root .htaccess, followed by a loopback self-test that reverts the write
 * if the site stops answering, so a bad write can never take the site down. Nginx and its forks
 * can't be reconfigured from PHP, so a ready-to-include `deny` snippet is written instead and the
 * dashboard tells the owner how to include it.
 *
 * Opt-in (firewall.webserver_ban). The block mirrors the current active ban list: rebuilt on every
 * ban added or removed and on the ban GC cron, which drops expired bans. Only exact-address bans
 * are mirrored and the list is capped, so .htaccess never grows without bound; CIDR ranges and
 * anything past the cap stay enforced by the PHP-layer ban check.
 */
class WebServerBan {

	/** Marker WordPress wraps the block in: `# BEGIN Loyal Security Bans` / `# END …`. */
	private const MARKER = 'Loyal Security Bans';

	/** Most addresses written to the web server; newest bans win. */
	public const MAX_IPS = 500;

	/** File name of the generated nginx snippet, inside the plugin's private storage dir. */
	private const NGINX_SNIPPET = 'loyalsec-nginx-bans.conf';

	/**
	 * Plugin settings (reads firewall.webserver_ban; switches it off after a failed self-test).
	 *
	 * @var Settings
	 */
	private Settings $settings;

	/**
	 * Build the web-server ban layer.
	 *
	 * @param Settings $settings Plugin settings.
	 */
	public function __construct( Settings $settings ) {
		$this->settings = $settings;
	}

	/**
	 * Whether the owner has turned the web-server ban layer on.
	 */
	public function enabled(): bool {
		return (bool) $this->settings->get( 'firewall', 'webserver_ban', false );
	}

	/**
	 * Rebuild the web-server denylist from the current active bans. Cheap and idempotent: safe to
	 * call on every ban change. When the feature is off, removes anything written earlier.
	 */
	public function refresh(): void {
		if ( ! $this->enabled() ) {
			$this->clear();
			return;
		}
		$ips = $this->active_ips();
		if ( ServerInfo::htaccess_honoured() ) {
			$this->write_htaccess( $ips );
		} else {
			$this->write_nginx_snippet( $ips );
		}
	}

	/**
	 * Remove the .htaccess block and the nginx snippet. Used when the feature is turned off and on
	 * uninstall.
	 */
	public function clear(): void {
		$this->remove_block( $this->htaccess_file() );
		$snippet = $this->nginx_snippet_path();
		if ( is_file( $snippet ) ) {
			wp_delete_file( $snippet );
		}
	}

	/**
	 * Where the nginx snippet lives (shown in the dashboard so the owner can include it).
	 */
	public function nginx_snippet_path(): string {
		return trailingslashit( BanStore::storage_dir() ) . self::NGINX_SNIPPET;
	}

	/**
	 * Status for the dashboard: which mode applies here and how many addresses are pushed.
	 *
	 * `behind_proxy` is true when the current request reached PHP through a proxy/CDN edge. The web
	 * server then sees the edge's address, not the visitor's, so an address rule there cannot match
	 * a visitor (unless mod_remoteip / real_ip is configured) — on such sites the edge itself
	 * (e.g. Cloudflare IP Access Rules) is the layer that refuses banned visitors.
	 *
	 * @return array{enabled:bool,mode:string,count:int,snippet:string,behind_proxy:bool}
	 */
	public function status(): array {
		$ips    = $this->enabled() ? $this->active_ips() : array();
		$remote = \LoyalSecurity\Support\RequestVars::text( 'REMOTE_ADDR' );
		return array(
			'enabled'      => $this->enabled(),
			'mode'         => ServerInfo::htaccess_honoured() ? 'htaccess' : 'nginx',
			'count'        => count( $ips ),
			'snippet'      => $this->nginx_snippet_path(),
			'behind_proxy' => '' !== $remote && BanStore::is_proxy_address( $remote ),
		);
	}

	/**
	 * Active, unexpired exact-address bans, newest first, capped at MAX_IPS. CIDR ranges are left to
	 * the PHP layer (they would need per-server syntax and can be very broad).
	 *
	 * @return string[]
	 */
	private function active_ips(): array {
		global $wpdb;
		$rows = $wpdb->get_col( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- live ban list, must not be cached.
			$wpdb->prepare(
				"SELECT ip FROM %i WHERE ( cidr IS NULL OR cidr = '' ) AND ip <> '' AND ( expires_at IS NULL OR expires_at > %s ) ORDER BY created_at DESC LIMIT %d",
				$wpdb->prefix . 'loyalsec_bans',
				gmdate( 'Y-m-d H:i:s' ),
				self::MAX_IPS
			)
		);
		$ips  = array();
		foreach ( (array) $rows as $ip ) {
			$ip = \LoyalSecurity\Support\Ip::canonical( (string) $ip ); // Trimmed; one spelling per address, so duplicates collapse.
			// Only well-formed addresses ever reach the server config; never a proxy in front of us.
			if ( false !== filter_var( $ip, FILTER_VALIDATE_IP ) && ! BanStore::is_proxy_address( $ip ) ) {
				$ips[] = $ip;
			}
		}
		return array_values( array_unique( $ips ) );
	}

	/**
	 * Write the Apache block, then confirm the site still answers; revert and switch the feature off
	 * if it does not, so a failed write can never leave the site down.
	 *
	 * @param string[] $ips Addresses to deny.
	 */
	private function write_htaccess( array $ips ): void {
		$file   = $this->htaccess_file();
		$before = is_file( $file ) ? file_get_contents( $file ) : null; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local file, same handling as ServerRules.
		$lines  = $this->htaccess_lines( $ips );

		if ( empty( $lines ) ) {
			$this->remove_block( $file );
			return;
		}

		// Nothing changed: skip the rewrite and the loopback self-test.
		if ( ! function_exists( 'extract_from_markers' ) ) {
			require_once ABSPATH . 'wp-admin/includes/misc.php';
		}
		if ( is_string( $before ) && extract_from_markers( $file, self::MARKER ) === $lines ) {
			return;
		}

		if ( ! $this->insert_block( $file, $lines ) ) {
			return;
		}
		if ( $this->verify() ) {
			return;
		}

		// The site stopped answering: put the file back exactly as it was and stop retrying.
		if ( is_string( $before ) ) {
			file_put_contents( $file, $before, LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- see ServerRules docblock on why WP_Filesystem is not used for .htaccess.
		} else {
			$this->remove_block( $file );
		}
		$this->settings->update_module( 'firewall', array( 'webserver_ban' => false ) );
	}

	/**
	 * The .htaccess lines denying the given addresses, for Apache 2.4 (mod_authz_core) and 2.2.
	 *
	 * @param string[] $ips Addresses to deny.
	 * @return string[]
	 */
	private function htaccess_lines( array $ips ): array {
		if ( empty( $ips ) ) {
			return array();
		}
		$lines   = array();
		$lines[] = '<IfModule mod_authz_core.c>';
		$lines[] = '<RequireAll>';
		$lines[] = 'Require all granted';
		foreach ( $ips as $ip ) {
			$lines[] = 'Require not ip ' . $ip;
		}
		$lines[] = '</RequireAll>';
		$lines[] = '</IfModule>';
		$lines[] = '<IfModule !mod_authz_core.c>';
		$lines[] = 'Order Allow,Deny';
		$lines[] = 'Allow from all';
		foreach ( $ips as $ip ) {
			$lines[] = 'Deny from ' . $ip;
		}
		$lines[] = '</IfModule>';
		return $lines;
	}

	/**
	 * Write the nginx snippet (or remove it when nothing is banned).
	 *
	 * @param string[] $ips Addresses to deny.
	 */
	private function write_nginx_snippet( array $ips ): void {
		$file = $this->nginx_snippet_path();
		if ( empty( $ips ) ) {
			if ( is_file( $file ) ) {
				wp_delete_file( $file );
			}
			return;
		}
		$lines   = array();
		$lines[] = '# Loyal Security: banned addresses. Include this file inside your server { } block and reload nginx.';
		$lines[] = '# Regenerated automatically whenever the ban list changes.';
		foreach ( $ips as $ip ) {
			$lines[] = 'deny ' . $ip . ';';
		}
		file_put_contents( $file, implode( "\n", $lines ) . "\n", LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- plugin's private storage dir.
	}

	/**
	 * The site-root .htaccess the block lives in.
	 */
	private function htaccess_file(): string {
		return Paths::root() . '.htaccess';
	}

	/**
	 * Remove the whole marked block (markers and WordPress's comment lines included), leaving the
	 * rest of the file byte-for-byte as it was. Never touches an unreadable file.
	 *
	 * @param string $file .htaccess path.
	 */
	private function remove_block( string $file ): void {
		if ( ! is_file( $file ) ) {
			return;
		}
		$raw = file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local file.
		if ( ! is_string( $raw ) || false === strpos( $raw, '# BEGIN ' . self::MARKER ) ) {
			return;
		}
		$clean = \LoyalSecurity\Support\Markers::strip( $raw, array( array( '# BEGIN ' . self::MARKER, '# END ' . self::MARKER ) ) );
		if ( $clean !== $raw ) {
			file_put_contents( $file, $clean, LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- see ServerRules docblock on why WP_Filesystem is not used for .htaccess.
		}
	}

	/**
	 * Replace (or, with no lines, empty) the marked block via WordPress core's insert_with_markers().
	 *
	 * @param string   $file  .htaccess path.
	 * @param string[] $lines Block contents.
	 */
	private function insert_block( string $file, array $lines ): bool {
		if ( ! function_exists( 'insert_with_markers' ) ) {
			require_once ABSPATH . 'wp-admin/includes/misc.php';
		}
		return (bool) insert_with_markers( $file, self::MARKER, $lines );
	}

	/**
	 * Confirm the site still answers (no 5xx) after a write. A loopback that can't connect at all is
	 * not a rewrite failure (a broken .htaccess answers 500), so it is not treated as one.
	 */
	private function verify(): bool {
		$response = wp_remote_get(
			home_url( '/' ),
			array(
				'timeout'     => 8,
				'sslverify'   => \LoyalSecurity\Support\Http::local_sslverify(),
				'redirection' => 0,
			)
		);
		if ( is_wp_error( $response ) ) {
			return true;
		}
		return (int) wp_remote_retrieve_response_code( $response ) < 500;
	}
}
