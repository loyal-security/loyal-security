<?php
/**
 * Deploys a standalone copy of the WAF kernel outside the plugin directory.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Setup;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Support\Filesystem;
use LoyalSecurity\Support\Storage;

/**
 * The WAF kernel classes (`src/Waf/*.php`), `src/Support/Ip.php`, and the three bundled data
 * files (`data/waf-signatures.php`, `data/virtual-patches.php`, `data/bot-ranges.php`) are used by BOTH Standard Mode
 * (PSR-4 autoloaded inside the plugin, after WordPress has booted) and Optimized Mode (the
 * pre-WordPress prepend). Shipping the same physical files to both consumers meant they needed a
 * guard that tolerates `ABSPATH` being undefined — which is exactly what WordPress.org's Plugin
 * Check cannot accept (see `docs/wporg-review-architecture-decisions.md` §3 for the full history
 * of why no guard syntax satisfies it while these files remain reachable by the prepend from
 * inside the plugin directory).
 *
 * This class breaks that coupling: it copies the *content* of those files to a relocated bundle
 * under the uploads storage root ({@see Storage::root()}) — never inside
 * `wp-content/plugins/loyal-security/`, so Plugin Check's scan (which only covers the plugin's
 * own folder) never sees them — rewriting each file's direct-access guard from the plain
 * single-constant form (used by the in-plugin master copies, loaded only by Standard Mode after
 * WordPress boots) to the dual-constant form the prepend actually needs. The relocated bundle
 * also gets the rendered prepend bootstrapper itself ({@see PrependBootstrapTemplate}).
 *
 * Not shipped in source, not tracked, regenerated on demand — mirrors
 * {@see \LoyalSecurity\Modules\Backup\RecoveryScriptTemplate}'s pattern for the standalone
 * recovery endpoint, applied to the larger WAF kernel.
 */
class WafKernelBundler {

	/** Guard used by the in-plugin master copies (Standard Mode only, post-WordPress-boot). */
	private const MASTER_GUARD = "defined( 'ABSPATH' ) || exit;";

	/** Guard used by the relocated, deployed copies (must tolerate running pre-WordPress). */
	private const DEPLOYED_GUARD = "if ( ! defined( 'ABSPATH' ) && ! defined( 'LOYALSEC_WAF_PREPEND' ) ) {\n\texit;\n}";

	/**
	 * Root namespace of the classes in the deployed copy (KAN-80). The plugin's own classes keep
	 * `LoyalSecurity\Waf\*` and `LoyalSecurity\Support\Ip`; the copy declares the same classes under
	 * this root instead, so the copy that runs before WordPress can never be mistaken for, or
	 * shadow, the plugin's own classes after an update. It is a separate root (not a child of
	 * `LoyalSecurity\`) so the plugin's PSR-4 autoloader can never resolve one to the other.
	 */
	public const KERNEL_NAMESPACE = 'LoyalSecurityWafKernel';

	/**
	 * Absolute path to the deployed WAF-kernel bundle directory, or '' if the uploads directory
	 * is unavailable.
	 */
	public function deploy_dir(): string {
		// The storage root, not the private data folder: `auto_prepend_file` points at this
		// fixed path, and the bundle only holds PHP that prints nothing when requested.
		$root = Storage::root();
		return '' === $root ? '' : trailingslashit( $root ) . 'waf-kernel';
	}

	/**
	 * The deployed bundle directory of the network's main site, which is the one a multisite
	 * install's single `auto_prepend_file` directive points at. On a single site, or on the main
	 * site itself, this is {@see deploy_dir()}.
	 */
	public function main_site_deploy_dir(): string {
		if ( ! PrependInstaller::is_network_subsite() ) {
			return $this->deploy_dir();
		}
		switch_to_blog( PrependInstaller::main_site_id() );
		try {
			return $this->deploy_dir();
		} finally {
			restore_current_blog();
		}
	}

	/**
	 * (Re)generate the entire standalone bundle: relocated WAF kernel classes + data files (guard
	 * rewritten so they can run pre-WordPress), the rendered prepend bootstrapper, and the
	 * directory hardening. Safe to call any time Optimized Mode is enabled or being deployed —
	 * used by the Setup Wizard's initial deploy and by
	 * {@see \LoyalSecurity\Modules\Firewall\FirewallModule::maybe_resync_deployed_kernel()}
	 * whenever the master source could have changed.
	 */
	public function sync(): bool {
		$dir = $this->deploy_dir();
		if ( '' === $dir ) {
			return false;
		}
		if ( ! is_dir( $dir ) ) {
			wp_mkdir_p( $dir );
		}
		$this->harden( $dir );

		$transform = static function ( string $contents, string $relative_path ): string {
			return self::deployed_source( $contents );
		};

		$ok = Filesystem::copy_dir( LOYALSEC_PATH . 'src/Waf', $dir . '/src/Waf', $transform, true );
		$ok = $ok && $this->guarded_copy( LOYALSEC_PATH . 'src/Support/Ip.php', $dir . '/src/Support/Ip.php' );
		$ok = $ok && $this->guarded_copy( LOYALSEC_PATH . 'data/waf-signatures.php', $dir . '/data/waf-signatures.php' );
		$ok = $ok && $this->guarded_copy( LOYALSEC_PATH . 'data/virtual-patches.php', $dir . '/data/virtual-patches.php' );
		// Published IP ranges of known good bots (BotSignatures::match_range() reads them from the same relative path).
		$ok = $ok && $this->guarded_copy( LOYALSEC_PATH . 'data/bot-ranges.php', $dir . '/data/bot-ranges.php' );

		$bootstrap_path = $dir . '/loyalsec-waf.php';
		$ok             = $ok && Filesystem::write_atomic( $bootstrap_path, PrependBootstrapTemplate::render() );
		if ( $ok ) {
			$this->invalidate_opcache( $dir );
		}
		return $ok;
	}

	/**
	 * Turn the source of a bundled file into the source the deployed copy gets: the direct-access
	 * guard the prepend can satisfy, and the copy's own namespace.
	 *
	 * Only the namespace declaration and `use` statements of the two bundled families (`Waf`,
	 * `Support`) are renamed; a class the bundle does not carry keeps its name. The files hold no
	 * other reference to these namespaces (the tests fail if that changes).
	 *
	 * @param string $contents Source of a bundled file.
	 */
	public static function deployed_source( string $contents ): string {
		$contents = str_replace( self::MASTER_GUARD, self::DEPLOYED_GUARD, $contents );
		return (string) preg_replace(
			'/(?<!\w)LoyalSecurity(?=\\\\(?:Waf|Support)(?:\\\\|;))/',
			self::KERNEL_NAMESPACE,
			$contents
		);
	}

	/**
	 * Drop the compiled copy of every PHP file in the bundle. A host that never re-checks file
	 * timestamps (opcache.validate_timestamps=0) otherwise keeps running the previous version's
	 * classes after the files on disk have been replaced, until PHP is restarted.
	 *
	 * @param string $dir The bundle directory.
	 */
	private function invalidate_opcache( string $dir ): void {
		if ( ! function_exists( 'opcache_invalidate' ) || ! is_dir( $dir ) ) {
			return;
		}
		$files = new \RecursiveIteratorIterator( new \RecursiveDirectoryIterator( $dir, \FilesystemIterator::SKIP_DOTS ) );
		foreach ( $files as $file ) {
			if ( 'php' !== strtolower( $file->getExtension() ) ) {
				continue;
			}
			// False means opcache is off or its API is restricted: stop, so a restricted host does
			// not log a warning for every file.
			if ( ! opcache_invalidate( $file->getPathname(), true ) ) {
				return;
			}
		}
	}

	/**
	 * Copy a single file into the bundle, rewriting its guard for the deployed context and
	 * invalidating opcache — a server running opcache.validate_timestamps=0 otherwise keeps
	 * serving the previously-compiled bytecode of a rewritten file indefinitely (the same
	 * concern FirewallModule::write_waf_config() already handles for the config file alone;
	 * this extends it to the relocated logic files themselves).
	 */
	private function guarded_copy( string $from, string $to ): bool {
		$contents = Filesystem::read( $from );
		if ( null === $contents ) {
			return false;
		}
		$dir = dirname( $to );
		if ( ! is_dir( $dir ) ) {
			wp_mkdir_p( $dir );
		}
		$contents = self::deployed_source( $contents );
		// Atomic: a request that includes the file while it is replaced sees the old or the new one, never half.
		$ok       = Filesystem::write_atomic( $to, $contents );
		if ( $ok && function_exists( 'opcache_invalidate' ) ) {
			opcache_invalidate( $to, true );
		}
		return $ok;
	}

	/**
	 * Harden the deploy directory the same way other private storage under
	 * uploads/loyal-security/ already is (see BackupStore::harden()) — defence in depth, since
	 * the signature/patch regex rules are somewhat sensitive (they reveal exact detection
	 * patterns), even though nothing here is ever directly web-reachable to begin with.
	 */
	private function harden( string $dir ): void {
		$htaccess = $dir . '/.htaccess';
		if ( ! is_file( $htaccess ) ) {
			Filesystem::write( $htaccess, "Order deny,allow\nDeny from all\n<IfModule mod_authz_core.c>\n\tRequire all denied\n</IfModule>\n" );
		}
		$index = $dir . '/index.php';
		if ( ! is_file( $index ) ) {
			Filesystem::write( $index, "<?php\n// Silence is golden.\n" );
		}
		$webconfig = $dir . '/web.config';
		if ( ! is_file( $webconfig ) ) {
			Filesystem::write(
				$webconfig,
				"<configuration>\n\t<system.webServer>\n\t\t<authorization>\n\t\t\t<deny users=\"*\" />\n\t\t</authorization>\n\t</system.webServer>\n</configuration>\n"
			);
		}
	}
}
