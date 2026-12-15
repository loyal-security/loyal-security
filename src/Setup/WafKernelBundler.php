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

	/** Name prefix of a release folder: `release-<YmdHis UTC>-<8 hex>`, so names sort by age. */
	private const RELEASE_PREFIX = 'release-';

	/** Written last into a release folder; a folder without it was never finished. */
	private const RELEASE_READY = '.complete';

	/**
	 * Seconds a replaced release folder is kept after its successor was built, so a request that read the
	 * previous config (and loads classes lazily) or a copy whose directive PHP still caches finds its files.
	 */
	private const RELEASE_GRACE = 86400;

	/** Name prefix a release folder that never went live is renamed to before it is deleted. */
	private const TRASH_PREFIX = 'trash-';

	/**
	 * Option holding the stamp of the build last written INTO the 1.6.1 folders (`waf-kernel/src`, `data`) because
	 * no release folder could be created there ({@see refresh_in_place()}). Removed by the next release switch.
	 */
	public const IN_PLACE_OPTION = 'loyalsec_waf_kernel_in_place';

	/**
	 * (Re)generate the standalone bundle: relocated WAF kernel classes + data files (guard rewritten so
	 * they can run pre-WordPress), the rendered prepend bootstrapper, and the directory hardening. Used by
	 * the Setup Wizard's deploy, by {@see \LoyalSecurity\Modules\Firewall\FirewallModule::maybe_resync_deployed_kernel()}
	 * and by {@see StaleKernelGuard}.
	 *
	 * The switch is atomic for every request (KAN-143). Files a running copy may load are not rewritten:
	 *  1. The classes and data files go into a NEW release folder (`waf-kernel/release-…/`) that nothing
	 *     reads yet. A failure here removes that folder and changes nothing that is live.
	 *  2. `waf-config.php` is replaced in one rename, now pointing at the new folder (the prepend reads its
	 *     `src_dir`, `signatures_file` and `virtual_patches_file`). This is the switch: a request that read
	 *     the old config loads every class from the old folder, one that read the new config every class
	 *     from the new one, never a mix. The full config is written here, with the current settings, when
	 *     the caller passes $write_config; otherwise only the three paths of the existing config change.
	 *  3. The bootstrapper is replaced last, in one rename. Between 2 and 3 a request can run the previous
	 *     bootstrapper with the complete new class set, the combination the bootstrapper's method_exists()
	 *     guards are written for.
	 * If step 2 fails, the previous config, classes and bootstrapper stay live and keep enforcing. The
	 * previous release folder is kept for {@see RELEASE_GRACE}; the folder layout of 1.6.1 and older
	 * (`waf-kernel/src`, `waf-kernel/data`) is never removed, and rewritten only by the in-place fallback below
	 * (a host where no release folder can be created), so a copy elsewhere whose config points into it keeps
	 * its classes (KAN-198).
	 *
	 * A finished release folder of this same build (same stamp, so the same content) whose files are all there is
	 * switched to again instead of building another. When no release folder can be created at all (the deploy
	 * folder takes no new folder, its files are writable), the 1.6.1 folders are refreshed in place instead
	 * ({@see refresh_in_place()}), so the site still gets this build.
	 *
	 * @param callable|null $write_config `fn( string $release_dir ): bool` that writes the full config
	 *                                    pointing at $release_dir, or null to repoint the existing config.
	 */
	public function sync( ?callable $write_config = null ): bool {
		$dir = $this->deploy_dir();
		if ( '' === $dir ) {
			return false;
		}
		if ( ! is_dir( $dir ) ) {
			wp_mkdir_p( $dir );
		}
		$this->harden( $dir );

		$norm     = untrailingslashit( wp_normalize_path( $dir ) );
		$previous = array( $this->live_kernel_dir(), $this->config_kernel_dir( $norm ) );
		$release  = $this->reusable_release( $norm );
		$built    = false;
		if ( '' === $release ) {
			$refused = false;
			$release = $this->build_release( $norm, $refused );
			if ( '' === $release ) {
				return $refused && $this->refresh_in_place( $norm, $write_config );
			}
			$built = true;
		}

		// The switch. Nothing below may run if it failed: the previous copy keeps enforcing.
		$switched = false;
		try {
			$switched = null === $write_config ? $this->repoint_config( $norm, $release ) : (bool) $write_config( $release );
		} finally {
			// A folder built here that never went live is removed, so retries do not pile up copies.
			if ( ! $switched && $built ) {
				$this->discard_release( $norm, $release );
			}
		}
		if ( ! $switched ) {
			return false;
		}

		$ok = $this->write_bootstrapper( $norm );
		if ( false !== get_option( self::IN_PLACE_OPTION, false ) ) {
			delete_option( self::IN_PLACE_OPTION ); // The 1.6.1 folders are not live any more.
		}
		$this->prune_releases( $norm, array_merge( array( $release ), $previous ) );
		return $ok;
	}

	/**
	 * Replace the bootstrapper, last (see {@see sync()}). The compiled copy is dropped too: a host that never
	 * re-checks file timestamps (opcache.validate_timestamps=0) otherwise keeps running the previous one.
	 *
	 * @param string $dir The deploy folder.
	 */
	private function write_bootstrapper( string $dir ): bool {
		return self::write_config_file( $dir . '/loyalsec-waf.php', PrependBootstrapTemplate::render() );
	}

	/**
	 * The newest finished release folder of this build whose files are all there, or ''.
	 *
	 * @param string $dir The deploy folder, normalised.
	 */
	private function reusable_release( string $dir ): string {
		$stamp = KernelFingerprint::stamp();
		foreach ( array_reverse( $this->releases( $dir ) ) as $release ) {
			$ready = Filesystem::read( $release . '/' . self::RELEASE_READY );
			if ( null !== $ready && trim( $ready ) === $stamp && $this->release_intact( $release ) ) {
				return $release;
			}
		}
		return '';
	}

	/**
	 * Cheap integrity check of a release folder: every file this build puts there exists and is not empty.
	 *
	 * @param string $release The release folder.
	 */
	private function release_intact( string $release ): bool {
		$sources = Filesystem::children( LOYALSEC_PATH . 'src/Waf', '', '.php', 'file' );
		if ( array() === $sources ) {
			return false;
		}
		$files = array( 'src/Support/Ip.php', 'data/waf-signatures.php', 'data/virtual-patches.php', 'data/bot-ranges.php' );
		foreach ( $sources as $source ) {
			$files[] = 'src/Waf/' . basename( $source );
		}
		foreach ( $files as $file ) {
			if ( ! is_file( $release . '/' . $file ) || 0 === (int) filesize( $release . '/' . $file ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Remove a release folder built by this request that never went live. It is renamed out of the release names
	 * first, so another request choosing a folder ({@see live_kernel_dir()}) cannot pick it while it is half
	 * deleted, and put back if a config written meanwhile (a settings save in another request) names it.
	 *
	 * @param string $dir     The deploy folder, normalised.
	 * @param string $release The release folder.
	 */
	private function discard_release( string $dir, string $release ): void {
		if ( $this->config_names( $dir, $release ) ) {
			return;
		}
		$trash = $dir . '/' . self::TRASH_PREFIX . gmdate( 'YmdHis' ) . '-' . bin2hex( random_bytes( 4 ) );
		if ( ! Filesystem::move( $release, $trash ) ) {
			return; // Refused (a file in use): it is complete, and pruned like any other release later.
		}
		if ( $this->config_names( $dir, $release ) ) {
			Filesystem::move( $trash, $release );
			return;
		}
		Filesystem::delete_dir( $trash );
	}

	/**
	 * Refresh the folders of 1.6.1 and older (`waf-kernel/src`, `waf-kernel/data`) in place, when no release folder
	 * can be created (a deploy folder that takes no new folder, whose files are writable). Each file is replaced on
	 * its own, as 1.6.1 did, so a request during the refresh may see some classes of each build: the price of
	 * still getting this build on such a host instead of keeping the old one. Recorded in {@see IN_PLACE_OPTION}.
	 * Every source is read and every target checked before the first write, so a file that cannot be written
	 * leaves the previous copy whole and enforcing. A write that still fails part way raises the stale-config
	 * flag, so the admin is told the copy needs attention. Without those folders nothing is written.
	 *
	 * @param string        $dir          The deploy folder, normalised.
	 * @param callable|null $write_config See {@see sync()}.
	 */
	private function refresh_in_place( string $dir, ?callable $write_config ): bool {
		if ( ! is_dir( $dir . '/src/Waf' ) || ! is_dir( $dir . '/src/Support' ) || ! is_dir( $dir . '/data' ) ) {
			return false;
		}
		$files = array();
		foreach ( Filesystem::children( LOYALSEC_PATH . 'src/Waf', '', '.php', 'file' ) as $source ) {
			$files[ 'src/Waf/' . basename( $source ) ] = $source;
		}
		if ( array() === $files ) {
			return false;
		}
		foreach ( array( 'src/Support/Ip.php', 'data/waf-signatures.php', 'data/virtual-patches.php', 'data/bot-ranges.php' ) as $file ) {
			$files[ $file ] = LOYALSEC_PATH . $file;
		}
		// Read and check everything first: a refresh that stops after some files leaves a copy of two builds.
		$contents = array();
		foreach ( $files as $file => $source ) {
			$read = Filesystem::read( $source );
			if ( null === $read || ! self::replaceable( $dir . '/' . $file ) ) {
				return false;
			}
			$contents[ $file ] = self::deployed_source( $read );
		}
		if ( ! self::replaceable( $dir . '/waf-config.php' ) || ! self::replaceable( $dir . '/loyalsec-waf.php' ) ) {
			return false;
		}
		foreach ( $contents as $file => $php ) {
			if ( ! self::write_config_file( $dir . '/' . $file, $php ) ) {
				$this->flag_stale( $dir );
				return false;
			}
		}
		$switched = null === $write_config ? $this->repoint_config( $dir, $dir ) : (bool) $write_config( $dir );
		if ( ! $switched || ! $this->write_bootstrapper( $dir ) ) {
			$this->flag_stale( $dir );
			return false;
		}
		update_option( self::IN_PLACE_OPTION, KernelFingerprint::stamp(), false );
		return true;
	}

	/**
	 * Whether a file can be replaced: it can be written in place, or its folder takes a new file for the rename.
	 * Windows refuses to rename over a read-only file whatever its folder allows, so there an existing file must
	 * itself be writable. Only a check: the write itself can still fail (a full disk).
	 *
	 * @param string $path The file.
	 */
	private static function replaceable( string $path ): bool {
		// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- read-only checks before writing.
		if ( is_file( $path ) && is_writable( $path ) ) {
			return true;
		}
		$folder_ok = is_writable( dirname( $path ) );
		// phpcs:enable WordPress.WP.AlternativeFunctions.file_system_operations_is_writable
		return $folder_ok && ( ! is_file( $path ) || '\\' !== DIRECTORY_SEPARATOR );
	}

	/**
	 * Raise the stale-config flag the admin notice reads (the option of
	 * {@see \LoyalSecurity\Modules\Firewall\FirewallModule::CONFIG_STALE_OPTION}, named here as a literal so this class
	 * never needs that one loaded): the in-place refresh stopped part way and the copy holds files of two builds.
	 *
	 * @param string $dir The deploy folder.
	 */
	private function flag_stale( string $dir ): void {
		update_option(
			'loyalsec_waf_config_stale',
			array(
				'at'   => gmdate( 'Y-m-d H:i:s' ),
				'path' => wp_normalize_path( $dir ),
			),
			false
		);
	}

	/**
	 * The folder a config written now must point at: the newest finished release folder built from THIS
	 * version and build (its ready marker holds {@see KernelFingerprint::stamp()}). The config on disk is not
	 * trusted first: code of the previous version still in memory (an automatic or bulk update finishing in
	 * the same process) may have pointed it back at its own folder after this version switched, and every
	 * later write would keep that. Without such a folder: the folder the config names (a release folder, or
	 * the deploy folder itself for the layout of 1.6.1 and older), else the newest finished release folder,
	 * else the deploy folder. '' when the uploads directory is unavailable.
	 */
	public function live_kernel_dir(): string {
		$dir = $this->deploy_dir();
		if ( '' === $dir ) {
			return '';
		}
		$dir    = untrailingslashit( wp_normalize_path( $dir ) );
		$stamp  = KernelFingerprint::stamp();
		$newest = '';
		foreach ( array_reverse( $this->releases( $dir ) ) as $release ) {
			$ready = Filesystem::read( $release . '/' . self::RELEASE_READY );
			if ( null === $ready ) {
				continue; // Never finished.
			}
			if ( trim( $ready ) === $stamp ) {
				return $release;
			}
			$newest = '' === $newest ? $release : $newest;
		}
		$configured = $this->config_kernel_dir( $dir );
		if ( '' !== $configured ) {
			return $configured;
		}
		return '' !== $newest ? $newest : $dir;
	}

	/**
	 * Whether the deployed config points at a finished release folder built from this version and build.
	 * False for a missing config, the 1.6.1 layout, or a folder of another build: the copy then runs other
	 * classes than this plugin would deploy, whatever the recorded stamp says (see
	 * {@see \LoyalSecurity\Modules\Firewall\FirewallModule::maybe_resync_deployed_kernel()}).
	 */
	public function config_on_current_release(): bool {
		$dir = $this->deploy_dir();
		if ( '' === $dir ) {
			return true; // Nothing deployed that could be judged.
		}
		$dir    = untrailingslashit( wp_normalize_path( $dir ) );
		$kernel = $this->config_kernel_dir( $dir );
		if ( $kernel === $dir && '' !== $kernel ) {
			// The 1.6.1 folders: current only when they were refreshed in place with this build.
			return get_option( self::IN_PLACE_OPTION, '' ) === KernelFingerprint::stamp();
		}
		if ( '' === $kernel ) {
			return false;
		}
		$ready = Filesystem::read( $kernel . '/' . self::RELEASE_READY );
		return null !== $ready && trim( $ready ) === KernelFingerprint::stamp();
	}

	/**
	 * The folder the deployed config loads its classes from, when it is the deploy folder itself or one of
	 * its release folders and exists; '' otherwise (no config, a path elsewhere, a missing folder).
	 *
	 * @param string $dir The deploy folder, normalised, no trailing slash.
	 */
	private function config_kernel_dir( string $dir ): string {
		$src = $this->config_src( $dir );
		if ( '' === $src ) {
			return '';
		}
		$kernel = untrailingslashit( dirname( $src ) );
		$inside = $kernel === $dir || ( dirname( $kernel ) === $dir && $this->is_release_name( basename( $kernel ) ) );
		return ( $inside && 'src' === basename( $src ) && is_dir( $src ) ) ? $kernel : '';
	}

	/**
	 * The `src_dir` the deployed config names, normalised, as written (whether or not it exists); '' without one.
	 *
	 * @param string $dir The deploy folder, normalised, no trailing slash.
	 */
	private function config_src( string $dir ): string {
		$config = Filesystem::read( $dir . '/waf-config.php' );
		// var_export() writes the path as one single-quoted literal with \\ and \' escaped.
		if ( null === $config || ! preg_match( "/'src_dir'\\s*=>\\s*'((?:[^'\\\\]|\\\\.)*)'/", $config, $m ) ) {
			return '';
		}
		return wp_normalize_path( str_replace( array( "\\\\", "\\'" ), array( '\\', "'" ), $m[1] ) );
	}

	/**
	 * Whether the deployed config loads its classes from $kernel.
	 *
	 * @param string $dir    The deploy folder, normalised.
	 * @param string $kernel A kernel folder, normalised.
	 */
	private function config_names( string $dir, string $kernel ): bool {
		$src = $this->config_src( $dir );
		return '' !== $src && untrailingslashit( dirname( $src ) ) === $kernel;
	}

	/**
	 * The release folders in the deploy folder, oldest first (the names sort by build time).
	 *
	 * @param string $dir The deploy folder.
	 * @return string[]
	 */
	private function releases( string $dir ): array {
		$out = array();
		foreach ( Filesystem::children( $dir, self::RELEASE_PREFIX, '', 'dir' ) as $path ) {
			if ( $this->is_release_name( basename( $path ) ) ) {
				$out[] = wp_normalize_path( $path );
			}
		}
		return $out;
	}

	/**
	 * The config file's source for a config array, as the prepend includes it.
	 *
	 * @param array<string, mixed> $config The config.
	 */
	public static function config_source( array $config ): string {
		return "<?php\n// Auto-generated by Loyal Security. Do not edit.\nreturn "
			. var_export( $config, true ) . ";\n"; // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- deliberate PHP-literal serialization of the WAF config array for the generated waf-config.php file, not debug output.
	}

	/**
	 * Replace the config file so a request including it sees the old or the new file, never a part of
	 * one (a half-written config is a parse error, and the prepend lets that request through): see
	 * {@see Filesystem::write_atomic()}, which falls back to writing in place when the rename is refused.
	 * The compiled copy is dropped too: a server running opcache.validate_timestamps=0 otherwise keeps
	 * serving the old config.
	 *
	 * @param string $path Config file.
	 * @param string $php  Its new source.
	 */
	public static function write_config_file( string $path, string $php ): bool {
		// Also used for the bootstrapper and, by refresh_in_place(), for the files of the 1.6.1 folders.
		$ok = Filesystem::write_atomic( $path, $php );
		if ( ! $ok && is_file( $path ) && is_writable( $path ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- read-only check before the in-place write below.
			// A hardened host where the folder takes no new file but the file itself is writable: write it in place,
			// as 1.6.1 did, rather than leave the copy on a stale config.
			$ok = Filesystem::write( $path, $php );
		}
		if ( $ok && function_exists( 'opcache_invalidate' ) ) {
			opcache_invalidate( $path, true );
		}
		return $ok;
	}

	/**
	 * Build a complete release folder from this plugin's sources.
	 *
	 * @param string $dir     The deploy folder.
	 * @param bool   $refused Set to true when the release folder could not even be created.
	 * @return string The release folder, or '' when it could not be built completely (then removed).
	 */
	private function build_release( string $dir, bool &$refused ): string {
		$release = wp_normalize_path( $dir . '/' . self::RELEASE_PREFIX . gmdate( 'YmdHis' ) . '-' . bin2hex( random_bytes( 4 ) ) );
		if ( ! wp_mkdir_p( $release ) ) {
			$refused = true; // The deploy folder takes no new folder.
			return '';
		}
		$transform = static function ( string $contents, string $relative_path ): string {
			return self::deployed_source( $contents );
		};

		$ok = Filesystem::copy_dir( LOYALSEC_PATH . 'src/Waf', $release . '/src/Waf', $transform, true );
		$ok = $ok && $this->guarded_copy( LOYALSEC_PATH . 'src/Support/Ip.php', $release . '/src/Support/Ip.php' );
		$ok = $ok && $this->guarded_copy( LOYALSEC_PATH . 'data/waf-signatures.php', $release . '/data/waf-signatures.php' );
		$ok = $ok && $this->guarded_copy( LOYALSEC_PATH . 'data/virtual-patches.php', $release . '/data/virtual-patches.php' );
		// Published IP ranges of known good bots (BotSignatures::match_range() reads them from the same relative path).
		$ok = $ok && $this->guarded_copy( LOYALSEC_PATH . 'data/bot-ranges.php', $release . '/data/bot-ranges.php' );
		$ok = $ok && Filesystem::write( $release . '/' . self::RELEASE_READY, KernelFingerprint::stamp() . "\n" );
		if ( ! $ok ) {
			Filesystem::delete_dir( $release );
			return '';
		}
		return $release;
	}

	/**
	 * Point the existing config at a release folder, keeping every setting in it. No config yet means
	 * no copy reads one (the prepend lets every request through without it), so there is nothing to
	 * switch: the caller writes the config next.
	 *
	 * @param string $dir     The deploy folder.
	 * @param string $release The release folder.
	 */
	private function repoint_config( string $dir, string $release ): bool {
		$path = $dir . '/waf-config.php';
		if ( ! is_file( $path ) ) {
			return true;
		}
		if ( function_exists( 'opcache_invalidate' ) ) {
			opcache_invalidate( $path, true ); // Read the file on disk, not a compiled copy of an older one.
		}
		try {
			$config = include $path;
		} catch ( \Throwable $e ) {
			$config = null;
		}
		if ( ! is_array( $config ) ) {
			return false;
		}
		$config['src_dir']              = $release . '/src';
		$config['signatures_file']      = $release . '/data/waf-signatures.php';
		$config['virtual_patches_file'] = $release . '/data/virtual-patches.php';
		return self::write_config_file( $path, self::config_source( $config ) );
	}

	/**
	 * Remove release folders that were replaced more than {@see RELEASE_GRACE} ago. The newest folder
	 * and the ones in $keep stay whatever their age; the age of a folder's replacement is read from the
	 * next folder's name, and a name that cannot be read keeps the folder.
	 *
	 * @param string   $dir  The deploy folder.
	 * @param string[] $keep Folders that must stay (the live one and the one it replaced).
	 */
	private function prune_releases( string $dir, array $keep ): void {
		// Folders a failed switch renamed out of the way and could not finish deleting (a minute old, so never one
		// another request is still deciding about).
		$trash_cutoff = gmdate( 'YmdHis', time() - 60 );
		foreach ( Filesystem::children( $dir, self::TRASH_PREFIX, '', 'dir' ) as $trash ) {
			if ( 1 === preg_match( '/\A' . self::TRASH_PREFIX . '(\d{14})-[a-f0-9]{8}\z/', basename( $trash ), $tm ) && $tm[1] < $trash_cutoff ) {
				Filesystem::delete_dir( $trash );
			}
		}
		$keep     = array_map( 'wp_normalize_path', $keep );
		$releases = $this->releases( $dir );
		$cutoff = time() - self::RELEASE_GRACE;
		$count  = count( $releases );
		for ( $i = 0; $i < $count - 1; $i++ ) {
			$path = wp_normalize_path( $releases[ $i ] );
			if ( in_array( $path, $keep, true ) ) {
				continue;
			}
			$next = \DateTime::createFromFormat( '!YmdHis', substr( basename( $releases[ $i + 1 ] ), strlen( self::RELEASE_PREFIX ), 14 ), new \DateTimeZone( 'UTC' ) );
			if ( false !== $next && $next->getTimestamp() < $cutoff ) {
				Filesystem::delete_dir( $path );
			}
		}
	}

	/**
	 * Whether a folder name is one {@see build_release()} gives.
	 *
	 * @param string $name Folder name.
	 */
	private function is_release_name( string $name ): bool {
		return 1 === preg_match( '/\A' . self::RELEASE_PREFIX . '\d{14}-[a-f0-9]{8}\z/', $name );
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
