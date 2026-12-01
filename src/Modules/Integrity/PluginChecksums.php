<?php
/**
 * Plugin file integrity verification via the WordPress.org checksum API.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Integrity;

defined( 'ABSPATH' ) || exit;

/**
 * Verifies installed plugins hosted on WordPress.org against published per-file checksums.
 * Plugins not on WordPress.org (premium/custom — Loyal Security Pro included) can't be
 * checked that way, but "we can't verify it against WordPress.org" must never mean "we don't
 * watch it at all": that's exactly where a malicious or tampered plugin would hide, since it's
 * already outside the one trust source most integrity tooling relies on. Each unverifiable
 * plugin instead falls back to the same custom {@see Baseline} drift-detection themes use — an
 * operator-initiated snapshot, then drift-from-that-snapshot on every later run.
 *
 * A vendor that signs its own builds can do better than a local snapshot: the release carries
 * its own signed file list, which {@see ManifestChecksums} verifies. Loyal Security Pro ships
 * one. That reference is authoritative from the moment of install rather than from whenever an
 * operator remembered to snapshot, and it cannot fall behind the files it describes, because it
 * travels with them.
 */
class PluginChecksums {

	private Baseline $baseline;

	/** @var string[] Files the last verify_plugin() compared ('slug/relative path'). */
	private array $checked = array();

	public function __construct( ?Baseline $baseline = null ) {
		$this->baseline = $baseline ?? new Baseline();
	}

	/**
	 * Verify every active/installed plugin.
	 *
	 * Three sources, in order of authority: WordPress.org's published checksums, then the signed
	 * manifest a release ships inside itself ({@see ManifestChecksums}), then the local
	 * {@see Baseline}. The first is unavailable for a plugin WordPress.org does not host; the
	 * second only exists for a vendor that signs its builds; the baseline always applies, and
	 * stays on as an independent second opinion even when a manifest verified cleanly — it is
	 * the one reference that does not live in the plugin folder, so it is the only one an
	 * attacker who can write files cannot also rewrite.
	 *
	 * @return array{verified:int,unverifiable:array<int,array{slug:string,has_baseline:bool,modified:string[],added:string[],deleted:string[]}>,modified:array<int,array{slug:string,file:string}>,manifest:array<int,array<string,mixed>>}
	 */
	public function verify_all(): array {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		$verified      = 0;
		$unverifiable  = array();
		$modified      = array();
		$manifests     = array();

		foreach ( get_plugins() as $file => $data ) {
			$version = isset( $data['Version'] ) ? (string) $data['Version'] : '';
			$one     = $this->verify_file( (string) $file, $version );
			if ( $one['verified'] ) {
				$verified++;
			}
			foreach ( $one['modified'] as $bad ) {
				$modified[] = $bad;
			}
			if ( null !== $one['manifest'] ) {
				$manifests[] = $one['manifest'];
			}
			if ( null !== $one['unverifiable'] ) {
				$unverifiable[] = $one['unverifiable'];
			}
		}

		return array(
			'verified'     => $verified,
			'unverifiable' => $unverifiable,
			'modified'     => $modified,
			'manifest'     => $manifests,
		);
	}

	/**
	 * Verify one installed plugin: the work {@see verify_all()} does for each entry of
	 * `get_plugins()`, available on its own so an integrity job can do it one plugin at a time.
	 *
	 * @param string $file    Plugin file relative to the plugins folder, e.g. "my-plugin/my-plugin.php".
	 * @param string $version Installed version ('' when the header has none).
	 * @return array{verified:bool,modified:array<int,array{slug:string,file:string}>,manifest:array<string,mixed>|null,unverifiable:array<string,mixed>|null}
	 *         `verified` is true for a plugin WordPress.org could check; otherwise `unverifiable`
	 *         holds its baseline diff and `manifest` the signed-release result, when it ships one.
	 */
	public function verify_file( string $file, string $version ): array {
		$slug = dirname( $file );
		if ( '.' === $slug || '' === $version ) {
			return array(
				'verified'     => false,
				'modified'     => array(),
				'manifest'     => null,
				'unverifiable' => $this->baseline_diff( $file ),
			);
		}

		$result = $this->verify_plugin( $slug, $version );
		if ( null === $result ) {
			$manifest = ( new ManifestChecksums() )->verify_plugin( $slug, $version );
			if ( null !== $manifest ) {
				$this->heal_baseline( $file, $manifest );
			}
			return array(
				'verified'     => false,
				'modified'     => array(),
				'manifest'     => $manifest,
				'unverifiable' => $this->baseline_diff( $file, $manifest ),
			);
		}

		$modified = array();
		foreach ( $result as $bad ) {
			$modified[] = array( 'slug' => $slug, 'file' => $bad );
		}
		return array(
			'verified'     => true,
			'slug'         => $slug,
			// Files this check really compared with the official list ('slug/relative path'): a finding for any other
			// file of the plugin is left open, because nothing here looked at it.
			'checked'      => $this->checked,
			'modified'     => $modified,
			'manifest'     => null,
			'unverifiable' => null,
		);
	}

	/**
	 * Re-take a stale baseline once the signed manifest has proved the folder is a clean
	 * official release.
	 *
	 * This is what stops a legitimate update from reading as tampering forever. The baseline is
	 * refreshed by `upgrader_process_complete` when WordPress performs the update, but a plugin
	 * deployed any other way — a direct file copy, a restored backup, a staging sync — fires no
	 * such hook, and from then on every file that release changed is reported as drift on every
	 * scan. A signature-verified manifest naming this exact version is positive proof the files
	 * are the vendor's, which is a sounder reason to re-baseline than a hook that only says
	 * "WordPress did this".
	 *
	 * Deliberately narrow: only when the signature verifies, only when the manifest names this
	 * installed version, and only when nothing is modified, added or missing. A folder that is
	 * provably the official release has nothing worth preserving in an older snapshot; anything
	 * less than provably clean keeps its existing baseline, so a real change still has an
	 * untouched reference to be caught against.
	 *
	 * @param string                    $file     Plugin file, e.g. "my-plugin/my-plugin.php".
	 * @param array<string, mixed>|null $manifest Result from {@see ManifestChecksums::verify_plugin()}.
	 */
	private function heal_baseline( string $file, ?array $manifest ): void {
		if ( null === $manifest || empty( $manifest['trusted'] ) ) {
			return;
		}
		if ( ! empty( $manifest['modified'] ) || ! empty( $manifest['added'] ) || ! empty( $manifest['missing'] ) ) {
			return;
		}
		$this->refresh_baseline( $file );
	}

	/**
	 * Snapshot the custom baseline for every currently-unverifiable plugin (operator-initiated,
	 * alongside the theme/mu-plugin/drop-in snapshot). Re-derives the unverifiable set itself
	 * rather than accepting one from the caller — a plugin's WordPress.org status can only be
	 * known by attempting the same checksum lookup {@see verify_all()} does.
	 *
	 * @return int Total files recorded.
	 */
	public function snapshot_unverifiable(): int {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		$total = 0;
		foreach ( get_plugins() as $file => $data ) {
			$total += $this->snapshot_file( (string) $file, isset( $data['Version'] ) ? (string) $data['Version'] : '' );
		}
		return $total;
	}

	/**
	 * Snapshot one plugin's baseline if WordPress.org cannot verify it: the work
	 * {@see snapshot_unverifiable()} does for each plugin, available on its own so a snapshot job can
	 * do it one plugin at a time.
	 *
	 * "Cannot verify" is decided from the checksum lookup alone ({@see ChecksumCache::files()}, which
	 * {@see verify_plugin()} also reads), so a plugin WordPress.org does host is not hashed here.
	 *
	 * @param string $file    Plugin file relative to the plugins folder.
	 * @param string $version Installed version ('' when the header has none).
	 * @return int Files recorded (0 for a plugin WordPress.org verifies).
	 */
	public function snapshot_file( string $file, string $version ): int {
		$slug = dirname( $file );
		if ( '.' === $slug || '' === $version || null === ChecksumCache::files( $slug, $version ) ) {
			return $this->baseline_snapshot( $file );
		}
		return 0;
	}

	/**
	 * A plugin's baseline source key and root: directory-based for a normal `slug/main.php`
	 * plugin, single-file for the rarer case of a bare `.php` file dropped directly into
	 * `wp-content/plugins/` (dirname() there is `.`, so it can't share a source key with
	 * anything else — the plugin file's own basename is used instead).
	 *
	 * @return array{0:string,1:string,2:bool} [ source key, base dir, is_dir_based ]
	 */
	private function baseline_target( string $file ): array {
		$slug = dirname( $file );
		if ( '.' === $slug ) {
			return array( 'plugin:' . basename( $file ), trailingslashit( \LoyalSecurity\Support\Paths::plugins() ), false );
		}
		return array( 'plugin:' . $slug, \LoyalSecurity\Support\Paths::plugin( $slug ), true );
	}

	/**
	 * Re-take a plugin's baseline after WordPress itself updated it, if it has one.
	 *
	 * @param string $file Plugin file, e.g. "my-plugin/my-plugin.php".
	 * @return int Files recorded (0 when the plugin had no baseline).
	 */
	public function refresh_baseline( string $file ): int {
		[ $source ] = $this->baseline_target( $file );
		return $this->baseline->has( $source ) ? $this->baseline_snapshot( $file ) : 0;
	}

	private function baseline_snapshot( string $file ): int {
		[ $source, $root, $is_dir ] = $this->baseline_target( $file );
		return $is_dir
			? $this->baseline->snapshot( $source, $root )
			: $this->baseline->snapshot_files( $source, $root, array( basename( $file ) ) );
	}

	/**
	 * Diff a plugin against its local baseline, discounting whatever the signed release vouches
	 * for.
	 *
	 * When a trusted manifest says a file's current content is exactly what the vendor shipped,
	 * a difference from an older snapshot is the record of a legitimate update, not a finding —
	 * reporting it would train the operator to dismiss this alert, which is worse than silence.
	 * Files the manifest does not cover keep their baseline result untouched, so the snapshot
	 * still carries the weight for anything the release does not account for.
	 *
	 * @param string                    $file     Plugin file, e.g. "my-plugin/my-plugin.php".
	 * @param array<string, mixed>|null $manifest Result from {@see ManifestChecksums::verify_plugin()}.
	 * @return array{slug:string,has_baseline:bool,modified:string[],added:string[],deleted:string[]}
	 */
	private function baseline_diff( string $file, ?array $manifest = null ): array {
		[ $source, $root, $is_dir ] = $this->baseline_target( $file );
		$diff         = $is_dir
			? $this->baseline->diff( $source, $root )
			: $this->baseline->diff_files( $source, $root, array( basename( $file ) ) );
		$diff['slug'] = dirname( $file ) === '.' ? basename( $file ) : dirname( $file );

		if ( null !== $manifest && ! empty( $manifest['trusted'] ) && ! empty( $manifest['official'] ) ) {
			$official = $manifest['official'];
			foreach ( array( 'modified', 'added' ) as $bucket ) {
				$diff[ $bucket ] = array_values(
					array_filter(
						$diff[ $bucket ],
						static function ( $rel ) use ( $official ) {
							return ! isset( $official[ $rel ] );
						}
					)
				);
			}
		}

		return $diff;
	}

	/**
	 * Verify one plugin against WordPress.org checksums (read through {@see ChecksumCache}, so a
	 * plugin is looked up at most once per day however many callers ask).
	 *
	 * @return string[]|null List of modified files, or null if unverifiable.
	 */
	public function verify_plugin( string $slug, string $version ): ?array {
		$files = ChecksumCache::files( $slug, $version );

		if ( null === $files ) {
			return null; // Not on WordPress.org (premium/custom) or no data.
		}

		$plugin_dir    = \LoyalSecurity\Support\Paths::plugin( $slug );
		$modified      = array();
		$this->checked = array();

		foreach ( $files as $rel => $hashes ) {
			$path = $plugin_dir . '/' . $rel;
			if ( ! file_exists( $path ) ) {
				continue; // Missing optional file — skip.
			}
			$this->checked[] = $slug . '/' . $rel;
			IntegrityJob::tick(); // Keeps a long job's lock fresh (KAN-119).
			$expected_sha = isset( $hashes['sha256'] ) ? (array) $hashes['sha256'] : array();
			$expected_md5 = isset( $hashes['md5'] ) ? (array) $hashes['md5'] : array();

			if ( $expected_sha ) {
				$actual = hash_file( 'sha256', $path );
				if ( ! in_array( $actual, $expected_sha, true ) ) {
					$modified[] = $rel;
				}
			} elseif ( $expected_md5 ) {
				$actual = md5_file( $path );
				if ( ! in_array( $actual, $expected_md5, true ) ) {
					$modified[] = $rel;
				}
			}
		}

		return $modified;
	}

	/**
	 * Flattened set of every official WordPress.org sha256 file hash for every installed,
	 * WordPress.org-hosted plugin at its currently-installed version — content-addressed (by
	 * hash, not path), so it can be handed straight to {@see \LoyalSecurity\Modules\Scanner\HeuristicScanner}'s
	 * `$allow_hashes` allowlist to trust any file whose content provably matches an official
	 * release, regardless of where it lives. Looked up per slug+version through {@see ChecksumCache} (so an upgrade
	 * invalidates automatically), which keeps the WordPress.org checksum API off every scan batch.
	 *
	 * @return array<string, bool> sha256 (lowercase hex) => true
	 */
	public function official_hash_set(): array {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		$hashes = array();
		foreach ( get_plugins() as $file => $data ) {
			$slug    = dirname( $file );
			$version = isset( $data['Version'] ) ? (string) $data['Version'] : '';
			if ( '.' === $slug || '' === $version ) {
				continue;
			}

			foreach ( $this->hash_list_for( $slug, $version ) as $hash ) {
				$hashes[ $hash ] = true;
			}
		}

		return $hashes;
	}

	/**
	 * Official sha256 hash list for one plugin at one version, read through {@see ChecksumCache}
	 * (file-backed, shared with {@see verify_plugin()}). Shared by {@see official_hash_set()} (all
	 * plugins, for the scanner allowlist) and {@see \LoyalSecurity\Modules\Firewall\PatchSuggester}
	 * (single slug, to recognise a pristine official file before drafting a virtual-patch
	 * suggestion against it). An empty list (not on WordPress.org, or a fetch failure) is cached
	 * only for {@see ChecksumCache::EMPTY_TTL} — see that constant for why.
	 *
	 * @return string[] Lowercase sha256 hex hashes ([] when unverifiable).
	 */
	public function hash_list_for( string $slug, string $version ): array {
		return ChecksumCache::sha256_list( $slug, $version );
	}
}
