<?php
/**
 * File Integrity Monitoring module.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Integrity;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Core\AbstractModule;
use LoyalSecurity\Core\Cron;
use LoyalSecurity\Modules\Audit\EventCatalog;
use LoyalSecurity\Modules\Scanner\Finding;

/**
 * Coordinates core/plugin/theme integrity verification and records drift as findings so it
 * appears alongside malware results in the dashboard and incident workflow.
 */
class IntegrityModule extends AbstractModule {

	public function id(): string {
		return 'integrity';
	}

	public function title(): string {
		return __( 'File Integrity Monitoring', 'loyal-security' );
	}

	public function default_settings(): array {
		return array(
			'enabled'         => true,
			'verify_core'     => true,
			'verify_plugins'  => true,
			'verify_themes'   => true,
			'verify_mu'       => true,
			'scheduled'       => true,
		);
	}

	/** Findings the current run() recorded that were not already open. */
	private int $new_findings = 0;

	public function register_hooks(): void {
		add_action( Cron::REFRESH_SUMS, array( $this, 'run_scheduled' ) );
		add_action( 'upgrader_process_complete', array( $this, 'refresh_after_update' ), 20, 2 );
	}

	/**
	 * `upgrader_process_complete`: re-take the baseline of each plugin or theme WordPress just
	 * updated (or reinstalled from a zip), for those that have one. A premium plugin or a theme
	 * otherwise showed every legitimate update as tampering, with a critical alert. Changes
	 * made outside WordPress's updater are still reported.
	 *
	 * @param mixed $upgrader Upgrader instance (unused).
	 * @param mixed $extra    Details of what was upgraded.
	 */
	public function refresh_after_update( $upgrader, $extra = array() ): void {
		unset( $upgrader );
		if ( ! is_array( $extra ) || ! in_array( $extra['action'] ?? '', array( 'update', 'install' ), true ) ) {
			return;
		}
		$type = (string) ( $extra['type'] ?? '' );
		if ( 'plugin' === $type ) {
			$items   = isset( $extra['plugins'] ) ? (array) $extra['plugins'] : array( $extra['plugin'] ?? '' );
			$checker = new PluginChecksums();
			foreach ( array_filter( array_map( 'strval', $items ) ) as $file ) {
				$checker->refresh_baseline( $file );
			}
		} elseif ( 'theme' === $type ) {
			$items   = isset( $extra['themes'] ) ? (array) $extra['themes'] : array( $extra['theme'] ?? '' );
			$checker = new ThemeChecksums();
			foreach ( array_filter( array_map( 'strval', $items ) ) as $stylesheet ) {
				$checker->refresh_baseline( $stylesheet );
			}
		}
	}

	private function findings_table(): string {
		global $wpdb;
		return $wpdb->prefix . 'loyalsec_scan_findings';
	}

	/**
	 * Run a full integrity check and store findings.
	 *
	 * @return array<string, mixed>
	 */
	public function run(): array {
		$this->new_findings = 0;
		$scan_id            = 'fim_' . gmdate( 'YmdHis' );
		$summary = array( 'scan_id' => $scan_id, 'core' => null, 'plugins' => null, 'themes' => null, 'mu' => null );
		$changed = 0;

		if ( $this->setting( 'verify_core', true ) ) {
			$core              = ( new CoreChecksums() )->verify();
			$summary['core']   = $core;
			foreach ( $core['modified'] as $file ) {
				$this->record( $scan_id, $file, 'integrity-core-modified', 32, __( 'Core file modified vs WordPress.org checksum', 'loyal-security' ) );
				$changed++;
			}
			foreach ( $core['missing'] as $file ) {
				$this->record( $scan_id, $file, 'integrity-core-missing', 24, __( 'Core file missing', 'loyal-security' ) );
				$changed++;
			}
			foreach ( $core['unknown'] as $file ) {
				$this->record( $scan_id, $file, 'integrity-core-unknown', 30, __( 'Unexpected file in a WordPress core location (not part of the official distribution)', 'loyal-security' ) );
				$changed++;
			}
			// A modified or unexpected core file is no longer trusted, so deep-scan its
			// content for malware signatures (the heuristic scanner skips core locations by
			// default). This surfaces *what* the tampering is — e.g. an injected webshell or
			// the EICAR test string — alongside the bare "modified/unknown" signal.
			$deep                = $this->deep_scan_core( $scan_id, array_merge( $core['modified'], $core['unknown'] ) );
			$changed            += $deep;
			$this->new_findings += $deep; // deep_scan_core() only ever inserts findings not already open.
		}

		if ( $this->setting( 'verify_plugins', true ) ) {
			$plugins            = ( new PluginChecksums() )->verify_all();
			$summary['plugins'] = $plugins;
			foreach ( $plugins['modified'] as $m ) {
				$this->record( $scan_id, $m['slug'] . '/' . $m['file'], 'integrity-plugin-modified', 28, __( 'Plugin file modified vs WordPress.org checksum', 'loyal-security' ) );
				$changed++;
			}
			// A premium plugin whose vendor signs its builds carries its own file list, so it is
			// verifiable against the release itself rather than only against a snapshot taken on
			// this site — see ManifestChecksums. This runs for plugins WordPress.org cannot
			// verify, and unlike the baseline it works from the moment of install, with no
			// operator action and no network call.
			$changed += $this->record_manifest_findings( $scan_id, $plugins['manifest'] ?? array() );

			// Plugins not on WordPress.org (premium/custom) can't be checksum-verified, but
			// they're still watched via the same custom-baseline drift detection themes use —
			// see PluginChecksums::baseline_diff(). Only meaningful once a baseline exists;
			// "no baseline yet" itself is surfaced to the operator by the dashboard, not as a
			// finding (it isn't evidence of tampering, just an unsnapshotted plugin).
			foreach ( $plugins['unverifiable'] as $u ) {
				if ( empty( $u['has_baseline'] ) ) {
					continue;
				}
				foreach ( array_merge( $u['modified'], $u['added'] ) as $rel ) {
					$this->record( $scan_id, $u['slug'] . '/' . $rel, 'integrity-plugin-unverifiable-drift', 26, __( 'Unverifiable (non-WordPress.org) plugin file changed vs baseline', 'loyal-security' ) );
					$changed++;
				}
			}
		}

		if ( $this->setting( 'verify_themes', true ) ) {
			$themes            = ( new ThemeChecksums() )->verify_all();
			$summary['themes'] = $themes;
			foreach ( $themes as $t ) {
				if ( empty( $t['has_baseline'] ) ) {
					continue;
				}
				foreach ( array_merge( $t['modified'], $t['added'] ) as $rel ) {
					$this->record( $scan_id, $t['source'] . '/' . $rel, 'integrity-theme-drift', 20, __( 'Theme file changed vs baseline', 'loyal-security' ) );
					$changed++;
				}
			}
		}

		if ( $this->setting( 'verify_mu', true ) ) {
			$mu            = ( new MuPluginChecksums() )->verify_all();
			$summary['mu'] = $mu;
			foreach ( $mu as $m ) {
				if ( empty( $m['has_baseline'] ) ) {
					continue;
				}
				$is_dropin = 'dropins' === ( $m['source'] ?? '' );
				// A newly-appeared executing drop-in is a strong backdoor signal, so it scores
				// higher than an mu-plugin edit and higher for "added" than "modified".
				foreach ( $m['added'] as $rel ) {
					$rule  = $is_dropin ? 'integrity-dropin-added' : 'integrity-mu-added';
					$score = $is_dropin ? 34 : 26;
					$desc  = $is_dropin
						? __( 'New auto-executing drop-in appeared (not present at baseline) — verify it is legitimate', 'loyal-security' )
						: __( 'New must-use plugin file appeared vs baseline', 'loyal-security' );
					$this->record( $scan_id, $this->mu_finding_path( $m['source'], $rel ), $rule, $score, $desc );
					$changed++;
				}
				foreach ( $m['modified'] as $rel ) {
					$rule  = $is_dropin ? 'integrity-dropin-modified' : 'integrity-mu-modified';
					$score = $is_dropin ? 30 : 24;
					$desc  = $is_dropin ? __( 'Drop-in file changed vs baseline', 'loyal-security' ) : __( 'Must-use plugin file changed vs baseline', 'loyal-security' );
					$this->record( $scan_id, $this->mu_finding_path( $m['source'], $rel ), $rule, $score, $desc );
					$changed++;
				}
			}
		}

		// Alert only when this run found something not already open; a change the owner has
		// not dealt with yet should not send the same critical email every run.
		if ( $this->new_findings > 0 ) {
			$this->logger()->log( EventCatalog::INTEGRITY_CHANGED, array( 'scan_id' => $scan_id, 'changed' => $changed, 'new' => $this->new_findings ) );
		}

		$summary['changed'] = $changed;
		return $summary;
	}

	/**
	 * Record findings from verification against a release's own signed manifest.
	 *
	 * The two layers are reported separately on purpose, because they call for different
	 * actions. A broken *signature* means the file list and its signature disagree, so nothing
	 * in that folder can be trusted at all — per-file results are suppressed in that case,
	 * since an attacker able to rewrite the manifest would simply list their own hashes and
	 * every file would read as official. A *file* that disagrees with a manifest whose
	 * signature holds is the precise, actionable case: this file is not what the vendor
	 * shipped.
	 *
	 * A manifest older than signing (`legacy`), or a host without libsodium (`unsupported`),
	 * still gets its files compared. The comparison is then unauthenticated and would not stop
	 * someone who rewrote the manifest too, but it costs nothing and still catches the common
	 * case of a file edited by something that never knew the manifest was there.
	 *
	 * @param string                           $scan_id   Owning scan id.
	 * @param array<int, array<string, mixed>> $manifests Results from PluginChecksums::verify_all().
	 * @return int Findings recorded.
	 */
	private function record_manifest_findings( string $scan_id, array $manifests ): int {
		$changed = 0;

		foreach ( $manifests as $m ) {
			$slug      = (string) ( $m['slug'] ?? '' );
			$signature = (string) ( $m['signature'] ?? 'unsupported' );
			$identity  = (string) ( $m['identity'] ?? 'unknown' );
			if ( '' === $slug ) {
				continue;
			}

			if ( 'invalid' === $signature ) {
				$this->record(
					$scan_id,
					$slug . '/' . ManifestChecksums::MANIFEST_FILE,
					'integrity-plugin-signature-invalid',
					36,
					__( 'The signature on this plugin\'s file list does not match the list itself — the plugin folder has been altered', 'loyal-security' )
				);
				$changed++;
				continue;
			}

			if ( 'missing' === $signature ) {
				$this->record(
					$scan_id,
					$slug . '/' . ReleaseSignature::SIGNATURE_FILE,
					'integrity-plugin-signature-missing',
					30,
					__( 'This release should carry a signed file list and does not — the signature has been removed', 'loyal-security' )
				);
				$changed++;
				continue;
			}

			if ( 'mismatch' === $identity ) {
				$this->record(
					$scan_id,
					$slug . '/' . ManifestChecksums::MANIFEST_FILE,
					'integrity-plugin-manifest-foreign',
					34,
					__( 'This plugin\'s file list belongs to a different plugin or version — it has been replaced with one from elsewhere', 'loyal-security' )
				);
				$changed++;
				continue;
			}

			$official = 'valid' === $signature
				? __( 'Plugin file does not match the vendor\'s signed release', 'loyal-security' )
				: __( 'Plugin file does not match the file list shipped with this release', 'loyal-security' );

			foreach ( (array) ( $m['modified'] ?? array() ) as $rel ) {
				$this->record( $scan_id, $slug . '/' . $rel, 'integrity-plugin-manifest-mismatch', 30, $official );
				$changed++;
			}
			foreach ( (array) ( $m['added'] ?? array() ) as $rel ) {
				$this->record(
					$scan_id,
					$slug . '/' . $rel,
					'integrity-plugin-manifest-unlisted',
					30,
					__( 'File is not part of this plugin\'s release — it was added after packaging', 'loyal-security' )
				);
				$changed++;
			}
			foreach ( (array) ( $m['missing'] ?? array() ) as $rel ) {
				$this->record(
					$scan_id,
					$slug . '/' . $rel,
					'integrity-plugin-manifest-missing-file',
					22,
					__( 'File shipped with this plugin release is missing', 'loyal-security' )
				);
				$changed++;
			}
		}

		return $changed;
	}

	/**
	 * Build a stable, human-readable finding path for an mu-plugin / drop-in drift, prefixed so
	 * the dashboard treats it as a logical (non-disk) location rather than probing file_exists()
	 * on a relative path. See the `$db_prefixes` list in ScannerModule::findings().
	 */
	private function mu_finding_path( string $source, string $rel ): string {
		return ( 'dropins' === $source ? 'dropin:' : 'mu:' ) . $rel;
	}

	private function record( string $scan_id, string $path, string $rule, int $score, string $desc ): void {
		global $wpdb;
		// One open finding per file and rule: every scheduled run used to add another copy.
		$open = $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- live findings state.
			$wpdb->prepare( "SELECT id FROM %i WHERE status = 'open' AND path = %s AND rule = %s LIMIT 1", $this->findings_table(), $path, $rule )
		);
		if ( $open ) {
			return;
		}
		$finding = new Finding( $path, $rule, 'integrity', $score, 0, $desc );
		if ( false !== $wpdb->insert( $this->findings_table(), $finding->to_row( $scan_id ) ) ) { // phpcs:ignore WordPress.DB
			++$this->new_findings;
		}
	}

	/**
	 * Force a malware content scan of untrusted core files (modified or unexpected) and
	 * record any signature hits as malware findings, preserving the line + snippet so the
	 * code inspector can show exactly what was found.
	 *
	 * @param string   $scan_id   Owning scan id.
	 * @param string[] $rel_paths Paths relative to ABSPATH.
	 * @return int Findings recorded.
	 */
	private function deep_scan_core( string $scan_id, array $rel_paths ): int {
		if ( empty( $rel_paths ) ) {
			return 0;
		}
		global $wpdb;
		$scanner = new \LoyalSecurity\Modules\Scanner\HeuristicScanner();
		$abspath = untrailingslashit( \LoyalSecurity\Support\Paths::root() );
		$n       = 0;
		$table = $this->findings_table();
		foreach ( array_unique( $rel_paths ) as $rel ) {
			$abs = $abspath . '/' . ltrim( $rel, '/\\' );
			foreach ( $scanner->scan_file( $abs, 3145728, false ) as $f ) {
				// Re-home the finding on the relative path and tag it as core malware.
				$rule = 'malware-core/' . $f->rule;
				// Skip if an identical open finding already exists (repeat integrity runs).
				$exists = $wpdb->get_var( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- table name built from $wpdb->prefix, not user input.
					$wpdb->prepare(
						"SELECT id FROM %i WHERE status = 'open' AND path = %s AND rule = %s AND line = %d LIMIT 1", $table,
						$rel,
						$rule,
						(int) $f->line
					)
				);
				if ( $exists ) {
					continue;
				}
				$finding = new Finding( $rel, $rule, 'malware', max( 35, $f->score ), $f->line, $f->snippet );
				$wpdb->insert( $table, $finding->to_row( $scan_id ) ); // phpcs:ignore WordPress.DB
				$n++;
			}
		}
		return $n;
	}

	/**
	 * Snapshot baselines for themes/custom code (operator-initiated).
	 */
	public function snapshot_baselines(): int {
		return ( new ThemeChecksums() )->snapshot_all()
			+ ( new MuPluginChecksums() )->snapshot_all()
			+ ( new PluginChecksums() )->snapshot_unverifiable();
	}

	public function run_scheduled(): void {
		if ( $this->setting( 'scheduled', true ) ) {
			$this->run();
		}
	}
}
