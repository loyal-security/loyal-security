<?php
/**
 * Custom file-integrity baseline (snapshot + diff).
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Integrity;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Modules\Scanner\FileWalker;

/**
 * For files without an official checksum source (themes, premium plugins, mu-plugins), the
 * baseline records a SHA-256 snapshot and reports additions/modifications/deletions on
 * subsequent runs — catching tampering even where WordPress.org has no reference.
 */
class Baseline {

	/**
	 * Sentinel path stored by {@see snapshot_files()} so that a file-list source is known to
	 * have been snapshotted even when zero files were present at the time. Without it, a source
	 * that had no drop-ins at baseline would report `has_baseline => false`, and a drop-in
	 * planted afterwards (a classic backdoor persistence trick) would never be flagged as
	 * "added". The marker is excluded from the diff itself.
	 */
	private const MARKER = "\0loyalsec-baseline-marker";

	/** Rows per multi-row INSERT. */
	private const CHUNK_ROWS = 250;

	/** Approximate size cap of one INSERT statement, well under a 1 MB `max_allowed_packet`. */
	private const CHUNK_BYTES = 262144;

	/** A chunk of at least this many rows that is rejected row for row is treated as a systematic failure. */
	private const SYSTEMIC_ROWS = 8;

	/** Longest `source` the column holds (VARCHAR(64)). */
	private const SOURCE_MAX = 64;

	/** Prefix of the temporary source a snapshot is written under when it has no transaction. */
	private const TMP_NEW = '~new:';

	/** Prefix of the temporary source the previous rows are parked under while the new ones are switched in. */
	private const TMP_OLD = '~old:';

	/** Parked rows younger than this (seconds) are never restored or removed by {@see restore_parked()}: a switch in progress may own them. */
	private const PARK_GRACE = 300;

	/** Table engines that can roll a snapshot back. Anything else (MyISAM, Aria, ...) gets the temporary-source write. */
	private const TRANSACTIONAL_ENGINES = array( 'innodb', 'xtradb', 'tokudb', 'rocksdb', 'ndbcluster', 'ndb' );

	/**
	 * While switch_in() has the previous rows of a source parked: array( source, parked name, whether
	 * the park step succeeded ). Read by abandon() so a throw after the park step puts them back.
	 *
	 * @var array{0:string,1:string,2:bool}|null
	 */
	private ?array $parked = null;

	private function table(): string {
		global $wpdb;
		return $wpdb->prefix . 'loyalsec_integrity_baseline';
	}

	/**
	 * Whether a baseline was ever taken for a source.
	 *
	 * @param string $source Source key.
	 */
	public function has( string $source ): bool {
		global $wpdb;
		$found = (bool) $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- live baseline state.
			$wpdb->prepare( 'SELECT 1 FROM %i WHERE source = %s LIMIT 1', $this->table(), $source )
		);
		// A snapshot that was killed between the two UPDATEs of its switch left the previous rows parked.
		return $found || $this->restore_parked( $source ) > 0;
	}

	/**
	 * Snapshot a directory tree under a named source.
	 *
	 * @param string $source Logical source key (e.g. 'theme:twentytwentyfive').
	 * @param string $root   Absolute directory.
	 * @return int Number of files recorded.
	 */
	public function snapshot( string $source, string $root ): int {
		$walker = new FileWalker( array( 'php', 'js', 'css', 'phtml', 'inc' ), false );
		$paths  = array();
		$hashes = '';
		foreach ( $walker->walk( $root ) as $path ) {
			$hash = hash_file( 'sha256', $path, true );
			IntegrityJob::tick(); // Keeps a long job's lock fresh (KAN-119).
			if ( false === $hash ) {
				continue;
			}
			$paths[] = mb_substr( $this->relative( $path, $root ), 0, 255 );
			$hashes .= $hash; // Raw 32 bytes each: one string instead of one array slot and string per file.
		}
		// A tree with no files (an empty mu-plugins folder) still counts as snapshotted: the marker row
		// keeps the source from reporting "no baseline yet" for ever, and a file added later is "added".
		return $this->replace_source( $source, basename( $root ), $paths, $hashes, empty( $paths ) );
	}

	/**
	 * The stored rows of a source. A source with none is first given back its parked previous rows,
	 * if a killed snapshot left them (see {@see restore_parked()}).
	 *
	 * @param string $source Source key.
	 * @return array<int, array<string, string>>
	 */
	private function load_rows( string $source ): array {
		global $wpdb;
		$rows = array();
		for ( $pass = 0; $pass < 2; $pass++ ) {
			$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- live baseline state.
				$wpdb->prepare( 'SELECT path, hash FROM %i WHERE source = %s', $this->table(), $source ),
				ARRAY_A
			);
			if ( ! empty( $rows ) || 0 !== $pass || $this->restore_parked( $source ) < 1 ) {
				break;
			}
		}
		return is_array( $rows ) ? $rows : array();
	}

	/**
	 * Diff a directory tree against its stored baseline.
	 *
	 * @param string $source Source key.
	 * @param string $root   Absolute directory.
	 * @return array{modified:string[],added:string[],deleted:string[],has_baseline:bool}
	 */
	public function diff( string $source, string $root ): array {
		global $wpdb;
		$rows = $this->load_rows( $source );
		if ( empty( $rows ) ) {
			return array( 'modified' => array(), 'added' => array(), 'deleted' => array(), 'has_baseline' => false );
		}

		$baseline = array();
		foreach ( $rows as $r ) {
			if ( self::MARKER === $r['path'] ) {
				continue; // Sentinel of an empty tree, not a real file.
			}
			$baseline[ $r['path'] ] = $r['hash'];
		}

		$modified = array();
		$added    = array();
		$walker   = new FileWalker( array( 'php', 'js', 'css', 'phtml', 'inc' ), false );
		$current  = array();

		foreach ( $walker->walk( $root ) as $path ) {
			$rel             = $this->relative( $path, $root );
			$current[ $rel ] = true;
			$hash            = hash_file( 'sha256', $path );
			IntegrityJob::tick(); // Keeps a long job's lock fresh (KAN-119).
			if ( ! isset( $baseline[ $rel ] ) ) {
				$added[] = $rel;
			} elseif ( $baseline[ $rel ] !== $hash ) {
				$modified[] = $rel;
			}
		}

		$deleted = array_values( array_diff( array_keys( $baseline ), array_keys( $current ) ) );

		return array(
			'modified'     => $modified,
			'added'        => $added,
			'deleted'      => $deleted,
			'has_baseline' => true,
		);
	}

	/**
	 * Snapshot an explicit list of files under a base directory.
	 *
	 * Unlike {@see snapshot()} this does not walk a tree — it hashes only the given relative
	 * paths. Used for drop-ins (`object-cache.php`, `advanced-cache.php`, `db.php`, …) which
	 * live loose in `wp-content` and must not trigger a recursive walk of the whole directory.
	 * A sentinel row is always written so the source counts as baselined even if no listed file
	 * currently exists.
	 *
	 * @param string   $source Logical source key.
	 * @param string   $base   Absolute base directory the paths are relative to.
	 * @param string[] $files  Relative file paths under $base.
	 * @return int Number of real files recorded (excludes the sentinel).
	 */
	public function snapshot_files( string $source, string $base, array $files ): int {
		$base   = rtrim( $base, '/\\' );
		$paths  = array();
		$hashes = '';
		foreach ( $files as $rel ) {
			$rel  = ltrim( $rel, '/\\' );
			$path = $base . '/' . $rel;
			if ( ! is_file( $path ) ) {
				continue;
			}
			$hash = hash_file( 'sha256', $path, true );
			IntegrityJob::tick(); // Keeps a long job's lock fresh (KAN-119).
			if ( false === $hash ) {
				continue;
			}
			$paths[] = mb_substr( $rel, 0, 255 );
			$hashes .= $hash;
		}
		return $this->replace_source( $source, $source, $paths, $hashes, true );
	}

	/**
	 * Diff an explicit list of files against their stored baseline.
	 *
	 * @param string   $source Source key.
	 * @param string   $base   Absolute base directory.
	 * @param string[] $files  Relative file paths currently present under $base.
	 * @return array{modified:string[],added:string[],deleted:string[],has_baseline:bool}
	 */
	public function diff_files( string $source, string $base, array $files ): array {
		global $wpdb;
		$rows = $this->load_rows( $source );
		if ( empty( $rows ) ) {
			return array( 'modified' => array(), 'added' => array(), 'deleted' => array(), 'has_baseline' => false );
		}

		$baseline = array();
		foreach ( $rows as $r ) {
			if ( self::MARKER === $r['path'] ) {
				continue; // Sentinel — not a real file.
			}
			$baseline[ $r['path'] ] = $r['hash'];
		}

		$base     = rtrim( $base, '/\\' );
		$modified = array();
		$added    = array();
		$current  = array();

		foreach ( $files as $rel ) {
			$rel             = ltrim( $rel, '/\\' );
			$current[ $rel ] = true;
			$path            = $base . '/' . $rel;
			$hash            = is_file( $path ) ? hash_file( 'sha256', $path ) : false;
			IntegrityJob::tick(); // Keeps a long job's lock fresh (KAN-119).
			if ( ! isset( $baseline[ $rel ] ) ) {
				$added[] = $rel;
			} elseif ( $baseline[ $rel ] !== $hash ) {
				$modified[] = $rel;
			}
		}

		$deleted = array_values( array_diff( array_keys( $baseline ), array_keys( $current ) ) );

		return array(
			'modified'     => $modified,
			'added'        => $added,
			'deleted'      => $deleted,
			'has_baseline' => true,
		);
	}

	/**
	 * Delete every baseline row of a source (a plugin or theme that no longer exists), including the
	 * rows a killed snapshot left PARKED for it ("~old:..." names, see {@see park_name()}): otherwise a
	 * plugin deleted and installed again within the one-day sweep would have its old baseline given
	 * back by {@see has()} and every changed file reported as modified.
	 *
	 * The match is case-exact (`plugin:Foo` never removes `plugin:foo`, which the column's
	 * case-insensitive collation would otherwise do).
	 *
	 * @param string $source Source key.
	 * @return int Rows deleted (live and parked).
	 */
	public static function forget( string $source ): int {
		global $wpdb;
		if ( '' === $source ) {
			return 0;
		}
		$n = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- live baseline state.
			$wpdb->prepare( 'DELETE FROM %i WHERE source = %s AND BINARY source = %s', $wpdb->prefix . 'loyalsec_integrity_baseline', $source, $source )
		);
		return ( false === $n ? 0 : (int) $n ) + self::forget_parked( $source );
	}

	/**
	 * Delete the rows a killed snapshot left parked for a source: names "~old:<8 hex>:<4 hex>:<source>"
	 * (the source starts at character 20), matched case-exactly like {@see forget()}. A source too long
	 * to be part of a parked name has none. Also used by the orphan sweep of deleted plugins and themes.
	 *
	 * @param string $source Source key.
	 * @return int Rows deleted.
	 */
	public static function forget_parked( string $source ): int {
		global $wpdb;
		if ( '' === $source || strlen( self::TMP_OLD ) + 8 + 1 + 4 + 1 + strlen( $source ) > self::SOURCE_MAX ) {
			return 0;
		}
		$n = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- parked baseline state of a source that is gone.
			$wpdb->prepare( 'DELETE FROM %i WHERE source LIKE %s AND CHAR_LENGTH( source ) > 19 AND BINARY SUBSTRING( source, 20 ) = %s', $wpdb->prefix . 'loyalsec_integrity_baseline', self::TMP_OLD . '%', $source )
		);
		return false === $n ? 0 : (int) $n;
	}

	/**
	 * Baseline source key of a plugin.
	 *
	 * This duplicates the rule in {@see PluginChecksums::baseline_target()} (a bare `.php` file in
	 * the plugins folder is keyed by its file name, anything else by its folder). Both must stay
	 * in step; docs/tests/kan104-baseline.php fails if they disagree.
	 *
	 * @param string $file Plugin file relative to the plugins folder, e.g. "my-plugin/my-plugin.php".
	 */
	public static function plugin_source( string $file ): string {
		$slug = dirname( $file );
		return '.' === $slug ? 'plugin:' . basename( $file ) : 'plugin:' . $slug;
	}

	/**
	 * Baseline source key of a theme (same rule as the keys of {@see ThemeChecksums::theme_roots()}).
	 *
	 * @param string $stylesheet Theme directory name.
	 */
	public static function theme_source( string $stylesheet ): string {
		return 'theme:' . $stylesheet;
	}

	/**
	 * The source keys that exist on this site right now: one per installed plugin and theme, plus
	 * `mu-plugins` and `dropins`.
	 *
	 * Returns an empty array when the list cannot be trusted (WordPress listed no plugins or no
	 * themes, or the plugins folder cannot be read). A real site always yields at least the
	 * `mu-plugins` and `dropins` keys, so an empty result means "do not act on this"; callers
	 * that delete baselines must treat it that way. A folder that exists on disk counts as
	 * present even when WordPress does not list it as a plugin or theme.
	 *
	 * @return string[] Source keys.
	 */
	public static function present_sources(): array {
		if ( ! function_exists( 'get_plugins' ) ) {
			$file = defined( 'ABSPATH' ) ? ABSPATH . 'wp-admin/includes/plugin.php' : '';
			if ( '' !== $file && is_file( $file ) ) {
				require_once $file;
			}
		}
		if ( ! function_exists( 'get_plugins' ) || ! function_exists( 'wp_get_themes' ) ) {
			return array();
		}

		$plugins_dir = \LoyalSecurity\Support\Paths::plugins();
		if ( ! is_dir( $plugins_dir ) || ! is_readable( $plugins_dir ) ) {
			return array();
		}
		$plugins = get_plugins();
		$themes  = wp_get_themes();
		if ( ! is_array( $plugins ) || ! $plugins || ! is_array( $themes ) || ! $themes ) {
			return array();
		}

		$out = array( 'mu-plugins', 'dropins' );
		foreach ( array_keys( $plugins ) as $file ) {
			$out[] = self::plugin_source( (string) $file );
		}
		foreach ( array_keys( $themes ) as $stylesheet ) {
			$out[] = self::theme_source( (string) $stylesheet );
		}
		// Anything still on disk keeps its baseline, listed by WordPress or not.
		$entries = scandir( $plugins_dir );
		if ( false === $entries ) {
			return array();
		}
		foreach ( $entries as $entry ) {
			if ( '.' !== $entry && '..' !== $entry && is_dir( $plugins_dir . '/' . $entry ) ) {
				$out[] = 'plugin:' . $entry;
			}
		}
		if ( function_exists( 'get_theme_root' ) ) {
			$theme_dir = (string) get_theme_root();
			$entries   = '' !== $theme_dir && is_dir( $theme_dir ) ? scandir( $theme_dir ) : array();
			foreach ( (array) $entries as $entry ) {
				if ( '.' !== $entry && '..' !== $entry && is_dir( $theme_dir . '/' . $entry ) ) {
					$out[] = self::theme_source( $entry );
				}
			}
		}

		// A key longer than the column is stored cut off (or rejected); keep both spellings.
		foreach ( $out as $key ) {
			if ( mb_strlen( $key ) > self::SOURCE_MAX ) {
				$out[] = mb_substr( $key, 0, self::SOURCE_MAX );
			}
		}
		return array_values( array_unique( $out ) );
	}

	/**
	 * `deleted_plugin` callback: drop the baseline of a plugin WordPress just deleted.
	 *
	 * @param string $plugin_file Plugin file relative to the plugins folder.
	 * @param bool   $deleted     Whether the deletion succeeded.
	 */
	public static function on_deleted_plugin( $plugin_file, $deleted = true ): void {
		if ( true !== $deleted || ! is_string( $plugin_file ) || '' === $plugin_file ) {
			return;
		}
		// Never drop the reference of something that is still on disk (e.g. a failed delete). The
		// check is case-exact, so it also holds on a case-insensitive file system.
		$plugins = \LoyalSecurity\Support\Paths::plugins();
		$slug    = dirname( $plugin_file );
		if ( self::exists_exact( $plugins, '.' === $slug ? basename( $plugin_file ) : $slug ) ) {
			return;
		}
		self::forget( self::plugin_source( $plugin_file ) );
	}

	/**
	 * `deleted_theme` callback: drop the baseline of a theme WordPress just deleted.
	 *
	 * @param string $stylesheet Theme directory name.
	 * @param bool   $deleted    Whether the deletion succeeded.
	 */
	public static function on_deleted_theme( $stylesheet, $deleted = true ): void {
		if ( true !== $deleted || ! is_string( $stylesheet ) || '' === $stylesheet ) {
			return;
		}
		$themes = function_exists( 'get_theme_root' ) ? (string) get_theme_root( $stylesheet ) : \LoyalSecurity\Support\Paths::themes();
		if ( self::exists_exact( $themes, $stylesheet ) ) {
			return; // Still on disk.
		}
		self::forget( self::theme_source( $stylesheet ) );
	}

	/**
	 * Replace the stored rows of a source with a new set, in one transaction.
	 *
	 * START TRANSACTION, DELETE the source, chunked multi-row INSERT, COMMIT: a reader never sees
	 * an empty or half-written baseline, and a failure rolls back so the previous baseline
	 * survives. Files are hashed before the transaction starts, so it stays open only for the
	 * writes.
	 *
	 * Behaviour worth knowing:
	 * - START TRANSACTION implicitly commits a transaction the caller left open. Nothing in this
	 *   plugin calls a snapshot inside one; do not.
	 * - Atomicity and the "readers never see a partial baseline" guarantee need a transactional
	 *   table engine (InnoDB). On a table without transactions (MyISAM, Aria, ...) and on the
	 *   redo-outside-a-transaction path nothing can be rolled back, so the new rows are written
	 *   under a temporary source name first and only switched in (two UPDATEs, then a DELETE of
	 *   the parked old rows) once the database confirmed them: a snapshot that stores nothing
	 *   leaves the previous baseline in place (KAN-132). Before the switch the new rows are
	 *   counted under their temporary name, and the second UPDATE must move exactly that many;
	 *   otherwise (a column too short for the name in a non-strict server, rows lost meanwhile)
	 *   the parked rows are put back and the snapshot reports failure. An exception between the
	 *   two UPDATEs puts them back too. The switch itself is not atomic: between its two UPDATEs
	 *   a reader sees no rows for that source. A process killed exactly there (no code runs)
	 *   leaves the old rows parked under a name that carries the source: the next lookup of that
	 *   source ({@see has()}, {@see diff()}, {@see diff_files()}, the next snapshot) gives them
	 *   back once they are {@see self::PARK_GRACE} seconds old, so the window is the grace time
	 *   plus the wait for that lookup, not "until the next snapshot". A source key too long to
	 *   fit in the parked name (over 45 characters) is not recoverable by name; its stray rows
	 *   are swept a day later. A multi-row INSERT that was partly kept is detected and the
	 *   temporary rows are rewritten one by one.
	 * - If the connection is replaced mid-snapshot (a reconnect after "server has gone away"
	 *   silently ends the transaction while the remaining chunks land outside it), that is
	 *   detected before COMMIT and the whole source is rewritten once, outside a transaction.
	 *
	 * A row is only counted once the database confirmed it. If a multi-row statement is rejected
	 * (one value the column refuses, as in the varchar(20)-vs-'theme:<slug>' incident), that chunk
	 * is retried row by row so one bad row cannot lose the others and is neither stored nor
	 * counted. Errors that mean the transaction itself is gone (deadlock, lost connection, lock
	 * timeout) stop the snapshot instead: rolled back, nothing counted, old rows kept. So does a
	 * snapshot in which not one row could be stored although files were found.
	 *
	 * @param string   $source   Source key.
	 * @param string   $slug     Value of the slug column for every row.
	 * @param string[] $paths    Relative paths (already cut to 255 characters).
	 * @param string   $hashes   Raw SHA-256 digests, 32 bytes each, concatenated in path order.
	 * @param bool     $sentinel Whether to store the "snapshotted" marker row first.
	 * @return int Real files stored (the marker is not counted).
	 */
	private function replace_source( string $source, string $slug, array $paths, string $hashes, bool $sentinel ): int {
		global $wpdb;
		$now       = gmdate( 'Y-m-d H:i:s' );
		$was_quiet = $wpdb->suppress_errors( true );
		$tx        = true;
		$single    = false;
		$counted   = 0;
		// Name of the temporary source a snapshot without a transaction is written under (see write_source()).
		$work = self::TMP_NEW . sprintf( '%08x:%s', time(), substr( md5( uniqid( $source, true ) ), 0, 8 ) );
		try {
			for ( $try = 0; $try < 3; $try++ ) {
				$res = $this->write_source( $source, $slug, $now, $paths, $hashes, $sentinel, $tx, $single, $work );
				if ( 'redo_single' === $res[0] ) {
					$tx     = false;
					$single = true;
					continue;
				}
				if ( 'redo_plain' === $res[0] ) {
					$tx = false;
					continue;
				}
				$counted = 'ok' === $res[0] ? $res[1] : 0;
				break;
			}
		} finally {
			$wpdb->suppress_errors( $was_quiet );
		}
		return $counted;
	}

	/**
	 * One attempt at writing a source. Returns array( status, files stored ) where status is
	 * 'ok', 'failed' (old rows kept), 'redo_single' (a failed chunk was partly kept: clear the
	 * work rows and store row by row) or 'redo_plain' (the connection changed under the
	 * transaction: rewrite the source outside one).
	 *
	 * Anything thrown while writing ends the open transaction (ROLLBACK) and drops the temporary
	 * rows before it is passed on, so a failure never leaves a transaction open on the connection.
	 *
	 * @param string   $source   Source key.
	 * @param string   $slug     Slug column value.
	 * @param string   $now      created_at value.
	 * @param string[] $paths    Relative paths.
	 * @param string   $hashes   Raw SHA-256 digests, 32 bytes each, in path order.
	 * @param bool     $sentinel Whether to store the marker row first.
	 * @param bool     $tx       Whether to use a transaction.
	 * @param bool     $single   Whether to insert row by row from the start.
	 * @param string   $work     Temporary source name used when there is no transaction.
	 * @return array{0:string,1:int}
	 * @throws \Throwable Whatever the database layer threw, after cleaning up.
	 */
	private function write_source( string $source, string $slug, string $now, array $paths, string $hashes, bool $sentinel, bool $tx, bool $single, string $work ): array {
		$in_tx   = false;
		$use_tmp = false;
		try {
			return $this->write_attempt( $source, $slug, $now, $paths, $hashes, $sentinel, $tx, $single, $work, $in_tx, $use_tmp );
		} catch ( \Throwable $e ) {
			try {
				$this->abandon( $in_tx, $use_tmp, $work );
			} catch ( \Throwable $ignored ) {
				unset( $ignored ); // The original failure is the one worth reporting.
			}
			throw $e;
		}
	}

	/**
	 * The body of {@see write_source()}.
	 *
	 * @param string   $source   Source key.
	 * @param string   $slug     Slug column value.
	 * @param string   $now      created_at value.
	 * @param string[] $paths    Relative paths.
	 * @param string   $hashes   Raw SHA-256 digests.
	 * @param bool     $sentinel Whether to store the marker row first.
	 * @param bool     $tx       Whether to use a transaction.
	 * @param bool     $single   Whether to insert row by row from the start.
	 * @param string   $work     Temporary source name used when there is no transaction.
	 * @param bool     $in_tx    Set to true once a transaction is open.
	 * @param bool     $use_tmp  Set to true when the rows are written under $work.
	 * @return array{0:string,1:int}
	 */
	private function write_attempt( string $source, string $slug, string $now, array $paths, string $hashes, bool $sentinel, bool $tx, bool $single, string $work, bool &$in_tx, bool &$use_tmp ): array {
		global $wpdb;
		$table = $this->table();
		$conn  = null;
		// A transaction only helps on an engine that can roll back; START TRANSACTION succeeds on MyISAM too.
		if ( $tx && $this->transactional_table() ) {
			$in_tx = false !== $wpdb->query( 'START TRANSACTION' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- transaction control, no data and nothing to cache.
			if ( $in_tx ) {
				$conn = $wpdb->get_var( 'SELECT CONNECTION_ID()' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the connection id must be read live to detect a dropped connection.
			}
		}
		$use_tmp = ! $in_tx;
		$target  = $use_tmp ? $work : $source;

		if ( $use_tmp ) {
			// Without a transaction the old rows stay where they are until the new ones are stored.
			$this->restore_parked( $source ); // Before the sweep: a killed earlier switch may have left them parked.
			$this->sweep_stale_temporary_rows();
		}
		$ok = false !== $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- replacing live baseline state.
			$wpdb->prepare( 'DELETE FROM %i WHERE source = %s', $table, $target )
		);
		if ( ! $ok ) {
			\LoyalSecurity\Support\Debug::log( 'integrity baseline delete failed for source "' . $target . '": ' . $wpdb->last_error );
			$this->abandon( $in_tx, $use_tmp, $work );
			return array( 'failed', 0 );
		}

		$stored    = 0; // Rows the database confirmed, marker included.
		$marker    = false; // Whether the marker row is among them.
		$attempted = 0; // Real files offered to the database.
		$total     = count( $paths ) + ( $sentinel ? 1 : 0 );
		$limit     = $single ? 1 : self::CHUNK_ROWS;
		$i         = 0;
		while ( $i < $total ) {
			// Cut a chunk by row count and by size, straight from the compact arrays.
			$chunk = array();
			$bytes = 0;
			while ( $i < $total && count( $chunk ) < $limit && ( ! $chunk || $bytes < self::CHUNK_BYTES ) ) {
				if ( $sentinel && 0 === $i ) {
					$row = array( self::MARKER, '' );
				} else {
					$k = $sentinel ? $i - 1 : $i;
					// Not mb_check_encoding(): the mbstring extension is optional on WordPress hosts and this runs inside the update hook.
					if ( 1 !== preg_match( '//u', $paths[ $k ] ) ) {
						\LoyalSecurity\Support\Debug::log( 'integrity baseline skipped a path that is not valid UTF-8 for source "' . $source . '"' );
						++$i;
						continue;
					}
					$row = array( $paths[ $k ], bin2hex( substr( $hashes, $k * 32, 32 ) ) );
					++$attempted;
				}
				$chunk[] = $row;
				$bytes  += strlen( $row[0] ) + 320;
				++$i;
			}
			if ( ! $chunk ) {
				break;
			}

			$added = $this->insert_rows( $target, $slug, $now, $chunk );
			if ( false !== $added ) {
				$stored += $added;
				$marker  = $marker || ( $added > 0 && self::MARKER === $chunk[0][0] );
				continue;
			}

			// The statement failed. If the transaction is gone there is nothing safe to retry; if a
			// non-transactional engine kept part of a multi-row statement a retry would store rows
			// twice, so clear the work rows and start over row by row. Otherwise store the chunk row
			// by row so one bad row loses only itself.
			\LoyalSecurity\Support\Debug::log( 'integrity baseline insert failed for source "' . $source . '": ' . $wpdb->last_error );
			if ( $this->transaction_lost( (string) $wpdb->last_error ) ) {
				$this->abandon( $in_tx, $use_tmp, $work );
				return array( 'failed', 0 );
			}
			if ( count( $chunk ) > 1 ) {
				if ( $this->has_unconfirmed_rows( $target, $stored ) ) {
					$this->abandon( $in_tx, $use_tmp, $work );
					return array( 'redo_single', 0 );
				}
				$accepted = 0;
				foreach ( $chunk as $row ) {
					$one = $this->insert_rows( $target, $slug, $now, array( $row ) );
					if ( false === $one ) {
						// Never count a row the DB actually rejected — a caller trusts the return
						// value to mean "recorded", and diff()'s has_baseline check depends on rows
						// genuinely existing.
						if ( $this->transaction_lost( (string) $wpdb->last_error ) ) {
							$this->abandon( $in_tx, $use_tmp, $work );
							return array( 'failed', 0 );
						}
						continue;
					}
					++$accepted;
					$stored += $one;
					$marker  = $marker || ( $one > 0 && self::MARKER === $row[0] );
				}
				// Every row of a sizeable chunk rejected is not "one bad row" but a systematic
				// refusal (column, charset or permission problem): stop instead of retrying the rest.
				if ( 0 === $accepted && count( $chunk ) >= self::SYSTEMIC_ROWS ) {
					\LoyalSecurity\Support\Debug::log( 'integrity baseline snapshot aborted for source "' . $source . '": the database rejected every row of a chunk' );
					$this->abandon( $in_tx, $use_tmp, $work );
					return array( 'failed', 0 );
				}
			}
		}
		$counted = $stored - ( $marker ? 1 : 0 );

		// Files were found but the database stored none of them: keep the old baseline.
		if ( $attempted > 0 && 0 === $counted ) {
			\LoyalSecurity\Support\Debug::log( 'integrity baseline stored no rows for source "' . $source . '"; previous baseline kept' );
			$this->abandon( $in_tx, $use_tmp, $work );
			return array( 'failed', 0 );
		}

		// A replaced connection means the server already rolled the transaction back and the
		// later chunks were written outside it: rewrite the source cleanly.
		if ( $in_tx && null !== $conn && (string) $conn !== (string) $wpdb->get_var( 'SELECT CONNECTION_ID()' ) ) { // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the connection id must be read live to detect a dropped connection.
			\LoyalSecurity\Support\Debug::log( 'integrity baseline connection changed during the snapshot of "' . $source . '"; rewriting it' );
			return array( 'redo_plain', 0 );
		}

		if ( $use_tmp ) {
			if ( ! $this->switch_in( $source, $work, $stored ) ) {
				$this->abandon( false, true, $work );
				return array( 'failed', 0 );
			}
			return array( 'ok', $counted );
		}
		return $this->end_transaction( $in_tx, true ) ? array( 'ok', $counted ) : array( 'failed', 0 );
	}

	/**
	 * Whether the baseline table can roll back (InnoDB). When the engine cannot be read the table is
	 * assumed to be transactional, which keeps the behaviour of earlier versions.
	 */
	private function transactional_table(): bool {
		global $wpdb;
		static $known = array();
		$table = $this->table();
		if ( ! isset( $known[ $table ] ) ) {
			$engine          = $wpdb->get_var( $wpdb->prepare( 'SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s', $table ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- schema inspection, once per request.
			$engine          = is_string( $engine ) ? strtolower( trim( $engine ) ) : '';
			$known[ $table ] = '' === $engine || in_array( $engine, self::TRANSACTIONAL_ENGINES, true );
		}
		return $known[ $table ];
	}

	/**
	 * Make the rows written under $work the baseline of $source: park the old rows, rename the new
	 * ones, then drop the parked ones. Every step before the last can be undone, so a statement
	 * that fails leaves the previous baseline in place.
	 *
	 * The new rows are counted under their full temporary name first, and the rename must move
	 * exactly that many: a non-strict server truncates a name that does not fit the column
	 * (the rows then sit under a shorter name than any later statement looks for), and the parked
	 * old rows would be deleted with nothing taken their place.
	 *
	 * @param string $source   Source key.
	 * @param string $work     Temporary source holding the new rows.
	 * @param int    $expected Rows stored under $work (the marker included).
	 * @return bool False when the switch failed (the old rows are put back).
	 */
	private function switch_in( string $source, string $work, int $expected ): bool {
		global $wpdb;
		$table = $this->table();
		$have  = (int) $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- live baseline state.
			$wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE source = %s', $table, $work )
		);
		if ( $have !== $expected ) {
			\LoyalSecurity\Support\Debug::log( 'integrity baseline found ' . $have . ' of ' . $expected . ' new rows under their temporary source for "' . $source . '"; previous baseline kept' );
			// Rows a server cut to a shorter name start like $work. The caller removes the exact name.
			$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- remove the unfinished snapshot.
				$wpdb->prepare( 'DELETE FROM %i WHERE source LIKE %s AND source <> %s AND LEFT( %s, CHAR_LENGTH( source ) ) = source', $table, self::TMP_NEW . '%', $work, $work )
			);
			return false;
		}
		$park         = $this->park_name( $source );
		$this->parked = array( $source, $park, false );
		$parked       = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- replacing live baseline state.
			$wpdb->prepare( 'UPDATE %i SET source = %s WHERE source = %s', $table, $park, $source )
		);
		if ( false === $parked ) {
			\LoyalSecurity\Support\Debug::log( 'integrity baseline could not park the old rows of "' . $source . '": ' . $wpdb->last_error );
			$this->unpark(); // A statement that failed halfway may have parked some.
			return false;
		}
		$this->parked[2] = true;
		if ( $parked > 0 && (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE source = %s', $table, $park ) ) !== (int) $parked ) { // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- live baseline state.
			// The parked name was cut short (a column narrower than the prefix plus the source key): find the rows by what is left of it.
			\LoyalSecurity\Support\Debug::log( 'integrity baseline could not find the parked rows of "' . $source . '" by name; putting them back' );
			$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- put the previous baseline back.
				$wpdb->prepare( 'UPDATE %i SET source = %s WHERE source LIKE %s AND LEFT( %s, CHAR_LENGTH( source ) ) = source', $table, $source, self::TMP_OLD . '%', $park )
			);
			$this->parked = null;
			return false;
		}
		$moved = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- replacing live baseline state.
			$wpdb->prepare( 'UPDATE %i SET source = %s WHERE source = %s', $table, $source, $work )
		);
		if ( false === $moved || (int) $moved !== $expected ) {
			\LoyalSecurity\Support\Debug::log( 'integrity baseline switched in ' . ( false === $moved ? 'nothing' : (int) $moved . ' of ' . $expected . ' rows' ) . ' for "' . $source . '": ' . $wpdb->last_error . '; previous baseline put back' );
			$this->unpark(); // Removes whatever part of the new rows landed under the source, then returns the old ones.
			return false;
		}
		$this->parked = null; // The new baseline is in place; a failure from here on must not undo it.
		$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- replacing live baseline state.
			$wpdb->prepare( 'DELETE FROM %i WHERE source = %s', $table, $park )
		);
		return true;
	}

	/**
	 * Name the previous rows of a source are parked under: "~old:<time>:<4 hex>:<source>", so a
	 * killed switch can be undone knowing only the source. A key too long for that (over 45
	 * characters) gets a name that carries no source.
	 *
	 * @param string $source Source key.
	 */
	private function park_name( string $source ): string {
		$stamp = sprintf( '%08x', time() );
		$rand  = substr( md5( uniqid( $source, true ) ), 0, 8 );
		$name  = self::TMP_OLD . $stamp . ':' . substr( $rand, 0, 4 ) . ':' . $source;
		return strlen( $name ) > self::SOURCE_MAX ? self::TMP_OLD . $stamp . ':' . $rand : $name;
	}

	/**
	 * Undo a switch that is in progress ({@see self::$parked}): remove the part of the new rows that
	 * already sits under the source (once the park step succeeded the source holds nothing else),
	 * then give the parked rows back. Does nothing when no switch is in progress.
	 */
	private function unpark(): void {
		global $wpdb;
		if ( null === $this->parked ) {
			return;
		}
		list( $source, $park, $done ) = $this->parked;
		$this->parked                 = null;
		$table                        = $this->table();
		if ( $done ) {
			$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- remove the unfinished snapshot.
				$wpdb->prepare( 'DELETE FROM %i WHERE source = %s', $table, $source )
			);
		}
		$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- put the previous baseline back.
			$wpdb->prepare( 'UPDATE %i SET source = %s WHERE source = %s', $table, $source, $park )
		);
	}

	/**
	 * Give a source its previous rows back after a snapshot was killed between the two UPDATEs of
	 * its switch (the rows are parked under "~old:<time>:<4 hex>:<source>", see {@see park_name()}).
	 *
	 * Only parked rows at least {@see self::PARK_GRACE} seconds old are touched (a switch in
	 * progress owns younger ones). If the source has rows again the parked ones are leftovers of a
	 * switch that finished (killed before its last DELETE) and are removed; if it has none, the
	 * newest parked set becomes its rows and older ones are removed. One indexed SELECT when
	 * nothing is parked.
	 *
	 * @param string $source Source key.
	 * @return int Rows given back.
	 */
	private function restore_parked( string $source ): int {
		global $wpdb;
		if ( '' === $source ) {
			return 0;
		}
		$table  = $this->table();
		$limit  = sprintf( '%08x', max( 0, time() - self::PARK_GRACE ) );
		$groups = $wpdb->get_col( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- live baseline state.
			$wpdb->prepare( 'SELECT DISTINCT source FROM %i WHERE source LIKE %s AND CHAR_LENGTH( source ) > 19 AND SUBSTRING( source, 6, 8 ) <= %s AND BINARY SUBSTRING( source, 20 ) = %s', $table, self::TMP_OLD . '%', $limit, $source )
		);
		if ( ! is_array( $groups ) || ! $groups ) {
			return 0;
		}
		rsort( $groups, SORT_STRING ); // Newest first: the stamp leads the name.
		$has_rows = (bool) $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- live baseline state.
			$wpdb->prepare( 'SELECT 1 FROM %i WHERE source = %s LIMIT 1', $table, $source )
		);
		$restored = 0;
		foreach ( $groups as $i => $group ) {
			if ( ! $has_rows && 0 === $i ) {
				$n        = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- put the previous baseline back.
					$wpdb->prepare( 'UPDATE %i SET source = %s WHERE source = %s', $table, $source, $group )
				);
				$restored = false === $n ? 0 : (int) $n;
				\LoyalSecurity\Support\Debug::log( 'integrity baseline of "' . $source . '": ' . $restored . ' rows given back after a snapshot was cut off mid-switch' );
				continue;
			}
			$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- remove leftovers of a finished switch.
				$wpdb->prepare( 'DELETE FROM %i WHERE source = %s', $table, $group )
			);
		}
		return $restored;
	}

	/**
	 * Undo a failed attempt: roll back an open transaction, put back rows a switch had parked and
	 * remove the temporary rows.
	 *
	 * @param bool   $in_tx   Whether a transaction is open.
	 * @param bool   $use_tmp Whether rows were written under $work.
	 * @param string $work    Temporary source name.
	 */
	private function abandon( bool $in_tx, bool $use_tmp, string $work ): void {
		global $wpdb;
		$this->end_transaction( $in_tx, false );
		$this->unpark(); // An exception after the park step: the previous baseline must not stay parked.
		if ( $use_tmp ) {
			$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- remove the unfinished snapshot.
				$wpdb->prepare( 'DELETE FROM %i WHERE source = %s', $this->table(), $work )
			);
		}
	}

	/**
	 * Remove temporary rows a killed process left behind (older than a day by the timestamp in
	 * their name). Once per request and table.
	 */
	private function sweep_stale_temporary_rows(): void {
		global $wpdb;
		static $done = array();
		$table = $this->table();
		if ( isset( $done[ $table ] ) ) {
			return;
		}
		$done[ $table ] = true;
		$stamp          = sprintf( '%08x', max( 0, time() - DAY_IN_SECONDS ) );
		foreach ( array( self::TMP_NEW, self::TMP_OLD ) as $prefix ) {
			$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- housekeeping of this table's own temporary rows.
				$wpdb->prepare( 'DELETE FROM %i WHERE source LIKE %s AND source < %s', $table, $prefix . '%', $prefix . $stamp )
			);
		}
	}

	/**
	 * One INSERT of one or more rows.
	 *
	 * @param string            $source Source key.
	 * @param string            $slug   Slug column value.
	 * @param string            $now    created_at value.
	 * @param array<int, array> $rows   [ path, hex hash ] pairs.
	 * @return int|false Rows the database stored (the marker row included), or false when the statement failed.
	 */
	private function insert_rows( string $source, string $slug, string $now, array $rows ) {
		global $wpdb;
		// Every value goes through prepare(), one literal tuple per row; the statement is the
		// prepared head plus the prepared tuples.
		$tuples = array();
		foreach ( $rows as $row ) {
			$tuples[] = $wpdb->prepare( '( %s, %s, %s, %s, %s )', $row[0], $row[1], $source, $slug, $now );
		}
		$stored = $wpdb->query( // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the head and every tuple are prepare() output; replacing live baseline state.
			$wpdb->prepare( 'INSERT INTO %i ( path, hash, source, slug, created_at ) VALUES ', $this->table() ) . implode( ', ', $tuples )
		);
		if ( false === $stored ) {
			return false;
		}
		// Trust the database's own count, never the number of rows sent.
		return max( 0, min( (int) $stored, count( $rows ) ) );
	}

	/**
	 * End the transaction. Does nothing (and reports success) when none was started.
	 *
	 * @param bool $in_tx  Whether START TRANSACTION succeeded.
	 * @param bool $commit True to COMMIT, false to ROLLBACK.
	 * @return bool False when a COMMIT failed (the rollback is then attempted).
	 */
	private function end_transaction( bool $in_tx, bool $commit ): bool {
		global $wpdb;
		if ( ! $in_tx ) {
			return true;
		}
		if ( $commit ) {
			if ( false !== $wpdb->query( 'COMMIT' ) ) { // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- transaction control, no data and nothing to cache.
				return true;
			}
			\LoyalSecurity\Support\Debug::log( 'integrity baseline commit failed: ' . $wpdb->last_error );
		}
		$wpdb->query( 'ROLLBACK' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- transaction control, no data and nothing to cache.
		return false;
	}

	/**
	 * Whether the source holds more rows than this snapshot has confirmed, which only happens
	 * when a failed multi-row INSERT was partly kept (a table engine without transactions).
	 *
	 * @param string $source    Source key.
	 * @param int    $confirmed Rows confirmed so far.
	 */
	private function has_unconfirmed_rows( string $source, int $confirmed ): bool {
		global $wpdb;
		$have = $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- live baseline state.
			$wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE source = %s', $this->table(), $source )
		);
		return null !== $have && (int) $have > $confirmed;
	}

	/**
	 * Whether a database error means the open transaction (and so the DELETE) is already gone,
	 * so further statements would run outside it.
	 *
	 * @param string $error Last database error message.
	 */
	private function transaction_lost( string $error ): bool {
		return 1 === preg_match( '/deadlock|gone away|lost connection|lock wait timeout|try restarting transaction|server has gone|read-only|error while sending|connection (?:was )?(?:killed|refused|reset)|aborted/i', $error );
	}

	/**
	 * Whether a file or folder exists with exactly this name (case included), even on a
	 * case-insensitive file system where is_dir( 'Foo' ) is true for a folder called "foo".
	 *
	 * @param string $base     Existing directory.
	 * @param string $relative Path below it, forward slashes.
	 */
	private static function exists_exact( string $base, string $relative ): bool {
		$dir = rtrim( $base, '/\\' );
		foreach ( explode( '/', str_replace( '\\', '/', $relative ) ) as $part ) {
			if ( '' === $part ) {
				continue;
			}
			$entries = is_dir( $dir ) ? scandir( $dir ) : false;
			if ( false === $entries || ! in_array( $part, $entries, true ) ) {
				return false;
			}
			$dir .= '/' . $part;
		}
		return true;
	}

	private function relative( string $path, string $root ): string {
		$root = rtrim( $root, '/\\' );
		return ltrim( str_replace( $root, '', $path ), '/\\' );
	}
}
