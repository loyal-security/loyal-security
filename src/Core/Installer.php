<?php
/**
 * Database schema installer and migration runner.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Creates and maintains the plugin's custom tables via dbDelta. A stored schema version
 * drives idempotent upgrades.
 */
class Installer {

	private const VERSION_OPTION = 'loyalsec_db_version';

	/** Cron event that builds the findings index on a table too big to alter during a request. */
	public const FINDINGS_INDEX_HOOK = 'loyalsec_cron_findings_index';

	/**
	 * "version|time" or "version|time|pass": the next look at the upgrade to that version is due no
	 * earlier than `time`. While it is set, requests do no schema work at all (one cached option
	 * read), and one request at a time claims each retry.
	 *
	 * - "version|time": the schema pass is done and only the findings index is still outstanding.
	 * - "version|time|pass": the whole pass is claimed, or was claimed and has not finished. It is
	 *   written BEFORE the pass starts (an atomic claim), so a pass that dies (a fatal, a timeout, a
	 *   step that keeps failing) is retried when `time` comes, never on every request.
	 *
	 * A later release that bumps the version simply claims its own pass: a marker for the old
	 * version never holds it back, and one for this version delays nothing but its own retry.
	 */
	private const PENDING_OPTION = 'loyalsec_db_index_pending';

	/** Time of the last daily check that an upgraded site still has its findings index. */
	private const CHECK_OPTION = 'loyalsec_db_index_checked';

	/**
	 * When the findings index was first handed to the cron builder (a big table), as a timestamp. Read by
	 * {@see self::findings_index_overdue()}; removed when the new schema version is recorded.
	 */
	private const SINCE_OPTION = 'loyalsec_db_index_since';

	/** Seconds the deferred index may stay unbuilt before the admin is told (cron is probably not running). */
	private const OVERDUE_SECONDS = 3 * DAY_IN_SECONDS;

	/** One builder at a time: "expires|token", taken with an atomic insert. */
	private const LOCK_OPTION = 'loyalsec_findings_index_lock';

	/** The findings index added in schema 1.4.1 (the de-dupe lookup: open + path + rule). */
	private const FINDINGS_INDEX = 'path_rule';

	/**
	 * The index columns, as "column:prefix length" (an empty length means the whole column). The
	 * key is 128 * 4 + 120 * 4 = 992 bytes on utf8mb4: under the 1000 bytes MyISAM allows, so the
	 * ALTER works on every engine and charset the plugin's tables can be created with.
	 */
	private const FINDINGS_INDEX_COLUMNS = array( 'path:128', 'rule:' );

	/** Rows up to which the index is added during the request that finds it missing (about 0.4 s). */
	private const INLINE_ROWS = 20000;

	/** Seconds before a postponed upgrade is looked at again. */
	private const RETRY_SECONDS = 900;

	/** Seconds after which a builder that never finished is presumed dead. */
	private const LOCK_TTL = 1800;

	/**
	 * Register the hooks of the findings index: the deferred build and the daily self-check.
	 * Runs on every request, before {@see self::maybe_install()}, so a cron request can find its handler.
	 */
	public static function register_hooks(): void {
		add_action( self::FINDINGS_INDEX_HOOK, array( self::class, 'build_findings_index' ) );
		add_action( 'loyalsec_adopt_repair_hashes', array( \LoyalSecurity\Modules\Incident\RepairBackup::class, 'run_adoption' ) );
		add_action( 'admin_init', array( self::class, 'maybe_heal_findings_index' ), 20 );
	}

	/**
	 * Create/upgrade all tables if the stored version is behind.
	 */
	public static function maybe_install(): void {
		// Not part of the database pass: a site already at this version needs it too.
		if ( method_exists( \LoyalSecurity\Modules\Incident\RepairBackup::class, 'maybe_schedule_adoption' ) ) {
			\LoyalSecurity\Modules\Incident\RepairBackup::maybe_schedule_adoption();
		}
		if ( LOYALSEC_DB_VERSION === get_option( self::VERSION_OPTION, '' ) ) {
			return;
		}
		// An upgrade step that cannot run leaves the old version recorded and is retried on a
		// later request; it must never be able to stop the site loading.
		try {
			$pending = self::pending();
			if ( null !== $pending && LOYALSEC_DB_VERSION === $pending[0] ) {
				// A claim for this version exists: either only the findings index is outstanding, or a
				// pass was started and has not finished. The gate is checked before any work, and the
				// retry is claimed atomically, so one request at a time does it.
				if ( $pending[1] <= time() && self::claim_retry( $pending ) ) {
					if ( $pending[2] ) {
						self::run_pass();
					} else {
						self::retry_index();
					}
				}
				return;
			}
			// Claim the pass BEFORE running it: if it never gets to record anything (a fatal, a
			// timeout) the marker is already there and the next request waits instead of repeating it.
			if ( self::claim_pass() ) {
				self::run_pass();
			}
		} catch ( \Throwable $e ) {
			\LoyalSecurity\Support\Debug::log( 'database upgrade postponed - ' . $e->getMessage() );
		}
	}

	/**
	 * The whole upgrade: the schema, the clean-ups and the data steps. Records the new version
	 * only when every step is done.
	 */
	private static function run_pass(): void {
		$previous = (string) get_option( self::VERSION_OPTION, '' );
		$schema   = self::install();
		Cron::clear_retired_events();
		Assets::remove_legacy_htaccess();
		if ( ! $schema ) {
			// A table could not be created: the data steps would work on a schema that is not there, and the
			// version must not be recorded. The pass claim stays, so the whole pass is retried when it is due.
			\LoyalSecurity\Support\Debug::log( 'database upgrade postponed - a table could not be created' );
			return;
		}
		// Alerts are delivered differently from database version 1.4.5: an existing site is told once.
		if ( '' !== $previous && version_compare( $previous, '1.4.5', '<' ) ) {
			add_option( 'loyalsec_notif_explain', 1, '', false );
		}
		if ( self::upgrade_data() ) {
			self::record_version();
		}
	}

	/**
	 * Record the new schema version, then drop the pending marker. In THIS order: with the marker removed
	 * first, a request arriving between the two steps would see neither the new version nor a claim and
	 * start another whole pass. Also the daily self-check starts from here.
	 */
	public static function record_version(): void {
		// update_option() is false both when the write failed (or a filter vetoed it) and when the value is
		// already stored: only the stored value says which. Without the version on record, the claim stays.
		if ( ! update_option( self::VERSION_OPTION, LOYALSEC_DB_VERSION, true ) && LOYALSEC_DB_VERSION !== get_option( self::VERSION_OPTION, '' ) ) {
			\LoyalSecurity\Support\Debug::log( 'database upgrade finished but the version could not be recorded' );
			return;
		}
		delete_option( self::PENDING_OPTION );
		delete_option( self::SINCE_OPTION );
		update_option( self::CHECK_OPTION, (string) time(), true );
	}

	/**
	 * The data steps of an upgrade, after the schema pass. Idempotent. True only when every step
	 * is done, so the caller records the new version only then ({@see self::record_version()}); this
	 * method itself never records it nor removes the pending marker.
	 *
	 * - 1.4.0: bans stored before addresses were canonicalised (IPv6 spellings).
	 * - 1.4.2: ranges stored the 1.5.x way (base address in `ip`) move to their own key, merged with
	 *   the same range stored the new way (same step, {@see \LoyalSecurity\Modules\Firewall\BanStore::upgrade_stored_ips()}).
	 * - 1.4.1: the findings index (see {@see self::ensure_findings_index()}). When it is the only
	 *   step left, the retry is scheduled ({@see self::PENDING_OPTION}) and the schema pass is not repeated.
	 */
	public static function upgrade_data(): bool {
		$bans  = self::bans_done() || \LoyalSecurity\Modules\Firewall\BanStore::upgrade_stored_ips();
		$index = self::ensure_findings_index();
		if ( $bans && $index ) {
			return true;
		}
		if ( $bans ) {
			// The pass itself is done: from now on only the index is retried, not the whole pass.
			update_option( self::PENDING_OPTION, self::marker( LOYALSEC_DB_VERSION, time() + self::RETRY_SECONDS, false ), true );
		}
		// Otherwise (the ban rewrite did not commit) the pass marker claimed before the pass stays: the whole pass is retried when it is due.
		return false;
	}

	/**
	 * A claimed index retry: the table may have been created or the index built (by cron) since the
	 * pass. A table that still does not exist gets the whole pass again.
	 */
	private static function retry_index(): void {
		global $wpdb;
		if ( 'missing' === self::findings_index_state( $wpdb->prefix . 'loyalsec_scan_findings' ) ) {
			// The whole pass runs now: make the claim a whole-pass claim first (the retry holds an index-only
			// one), so a cron index build finishing meanwhile cannot make it due and start a second pass.
			$held = \LoyalSecurity\Support\Storage::read_option_uncached( self::PENDING_OPTION );
			if ( null !== $held && 0 === strpos( $held, LOYALSEC_DB_VERSION . '|' ) ) {
				\LoyalSecurity\Support\Storage::swap_option( self::PENDING_OPTION, $held, self::marker( LOYALSEC_DB_VERSION, time() + self::RETRY_SECONDS, true ) );
			}
			self::run_pass();
			return;
		}
		if ( self::ensure_findings_index() ) {
			self::record_version();
		}
	}

	/**
	 * Whether the ban rewrite has nothing to do and can never be done here: the bans table is not InnoDB
	 * (MyISAM and the like), the only engine {@see \LoyalSecurity\Modules\Firewall\BanStore::canonicalise_stored()}
	 * accepts (it could not undo the rewrite elsewhere), and it holds no row.
	 * Without this an empty MyISAM table kept the upgrade pending for ever. A non-empty one is still refused.
	 */
	private static function bans_done(): bool {
		global $wpdb;
		$table  = $wpdb->prefix . 'loyalsec_bans';
		$quiet  = $wpdb->suppress_errors( true );
		$engine = $wpdb->get_var( $wpdb->prepare( 'SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s', $table ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- schema inspection.
		$any    = null;
		if ( is_string( $engine ) && '' !== $engine && ! in_array( strtolower( $engine ), array( 'innodb' ), true ) ) {
			$any = $wpdb->get_var( $wpdb->prepare( 'SELECT 1 FROM %i LIMIT 1', $table ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- schema inspection.
			$ok  = '' === (string) $wpdb->last_error && null === $any;
		} else {
			$ok = false;
		}
		$wpdb->suppress_errors( $quiet );
		return $ok;
	}

	/**
	 * @return array{0:string,1:int,2:bool,3:string}|null The version the pending work belongs to, when it
	 *                                                    is due, whether it is the whole pass (true) or only
	 *                                                    the findings index (false), and the stored text as
	 *                                                    it is (what a compare-and-set must match); null when
	 *                                                    nothing is pending.
	 */
	private static function pending(): ?array {
		$raw = (string) get_option( self::PENDING_OPTION, '' );
		if ( false === strpos( $raw, '|' ) ) {
			return null;
		}
		$parts = explode( '|', $raw, 3 );
		return array( $parts[0], (int) $parts[1], 'pass' === ( $parts[2] ?? '' ), $raw );
	}

	/**
	 * The marker text for a version, due time and stage: the inverse of {@see self::pending()}.
	 */
	private static function marker( string $version, int $due, bool $pass ): string {
		return $version . '|' . $due . ( $pass ? '|pass' : '' );
	}

	/**
	 * Take the next retry: a compare-and-set on the pending value, so of all the requests that saw it
	 * due exactly one wins (it moves the due time forward before doing any work). The stage is kept.
	 *
	 * The swap is made on the text as it is stored (index 3), not on a marker rebuilt from its parts: a
	 * stored value whose due part is not a plain integer (a manual edit) would never match a rebuilt one.
	 *
	 * @param array{0:string,1:int,2?:bool,3?:string} $pending As returned by {@see self::pending()} (the stage may be left out: index only).
	 */
	private static function claim_retry( array $pending ): bool {
		return \LoyalSecurity\Support\Storage::swap_option(
			self::PENDING_OPTION,
			$pending[3] ?? self::marker( $pending[0], $pending[1], ! empty( $pending[2] ) ),
			self::marker( LOYALSEC_DB_VERSION, time() + self::RETRY_SECONDS, ! empty( $pending[2] ) )
		);
	}

	/**
	 * Claim the whole pass before running it. Only one request wins: the marker is created when there
	 * is none, or taken over (compare-and-set) when it is one this version does not own (an older
	 * version's, or unreadable). Where the database cannot answer at all the pass runs unclaimed, as
	 * it always did, rather than not at all.
	 */
	private static function claim_pass(): bool {
		$value = self::marker( LOYALSEC_DB_VERSION, time() + self::RETRY_SECONDS, true );
		$held  = \LoyalSecurity\Support\Storage::read_option_uncached( self::PENDING_OPTION );
		if ( null === $held ) {
			$made = \LoyalSecurity\Support\Storage::insert_option_if_absent( self::PENDING_OPTION, $value, true );
			return null === $made || $made;
		}
		if ( 0 === strpos( $held, LOYALSEC_DB_VERSION . '|' ) ) {
			// This version already holds the claim (another request got there between our cached read and
			// this one): never take over a LIVE claim, or two passes could run at once. Normally the retry in
			// maybe_install() finishes an overdue one, but a stale object cache can hide the marker from that
			// branch, so an overdue whole-pass claim is retried here, atomically (one request wins).
			$parts = explode( '|', $held, 3 );
			$due   = (int) ( $parts[1] ?? 0 );
			return 'pass' === ( $parts[2] ?? '' ) && $due <= time() && self::claim_retry( array( $parts[0], $due, true, $held ) );
		}
		return \LoyalSecurity\Support\Storage::swap_option( self::PENDING_OPTION, $held, $value );
	}

	/**
	 * Self-heal, once a day and only in the admin: a site whose findings index went missing after
	 * the upgrade (a restored backup, a manual DROP) gets it again. Cheap: one cached option read
	 * on every admin request, two small queries once a day.
	 */
	public static function maybe_heal_findings_index(): void {
		if ( LOYALSEC_DB_VERSION !== get_option( self::VERSION_OPTION, '' ) ) {
			return; // An upgrade is still in progress: it builds the index itself.
		}
		$last = (string) get_option( self::CHECK_OPTION, '' );
		if ( '' !== $last && (int) $last > time() - DAY_IN_SECONDS ) {
			return;
		}
		$now = (string) time();
		$won = '' === $last
			? true === \LoyalSecurity\Support\Storage::insert_option_if_absent( self::CHECK_OPTION, $now, true )
			: \LoyalSecurity\Support\Storage::swap_option( self::CHECK_OPTION, $last, $now );
		if ( ! $won ) {
			return;
		}
		try {
			self::ensure_findings_index();
		} catch ( \Throwable $e ) {
			\LoyalSecurity\Support\Debug::log( 'findings index check failed - ' . $e->getMessage() );
		}
	}

	/**
	 * Run dbDelta for every table definition.
	 *
	 * Integer columns spell their display width (BIGINT(20) UNSIGNED, INT(10) UNSIGNED, SMALLINT(5) UNSIGNED,
	 * INT(11)) exactly as MariaDB and MySQL before 8.0.19 report it: dbDelta compares the text, and without
	 * the width it re-issued a no-op CHANGE COLUMN for every such column on every pass (each waits for the
	 * table's lock). Newer MySQL does not report widths and WordPress ignores them there.
	 *
	 * @return bool True when every table exists afterwards. dbDelta itself reports no failure, so a table
	 *              that could not be created would otherwise go unnoticed and the upgrade end as done.
	 */
	public static function install(): bool {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';

		$charset = $wpdb->get_charset_collate();
		$prefix  = $wpdb->prefix . 'loyalsec_';

		$queries = array();

		// Audit events.
		$queries[] = "CREATE TABLE {$prefix}events (
			id BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
			event_type VARCHAR(64) NOT NULL DEFAULT '',
			severity SMALLINT(5) UNSIGNED NOT NULL DEFAULT 10,
			user_id BIGINT(20) UNSIGNED NOT NULL DEFAULT 0,
			ip VARCHAR(45) NOT NULL DEFAULT '',
			method VARCHAR(10) NOT NULL DEFAULT '',
			request_uri VARCHAR(512) NOT NULL DEFAULT '',
			user_agent VARCHAR(512) NOT NULL DEFAULT '',
			context LONGTEXT NULL,
			proxy_headers TEXT NULL,
			created_at DATETIME NOT NULL DEFAULT '0000-00-00 00:00:00',
			PRIMARY KEY  (id),
			KEY event_type (event_type),
			KEY severity (severity),
			KEY ip (ip),
			KEY user_id (user_id),
			KEY created_at (created_at)
		) {$charset};";

		// IP bans (temporary + permanent).
		$queries[] = "CREATE TABLE {$prefix}bans (
			id BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
			ip VARCHAR(45) NOT NULL DEFAULT '',
			cidr VARCHAR(50) NULL,
			reason VARCHAR(191) NOT NULL DEFAULT '',
			type VARCHAR(20) NOT NULL DEFAULT 'temporary',
			source VARCHAR(40) NOT NULL DEFAULT 'manual',
			hits INT(10) UNSIGNED NOT NULL DEFAULT 0,
			created_at DATETIME NOT NULL DEFAULT '0000-00-00 00:00:00',
			expires_at DATETIME NULL,
			PRIMARY KEY  (id),
			UNIQUE KEY ip (ip),
			KEY expires_at (expires_at),
			KEY type (type)
		) {$charset};";

		// Login attempts (brute-force tracking).
		$queries[] = "CREATE TABLE {$prefix}login_attempts (
			id BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
			ip VARCHAR(45) NOT NULL DEFAULT '',
			username VARCHAR(191) NOT NULL DEFAULT '',
			success TINYINT(1) NOT NULL DEFAULT 0,
			created_at DATETIME NOT NULL DEFAULT '0000-00-00 00:00:00',
			PRIMARY KEY  (id),
			KEY ip (ip),
			KEY created_at (created_at)
		) {$charset};";

		// Scan findings.
		$queries[] = "CREATE TABLE {$prefix}scan_findings (
			id BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
			scan_id VARCHAR(40) NOT NULL DEFAULT '',
			path TEXT NOT NULL,
			rule VARCHAR(120) NOT NULL DEFAULT '',
			category VARCHAR(40) NOT NULL DEFAULT '',
			severity SMALLINT(5) UNSIGNED NOT NULL DEFAULT 10,
			line INT(10) UNSIGNED NOT NULL DEFAULT 0,
			snippet TEXT NULL,
			score INT(11) NOT NULL DEFAULT 0,
			status VARCHAR(20) NOT NULL DEFAULT 'open',
			suggested_patch LONGTEXT NULL,
			patch_status VARCHAR(20) NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL DEFAULT '0000-00-00 00:00:00',
			PRIMARY KEY  (id),
			KEY scan_id (scan_id),
			KEY severity (severity),
			KEY status (status)
		) {$charset};";

		// Scan state (resume/progress).
		$queries[] = "CREATE TABLE {$prefix}scan_state (
			scan_id VARCHAR(40) NOT NULL,
			type VARCHAR(30) NOT NULL DEFAULT 'full',
			status VARCHAR(20) NOT NULL DEFAULT 'queued',
			total_files INT(10) UNSIGNED NOT NULL DEFAULT 0,
			scanned_files INT(10) UNSIGNED NOT NULL DEFAULT 0,
			findings INT(10) UNSIGNED NOT NULL DEFAULT 0,
			`cursor` TEXT NULL,
			started_at DATETIME NULL,
			updated_at DATETIME NULL,
			finished_at DATETIME NULL,
			PRIMARY KEY  (scan_id),
			KEY status (status)
		) {$charset};";

		// Quarantine manifest.
		$queries[] = "CREATE TABLE {$prefix}quarantine (
			id BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
			original_path TEXT NOT NULL,
			stored_path TEXT NOT NULL,
			hash CHAR(64) NOT NULL DEFAULT '',
			size BIGINT(20) UNSIGNED NOT NULL DEFAULT 0,
			reason VARCHAR(191) NOT NULL DEFAULT '',
			finding_id BIGINT(20) UNSIGNED NULL,
			status VARCHAR(20) NOT NULL DEFAULT 'quarantined',
			created_at DATETIME NOT NULL DEFAULT '0000-00-00 00:00:00',
			PRIMARY KEY  (id),
			KEY status (status)
		) {$charset};";

		// File integrity baseline.
		// source: was VARCHAR(20) until LOYALSEC_DB_VERSION 1.1.0 — too short for
		// 'theme:' . $stylesheet (e.g. 'theme:twentytwentyfive' is 22 chars). wpdb::insert()
		// rejected the overlong value and logged a DB error that nothing checked, so
		// Baseline::snapshot() silently recorded zero rows for every theme while still
		// reporting a nonzero count to the caller — dbDelta widens the column on upgrade.
		$queries[] = "CREATE TABLE {$prefix}integrity_baseline (
			id BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
			path VARCHAR(255) NOT NULL DEFAULT '',
			hash CHAR(64) NOT NULL DEFAULT '',
			source VARCHAR(64) NOT NULL DEFAULT 'core',
			slug VARCHAR(120) NOT NULL DEFAULT '',
			version VARCHAR(40) NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL DEFAULT '0000-00-00 00:00:00',
			PRIMARY KEY  (id),
			KEY path (path(191)),
			KEY source (source)
		) {$charset};";

		// Two-factor secrets (encrypted) + hashed backup codes.
		$queries[] = "CREATE TABLE {$prefix}twofa (
			user_id BIGINT(20) UNSIGNED NOT NULL,
			secret TEXT NOT NULL,
			backup_codes TEXT NULL,
			enabled TINYINT(1) NOT NULL DEFAULT 0,
			confirmed_at DATETIME NULL,
			last_used INT(10) UNSIGNED NOT NULL DEFAULT 0,
			PRIMARY KEY  (user_id)
		) {$charset};";

		// Sent-notification history (what alerts were dispatched, to which channel).
		$queries[] = "CREATE TABLE {$prefix}notifications (
			id BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
			event_id BIGINT(20) UNSIGNED NOT NULL DEFAULT 0,
			event_type VARCHAR(64) NOT NULL DEFAULT '',
			severity SMALLINT(5) UNSIGNED NOT NULL DEFAULT 10,
			channel VARCHAR(20) NOT NULL DEFAULT '',
			recipient VARCHAR(191) NOT NULL DEFAULT '',
			subject VARCHAR(255) NOT NULL DEFAULT '',
			summary VARCHAR(1000) NOT NULL DEFAULT '',
			status VARCHAR(20) NOT NULL DEFAULT 'sent',
			created_at DATETIME NOT NULL DEFAULT '0000-00-00 00:00:00',
			PRIMARY KEY  (id),
			KEY event_type (event_type),
			KEY channel (channel),
			KEY status (status),
			KEY created_at (created_at)
		) {$charset};";

		// Alerts held back to be sent together (see Modules\Notifications\Outbox).
		$queries[] = "CREATE TABLE {$prefix}outbox (
			id BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
			bucket VARCHAR(20) NOT NULL DEFAULT '',
			recipient VARCHAR(191) NOT NULL DEFAULT '',
			group_key CHAR(40) NOT NULL DEFAULT '',
			event_type VARCHAR(64) NOT NULL DEFAULT '',
			severity SMALLINT(5) UNSIGNED NOT NULL DEFAULT 10,
			event_id BIGINT(20) UNSIGNED NOT NULL DEFAULT 0,
			hits INT(10) UNSIGNED NOT NULL DEFAULT 1,
			scan_id VARCHAR(64) NOT NULL DEFAULT '',
			user_id BIGINT(20) UNSIGNED NOT NULL DEFAULT 0,
			ip VARCHAR(45) NOT NULL DEFAULT '',
			title VARCHAR(255) NOT NULL DEFAULT '',
			detail VARCHAR(600) NOT NULL DEFAULT '',
			first_at DATETIME NOT NULL DEFAULT '0000-00-00 00:00:00',
			last_at DATETIME NOT NULL DEFAULT '0000-00-00 00:00:00',
			due_at DATETIME NOT NULL DEFAULT '0000-00-00 00:00:00',
			claim VARCHAR(32) NOT NULL DEFAULT '',
			claimed_at DATETIME NULL,
			attempts SMALLINT(5) UNSIGNED NOT NULL DEFAULT 0,
			PRIMARY KEY  (id),
			KEY bucket_group (bucket, group_key),
			KEY claim (claim, due_at)
		) {$charset};";

		// Active sessions tracking.
		$queries[] = "CREATE TABLE {$prefix}sessions (
			id BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
			user_id BIGINT(20) UNSIGNED NOT NULL DEFAULT 0,
			token CHAR(64) NOT NULL DEFAULT '',
			ip VARCHAR(45) NOT NULL DEFAULT '',
			user_agent VARCHAR(255) NOT NULL DEFAULT '',
			last_activity DATETIME NOT NULL DEFAULT '0000-00-00 00:00:00',
			created_at DATETIME NOT NULL DEFAULT '0000-00-00 00:00:00',
			PRIMARY KEY  (id),
			KEY user_id (user_id),
			KEY token (token)
		) {$charset};";

		// CSP violation reports. Grouped by (directive, blocked_uri) via the unique key so a
		// noisy/repeated violation bumps `hits` instead of adding a row per occurrence — this
		// bounds table size independently of the age-based retention pruned in Cron::prune_logs().
		// The key is 60 * 4 + 190 * 4 = 1,000 bytes on utf8mb4, the most MyISAM accepts (with 191 it
		// was 1,004: error 1071 on MySQL, the table was never created). A table that already has the
		// 191-character key keeps it: dbDelta compares keys without their prefix lengths.
		$queries[] = "CREATE TABLE {$prefix}csp_violations (
			id BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
			directive VARCHAR(60) NOT NULL DEFAULT '',
			blocked_uri VARCHAR(500) NOT NULL DEFAULT '',
			doc_uri VARCHAR(500) NOT NULL DEFAULT '',
			referrer VARCHAR(500) NOT NULL DEFAULT '',
			hits INT(10) UNSIGNED NOT NULL DEFAULT 1,
			first_seen DATETIME NOT NULL DEFAULT '0000-00-00 00:00:00',
			last_seen DATETIME NOT NULL DEFAULT '0000-00-00 00:00:00',
			PRIMARY KEY  (id),
			UNIQUE KEY group_key (directive, blocked_uri(190)),
			KEY last_seen (last_seen)
		) {$charset};";

		$names = array();
		foreach ( $queries as $sql ) {
			dbDelta( $sql );
			if ( 1 === preg_match( '/^CREATE TABLE\s+(\S+)/', $sql, $m ) ) {
				$names[] = strtolower( $m[1] );
			}
		}

		$quiet  = $wpdb->suppress_errors( true );
		$have   = $wpdb->get_col( $wpdb->prepare( 'SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME LIKE %s', $wpdb->esc_like( $prefix ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- schema inspection.
		$failed = '' !== (string) $wpdb->last_error;
		$wpdb->suppress_errors( $quiet );
		if ( $failed ) {
			// The server cannot be asked (information_schema missing: SQLite, Playground, a restricted host). get_col()
			// answers an empty list then, which would count every table as missing and repeat the pass for ever. The
			// check is skipped, as it never existed before; dbDelta's own work stands.
			\LoyalSecurity\Support\Debug::log( 'schema pass: the tables could not be checked - ' . $wpdb->last_error );
			return true;
		}
		$missing = array_diff( $names, array_map( 'strtolower', is_array( $have ) ? $have : array() ) );
		if ( array() !== $missing ) {
			\LoyalSecurity\Support\Debug::log( 'schema pass: could not create ' . implode( ', ', $missing ) . ( '' !== (string) $wpdb->last_error ? ' - ' . $wpdb->last_error : '' ) );
			return false;
		}
		return true;
	}

	/**
	 * Make sure `scan_findings` has its `path_rule` index (schema 1.4.1). The de-dupe lookup of
	 * every new finding (status, path, rule) used to read every open row; on a table with
	 * hundreds of thousands of open findings that is a second or more per finding.
	 *
	 * The key is NOT part of the CREATE TABLE schema, so creating the table can never fail on it;
	 * a new install's table is empty and gets it here at once. Small tables get it now (a fraction
	 * of a second). A big one gets it from a one-off cron event instead, because adding an index
	 * there can take a minute or more and must not run inside a page load. Returns false while the
	 * index is still to be built (or the table does not exist yet), so the caller keeps the old
	 * schema version and tries again later.
	 */
	public static function ensure_findings_index(): bool {
		global $wpdb;
		$table = $wpdb->prefix . 'loyalsec_scan_findings';
		$state = self::findings_index_state( $table );
		if ( 'present' === $state ) {
			return true;
		}
		if ( 'missing' === $state || 'unknown' === $state ) {
			self::log_once( 'findings table ' . ( 'missing' === $state ? 'does not exist yet' : 'could not be inspected' ) );
			return false;
		}

		/**
		 * Filters how many rows `scan_findings` may hold for its index to be added during a request.
		 *
		 * @param int $rows Default 20000.
		 */
		$inline = max( 0, (int) apply_filters( 'loyalsec_findings_index_inline_rows', self::INLINE_ROWS ) );
		// A bounded count: reads at most $inline + 1 index entries, however big the table is.
		$rows = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM ( SELECT 1 FROM %i LIMIT %d ) AS bounded', $table, $inline + 1 ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-off schema upgrade.
		if ( $rows <= $inline ) {
			return self::add_findings_index( $table, false, 'different' === $state );
		}

		if ( ! wp_next_scheduled( self::FINDINGS_INDEX_HOOK ) ) {
			wp_schedule_single_event( time() + 30, self::FINDINGS_INDEX_HOOK );
		}
		// The first time only, and only while the upgrade is unrecorded: from here on the admin is told when
		// the build has not happened for days (the daily self-check of a finished upgrade does not start it).
		if ( LOYALSEC_DB_VERSION !== get_option( self::VERSION_OPTION, '' ) ) {
			\LoyalSecurity\Support\Storage::insert_option_if_absent( self::SINCE_OPTION, (string) time(), false );
		}
		return false;
	}

	/**
	 * Whether the findings index has been left to the cron builder for longer than it should take: the
	 * upgrade is not recorded and the build was handed over {@see self::OVERDUE_SECONDS} ago. WP-Cron turned
	 * off without a system cron is the usual reason. The plugin keeps working meanwhile (the lookup that
	 * checks a new finding against the open ones stays slow on a big table).
	 */
	public static function findings_index_overdue(): bool {
		$since = (int) get_option( self::SINCE_OPTION, 0 );
		return $since > 0 && time() - $since >= self::OVERDUE_SECONDS && LOYALSEC_DB_VERSION !== get_option( self::VERSION_OPTION, '' );
	}

	/**
	 * Cron handler: build the findings index on a big table. One builder at a time; a failure is
	 * logged and leaves the old schema version, and the pending retry schedules another try.
	 *
	 * @return bool True when the index exists afterwards.
	 */
	public static function build_findings_index(): bool {
		global $wpdb;
		$table = $wpdb->prefix . 'loyalsec_scan_findings';
		$state = self::findings_index_state( $table );
		if ( 'present' === $state ) {
			self::finish_pending();
			return true;
		}
		if ( 'absent' !== $state && 'different' !== $state ) {
			return false;
		}
		$token = self::lock();
		if ( '' === $token ) {
			return false; // Another builder is running.
		}
		try {
			// The ALTER keeps running on the server even if the visitor who triggered cron goes away;
			// this request must still get to record the result.
			if ( function_exists( 'ignore_user_abort' ) ) {
				ignore_user_abort( true );
			}
			$done = self::add_findings_index( $table, true, 'different' === $state );
		} finally {
			\LoyalSecurity\Support\Storage::delete_option_if( self::LOCK_OPTION, $token );
		}
		if ( $done ) {
			self::finish_pending();
		}
		return $done;
	}

	/**
	 * The index exists now: make the index-only retry due at once, so the very next request (which does
	 * no schema work, only this check) records the new version. A compare-and-set on the stored text,
	 * and only on this version's index-only marker: a whole-pass claim (a pass is running, or died and
	 * waits for its own retry) is left alone, because making it due would start a second pass while the
	 * first still runs, and another version's marker is never turned into this version's.
	 */
	private static function finish_pending(): void {
		$held = \LoyalSecurity\Support\Storage::read_option_uncached( self::PENDING_OPTION );
		if ( null === $held ) {
			return;
		}
		$parts = explode( '|', $held, 3 );
		if ( LOYALSEC_DB_VERSION !== $parts[0] || ! isset( $parts[1] ) || 'pass' === ( $parts[2] ?? '' ) ) {
			return;
		}
		\LoyalSecurity\Support\Storage::swap_option( self::PENDING_OPTION, $held, self::marker( LOYALSEC_DB_VERSION, 0, false ) );
	}

	/**
	 * Add the index with the least locking the server offers (InnoDB: online, writes continue).
	 * Waiting for the table's metadata lock is bounded, so a long-running query cannot park this
	 * statement, and every query queued behind it, for the server's default of a year.
	 *
	 * @param string $table    Table name.
	 * @param bool   $deferred True in the cron run.
	 * @param bool   $replace  True when a key of that name with other columns has to be dropped first.
	 */
	private static function add_findings_index( string $table, bool $deferred, bool $replace ): bool {
		global $wpdb;
		/**
		 * Filters how many seconds the index build may wait for a lock on the table.
		 *
		 * @param int  $seconds  Default 5 inside a request, 60 in the cron run.
		 * @param bool $deferred True in the cron run.
		 */
		$wait  = max( 1, (int) apply_filters( 'loyalsec_findings_index_lock_wait', $deferred ? 60 : 5, $deferred ) );
		$quiet = $wpdb->suppress_errors( true );
		$prev  = $wpdb->get_var( 'SELECT @@SESSION.lock_wait_timeout' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- session setting.
		$wpdb->query( $wpdb->prepare( 'SET SESSION lock_wait_timeout = %d', $wait ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- session setting.
		$res = $replace
			? $wpdb->query( $wpdb->prepare( 'ALTER TABLE %i DROP KEY %i, ADD KEY %i ( path(128), rule )', $table, self::FINDINGS_INDEX, self::FINDINGS_INDEX ) ) // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- one-off schema upgrade.
			: $wpdb->query( $wpdb->prepare( 'ALTER TABLE %i ADD KEY %i ( path(128), rule )', $table, self::FINDINGS_INDEX ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- one-off schema upgrade.
		$err = (string) $wpdb->last_error;
		if ( null !== $prev ) {
			$wpdb->query( $wpdb->prepare( 'SET SESSION lock_wait_timeout = %d', (int) $prev ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- restores the session setting.
		}
		$wpdb->suppress_errors( $quiet );
		if ( false === $res ) {
			if ( $deferred ) {
				\LoyalSecurity\Support\Debug::log( 'findings index postponed - ' . $err );
			} else {
				self::log_once( $err );
			}
			return false;
		}
		return 'present' === self::findings_index_state( $table );
	}

	/**
	 * Log a postponed step, but only the first time: while a retry is pending it is not repeated.
	 */
	private static function log_once( string $message ): void {
		if ( null === self::pending() ) {
			\LoyalSecurity\Support\Debug::log( 'findings index postponed - ' . $message );
		}
	}

	/**
	 * Whether the findings index is there: 'missing' (no table), 'present', 'absent' (the table
	 * lacks it), 'different' (a key of that name with other columns) or 'unknown' (the database
	 * did not answer).
	 */
	private static function findings_index_state( string $table ): string {
		global $wpdb;
		$quiet  = $wpdb->suppress_errors( true );
		$tables = $wpdb->get_results( $wpdb->prepare( 'SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s', $table ), ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- schema inspection.
		if ( ! is_array( $tables ) ) {
			$wpdb->suppress_errors( $quiet );
			return 'unknown'; // A failed SELECT gives null; an empty answer is an empty array.
		}
		if ( array() === $tables ) {
			$wpdb->suppress_errors( $quiet );
			return 'missing';
		}
		$rows = $wpdb->get_results( $wpdb->prepare( 'SHOW INDEX FROM %i WHERE Key_name = %s', $table, self::FINDINGS_INDEX ), ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- schema inspection.
		$wpdb->suppress_errors( $quiet );
		if ( ! is_array( $rows ) ) {
			return 'unknown';
		}
		if ( array() === $rows ) {
			return 'absent';
		}
		usort( $rows, static fn( $a, $b ) => (int) $a['Seq_in_index'] <=> (int) $b['Seq_in_index'] );
		$columns = array_map( static fn( $r ) => $r['Column_name'] . ':' . (string) ( $r['Sub_part'] ?? '' ), $rows );
		return self::FINDINGS_INDEX_COLUMNS === $columns ? 'present' : 'different';
	}

	/**
	 * Take the builder lock (atomic create, or a compare-and-set over an expired one).
	 *
	 * @return string The token to release it with, or '' when another builder holds it.
	 */
	private static function lock(): string {
		$token = ( time() + self::LOCK_TTL ) . '|' . \LoyalSecurity\Support\Storage::random_hex( 16 );
		if ( true === \LoyalSecurity\Support\Storage::insert_option_if_absent( self::LOCK_OPTION, $token, false ) ) {
			return $token;
		}
		$held = \LoyalSecurity\Support\Storage::read_option_uncached( self::LOCK_OPTION );
		if ( null === $held || (int) strtok( $held, '|' ) > time() ) {
			return '';
		}
		return \LoyalSecurity\Support\Storage::swap_option( self::LOCK_OPTION, $held, $token ) ? $token : '';
	}
}
