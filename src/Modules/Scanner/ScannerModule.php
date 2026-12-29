<?php
/**
 * Malware scanner module — orchestrates batched, resumable scans.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Scanner;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Core\AbstractModule;
use LoyalSecurity\Core\Cron;
use LoyalSecurity\Modules\Audit\EventCatalog;
use LoyalSecurity\Modules\Firewall\BanStore;
use LoyalSecurity\Modules\Firewall\PatchSuggester;
use LoyalSecurity\Support\Filesystem;

/**
 * Drives scans in small batches so they fit within request/cron time limits and never
 * exhaust memory. The dashboard polls {@see run_batch()} until completion; a scheduled full
 * scan runs via WP-Cron.
 */
class ScannerModule extends AbstractModule {

	public function id(): string {
		return 'scanner';
	}

	public function title(): string {
		return __( 'Malware Scanner', 'loyal-security' );
	}

	public function default_settings(): array {
		return array(
			'enabled'              => true,
			'max_file_size'        => 3145728, // 3 MB.
			'extensions'           => array( 'php', 'phtml', 'php5', 'php7', 'phar', 'inc', 'js' ),
			'scan_database'        => true,
			'scheduled_scan'       => true,
			'batch_size'           => 150,
		);
	}

	/** Single-event hook that drives an in-progress scan to completion in the background. */
	public const CONTINUE_HOOK = 'loyalsec_scan_continue';

	/** Longest time (seconds) the built rules and trust lists are reused before they are rebuilt. */
	private const SETUP_TTL = 60;

	/** Audit rows written per scan for non-critical findings (critical ones are always written). */
	private const AUDIT_ROWS_PER_SCAN = 100;

	/** Seconds one call spends on the database phase before it hands back (see `loyalsec_db_scan_step_seconds`). */
	private const DB_STEP_SECONDS = 2.0;

	/** Share of the time a paced driver spends working; the rest is spent waiting. */
	private const DUTY_CYCLE = 0.7;

	/** Longest single wait (seconds) after one batch. */
	private const MAX_PAUSE = 5.0;

	/** Wait (seconds) before a caller that lost the batch lock gets its answer. */
	private const LOCK_LOST_WAIT = 0.3;

	/** Longest slice (seconds): a held lock is refreshed after every batch, this keeps one batch plus its wait far from the 120 s stale rule. */
	private const MAX_SLICE = 60.0;

	/** A scan updated this recently (seconds) already has a driver; the background worker leaves it alone. */
	private const DRIVER_FRESH_SECONDS = 20;

	/** A scan lock this many seconds old is a crashed worker's; it is taken over. */
	private const LOCK_STALE_SECONDS = 120;

	/** A lock stamp may be this many seconds ahead of our clock (servers differ by a moment); further ahead it is not believed. */
	private const LOCK_CLOCK_SKEW = 5;

	/** Exceptions in the background driver tolerated for one scan before it is ended as failed. */
	private const DRIVER_MAX_ERRORS = 3;

	/** Bumped whenever rule sources may have changed, so no instance keeps serving an older set. */
	private static int $setup_generation = 0;

	/** @var array{rules:array,version:string,at:int,gen:int}|null Signature rules as last built. */
	private ?array $rules_memo = null;

	/** @var array{scanner:HeuristicScanner,at:int,gen:int}|null Scanner as last built. */
	private ?array $scanner_memo = null;

	/** @var array{scanner:DatabaseScanner,at:int,gen:int}|null Database scanner as last built. */
	private ?array $db_memo = null;

	/** @var callable|null Test seam: returns the current time in seconds (float). */
	private $clock = null;

	/** @var callable|null Test seam: waits the given number of seconds (float). */
	private $sleeper = null;

	public function register_hooks(): void {
		add_action( Cron::SCAN, array( $this, 'run_scheduled' ) );
		add_action( self::CONTINUE_HOOK, array( $this, 'continue_scan' ), 10, 1 );
		add_action( Cron::PRUNE_LOGS, array( $this, 'prune_stale_lists' ) );

		// The rule set and the lists of known-good files are built once and reused by every
		// batch; anything that can change them drops that copy.
		add_action( 'loyalsec_feed_dataset_updated', array( self::class, 'forget_setup' ) );
		add_action( 'activated_plugin', array( self::class, 'forget_setup' ) );
		add_action( 'deactivated_plugin', array( self::class, 'forget_setup' ) );
		add_action( 'deleted_plugin', array( self::class, 'forget_setup' ) );
		add_action( 'upgrader_process_complete', array( self::class, 'forget_setup' ) );

		// Weekly automatic full scan ("Scheduled Scan" setting, on by default).
		add_action( 'init', array( $this, 'ensure_free_weekly_scan' ) );
		// An administrator changing the site address in WordPress makes it the expected one,
		// so the database scan only reports changes made some other way.
		add_action( 'update_option_home', array( $this, 'site_address_changed' ) );
		add_action( 'update_option_siteurl', array( $this, 'site_address_changed' ) );
	}

	/**
	 * Keep the weekly automatic scan scheduled while the "Scheduled Scan" setting is on, and
	 * unscheduled while it is off. Also replaces the daily event older versions scheduled.
	 */
	public function ensure_free_weekly_scan(): void {
		$want = $this->is_enabled() && (bool) $this->setting( 'scheduled_scan', true );
		$next = wp_next_scheduled( Cron::SCAN );

		if ( ! $want ) {
			if ( $next ) {
				wp_unschedule_hook( Cron::SCAN );
			}
			return;
		}

		$event = function_exists( 'wp_get_scheduled_event' ) ? wp_get_scheduled_event( Cron::SCAN ) : false;
		if ( $event && 'weekly' !== $event->schedule ) {
			wp_unschedule_hook( Cron::SCAN );
			$next = false;
		}
		if ( ! $next ) {
			if ( ! has_filter( 'cron_schedules', array( Cron::class, 'add_schedules' ) ) ) {
				add_filter( 'cron_schedules', array( Cron::class, 'add_schedules' ) );
			}
			wp_schedule_event( time() + DAY_IN_SECONDS, 'weekly', Cron::SCAN );
		}
	}

	/**
	 * Public logging shim so collaborators (e.g. ScheduledScanner) can record events
	 * through this module's audit logger without exposing the container.
	 *
	 * @param string               $type    Event type constant.
	 * @param array<string, mixed> $context Structured context.
	 * @param int|null             $severity Optional severity override.
	 */
	public function logger_log( string $type, array $context = array(), ?int $severity = null ): void {
		$this->logger()->log( $type, $context, $severity );
	}

	private function scans_dir(): string {
		$storage = BanStore::storage_dir();
		if ( '' === $storage ) {
			return ''; // Never fall back to a "/scans" path at the filesystem root.
		}
		$dir = $storage . '/scans';
		if ( ! is_dir( $dir ) ) {
			wp_mkdir_p( $dir );
		}
		return $dir;
	}

	/**
	 * Delete file lists left behind by scans that never finished (a finished scan deletes its
	 * own). Runs on the daily prune; a list untouched for a week belongs to no live scan.
	 */
	public function prune_stale_lists(): int {
		$deleted = 0;
		$dir     = $this->scans_dir();
		if ( '' === $dir ) {
			return 0;
		}
		$state = new ScanState();
		foreach ( Filesystem::children( $dir, '', '.list', 'file' ) as $file ) {
			if ( ! is_string( $file ) || ( time() - (int) @filemtime( $file ) ) <= WEEK_IN_SECONDS ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors
				continue;
			}
			// The list is written once when a scan starts, so its age says nothing about a scan
			// still making progress: keep it while that scan is running and recently updated.
			$row = $state->get( basename( $file, '.list' ) );
			if ( is_array( $row ) && 'running' === ( $row['status'] ?? '' )
				&& ( time() - (int) strtotime( (string) ( $row['updated_at'] ?? '' ) . ' UTC' ) ) <= WEEK_IN_SECONDS ) {
				continue;
			}
			if ( Filesystem::delete( $file ) ) {
				++$deleted;
			}
		}
		return $deleted;
	}

	/**
	 * One line of the scan's file list. The list holds one path per line, so a name with a line
	 * break (Linux allows "x", a newline, then ".php"), padding or a NUL could not be written as
	 * it is: such a name is stored as `*` and its hex, which no absolute path starts with, and
	 * read back by {@see path_from_list_line()}. Every other name is written as it is, as before.
	 *
	 * @param string $path Absolute file path.
	 */
	private static function list_line( string $path ): string {
		if ( '' === $path || $path !== trim( $path ) || false !== strpbrk( $path, "\r\n\0" ) || '*' === $path[0] ) {
			return '*' . bin2hex( $path );
		}
		return $path;
	}

	/**
	 * The path a list line stands for (see {@see list_line()}); '' for a blank line or a damaged
	 * encoded one.
	 *
	 * @param string $text Raw line, line break included.
	 */
	private static function path_from_list_line( string $text ): string {
		$path = trim( $text );
		if ( '' !== $path && '*' === $path[0] ) {
			$hex = substr( $path, 1 );
			return 1 === preg_match( '/^(?:[0-9a-f]{2})+$/i', $hex ) ? (string) hex2bin( $hex ) : '';
		}
		return $path;
	}

	private function list_file( string $scan_id ): string {
		$dir = $this->scans_dir();
		return '' === $dir ? '' : $dir . '/' . preg_replace( '/[^a-z0-9_]/i', '', $scan_id ) . '.list';
	}

	private function findings_table(): string {
		global $wpdb;
		return $wpdb->prefix . 'loyalsec_scan_findings';
	}

	/**
	 * Begin a new scan: enumerate files and persist the work list.
	 *
	 * When the work list cannot be created or written (the storage folder is missing or read-only, or the disk is
	 * full) no scan is started: the answer carries an empty `scan_id`, an `error` code and a `message`, one
	 * `scan.incomplete` event says so, and no scan row exists. A scan over an empty list would otherwise finish as
	 * "completed, 0 files" and read as a clean scan.
	 *
	 * @param string $type full | content | uploads | core.
	 * @return array{scan_id:string,total:int,type:string,error?:string,message?:string}
	 */
	public function start( string $type = 'full' ): array {
		// Repair backups from an earlier version are recorded before the files are listed (bounded; goes on in cron).
		if ( method_exists( \LoyalSecurity\Modules\Incident\RepairBackup::class, 'adopt_hashes' ) ) {
			try {
				\LoyalSecurity\Modules\Incident\RepairBackup::adopt_hashes( 8.0 );
			} catch ( \Throwable $e ) {
				\LoyalSecurity\Support\Debug::log( 'repair backups not recorded: ' . $e->getMessage() );
			}
		}

		$scan_id = 'scan_' . gmdate( 'YmdHis' ) . '_' . wp_generate_password( 6, false, false );
		$walker  = new FileWalker( (array) $this->setting( 'extensions', array( 'php' ) ) );

		$list   = $this->list_file( $scan_id );
		$fh     = '' === $list ? false : @fopen( $list, 'w' ); // phpcs:ignore WordPress.WP.AlternativeFunctions,WordPress.PHP.NoSilencedErrors -- a folder that cannot be written is reported just below.
		$total  = 0;
		$failed = ! $fh;
		if ( $fh ) {
			foreach ( $walker->roots_for( $type ) as $root ) {
				foreach ( $walker->walk( $root ) as $path ) {
					$line = self::list_line( (string) $path ) . "\n";
					if ( strlen( $line ) !== @fwrite( $fh, $line ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite,WordPress.PHP.NoSilencedErrors -- streaming write; loading the whole file-list into memory via WP_Filesystem would defeat the point for a large scan. A short or failed write (disk full) ends the list.
						$failed = true;
						break 2;
					}
					$total++;
				}
			}
			fclose( $fh ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- matching close for the streaming write above.
		}

		if ( $failed ) {
			if ( '' !== $list && is_file( $list ) ) {
				Filesystem::delete( $list );
			}
			$message = __( 'The scan could not start because its list of files could not be written. Check that the storage folder of the plugin exists and is writable, and that the disk is not full.', 'loyal-security' );
			try {
				$this->logger()->log(
					EventCatalog::SCAN_INCOMPLETE,
					array(
						'scan_id' => $scan_id,
						'reason'  => 'list_unavailable',
						'status'  => 'failed',
						'scanned' => 0,
						'total'   => 0,
					)
				);
			} catch ( \Throwable $ignored ) {
				unset( $ignored ); // The refusal below is the answer either way.
			}
			return array( 'scan_id' => '', 'total' => 0, 'type' => $type, 'error' => 'list_unavailable', 'message' => $message );
		}

		( new ScanState() )->create( $scan_id, $type, $total );
		$this->logger()->log( EventCatalog::SCAN_STARTED, array( 'scan_id' => $scan_id, 'type' => $type, 'total' => $total ) );

		// Schedule a background driver so the scan completes even if the browser tab that
		// started it is closed or reloaded. The dashboard also drives batches while open; the
		// two are safe to overlap (batch offsets derive from persisted progress and findings
		// are de-duplicated), and this is the fallback that guarantees completion.
		if ( ! wp_next_scheduled( self::CONTINUE_HOOK, array( $scan_id ) ) ) {
			wp_schedule_single_event( time() + 15, self::CONTINUE_HOOK, array( $scan_id ) );
		}

		return array( 'scan_id' => $scan_id, 'total' => $total, 'type' => $type );
	}

	/**
	 * Background driver (WP-Cron): advance a still-running scan within a time budget and
	 * reschedule itself until it completes. This makes scans resilient to the dashboard tab
	 * being closed mid-scan — progress persists in scan_state and is shown again on return.
	 *
	 * Only one driver works at a time: a scan updated in the last few seconds already has one
	 * (the open dashboard), so this worker steps aside and looks again later. A scan nobody has
	 * touched for that long is picked up, so it can never be left unfinished.
	 */
	public function continue_scan( string $scan_id ): void {
		$state = new ScanState();
		$row   = $state->get( $scan_id );
		if ( ! $row || 'running' !== $row['status'] ) {
			return;
		}

		$age = time() - (int) strtotime( (string) ( $row['updated_at'] ?? '' ) . ' UTC' );
		if ( $age >= 0 && $age < self::DRIVER_FRESH_SECONDS ) {
			$this->reschedule_continue( $scan_id, 30 );
			return;
		}

		/**
		 * Filters the 1-minute load average above which the background scan waits instead of
		 * working. 0 (the default) turns the check off.
		 *
		 * @param float $max_load Load average ceiling.
		 */
		$max_load = (float) apply_filters( 'loyalsec_scan_max_load', 0.0 );
		if ( $max_load > 0 && function_exists( 'sys_getloadavg' ) ) {
			$load = sys_getloadavg();
			if ( is_array( $load ) && isset( $load[0] ) && (float) $load[0] > $max_load ) {
				$this->reschedule_continue( $scan_id, 60 );
				return;
			}
		}

		// Lift the execution limit for the cron driver so the host's default max_execution_time
		// (often 30s) doesn't kill the worker before its own 40s budget below. Best-effort —
		// disabled in some environments; the scan is resumable regardless.
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 0 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, Squiz.PHP.DiscouragedFunctions.Discouraged -- long-running scan driver; lifts the host default execution limit so the batch loop below can use its own bounded budget.
		}

		// The budget counts the pauses between batches.
		try {
			$progress = $this->run_slice( $scan_id, 40.0 );
		} catch ( \Throwable $e ) {
			// An exception must not leave a "running" scan with nobody to drive it.
			$this->driver_failed( $scan_id, $e );
			return;
		}
		delete_option( self::driver_error_option( $scan_id ) );

		if ( 'running' === ( $progress['status'] ?? '' ) ) {
			$this->reschedule_continue( $scan_id, 10 );
		}
	}

	/**
	 * Option that counts the exceptions the background driver met for one scan.
	 */
	private static function driver_error_option( string $scan_id ): string {
		return 'loyalsec_scanerr_' . preg_replace( '/[^a-z0-9_]/i', '', $scan_id );
	}

	/**
	 * The background driver threw. A batch that throws moves nothing (counters and cursor stay),
	 * so the first failures are retried a minute later; the third ends the scan as `failed`
	 * (a deterministic error would otherwise repeat for ever) and says so in the audit log.
	 *
	 * @param string     $scan_id Scan id.
	 * @param \Throwable $e       What was thrown.
	 */
	private function driver_failed( string $scan_id, \Throwable $e ): void {
		$option = self::driver_error_option( $scan_id );
		$errors = (int) get_option( $option, 0 ) + 1;
		update_option( $option, (string) $errors, 'no' );
		if ( $errors < self::DRIVER_MAX_ERRORS ) {
			$this->reschedule_continue( $scan_id, 60 );
			return;
		}
		delete_option( $option );
		$state = new ScanState();
		$row   = $state->get( $scan_id );
		if ( ! $row || 'running' !== ( $row['status'] ?? '' ) ) {
			return;
		}
		$this->end_unfinished(
			$state,
			$scan_id,
			$row,
			'failed',
			'error',
			array( 'error' => get_class( $e ), 'message' => substr( $e->getMessage(), 0, 200 ) )
		);
	}

	/**
	 * End a scan that cannot finish: store the status (`failed` or `incomplete`, never
	 * `completed`), drop its file list and write one `scan.incomplete` audit event, which is a
	 * warning and so reaches the notification channels. Never throws.
	 *
	 * @param ScanState            $state   Scan state store.
	 * @param string               $scan_id Scan id.
	 * @param array<string, mixed> $row     The scan_state row.
	 * @param string               $status  `failed` or `incomplete`.
	 * @param string               $reason  Short machine reason for the audit row.
	 * @param array<string, mixed> $extra   More context for the audit row.
	 */
	private function end_unfinished( ScanState $state, string $scan_id, array $row, string $status, string $reason, array $extra = array() ): void {
		try {
			$state->finish( $scan_id, $status );
			Filesystem::delete( $this->list_file( $scan_id ) );
			$this->logger()->log(
				EventCatalog::SCAN_INCOMPLETE,
				array(
					'scan_id' => $scan_id,
					'reason'  => $reason,
					'status'  => $status,
					'scanned' => (int) ( $row['scanned_files'] ?? 0 ),
					'total'   => (int) ( $row['total_files'] ?? 0 ),
				) + $extra
			);
		} catch ( \Throwable $ignored ) {
			unset( $ignored ); // The scan is over either way; there is nobody left to tell.
		}
	}

	/**
	 * Queue the background driver again, unless one is already queued.
	 */
	private function reschedule_continue( string $scan_id, int $delay ): void {
		if ( ! wp_next_scheduled( self::CONTINUE_HOOK, array( $scan_id ) ) ) {
			wp_schedule_single_event( time() + $delay, self::CONTINUE_HOOK, array( $scan_id ) );
		}
	}

	/**
	 * Drop the built rule set and trust lists (every instance), so the next batch rebuilds them.
	 */
	public static function forget_setup(): void {
		++self::$setup_generation;
	}

	/**
	 * Replace the clock and the wait used for pacing (tests only).
	 *
	 * @internal
	 *
	 * @param callable|null $clock   Returns the time in seconds (float).
	 * @param callable|null $sleeper Waits the given seconds (float).
	 */
	public function set_pacing_runtime( ?callable $clock, ?callable $sleeper ): void {
		$this->clock   = $clock;
		$this->sleeper = $sleeper;
	}

	private function now(): float {
		return null === $this->clock ? microtime( true ) : (float) ( $this->clock )();
	}

	private function pause( float $seconds ): void {
		if ( $seconds <= 0 ) {
			return;
		}
		if ( null !== $this->sleeper ) {
			( $this->sleeper )( $seconds );
			return;
		}
		usleep( (int) round( $seconds * 1000000 ) ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- the scan driver's deliberate pacing, only in run_slice() and the lost-lock answer; run_batch() on its normal path never waits.
	}

	/**
	 * How long to wait after a batch that took $took seconds so that the share of time spent
	 * working is $duty (0.1 to 1.0; 1.0 means no waiting). Never more than MAX_PAUSE.
	 */
	public static function pause_for( float $took, float $duty ): float {
		$duty = max( 0.1, min( 1.0, $duty ) );
		if ( $duty >= 1.0 || $took <= 0 ) {
			return 0.0;
		}
		return min( self::MAX_PAUSE, $took * ( 1.0 / $duty - 1.0 ) );
	}

	/**
	 * Take the per-scan lock. The dashboard driver and the CONTINUE_HOOK cron worker can both
	 * call for the same scan. Without mutual exclusion both read the same cursor, scan the same
	 * slice twice (wasted I/O), and the read-modify-write on the findings counter can
	 * double-count or regress. add_option() is atomic (duplicate-key INSERT fails), unlike
	 * get/set_transient. Non-blocking: the loser just reports current progress and keeps
	 * polling while the holder advances the cursor. A stale lock (crashed worker) is stolen
	 * after 120s so a scan can never wedge permanently.
	 *
	 * @return bool True when this caller now holds the lock.
	 */
	private function lock_scan( string $scan_id ): bool {
		$lock = 'loyalsec_scanlock_' . $scan_id;
		if ( ! add_option( $lock, (string) time(), '', 'no' ) ) {
			$held_since = (int) get_option( $lock );
			$age        = time() - $held_since;
			// A stamp from the future (the clock went back since) is not believed, or a dead
			// holder would block the scan until the clock catches up.
			if ( $held_since && $age >= -self::LOCK_CLOCK_SKEW && $age < self::LOCK_STALE_SECONDS ) {
				return false;
			}
			update_option( $lock, (string) time(), 'no' );
		}
		return true;
	}

	private function unlock_scan( string $scan_id ): void {
		delete_option( 'loyalsec_scanlock_' . $scan_id );
	}

	/**
	 * Keep a held lock fresh, so the 120 s stale rule measures the time since the last batch
	 * and not the length of the whole slice.
	 */
	private function refresh_lock( string $scan_id ): void {
		update_option( 'loyalsec_scanlock_' . $scan_id, (string) time(), 'no' );
	}

	/**
	 * What a caller gets when another driver holds the lock: a short wait first (callers loop
	 * until the scan is no longer running, and would otherwise ask again at once), then the
	 * current progress. Only this branch waits; the normal path of run_batch() never does.
	 *
	 * @return array<string, mixed>
	 */
	private function lock_lost_progress( ScanState $state, string $scan_id ): array {
		$this->pause( self::LOCK_LOST_WAIT );
		return $this->locked_progress( $state, $scan_id );
	}

	/**
	 * Progress as reported to a caller that could not take the lock.
	 *
	 * @return array<string, mixed>
	 */
	private function locked_progress( ScanState $state, string $scan_id ): array {
		$row = $state->get( $scan_id );
		return $row ? $this->progress_array( $row ) : array( 'status' => 'unknown' );
	}

	/**
	 * The progress array every call returns: the counters, the `phase` (`files` or `database`) and a
	 * `progress_token` that changes whenever the scan has moved on.
	 *
	 * @param array<string, mixed> $row A scan_state row (or the fields of one).
	 * @return array<string, mixed>
	 */
	private function progress_array( array $row ): array {
		$row = ScanState::with_phase( $row );
		return array(
			'scan_id'        => (string) $row['scan_id'],
			'status'         => (string) $row['status'],
			'total_files'    => (int) $row['total_files'],
			'scanned_files'  => (int) $row['scanned_files'],
			'findings'       => (int) $row['findings'],
			'phase'          => $row['phase'],
			'progress_token' => $row['progress_token'],
		);
	}

	/**
	 * Process the next batch of files. Returns the updated progress.
	 *
	 * Never waits: callers that loop over it (Loyal Security Pro's scheduled scan and cleanup)
	 * set their own pace. {@see run_slice()} is the paced equivalent.
	 *
	 * @return array<string, mixed>
	 */
	public function run_batch( string $scan_id, ?int $batch_size = null ): array {
		$state = ( new ScanState() );

		if ( ! $this->lock_scan( $scan_id ) ) {
			return $this->lock_lost_progress( $state, $scan_id );
		}

		try {
			return $this->process_batch( $state, $scan_id, $batch_size );
		} finally {
			$this->unlock_scan( $scan_id );
		}
	}

	/**
	 * Work on a scan for about $seconds: batches back to back, with a short wait after each
	 * (see the `loyalsec_scan_duty_cycle` filter) so a scan does not keep a worker busy. Returns
	 * the same progress array as {@see run_batch()}. At least one batch runs.
	 *
	 * @param string $scan_id Scan id.
	 * @param float  $seconds Time budget, waits included.
	 * @return array<string, mixed>
	 */
	public function run_slice( string $scan_id, float $seconds ): array {
		$state = new ScanState();

		if ( ! $this->lock_scan( $scan_id ) ) {
			return $this->lock_lost_progress( $state, $scan_id );
		}

		/**
		 * Filters the share of time (0.1 to 1.0) a scan driver spends working; it waits for the
		 * rest. 1.0 turns the waiting off.
		 *
		 * @param float $duty Default 0.7.
		 */
		$duty = (float) apply_filters( 'loyalsec_scan_duty_cycle', self::DUTY_CYCLE );

		$deadline = $this->now() + max( 0.0, min( self::MAX_SLICE, $seconds ) );

		try {
			do {
				$started  = $this->now();
				$progress = $this->process_batch( $state, $scan_id, null );
				if ( 'running' !== ( $progress['status'] ?? '' ) ) {
					break;
				}
				$took = max( 0.0, $this->now() - $started );
				$this->refresh_lock( $scan_id );
				$this->pause( min( self::pause_for( $took, $duty ), max( 0.0, $deadline - $this->now() ) ) );
				// Stop when another batch of the same size would overrun the budget.
				$left = $deadline - $this->now();
			} while ( $left > $took );

			return $progress;
		} finally {
			$this->unlock_scan( $scan_id );
		}
	}

	/**
	 * One unit of work for a scan the caller holds the lock for: a batch of files, or, once the
	 * files are done and the `scan_database` setting is on, a step of the database scan (see
	 * {@see process_database()}). The scan keeps its `running` status until the last database
	 * source is read.
	 *
	 * @return array<string, mixed>
	 */
	private function process_batch( ScanState $state, string $scan_id, ?int $batch_size ): array {
		$row = $state->get( $scan_id );
		if ( ! $row || 'running' !== $row['status'] ) {
			return $row ? ScanState::with_phase( $row ) : array( 'status' => 'unknown' );
		}

		$cursor = ScanState::parse_cursor( $row['cursor'] ?? '' );
		if ( isset( $cursor['db'] ) ) {
			return $this->process_database( $state, $scan_id, $row, $cursor );
		}

		$batch_size = $batch_size ?: (int) $this->setting( 'batch_size', 150 );
		$offset     = (int) $row['scanned_files'];
		$total      = (int) $row['total_files'];
		$logged     = (int) ( $cursor['logged'] ?? 0 );

		$window = $this->read_list_window( $scan_id, $offset, $batch_size, $cursor );
		$paths  = $window['paths'];

		// The list has fewer files than the scan counted (it is gone, or was cut short): the rest
		// was never scanned, so the scan must not finish as `completed`.
		if ( ! $paths && $offset < $total ) {
			$this->end_unfinished( $state, $scan_id, $row, 'incomplete', 'file_list' );
			return $this->progress_array(
				array(
					'scan_id'       => $scan_id,
					'status'        => 'incomplete',
					'total_files'   => $total,
					'scanned_files' => $offset,
					'findings'      => (int) $row['findings'],
					'cursor'        => (string) ( $row['cursor'] ?? '' ),
				)
			);
		}

		$scanner = $this->make_scanner();
		$max     = (int) $this->setting( 'max_file_size', 3145728 );

		$this->announce_leftovers( $logged );
		$new_findings = 0;
		$failed       = 0;
		foreach ( $paths as $path ) {
			$findings = $scanner->scan_file( $path, $max );
			$new_findings += $this->store_findings( $scan_id, $findings, $logged, $failed );
			if ( $failed > 0 ) {
				break;
			}
		}
		if ( $failed > 0 ) {
			// A finding could not be saved (a database error): the result would be a clean-looking scan that missed it.
			$this->end_unfinished( $state, $scan_id, $row, 'failed', 'save_failed', array( 'failed' => $failed ) );
			return $this->progress_array(
				array(
					'scan_id'       => $scan_id,
					'status'        => 'failed',
					'total_files'   => $total,
					'scanned_files' => $offset,
					'findings'      => (int) $row['findings'] + $new_findings,
					'cursor'        => (string) ( $row['cursor'] ?? '' ),
				)
			);
		}

		$scanned        = min( $total, $offset + count( $paths ) );
		$total_findings = (int) $row['findings'] + $new_findings;

		// The next position in the list is written with the counters, in one statement: it
		// always belongs to the files actually processed above.
		$next_cursor = array( 'logged' => $logged );
		$at          = $scanned - $offset;
		if ( $at >= 0 && isset( $window['offsets'][ $at ] ) ) {
			$next_cursor = array( 'off' => $window['offsets'][ $at ], 'n' => $scanned, 'logged' => $logged );
		}

		$done = ( $scanned >= $total ) || empty( $paths );
		if ( $done && $this->setting( 'scan_database', true ) ) {
			// Optional database scan as the final phase, one step per call from here on.
			$first = $this->database_scanner()->resolve_source( DatabaseScanner::SOURCES[0] );
			if ( null !== $first ) {
				$next_cursor = array( 'logged' => $logged, 'db' => array( 'source' => $first ) );
				$done        = false;
			}
		}
		if ( $done ) {
			// The total a finished scan reports is what it stored, not this driver's running sum, which misses what
			// another driver stored before a stolen lock handed the scan over (KAN-118).
			$total_findings = $state->count_findings( $scan_id );
		}
		$state->progress( $scan_id, $scanned, $total_findings, $next_cursor );

		if ( $done ) {
			$state->finish( $scan_id, 'completed' );
			Filesystem::delete( $this->list_file( $scan_id ) );
			$this->resolve_missing_file_findings();
			$this->logger()->log( EventCatalog::SCAN_COMPLETED, array( 'scan_id' => $scan_id, 'findings' => $total_findings ) );
			$next_cursor = array( 'logged' => $logged ); // What a finished scan keeps (see ScanState::finish()).
		}

		return $this->progress_array(
			array(
				'scan_id'       => $scan_id,
				'status'        => $done ? 'completed' : 'running',
				'total_files'   => $total,
				'scanned_files' => $scanned,
				'findings'      => $total_findings,
				'cursor'        => (string) wp_json_encode( $next_cursor ),
			)
		);
	}

	/**
	 * The database phase: read the sources of {@see DatabaseScanner} one step at a time, for
	 * about a couple of seconds per call, and keep the scan `running` until the last one is done.
	 * The position is stored after every step, together with the counters and only if no other
	 * driver has moved the scan on in the meantime (see {@see ScanState::advance()}), so a call
	 * that was interrupted or took over a stale lock continues instead of repeating, and the
	 * scan is completed, and `scan.completed` logged, by exactly one caller.
	 *
	 * @param array<string, mixed> $row    The scan_state row.
	 * @param array<string, mixed> $cursor Its parsed cursor (with a `db` entry).
	 * @return array<string, mixed>
	 */
	private function process_database( ScanState $state, string $scan_id, array $row, array $cursor ): array {
		$total    = (int) $row['total_files'];
		$scanned  = (int) $row['scanned_files'];
		$findings = (int) $row['findings'];
		$logged   = (int) ( $cursor['logged'] ?? 0 );
		$raw      = (string) ( $row['cursor'] ?? '' );
		$scanner  = $this->database_scanner();
		$this->announce_leftovers( $logged );

		/**
		 * Filters how many seconds one scan call spends on the database phase before it hands back
		 * (it always completes the window it is reading).
		 *
		 * @since 1.6.0
		 *
		 * @param float $seconds Default 2.
		 */
		$budget   = max( 0.1, min( 30.0, (float) apply_filters( 'loyalsec_db_scan_step_seconds', self::DB_STEP_SECONDS ) ) );
		$deadline = $this->now() + $budget;
		$scanner->set_clock( $this->clock );

		// Continue where the cursor says; a source switched off since is skipped from its start.
		$db     = $cursor['db'];
		$source = $this->setting( 'scan_database', true ) ? $scanner->resolve_source( (string) $db['source'] ) : null;
		if ( $source === $db['source'] ) {
			unset( $db['source'] );
		} else {
			$db = array();
		}

		while ( null !== $source ) {
			$step      = $scanner->scan_step( $source, $db, $deadline );
			$failed    = 0;
			$findings += $this->store_findings( $scan_id, $step['findings'], $logged, $failed );
			if ( $failed > 0 ) {
				// A finding could not be saved (a database error): do not finish as if the database were clean.
				$this->end_unfinished( $state, $scan_id, $row, 'failed', 'save_failed', array( 'failed' => $failed ) );
				return $this->progress_array(
					array(
						'scan_id'       => $scan_id,
						'status'        => 'failed',
						'total_files'   => $total,
						'scanned_files' => $scanned,
						'findings'      => $findings,
						'cursor'        => $raw,
					)
				);
			}
			if ( $step['done'] ) {
				$source = $scanner->next_source( $source );
				$db     = array();
			} else {
				$db = $step['cursor'];
			}
			if ( null === $source ) {
				break;
			}
			$saved = $state->advance( $scan_id, $scanned, $findings, array( 'logged' => $logged, 'db' => array( 'source' => $source ) + $db ), $raw );
			if ( null === $saved ) {
				// Another driver has moved this scan on (or finished it): leave everything to it.
				$current = $state->get( $scan_id );
				return $current ? $this->progress_array( $current ) : array( 'status' => 'unknown' );
			}
			$raw = $saved;
			if ( $this->now() >= $deadline ) {
				return $this->progress_array(
					array(
						'scan_id'       => $scan_id,
						'status'        => 'running',
						'total_files'   => $total,
						'scanned_files' => $scanned,
						'findings'      => $findings,
						'cursor'        => $raw,
					)
				);
			}
		}

		// Every source is read: finish exactly once. The total is what the scan stored (see ScanState::count_findings()).
		$findings = $state->count_findings( $scan_id );
		if ( ! $state->complete( $scan_id, $scanned, $findings, array( 'logged' => $logged ), $raw ) ) {
			$current = $state->get( $scan_id );
			return $current ? $this->progress_array( $current ) : array( 'status' => 'unknown' );
		}
		Filesystem::delete( $this->list_file( $scan_id ) );
		$this->resolve_missing_file_findings();
		$this->logger()->log( EventCatalog::SCAN_COMPLETED, array( 'scan_id' => $scan_id, 'findings' => $findings ) );

		return $this->progress_array(
			array(
				'scan_id'       => $scan_id,
				'status'        => 'completed',
				'total_files'   => $total,
				'scanned_files' => $scanned,
				'findings'      => $findings,
				'cursor'        => (string) wp_json_encode( array( 'logged' => $logged ) ),
			)
		);
	}

	/**
	 * The database scanner, built once with the signature rules it uses and reused for
	 * SETUP_TTL seconds like the file scanner ({@see make_scanner()}).
	 */
	private function database_scanner(): DatabaseScanner {
		$m = $this->db_memo;
		if ( null !== $m && $m['gen'] === self::$setup_generation && ( time() - $m['at'] ) < self::SETUP_TTL ) {
			return $m['scanner'];
		}
		$gen = self::$setup_generation;
		[ $rules, $version ] = $this->signature_rules();
		$scanner             = new DatabaseScanner( $rules, $version );
		$this->db_memo       = array(
			'scanner' => $scanner,
			'at'      => time(),
			'gen'     => $gen,
		);
		return $scanner;
	}

	/**
	 * Malware signature rules: the bundled set plus the signed feed's. Built once and reused
	 * for SETUP_TTL seconds (the files and the feed cache are read once, not once per batch);
	 * {@see forget_setup()} drops it when the feed or the plugin set changes.
	 *
	 * @return array{0: array<int, array<string, mixed>>, 1: string} Rules and the bundled version.
	 */
	private function signature_rules(): array {
		$m = $this->rules_memo;
		if ( null !== $m && $m['gen'] === self::$setup_generation && ( time() - $m['at'] ) < self::SETUP_TTL ) {
			return array( $m['rules'], $m['version'] );
		}

		$base_file    = LOYALSEC_PATH . 'data/malware-signatures.php';
		$base_data    = is_file( $base_file ) ? include $base_file : array();
		$base_rules   = isset( $base_data['rules'] ) && is_array( $base_data['rules'] ) ? $base_data['rules'] : array();
		$base_version = isset( $base_data['version'] ) ? (string) $base_data['version'] : '';

		try {
			if ( class_exists( \LoyalSecurity\Modules\ThreatIntel\FeedStore::class ) ) {
				$remote = ( new \LoyalSecurity\Modules\ThreatIntel\FeedStore() )->get_rules( 'malware' );
				if ( is_array( $remote ) && ! empty( $remote ) ) {
					$base_rules = array_merge( $base_rules, $remote );
				}
			}
		} catch ( \Throwable $e ) {
			// Fail open.
		}

		$this->rules_memo = array(
			'rules'   => $base_rules,
			'version' => $base_version,
			'at'      => time(),
			'gen'     => self::$setup_generation,
		);
		return array( $base_rules, $base_version );
	}

	/**
	 * A HeuristicScanner with the base malware signatures merged with any cached remote feed
	 * rules, the official-release hash allowlist and the trusted-files map. It keeps no state
	 * between files, so one copy serves every batch of a request until the rules may have
	 * changed (see {@see forget_setup()}).
	 */
	private function make_scanner(): HeuristicScanner {
		$m = $this->scanner_memo;
		if ( null !== $m && $m['gen'] === self::$setup_generation && ( time() - $m['at'] ) < self::SETUP_TTL ) {
			return $m['scanner'];
		}

		// Read the generation first: a change while building leaves a stale entry that the
		// next call rebuilds.
		$gen = self::$setup_generation;
		[ $base_rules, $base_version ] = $this->signature_rules();

		// Trust any file whose content provably matches an official WordPress.org plugin
		// release (same trust model already applied to core files in
		// HeuristicScanner::scan_file()) — this is what stops a heuristic false positive on
		// unmodified vendor code (e.g. WooCommerce) from re-appearing scan after scan, since a
		// reinstall alone can never "fix" code that was never actually different. Fail-open:
		// a checksum-API hiccup just means this scan runs without the trust allowlist.
		$allow_hashes = array();
		try {
			$allow_hashes = ( new \LoyalSecurity\Modules\Integrity\PluginChecksums() )->official_hash_set();
		} catch ( \Throwable $e ) {
			// Fail open.
		}

		$scanner = new HeuristicScanner( new SignatureDb( $base_rules, $base_version ), null, $allow_hashes, null, TrustedFiles::map() );

		$this->scanner_memo = array(
			'scanner' => $scanner,
			'at'      => time(),
			'gen'     => $gen,
		);
		return $scanner;
	}

	/**
	 * The next paths of a scan's file list.
	 *
	 * @return string[]
	 */
	private function read_list_slice( string $scan_id, int $offset, int $count, array $cursor = array() ): array {
		return $this->read_list_window( $scan_id, $offset, $count, $cursor )['paths'];
	}

	/**
	 * Read $count lines of a scan's file list, starting at line number $offset (blank lines
	 * count as lines but yield no path). The stored cursor, when it belongs to exactly this
	 * line number and still points just after a line break, lets the read start at its byte
	 * offset instead of counting lines from the top; any other case counts lines as before.
	 *
	 * @param array<string, int> $cursor Cursor from {@see ScanState::parse_cursor()}.
	 * @return array{paths: string[], offsets: int[]} `offsets[i]` is the byte offset of line
	 *                                                 number `$offset + i`, up to the first line not read.
	 */
	private function read_list_window( string $scan_id, int $offset, int $count, array $cursor = array() ): array {
		$none = array( 'paths' => array(), 'offsets' => array() );
		$file = $this->list_file( $scan_id );
		if ( '' === $file || ! is_file( $file ) ) {
			return $none;
		}
		$fh = fopen( $file, 'r' ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		if ( ! $fh ) {
			return $none;
		}

		$pos  = 0;
		$line = 0;
		if ( $offset > 0 && isset( $cursor['off'], $cursor['n'] ) && $cursor['n'] === $offset && $cursor['off'] > 0
			&& 0 === fseek( $fh, $cursor['off'] - 1 ) && "\n" === fgets( $fh, 2 ) ) { // One byte: the stored offset must follow a line break before it is trusted.
			$pos  = $cursor['off'];
			$line = $offset;
		} else {
			rewind( $fh );
		}

		// Count lines up to the first one wanted (no cursor, or one that cannot be trusted).
		$short = false;
		while ( $line < $offset ) {
			$text = fgets( $fh );
			if ( false === $text ) {
				$short = true; // The list has fewer lines than the scan has done: nothing left to read.
				break;
			}
			$pos += strlen( $text );
			++$line;
		}

		$paths   = array();
		$offsets = array( $pos );
		for ( $i = 0; ! $short && $i < $count; $i++ ) {
			$text = fgets( $fh );
			if ( false === $text ) {
				break;
			}
			$pos      += strlen( $text );
			$offsets[] = $pos;
			$path      = self::path_from_list_line( $text );
			if ( '' !== $path ) {
				$paths[] = $path;
			}
		}
		fclose( $fh ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- matching close for the streaming line-by-line read above (fgets loop over a potentially large scan file-list).
		return $short ? $none : array( 'paths' => $paths, 'offsets' => $offsets );
	}

	/**
	 * Persist findings. Returns the count stored.
	 * Skips findings whose (path, rule, line) already exist as an open finding to
	 * prevent duplicate rows accumulating across repeated scans.
	 *
	 * Every new finding is stored and fires the `loyalsec_scan_finding` and
	 * `loyalsec_cloud_reputation_scanner` actions. The audit log gets a `scan.finding` row for the
	 * first findings of a scan (100 rows by default, critical ones counted too) and, after that,
	 * for every critical one; see `loyalsec_scan_audit_rows_per_scan`. The scan's `scan.completed`
	 * row carries the total.
	 *
	 * @param Finding[] $findings Findings.
	 * @param int       $logged   Audit rows already written for this scan; updated.
	 * @param int       $failed   Findings that could not be stored (a database error), counted here; the caller ends the scan.
	 */
	private function store_findings( string $scan_id, array $findings, int &$logged = 0, int &$failed = 0 ): int {
		global $wpdb;
		$table     = $this->findings_table();
		$whitelist = $this->whitelist();
		$n         = 0;

		/**
		 * Filters how many `scan.finding` audit rows one scan may write. Every row counts,
		 * critical ones included. Once the limit is reached only critical findings are still
		 * written (severity critical, or a score of 30 and over, which is what telemetry
		 * treats as critical), so 0 writes critical findings only. The rows are not the
		 * findings: all of them are stored and fire the actions, and `scan.completed` carries
		 * the total.
		 *
		 * @param int $rows Default 100.
		 */
		$audit_cap = max( 0, (int) apply_filters( 'loyalsec_scan_audit_rows_per_scan', self::AUDIT_ROWS_PER_SCAN ) );
		foreach ( $findings as $f ) {
			// Suppress admin-whitelisted false positives so they never re-appear.
			if ( $whitelist->is_whitelisted( $f->path, $f->rule ) ) {
				continue;
			}
			// Skip re-inserting if an identical open finding already exists from a previous
			// scan — but if that existing row predates a PatchSuggester rule type it now
			// qualifies for (e.g. this exact case: mal-insecure-rest-surface/ajax-nopriv
			// gained suggest_auth_gate() after some sites already had this finding on file),
			// backfill the suggestion onto it. Without this, a finding recorded before a
			// PatchSuggester capability existed would sit un-reviewable forever: it's never
			// re-inserted (duplicate), so the original code path that attaches a suggestion
			// would never run for it again.
			$existing = $wpdb->get_row( // phpcs:ignore WordPress.DB, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name built from $wpdb->prefix, not user input.
				$wpdb->prepare(
					"SELECT id, suggested_patch FROM %i WHERE status = 'open' AND path = %s AND rule = %s AND line = %d LIMIT 1", $table,
					$f->path,
					$f->rule,
					(int) $f->line
				),
				ARRAY_A
			);
			if ( $existing ) {
				if ( '' === (string) $existing['suggested_patch'] ) {
					$suggestion = $this->suggest_for( $f );
					if ( null !== $suggestion ) {
						$wpdb->update( // phpcs:ignore WordPress.DB
							$table,
							array( 'suggested_patch' => (string) wp_json_encode( $suggestion ) ),
							array( 'id' => (int) $existing['id'] )
						);
					}
				}
				continue;
			}
			$f->suggested_patch = $this->suggest_for( $f );
			// The intent is written BEFORE the row: a process killed between the INSERT and the announcement below
			// leaves it behind, and the next scan announces the finding then (see announce_leftovers(), KAN-118).
			$this->intent_add( $f );
			$inserted = $wpdb->insert( $table, $f->to_row( $scan_id ) ); // phpcs:ignore WordPress.DB
			$f->id    = (int) $wpdb->insert_id;
			if ( false === $inserted || $f->id < 1 ) {
				// Nothing was stored (a database error): there is nothing to announce, and the id the hooks would be
				// given would be 0 or the previous finding's. The scan ends as failed (the caller), not as clean.
				$this->intent_clear( $f );
				++$failed;
				\LoyalSecurity\Support\Debug::log( 'scan: a finding was not stored: ' . ( isset( $wpdb->last_error ) ? (string) $wpdb->last_error : '' ) );
				continue;
			}
			$this->announce_finding( $f, $logged, $audit_cap );
			$this->intent_clear( $f );
			$n++;
		}
		return $n;
	}

	/** Option holding the findings whose row is about to be (or was just) written and that are not announced yet. */
	private const UNANNOUNCED_OPTION = 'loyalsec_scan_unannounced';

	/** Most findings remembered as not announced yet (a crash leaves at most one; the cap only bounds a damaged option). */
	private const UNANNOUNCED_MAX = 200;

	/**
	 * The audit row and the two actions of one stored finding: what "the scan found this" means to the rest of the
	 * plugin (the log, auto-quarantine, the cloud reputation report). The audit log gets a `scan.finding` row for the
	 * first findings of a scan and for every critical one, see {@see store_findings()}.
	 *
	 * @param Finding $f         The stored finding (its `id` is set).
	 * @param int     $logged    Audit rows already written for the scan; updated.
	 * @param int     $audit_cap Rows allowed per scan.
	 */
	private function announce_finding( Finding $f, int &$logged, int $audit_cap ): void {
		if ( $f->severity >= EventCatalog::SEV_CRITICAL || $f->score >= 30 || $logged < $audit_cap ) {
			$this->logger()->log(
				EventCatalog::SCAN_FINDING,
				array( 'path' => $f->path, 'rule' => $f->rule, 'score' => $f->score, 'line' => $f->line ),
				$f->severity
			);
			++$logged;
		}

		/**
		 * Fires once for each newly-recorded scan finding.
		 *
		 * @since 1.0.0
		 *
		 * @param Finding $f The persisted finding (its `id` is populated).
		 */
		do_action( 'loyalsec_scan_finding', $f );

		/**
		 * Fires alongside `loyalsec_scan_finding` for each newly recorded finding.
		 *
		 * @since 1.2.0
		 *
		 * @param Finding $f The persisted finding.
		 */
		do_action( 'loyalsec_cloud_reputation_scanner', $f );
	}

	/**
	 * Key of a finding in the not-announced list: the same triple that makes a finding a duplicate of an open one.
	 */
	private static function intent_key( Finding $f ): string {
		return substr( sha1( $f->path . '|' . $f->rule . '|' . (int) $f->line ), 0, 16 );
	}

	/**
	 * Remember that a finding is about to be stored and announced. Written before the row, removed once announced.
	 */
	private function intent_add( Finding $f ): void {
		$list = get_option( self::UNANNOUNCED_OPTION, array() );
		$list = is_array( $list ) ? $list : array();
		if ( count( $list ) >= self::UNANNOUNCED_MAX ) {
			$list = array_slice( $list, -( self::UNANNOUNCED_MAX - 1 ), null, true );
		}
		$list[ self::intent_key( $f ) ] = array( 'p' => $f->path, 'r' => $f->rule, 'l' => (int) $f->line, 't' => time() );
		update_option( self::UNANNOUNCED_OPTION, $list, false );
	}

	/**
	 * Forget a finding once it is announced (or was never stored).
	 */
	private function intent_clear( Finding $f ): void {
		$list = get_option( self::UNANNOUNCED_OPTION, array() );
		if ( ! is_array( $list ) || ! isset( $list[ self::intent_key( $f ) ] ) ) {
			return;
		}
		unset( $list[ self::intent_key( $f ) ] );
		if ( $list ) {
			update_option( self::UNANNOUNCED_OPTION, $list, false );
		} else {
			delete_option( self::UNANNOUNCED_OPTION );
		}
	}

	/**
	 * Announce the findings an earlier run stored but was stopped before it could announce (the process was killed
	 * between the INSERT and the audit row / actions). Runs at the start of every batch: with nothing left over it is
	 * one cached option read. A finding is announced at least once: one stopped after announcing but before clearing
	 * its entry is announced again. An entry whose row does not exist (the INSERT never happened) is dropped. An entry
	 * younger than the scan lock's life is left alone: another scan (a scheduled one next to a manual one) may be about
	 * to announce it itself. Filter `loyalsec_scan_unannounced_grace` (seconds, default 120).
	 *
	 * @param int $logged Audit rows already written for the running scan; updated.
	 */
	private function announce_leftovers( int &$logged ): void {
		$list = get_option( self::UNANNOUNCED_OPTION, array() );
		if ( ! is_array( $list ) || ! $list ) {
			return;
		}
		global $wpdb;
		$table     = $this->findings_table();
		$audit_cap = max( 0, (int) apply_filters( 'loyalsec_scan_audit_rows_per_scan', self::AUDIT_ROWS_PER_SCAN ) );
		$grace     = max( 0, (int) apply_filters( 'loyalsec_scan_unannounced_grace', self::LOCK_STALE_SECONDS ) );
		foreach ( $list as $key => $i ) {
			if ( is_array( $i ) && time() - (int) ( $i['t'] ?? 0 ) < $grace ) {
				continue; // Too fresh: its own scan is most likely still on it.
			}
			$row = is_array( $i ) ? $wpdb->get_row( // phpcs:ignore WordPress.DB, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name built from $wpdb->prefix, not user input.
				$wpdb->prepare(
					"SELECT * FROM %i WHERE status = 'open' AND path = %s AND rule = %s AND line = %d ORDER BY id DESC LIMIT 1", $table,
					(string) ( $i['p'] ?? '' ),
					(string) ( $i['r'] ?? '' ),
					(int) ( $i['l'] ?? 0 )
				),
				ARRAY_A
			) : null;
			if ( $row ) {
				$f     = new Finding( (string) $row['path'], (string) $row['rule'], (string) $row['category'], (int) $row['score'], (int) $row['line'], (string) $row['snippet'], (int) $row['severity'] );
				$f->id = (int) $row['id'];
				$this->announce_finding( $f, $logged, $audit_cap );
			}
			unset( $list[ $key ] );
			if ( $list ) {
				update_option( self::UNANNOUNCED_OPTION, $list, false );
			} else {
				delete_option( self::UNANNOUNCED_OPTION );
			}
		}
	}

	/**
	 * Auto-draft a virtual-patch candidate for a finding, if its rule qualifies — never
	 * applied here, just computed for a human to review in the dashboard (see PatchSuggester).
	 * Shared by store_findings()'s new-insert and existing-row-backfill paths, and by
	 * ScannerController::finding_patch()'s refresh-before-acting step (public for that reason)
	 * — all three need the same up-to-date PatchSuggester output as its supported rule types
	 * and their shapes evolve.
	 *
	 * @return array{rule: array<string, mixed>, confidence: string, reason: string}|null
	 */
	public function suggest_for( Finding $f ): ?array {
		if ( str_starts_with( $f->rule, 'tainted-' ) ) {
			return ( new PatchSuggester() )->suggest( $f );
		}
		if ( in_array( $f->rule, array( 'mal-insecure-rest-surface', 'mal-insecure-ajax-nopriv' ), true ) ) {
			return ( new PatchSuggester() )->suggest_auth_gate( $f );
		}
		return null;
	}

	/**
	 * Findings list for the dashboard.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public function findings( string $status = 'open', int $limit = 200 ): array {
		global $wpdb;
		$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name built from $wpdb->prefix, not user input.
			$wpdb->prepare(
				"SELECT * FROM %i WHERE status = %s ORDER BY severity DESC, id DESC LIMIT %d", $this->findings_table(),
				$status,
				$limit
			),
			ARRAY_A
		);
		if ( ! is_array( $rows ) ) {
			return array();
		}
		// Annotate file-system findings with whether the path still exists.
		foreach ( $rows as &$row ) {
			$path = (string) ( $row['path'] ?? '' );
			$rule = (string) ( $row['rule'] ?? '' );
			// A "core file missing" finding is about the file being absent: never "gone".
			$row['file_missing'] = ( '' !== $path && 'integrity-core-missing' !== $rule && ! $this->is_db_finding_path( $path ) && ! file_exists( $this->finding_disk_path( $path, $rule ) ) );
		}
		unset( $row );
		return $rows;
	}

	/**
	 * Findings that carry an auto-drafted virtual-patch suggestion (see PatchSuggester),
	 * for the Firewall panel's review queue — a small, targeted subset of the (potentially
	 * very large) full findings list, since only tainted-sink rules ever get a suggestion.
	 *
	 * @param string $patch_status '' = all, or one of ''|approved|rejected|submitted to filter.
	 * @return array<int, array<string, mixed>>
	 */
	public function patch_suggestions( string $patch_status = '' ): array {
		global $wpdb;
		$table = $this->findings_table();
		// A still-pending suggestion rides its finding's lifecycle: once the finding is no
		// longer open (resolved by a re-check, ignored, whitelisted, quarantined), an
		// un-reviewed draft for it is stale noise and drops out of the queue. Reviewed rows
		// (approved/rejected/submitted) are kept regardless of finding status — they are the
		// audit trail the Dismissed tab and the Active tab's cloud-status lookup read.
		$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- live review queue.
			$wpdb->prepare(
				"SELECT * FROM %i WHERE suggested_patch IS NOT NULL AND suggested_patch != '' AND ( patch_status != '' OR status = 'open' ) AND ( %s = '' OR patch_status = %s ) ORDER BY id DESC LIMIT 200",
				$table,
				$patch_status,
				$patch_status
			),
			ARRAY_A
		);

		return $this->dedupe_suggestions( is_array( $rows ) ? $rows : array() );
	}

	/**
	 * Collapse queue rows that drafted the SAME virtual-patch rule. The rule id is a hash of
	 * slug|param|rule-type, so N sink lines all tracing to one parameter produce N findings
	 * but one identical rule — e.g. WooCommerce's `status` param flagged in four places is
	 * one reviewable rule, not four queue items. A reviewed row (approved/rejected/submitted)
	 * wins over a pending duplicate, so a rule the admin already acted on never re-nags via
	 * a leftover sibling; among rows of equal standing the newest (first, given the id DESC
	 * ordering) wins. The survivor carries `duplicate_count` for the UI.
	 *
	 * @param array<int, array<string, mixed>> $rows Rows ordered newest-first.
	 * @return array<int, array<string, mixed>>
	 */
	private function dedupe_suggestions( array $rows ): array {
		$out     = array();
		$by_rule = array(); // Suggested rule id => index into $out.

		foreach ( $rows as $row ) {
			$decoded = json_decode( (string) ( $row['suggested_patch'] ?? '' ), true );
			$rule_id = is_array( $decoded ) && isset( $decoded['rule']['id'] ) ? (string) $decoded['rule']['id'] : '';
			if ( '' === $rule_id ) {
				$out[] = $row; // Undecodable — pass through untouched rather than guess.
				continue;
			}

			if ( ! isset( $by_rule[ $rule_id ] ) ) {
				$row['duplicate_count'] = 1;
				$out[]                  = $row;
				$by_rule[ $rule_id ]    = count( $out ) - 1;
				continue;
			}

			$i = $by_rule[ $rule_id ];
			if ( '' === (string) $out[ $i ]['patch_status'] && '' !== (string) ( $row['patch_status'] ?? '' ) ) {
				$row['duplicate_count'] = (int) $out[ $i ]['duplicate_count'];
				$out[ $i ]              = $row;
			}
			$out[ $i ]['duplicate_count']++;
		}

		return $out;
	}

	/**
	 * `update_option_home` / `update_option_siteurl`: remember the new address when an
	 * administrator changed it from wp-admin (Settings → General).
	 */
	public function site_address_changed(): void {
		if ( is_admin() && current_user_can( 'manage_options' ) && get_option( DatabaseScanner::SITE_ADDRESS_OPTION ) ) {
			DatabaseScanner::remember_site_address();
		}
	}

	/**
	 * Close open findings whose file no longer exists. A deleted file is no longer a threat, but
	 * a rescan never revisits it, so such findings stayed open until resolved by hand. Runs at
	 * the end of every completed scan. Database findings have no file and are left alone.
	 *
	 * @return int Findings resolved.
	 */
	public function resolve_missing_file_findings(): int {
		$resolved = 0;
		foreach ( $this->findings( 'open', 5000 ) as $row ) {
			if ( ! empty( $row['file_missing'] ) && $this->set_finding_status( (int) $row['id'], 'resolved' ) ) {
				$resolved++;
			}
		}
		return $resolved;
	}

	/**
	 * Update a finding's status (open|ignored|resolved|quarantined).
	 */
	public function set_finding_status( int $id, string $status ): bool {
		global $wpdb;
		$ok = (bool) $wpdb->update( $this->findings_table(), array( 'status' => $status ), array( 'id' => $id ) ); // phpcs:ignore WordPress.DB
		// Closing a "site address changed" finding confirms the new address as expected.
		if ( $ok && 'open' !== $status ) {
			$row = $this->get_finding( $id );
			if ( $row && 'db-site-address' === ( $row['rule'] ?? '' ) ) {
				DatabaseScanner::remember_site_address();
			}
		}
		return $ok;
	}

	/**
	 * Update a finding's auto-drafted-patch review status (''|approved|rejected|submitted).
	 */
	public function set_patch_status( int $id, string $status ): bool {
		global $wpdb;
		return (bool) $wpdb->update( $this->findings_table(), array( 'patch_status' => $status ), array( 'id' => $id ) ); // phpcs:ignore WordPress.DB
	}

	/**
	 * Bulk-move every finding currently in $from to $to (e.g. open → ignored). Returns rows
	 * affected. Used by the "Ignore all" / "Whitelist all" dashboard actions.
	 */
	public function set_status_bulk( string $from, string $to ): int {
		global $wpdb;
		return (int) $wpdb->query( // phpcs:ignore WordPress.DB, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name built from $wpdb->prefix, not user input.
			$wpdb->prepare(
				"UPDATE %i SET status = %s WHERE status = %s", $this->findings_table(),
				$to,
				$from
			)
		);
	}

	/**
	 * The false-positive whitelist store.
	 */
	public function whitelist(): Whitelist {
		return new Whitelist();
	}

	/**
	 * Re-check every currently-open finding without running a full site scan — clears any that
	 * are no longer valid: the file is gone, it now matches an official WordPress.org release
	 * (see {@see make_scanner()}'s allow_hashes), or re-running the analyser on its current
	 * content no longer reproduces the same rule match (e.g. it was cleaned by hand, or a
	 * signature update no longer flags it). Database-row findings (post:/option:/etc.) have no
	 * single file to re-check and are left as-is.
	 *
	 * @return array{checked:int,resolved:int,kept:int}
	 */
	public function refresh_findings( int $limit = 500 ): array {
		$rows    = $this->findings( 'open', $limit );
		$checked = count( $rows );
		$resolved = 0;

		$allow_hashes = array();
		try {
			$allow_hashes = ( new \LoyalSecurity\Modules\Integrity\PluginChecksums() )->official_hash_set();
		} catch ( \Throwable $e ) {
			// Fail open — refresh still runs, just without the checksum-trust shortcut.
		}

		$scanner = $this->make_scanner();

		foreach ( $rows as $row ) {
			$id   = (int) ( $row['id'] ?? 0 );
			$path = (string) ( $row['path'] ?? '' );
			if ( ! $id || '' === $path ) {
				continue;
			}

			// Stale: the file no longer exists on disk — no longer a threat.
			if ( ! empty( $row['file_missing'] ) ) {
				$this->set_finding_status( $id, 'resolved' );
				$resolved++;
				continue;
			}

			if ( $this->is_db_finding_path( $path ) ) {
				continue; // No single file to re-check; leave open for manual review.
			}

			if ( ! is_file( $path ) || ! is_readable( $path ) ) {
				continue; // Ambiguous — leave open rather than guess.
			}

			$content = file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			if ( false === $content ) {
				continue;
			}

			if ( $allow_hashes && isset( $allow_hashes[ hash( 'sha256', $content ) ] ) ) {
				$this->set_finding_status( $id, 'resolved' );
				$resolved++;
				continue;
			}

			// Re-run the analyser on the current content; if this finding's specific rule no
			// longer matches, it's stale (manually cleaned, or the signature itself changed).
			$fresh      = $scanner->analyse( $path, $content );
			$rule       = (string) ( $row['rule'] ?? '' );
			$still_open = false;
			foreach ( $fresh as $f ) {
				if ( $f->rule === $rule ) {
					$still_open = true;
					break;
				}
			}
			if ( ! $still_open ) {
				$this->set_finding_status( $id, 'resolved' );
				$resolved++;
				continue;
			}

			// The finding stands, but its auto-drafted patch suggestion may not:
			// PatchSuggester's criteria evolve (it now declines plugin-wide drafts for files
			// matching their official WordPress.org checksums), so re-draft from the fresh
			// analysis and let a now-null result clear the stored one — that's what actually
			// empties stale rows out of the Firewall panel's review queue. Only rows still
			// awaiting review are touched (reviewed ones are history), and only on an exact
			// (rule, line) match so a same-rule finding at another line — which carries a
			// different tainted param and would draft a different rule — can't overwrite it.
			if ( '' !== (string) ( $row['patch_status'] ?? '' ) || '' === (string) ( $row['suggested_patch'] ?? '' ) ) {
				continue;
			}
			foreach ( $fresh as $f ) {
				if ( $f->rule !== $rule || $f->line !== (int) ( $row['line'] ?? 0 ) ) {
					continue;
				}
				$suggestion = $this->suggest_for( $f );
				$encoded    = null === $suggestion ? '' : (string) wp_json_encode( $suggestion );
				if ( $encoded !== (string) $row['suggested_patch'] ) {
					$this->update_suggested_patch( $id, $suggestion );
				}
				break;
			}
		}

		return array( 'checked' => $checked, 'resolved' => $resolved, 'kept' => $checked - $resolved );
	}

	/**
	 * Whether a finding path is a database-row locator (post:/option:/user:/etc.) rather than a
	 * real filesystem path. Shared by {@see findings()} and {@see refresh_findings()}. Also covers
	 * `plugin:`/`core:` — the pseudo-paths VulnerabilityScanner::scan() writes for CVE findings
	 * (e.g. `plugin:woocommerce`, `core:wordpress`); without these, `file_exists()` on a
	 * non-existent literal path like that flagged them `file_missing`, and refresh_findings()
	 * auto-resolved otherwise-valid, still-applicable CVEs that then reappeared on the next CVE
	 * check.
	 */
	private function is_db_finding_path( string $path ): bool {
		return DatabaseScanner::is_location( $path );
	}

	/**
	 * Where a finding's file is on disk. Malware findings store an absolute path; integrity
	 * findings store one relative to the plugins folder (`integrity-plugin-*`: `slug/file.php`)
	 * or to the WordPress root (core). Checking file_exists() on the relative path called every
	 * integrity finding "missing", and refresh_findings() then resolved them all.
	 */
	private function finding_disk_path( string $path, string $rule ): string {
		if ( path_is_absolute( $path ) ) {
			return $path;
		}
		if ( 0 === strpos( $rule, 'integrity-plugin' ) ) {
			return trailingslashit( WP_PLUGIN_DIR ) . ltrim( $path, '/\\' );
		}
		return \LoyalSecurity\Support\Paths::root() . ltrim( $path, '/\\' );
	}

	/**
	 * Fetch a single finding row.
	 *
	 * @return array<string, mixed>|null
	 */
	public function get_finding( int $id ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( // phpcs:ignore WordPress.DB, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name built from $wpdb->prefix, not user input.
			$wpdb->prepare( "SELECT * FROM %i WHERE id = %d", $this->findings_table(), $id ),
			ARRAY_A
		);
		return $row ?: null;
	}

	/**
	 * Overwrite a finding's stored suggestion — used when ScannerController::finding_patch()
	 * recomputes a stale one (drafted before PatchSuggester gained a field/rule type it now
	 * has) right before acting on it, so the refreshed shape sticks for future actions too,
	 * not just the current request. Passing null clears the draft entirely — used by
	 * {@see refresh_findings()} when PatchSuggester declines to re-draft one it previously
	 * produced (e.g. the file is now recognised as pristine official vendor code).
	 *
	 * @param array{rule: array<string, mixed>, confidence: string, reason: string}|null $suggestion
	 */
	public function update_suggested_patch( int $id, ?array $suggestion ): bool {
		global $wpdb;
		$updated = $wpdb->update( // phpcs:ignore WordPress.DB
			$this->findings_table(),
			array( 'suggested_patch' => null === $suggestion ? '' : (string) wp_json_encode( $suggestion ) ),
			array( 'id' => $id )
		);
		return false !== $updated;
	}

	/**
	 * Weekly automatic full scan (Cron::SCAN), driven in batches; a scan that doesn't finish
	 * within this cron run continues via CONTINUE_HOOK.
	 */
	public function run_scheduled(): void {
		/**
		 * Filters whether the built-in weekly scan runs. An add-on that schedules its own,
		 * more frequent scans can return false to avoid scanning twice.
		 *
		 * @param bool $run Default true.
		 */
		if ( ! apply_filters( 'loyalsec_run_weekly_scan', true ) ) {
			return;
		}
		if ( ! $this->setting( 'scheduled_scan', true ) ) {
			return;
		}
		$start   = $this->start( 'full' );
		$scan_id = $start['scan_id'];

		// Bounded so a runaway cron can't hang, and paced like the other drivers; remaining
		// batches resume through CONTINUE_HOOK.
		$this->run_slice( $scan_id, 50.0 );
	}

}
