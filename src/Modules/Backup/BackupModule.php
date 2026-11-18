<?php
/**
 * Backup & Recovery module.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Backup;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Core\AbstractModule;
use LoyalSecurity\Core\Cron;
use LoyalSecurity\Modules\Audit\EventCatalog;

/**
 * Coordinates on-demand and scheduled backups (files, or files + database), enforces a
 * retention cap, and owns the standalone-recovery secret. Restores are performed by
 * {@see RestoreEngine} (in-dashboard) or the hardened, runtime-generated standalone recovery
 * script (when WordPress cannot boot) — see {@see RecoveryAuth} and {@see RecoveryScriptTemplate}.
 */
class BackupModule extends AbstractModule {

	public function id(): string {
		return 'backup';
	}

	public function title(): string {
		return __( 'Backup & Recovery', 'loyal-security' );
	}

	/** Recurring cron hook that runs an automatic backup. */
	public const SCHEDULE_HOOK = 'loyalsec_scheduled_backup';

	public function default_settings(): array {
		return array(
			'enabled'         => true,
			'include_db'      => true,
			'include_uploads' => true,
			'max_backups'     => 5,
			// Total disk space all backups may use, in MB; the oldest go first (the newest is
			// always kept). 0 = no size limit, only the count above.
			'max_storage_mb'  => 2048,
			// Automatic backup cadence: 'none' | 'weekly' | 'daily' — free on every tier.
			'schedule'        => 'none',
		);
	}

	public function register_hooks(): void {
		add_action( Cron::PRUNE_LOGS, array( $this, 'enforce_retention' ) );
		add_action( 'loyalsec_run_backup', array( $this, 'run_backup_job' ), 10, 3 );
		add_action( self::SCHEDULE_HOOK, array( $this, 'run_scheduled_backup' ) );

		// Keep the recurring-backup cron in lock-step with the `schedule` setting whenever it
		// is saved (and reconcile once per load in boot() as a safety net). Without this the
		// dashboard toggle changed a setting that nothing ever acted on.
		add_action( 'update_option_loyalsec_settings', array( $this, 'sync_backup_schedule' ) );
	}

	public function boot(): void {
		// Provision the protected storage directory early so its denies exist before any
		// archive is written.
		( new BackupStore() )->dir();

		// On `init`, after the storage migration (priority 0): during boot the backup folder
		// can not be read reliably yet, and a wrong "no backups" answer here would settle the
		// 2,048 MB default on a site whose backups it would then prune.
		add_action( 'init', array( $this, 'settle_budget_default' ), 20 );

		// Reconcile the automatic-backup cron with the stored cadence once per load (covers
		// installs whose setting predates this feature, and a Pro→Free downgrade that must drop
		// a daily schedule back to weekly).
		$this->sync_backup_schedule();
	}

	/**
	 * Effective automatic-backup cadence: 'none' | 'weekly' | 'daily'.
	 *
	 */
	private function effective_schedule(): string {
		$freq = (string) $this->setting( 'schedule', 'none' );
		if ( ! in_array( $freq, array( 'none', 'weekly', 'daily' ), true ) ) {
			$freq = 'none';
		}
		return $freq;
	}

	/**
	 * Align the recurring-backup cron event with {@see effective_schedule()}. Idempotent —
	 * safe to call on every load and on every settings save.
	 */
	public function sync_backup_schedule(): void {
		$freq     = $this->effective_schedule();
		$existing = wp_get_schedule( self::SCHEDULE_HOOK ); // false when not scheduled.

		if ( 'none' === $freq ) {
			if ( false !== $existing ) {
				wp_unschedule_hook( self::SCHEDULE_HOOK );
			}
			return;
		}

		if ( $existing === $freq ) {
			return; // Already scheduled at the right cadence.
		}
		if ( false !== $existing ) {
			wp_unschedule_hook( self::SCHEDULE_HOOK );
		}
		wp_schedule_event( time() + HOUR_IN_SECONDS, $freq, self::SCHEDULE_HOOK );
	}

	/**
	 * Cron callback: run an automatic backup honouring the module's scope settings. Dispatched
	 * through the same async job path as a dashboard-triggered backup so retention and logging
	 * behave identically.
	 */
	public function run_scheduled_backup(): void {
		if ( 'none' === $this->effective_schedule() ) {
			return; // Setting turned off between scheduling and firing.
		}
		$scope  = $this->setting( 'include_db', true ) ? 'full' : 'files';
		$job_id = \LoyalSecurity\Support\JobStore::create( 'backup', array( 'scope' => $scope, 'scheduled' => true ) );
		$this->run_backup_job( $job_id, $scope, null );
	}

	/**
	 * WP-Cron handler for async backup jobs dispatched by BackupController.
	 * Writes progress to JobStore so the dashboard can poll /jobs/{id}.
	 *
	 * @param string    $job_id          Job id created by JobStore::create().
	 * @param string    $scope           'full' | 'files'.
	 * @param bool|null $include_uploads Null means "use module default".
	 */
	public function run_backup_job( string $job_id, string $scope, ?bool $include_uploads ): void {
		$refuse = $this->space_check();
		if ( '' !== $refuse ) {
			\LoyalSecurity\Support\JobStore::fail( $job_id, $refuse );
			return;
		}
		try {
			\LoyalSecurity\Support\JobStore::progress( $job_id, 5, __( 'Getting ready…', 'loyal-security' ) );
			$uploads = null === $include_uploads ? (bool) $this->setting( 'include_uploads', true ) : $include_uploads;
			$engine  = new BackupEngine( new BackupStore() );
			$res     = $engine->create(
				$scope,
				$uploads,
				static function ( int $pct, string $step ) use ( $job_id ): void {
					\LoyalSecurity\Support\JobStore::progress( $job_id, $pct, $step );
				}
			);
			if ( ! empty( $res['ok'] ) ) {
				$m    = $res['manifest'] ?? [];
				$size = $res['size_human'] ?? '';
				$this->logger()->log( EventCatalog::BACKUP_CREATED, array(
					'id'    => $m['id'] ?? '',
					'scope' => $scope,
					'files' => $m['files'] ?? 0,
					'db'    => ! empty( $m['db_included'] ),
				) );
				$this->enforce_retention();
				\LoyalSecurity\Support\JobStore::complete(
					$job_id,
					/* translators: %s: backup size, e.g. 12 MB. */
					$size ? sprintf( __( 'Backup complete — %s', 'loyal-security' ), $size ) : __( 'Backup complete', 'loyal-security' ),
					$m
				);
			} else {
				\LoyalSecurity\Support\JobStore::fail( $job_id, $res['message'] ?? __( 'Backup failed.', 'loyal-security' ) );
			}
		} catch ( \Throwable $e ) {
			\LoyalSecurity\Support\JobStore::fail( $job_id, $e->getMessage() );
		}
	}

	/**
	 * Create a backup honouring the module settings.
	 *
	 * @return array<string,mixed>
	 */
	public function create( ?string $scope = null, ?bool $include_uploads = null ): array {
		$refuse = $this->space_check();
		if ( '' !== $refuse ) {
			return array( 'ok' => false, 'message' => $refuse );
		}
		$scope    = $scope ?: ( $this->setting( 'include_db', true ) ? 'full' : 'files' );
		$uploads  = null === $include_uploads ? (bool) $this->setting( 'include_uploads', true ) : $include_uploads;
		$res      = ( new BackupEngine() )->create( $scope, $uploads );

		if ( ! empty( $res['ok'] ) ) {
			$this->logger()->log( EventCatalog::BACKUP_CREATED, array(
				'id'    => $res['manifest']['id'] ?? '',
				'scope' => $scope,
				'files' => $res['manifest']['files'] ?? 0,
				'db'    => ! empty( $res['manifest']['db_included'] ),
			) );
			( new BackupStore() )->prune( $this->retention_cap() );
		}
		return $res;
	}

	/**
	 * How many backups to keep (the `max_backups` setting). Single source of truth for every
	 * prune site, so the async dashboard job and the synchronous create() always agree.
	 */
	private function retention_cap(): int {
		return max( 1, (int) $this->setting( 'max_backups', 5 ) );
	}

	/**
	 * @return array<int,array<string,mixed>>
	 */
	public function list_backups(): array {
		return ( new BackupStore() )->all();
	}

	public function delete_backup( string $id ): bool {
		return ( new BackupStore() )->delete( $id );
	}

	/**
	 * @return array<string,mixed>
	 */
	public function restore_backup( string $id, bool $files = true, bool $db = true ): array {
		$res = ( new RestoreEngine() )->restore( $id, $files, $db );
		if ( ! empty( $res['ok'] ) ) {
			$this->logger()->log( EventCatalog::BACKUP_RESTORED, array( 'id' => $id, 'files' => $res['files'] ?? 0 ) );
		}
		return $res;
	}

	public function recovery(): RecoveryAuth {
		return new RecoveryAuth();
	}

	/** Smallest free space a backup asks for when there is nothing better to go on. */
	public const MIN_FREE_BYTES = 52428800;

	/** Set while an upgraded site with existing backups has had the size limit left off. */
	public const BUDGET_NOTICE_OPTION = 'loyalsec_backup_budget_notice';

	/** Set once the size-limit default has been settled for this site. */
	private const BUDGET_CHECKED_OPTION = 'loyalsec_backup_budget_checked';

	/**
	 * The size limit (`max_storage_mb`) is new in 1.5.4. On a site that already used backups and
	 * never chose a limit, applying the 2,048 MB default would delete backups the owner did not
	 * ask to delete, so the limit is stored as 0 (off) there and a notice suggests one.
	 *
	 * The decision rests on durable facts, not on which hook ran first: backups in the private
	 * folder OR still in the legacy root, any "backup created" event in the audit log, or files
	 * the 1.5.3 layout left in the root. It is NOT made (and nothing is marked settled) until the
	 * storage migration has finished, because before that the backups may not be where we look;
	 * {@see self::budget_settled()} keeps the size limit from pruning in the meantime.
	 *
	 * A site that never made a backup has nothing a limit could delete, so it keeps the default.
	 */
	public function settle_budget_default(): void {
		if ( $this->budget_settled() ) {
			return;
		}
		if ( \LoyalSecurity\Support\Storage::LAYOUT !== (int) get_option( \LoyalSecurity\Support\Storage::LAYOUT_OPTION, 0 ) ) {
			return; // Storage migration not finished: look again on a later request.
		}
		$stored = $this->settings()->all();
		if ( ! isset( $stored['backup']['max_storage_mb'] ) && $this->had_backups_before() ) {
			$this->settings()->set( 'backup', 'max_storage_mb', 0 );
			update_option( self::BUDGET_NOTICE_OPTION, 1, false );
		}
		update_option( self::BUDGET_CHECKED_OPTION, 1, true );
	}

	/**
	 * Whether the size-limit default has been settled (the limit may then be enforced).
	 */
	public function budget_settled(): bool {
		return (bool) get_option( self::BUDGET_CHECKED_OPTION );
	}

	/**
	 * Whether this site made backups before the size limit existed, judged from facts that
	 * survive a hook-order change: backups in the private folder, backups still in the legacy
	 * root, a logged backup event, or any backup folder at all.
	 */
	private function had_backups_before(): bool {
		if ( ( new BackupStore() )->all() ) {
			return true;
		}
		$root = \LoyalSecurity\Support\Storage::root();
		if ( '' !== $root ) {
			if ( \LoyalSecurity\Support\Filesystem::children( $root . '/backups', '', '', 'dir' ) ) {
				return true;
			}
			foreach ( \LoyalSecurity\Support\Storage::data_dirs() as $data_dir ) {
				if ( \LoyalSecurity\Support\Filesystem::children( $data_dir . '/backups', '', '', 'dir' ) ) {
					return true; // A data folder left by a lost key option.
				}
			}
		}
		global $wpdb;
		if ( isset( $wpdb ) && is_object( $wpdb ) && ! empty( $wpdb->prefix ) && method_exists( $wpdb, 'get_var' ) ) {
			$quiet = $wpdb->suppress_errors( true );
			$found = $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one indexed existence check, once per site.
				$wpdb->prepare( 'SELECT id FROM %i WHERE event_type = %s LIMIT 1', $wpdb->prefix . 'loyalsec_events', EventCatalog::BACKUP_CREATED )
			);
			$wpdb->suppress_errors( $quiet );
			if ( null !== $found && false !== $found ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Total size of all backups, in bytes.
	 */
	public static function total_bytes(): int {
		$total = 0;
		foreach ( ( new BackupStore() )->all() as $m ) {
			$total += (int) ( $m['zip_bytes'] ?? 0 ) + (int) ( $m['db_bytes'] ?? 0 );
		}
		return $total;
	}

	/**
	 * Why a new backup must not start for lack of disk space, or '' when it may. Asks for the
	 * largest existing backup plus 50%; with no backup yet, the database size plus 50%; never
	 * less than 50 MB (filter `loyalsec_backup_min_free_bytes`). Skipped where the host does not
	 * report free space.
	 */
	public function space_check(): string {
		$store = new BackupStore();
		$dir   = $store->dir();
		if ( '' === $dir || ! function_exists( 'disk_free_space' ) ) {
			return '';
		}
		$free = @disk_free_space( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- disabled on some hosts; false means unknown.
		if ( false === $free ) {
			return '';
		}
		$largest = 0;
		foreach ( $store->all() as $m ) {
			$largest = max( $largest, (int) ( $m['zip_bytes'] ?? 0 ) + (int) ( $m['db_bytes'] ?? 0 ) );
		}
		if ( 0 === $largest ) {
			$largest = $this->database_bytes();
		}
		$need = (int) apply_filters( 'loyalsec_backup_min_free_bytes', max( self::MIN_FREE_BYTES, (int) ( $largest * 1.5 ) ), $largest );
		if ( (float) $free >= $need ) {
			return '';
		}
		return sprintf(
			/* translators: 1: free disk space, 2: space needed, e.g. 1.2 GB. */
			__( 'Not enough free disk space for a backup: %1$s free, about %2$s needed. Delete old backups or free up space on the server, then try again.', 'loyal-security' ),
			size_format( (float) $free, 1 ),
			size_format( $need, 1 )
		);
	}

	/**
	 * Approximate size of this site's database tables (0 where the database cannot say).
	 */
	private function database_bytes(): int {
		global $wpdb;
		$quiet = $wpdb->suppress_errors( true );
		$bytes = $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one read before a backup.
			$wpdb->prepare(
				'SELECT SUM( data_length + index_length ) FROM information_schema.TABLES WHERE table_schema = %s AND table_name LIKE %s',
				(string) $wpdb->dbname,
				$wpdb->esc_like( $wpdb->prefix ) . '%'
			)
		);
		$wpdb->suppress_errors( $quiet );
		return is_numeric( $bytes ) ? (int) $bytes : 0;
	}

	/**
	 * Keep backups within the count and size limits, and remove backup folders a killed run
	 * left half-written (no manifest.json at all, over a day old, and not the newest folder).
	 */
	public function enforce_retention(): void {
		$this->settle_budget_default();
		$store = new BackupStore();
		$store->prune( $this->retention_cap() );

		$budget = max( 0, (int) $this->setting( 'max_storage_mb', 2048 ) ) * MB_IN_BYTES;
		// Never prune by size on a request where the default has not been settled yet.
		if ( $budget > 0 && $this->budget_settled() ) {
			$all   = $store->all(); // Newest first.
			$total = 0;
			foreach ( $all as $m ) {
				$total += (int) ( $m['zip_bytes'] ?? 0 ) + (int) ( $m['db_bytes'] ?? 0 );
			}
			for ( $i = count( $all ) - 1; $i >= 1 && $total > $budget; $i-- ) {
				$total -= (int) ( $all[ $i ]['zip_bytes'] ?? 0 ) + (int) ( $all[ $i ]['db_bytes'] ?? 0 );
				$store->delete( (string) ( $all[ $i ]['id'] ?? '' ) );
			}
		}

		$root = $store->dir();
		if ( '' !== $root ) {
			$dirs = array();
			foreach ( \LoyalSecurity\Support\Filesystem::children( $root, '', '', 'dir' ) as $dir ) {
				$dirs[ (string) $dir ] = (int) @filemtime( (string) $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			}
			arsort( $dirs );
			array_shift( $dirs ); // The newest folder is never touched.
			foreach ( $dirs as $dir => $mtime ) {
				$id = basename( $dir );
				// A manifest that exists but cannot be read is NOT a half-written backup: keep it.
				if ( is_file( $store->backup_dir( $id ) . '/manifest.json' ) || ( time() - $mtime ) <= DAY_IN_SECONDS ) {
					continue;
				}
				if ( $store->delete( $id ) ) {
					$this->logger()->log( EventCatalog::BACKUP_INCOMPLETE_REMOVED, array( 'id' => $id ) );
				}
			}
		}

		/**
		 * Fires after backup retention has been enforced (extension point for add-ons that keep
		 * data of their own alongside backups).
		 *
		 * @since 1.0.0
		 */
		do_action( 'loyalsec_backup_retention_enforced' );
	}
}
