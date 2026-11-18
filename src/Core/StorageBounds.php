<?php
/**
 * Size limits for the plugin's smaller tables (everything except the audit log, which has its
 * own prune in LogRepository).
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Daily, batched maintenance that keeps every plugin table bounded by default, whatever an
 * outside client sends. Each limit has a filter for sites that need more; none is unlimited
 * unless a filter returns 0.
 *
 * | Table             | Age limit                     | Row cap (oldest first)          |
 * | login_attempts    | 30 days                       | 50,000                          |
 * | csp_violations    | 90 days (by last seen)        | 5,000 (least recently seen)     |
 * | notifications     | `history_retention_days` (90) | 10,000                          |
 * | scan_findings     | closed findings: 90 days      | 20,000 closed (open ones kept)  |
 * | scan_state        | finished scans: 90 days       | -                               |
 * | integrity_baseline| -                             | - (never trimmed; optional orphan sweep, off by default, below) |
 *
 * The integrity baseline is never trimmed by size, and its rows of deleted plugins and themes are
 * removed by the `deleted_plugin` / `deleted_theme` hooks (Baseline::on_deleted_*), not here.
 * An optional time-based sweep for sources whose plugin or theme is no longer installed exists
 * but is OFF by default (`loyalsec_baseline_orphan_sweep` returns true to enable it): a baseline
 * is the reference that detects tampering, and someone who can write files could rename a
 * plugin folder, wait out the grace period and put back a modified copy that then has no
 * reference at all. When enabled it only touches `plugin:` / `theme:` sources that have been
 * missing for at least 24 hours (`loyalsec_baseline_orphan_grace_seconds`) and never acts when
 * the list of installed plugins and themes looks unreliable.
 *
 * Rows are deleted in batches by primary key (ids read first, then `DELETE ... WHERE id IN`),
 * so no single statement removes more than BATCH rows and the SQL stays portable.
 */
final class StorageBounds {

	public const BATCH = 2000;

	public const LOGIN_ATTEMPTS_MAX = 50000;
	public const CSP_MAX            = 5000;
	public const NOTIFICATIONS_MAX  = 10000;
	public const FINDINGS_MAX       = 20000;
	public const CLOSED_DAYS        = 90;

	/** Option holding "source => time it was first seen missing" for the baseline sweep (not autoloaded). */
	public const ORPHANS_OPTION = 'loyalsec_baseline_orphans';

	/** How long a plugin or theme must be gone before its baseline rows are removed. */
	public const ORPHAN_GRACE = DAY_IN_SECONDS;

	/**
	 * Run every bound. Called from the daily prune (Cron::prune_logs()).
	 *
	 * @param float $budget Seconds to spend; whatever is left is done the next day.
	 * @return array<string, int> Rows deleted, by table.
	 */
	public static function enforce( float $budget = 20.0 ): array {
		global $wpdb;
		$p        = $wpdb->prefix . 'loyalsec_';
		$deadline = microtime( true ) + $budget;
		$out      = array();

		$closed_cutoff = gmdate( 'Y-m-d H:i:s', time() - max( 1, (int) apply_filters( 'loyalsec_closed_findings_retention_days', self::CLOSED_DAYS ) ) * DAY_IN_SECONDS );

		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- batched maintenance reads on the plugin's own tables.
		$out['login_attempts'] = self::cap_rows( $p . 'login_attempts', 'id', (int) apply_filters( 'loyalsec_login_attempts_max_rows', self::LOGIN_ATTEMPTS_MAX ), $deadline );
		$out['csp_violations'] = self::cap_rows( $p . 'csp_violations', 'last_seen', (int) apply_filters( 'loyalsec_csp_violations_max_rows', self::CSP_MAX ), $deadline );
		$out['notifications']  = self::cap_rows( $p . 'notifications', 'id', (int) apply_filters( 'loyalsec_notifications_max_rows', self::NOTIFICATIONS_MAX ), $deadline );

		// Findings: closed ones (resolved, ignored, quarantined, ...) age out; open ones stay
		// until they are dealt with, however many there are, and so do findings carrying a
		// virtual-patch decision (patch_status approved/rejected/submitted), which
		// ScannerModule::patch_suggestions() keeps as history.
		$out['scan_findings'] = self::delete_ids(
			$p . 'scan_findings',
			static fn( int $batch ) => $wpdb->get_col( $wpdb->prepare( "SELECT id FROM %i WHERE status <> 'open' AND patch_status = '' AND created_at < %s ORDER BY id ASC LIMIT %d", $p . 'scan_findings', $closed_cutoff, $batch ) ),
			$deadline
		);
		$closed_max = max( 0, (int) apply_filters( 'loyalsec_closed_findings_max_rows', self::FINDINGS_MAX ) );
		if ( $closed_max > 0 ) {
			$excess = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE status <> 'open' AND patch_status = ''", $p . 'scan_findings' ) ) - $closed_max;
			if ( $excess > 0 ) {
				$out['scan_findings'] += self::delete_ids(
					$p . 'scan_findings',
					static function ( int $batch ) use ( $wpdb, $p, &$excess ) {
						$ids     = $excess > 0 ? $wpdb->get_col( $wpdb->prepare( "SELECT id FROM %i WHERE status <> 'open' AND patch_status = '' ORDER BY id ASC LIMIT %d", $p . 'scan_findings', min( $batch, $excess ) ) ) : array();
						$excess -= count( (array) $ids );
						return $ids;
					},
					$deadline
				);
			}
		}

		// Finished scans' progress rows (one per scan, holding a cursor).
		$out['scan_state'] = self::delete_ids(
			$p . 'scan_state',
			static fn( int $batch ) => $wpdb->get_col( $wpdb->prepare( "SELECT scan_id FROM %i WHERE status NOT IN ( 'queued', 'running' ) AND COALESCE( finished_at, updated_at, started_at ) < %s LIMIT %d", $p . 'scan_state', $closed_cutoff, $batch ) ),
			$deadline,
			'scan_id',
			'%s'
		);
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

		// Baselines of plugins and themes that are gone (not a size cap: see the class docblock).
		$out['integrity_baseline'] = self::sweep_orphan_baselines( $p . 'integrity_baseline', $deadline );

		return $out;
	}

	/**
	 * Remove the integrity-baseline rows of plugins and themes that no longer exist.
	 *
	 * OFF by default (see the class docblock): runs only when `loyalsec_baseline_orphan_sweep`
	 * returns true.
	 *
	 * Losing a baseline loses the reference that detects tampering, so this is conservative:
	 * - it only considers `plugin:` and `theme:` sources (never `mu-plugins`, `dropins`, or any
	 *   source it does not know);
	 * - a source must have been missing for the whole grace period, measured from the first run
	 *   that noticed it (a source that reappears starts over);
	 * - a source whose name matches an installed plugin or theme in letter case only (`plugin:Foo`
	 *   against an installed `foo`) is never swept: the database compares sources without regard to
	 *   case, so deleting the stale spelling could take the live one's baseline with it, and a
	 *   case-insensitive file system makes the two the same folder (KAN-134). Rows are deleted
	 *   only for the exact spelling that was found missing;
	 * - it does nothing at all when the list of present sources is empty, which
	 *   {@see \LoyalSecurity\Modules\Integrity\Baseline::present_sources()} returns when WordPress
	 *   listed no plugins or themes or the plugins folder could not be read.
	 *
	 * @param string $table    Full baseline table name.
	 * @param float  $deadline microtime() to stop at.
	 * @return int Rows deleted.
	 */
	private static function sweep_orphan_baselines( string $table, float $deadline ): int {
		global $wpdb;
		if ( ! apply_filters( 'loyalsec_baseline_orphan_sweep', false ) ) {
			return 0;
		}
		$present = \LoyalSecurity\Modules\Integrity\Baseline::present_sources();
		if ( ! $present ) {
			return 0; // Cannot tell what is installed: change nothing.
		}
		// Present sources by lower-case spelling too: a case variant of an installed plugin or theme is not an orphan.
		$present_ci = array();
		foreach ( $present as $key ) {
			$present_ci[ self::fold( (string) $key ) ] = true;
		}
		$present = array_flip( $present );
		$grace   = max( 0, (int) apply_filters( 'loyalsec_baseline_orphan_grace_seconds', self::ORPHAN_GRACE ) );
		$now     = time();

		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- batched maintenance reads on the plugin's own table.
		// BINARY: every spelling is listed on its own (the column would fold Foo and foo into one).
		$stored  = (array) $wpdb->get_col( $wpdb->prepare( 'SELECT DISTINCT BINARY source FROM %i LIMIT 5000', $table ) );
		$tracked = get_option( self::ORPHANS_OPTION, array() );
		$tracked = is_array( $tracked ) ? $tracked : array();
		$next    = array();
		$due     = array();
		foreach ( $stored as $source ) {
			$source = (string) $source;
			if ( 0 !== strpos( $source, 'plugin:' ) && 0 !== strpos( $source, 'theme:' ) ) {
				continue;
			}
			if ( isset( $present[ $source ] ) || isset( $present_ci[ self::fold( $source ) ] ) ) {
				continue; // Installed (again), or a spelling of an installed one that differs in case only: its timer is dropped.
			}
			$since           = isset( $tracked[ $source ] ) ? (int) $tracked[ $source ] : $now;
			$next[ $source ] = min( $since, $now );
			if ( $now - $next[ $source ] >= $grace ) {
				$due[] = $source;
			}
		}

		$deleted = 0;
		foreach ( $due as $source ) {
			if ( microtime( true ) >= $deadline ) {
				break;
			}
			$deleted += self::delete_ids(
				$table,
				// BINARY: the column compares without regard to case (and accents); only this exact spelling goes.
				static fn( int $batch ) => $wpdb->get_col( $wpdb->prepare( 'SELECT id FROM %i WHERE source = %s AND BINARY source = BINARY %s ORDER BY id ASC LIMIT %d', $table, $source, $source, $batch ) ),
				$deadline
			);
			if ( ! $wpdb->get_var( $wpdb->prepare( 'SELECT 1 FROM %i WHERE source = %s AND BINARY source = BINARY %s LIMIT 1', $table, $source, $source ) ) ) {
				// Rows a killed snapshot left parked for this source go too: a plugin installed again would get them back.
				\LoyalSecurity\Modules\Integrity\Baseline::forget_parked( $source );
				unset( $next[ $source ] ); // Fully removed.
			}
		}
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

		if ( $next !== $tracked ) {
			if ( $next ) {
				update_option( self::ORPHANS_OPTION, $next, false );
			} else {
				delete_option( self::ORPHANS_OPTION );
			}
		}
		return $deleted;
	}

	/**
	 * Lower-case form of a baseline source key, for comparing spellings that differ in letter case only.
	 *
	 * @param string $key Source key such as `plugin:My-Plugin`.
	 */
	private static function fold( string $key ): string {
		return function_exists( 'mb_strtolower' ) ? mb_strtolower( $key, 'UTF-8' ) : strtolower( $key );
	}

	/**
	 * Delete the oldest rows (by $order) beyond $max. 0 or less = no cap.
	 *
	 * @param string $table Full table name.
	 * @param string $order Column that orders oldest first ('id' or an indexed datetime).
	 * @param int    $max   Rows to keep.
	 * @param float  $deadline microtime() to stop at.
	 * @return int Rows deleted.
	 */
	public static function cap_rows( string $table, string $order, int $max, float $deadline ): int {
		global $wpdb;
		if ( $max <= 0 ) {
			return 0;
		}
		$order  = 'last_seen' === $order ? 'last_seen' : 'id';
		$excess = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', $table ) ) - $max; // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- maintenance count.
		if ( $excess <= 0 ) {
			return 0;
		}
		return self::delete_ids(
			$table,
			static function ( int $batch ) use ( $wpdb, $table, $order, &$excess ) {
				if ( $excess <= 0 ) {
					return array();
				}
				$n   = min( $batch, $excess );
				$ids = 'last_seen' === $order
					? $wpdb->get_col( $wpdb->prepare( 'SELECT id FROM %i ORDER BY last_seen ASC, id ASC LIMIT %d', $table, $n ) ) // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- maintenance read.
					: $wpdb->get_col( $wpdb->prepare( 'SELECT id FROM %i ORDER BY id ASC LIMIT %d', $table, $n ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- maintenance read.
				$excess -= count( (array) $ids );
				return $ids;
			},
			$deadline
		);
	}

	/**
	 * Repeatedly fetch a batch of keys and delete those rows, until a fetch comes back short or
	 * the deadline passes.
	 *
	 * @param string   $table    Full table name.
	 * @param callable $fetch    fn( int $batch ): array of keys.
	 * @param float    $deadline microtime() to stop at.
	 * @param string   $key      Key column ('id' or 'scan_id').
	 * @param string   $format   '%d' or '%s'.
	 * @return int Rows deleted.
	 */
	private static function delete_ids( string $table, callable $fetch, float $deadline, string $key = 'id', string $format = '%d' ): int {
		global $wpdb;
		$key     = 'scan_id' === $key ? 'scan_id' : 'id';
		$format  = '%s' === $format ? '%s' : '%d';
		$deleted = 0;
		while ( true ) {
			$ids = array_values( (array) $fetch( self::BATCH ) );
			if ( ! $ids ) {
				break;
			}
			if ( '%d' === $format ) {
				$ids          = array_map( 'intval', $ids );
				$placeholders = implode( ',', array_fill( 0, count( $ids ), '%d' ) );
			} else {
				$ids          = array_map( 'strval', $ids );
				$placeholders = implode( ',', array_fill( 0, count( $ids ), '%s' ) );
			}
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- $placeholders is only '%d' or '%s' repeated, one per key; $key is one of two fixed column names.
			$n        = (int) $wpdb->query( $wpdb->prepare( "DELETE FROM %i WHERE %i IN ( $placeholders )", $table, $key, ...$ids ) );
			$deleted += $n;
			if ( $n < 1 || count( $ids ) < self::BATCH || microtime( true ) >= $deadline ) {
				break;
			}
		}
		return $deleted;
	}
}
