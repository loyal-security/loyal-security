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

		return $out;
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
