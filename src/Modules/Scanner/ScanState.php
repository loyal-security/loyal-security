<?php
/**
 * Scan progress/state persistence.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Scanner;

defined( 'ABSPATH' ) || exit;

/**
 * Reads/writes the resumable progress of a scan in the scan_state table.
 */
class ScanState {

	private function table(): string {
		global $wpdb;
		return $wpdb->prefix . 'loyalsec_scan_state';
	}

	public function create( string $scan_id, string $type, int $total ): void {
		global $wpdb;
		$wpdb->replace( // phpcs:ignore WordPress.DB
			$this->table(),
			array(
				'scan_id'       => $scan_id,
				'type'          => $type,
				'status'        => 'running',
				'total_files'   => $total,
				'scanned_files' => 0,
				'findings'      => 0,
				'started_at'    => gmdate( 'Y-m-d H:i:s' ),
				'updated_at'    => gmdate( 'Y-m-d H:i:s' ),
			)
		);
	}

	/**
	 * Record progress. When a cursor is given it is written in the same UPDATE as the counters,
	 * so the stored byte offset can never get ahead of (or behind) `scanned_files`.
	 *
	 * @param array<string, mixed>|null $cursor Resume cursor ({@see self::parse_cursor()}), or null to leave it as it is.
	 */
	public function progress( string $scan_id, int $scanned, int $findings, ?array $cursor = null ): void {
		global $wpdb;
		$data = array(
			'scanned_files' => $scanned,
			'findings'      => $findings,
			'updated_at'    => gmdate( 'Y-m-d H:i:s' ),
		);
		if ( null !== $cursor ) {
			$data['cursor'] = (string) wp_json_encode( $cursor );
		}
		$wpdb->update( // phpcs:ignore WordPress.DB
			$this->table(),
			$data,
			array( 'scan_id' => $scan_id )
		);
	}

	/**
	 * Decode the `cursor` column. Always returns an array; a missing, empty or damaged value is
	 * an empty one, and every key that is present has been cast to a non-negative integer.
	 *
	 * Keys: `off` (byte offset in the scan's file list of the line numbered `n`), `n` (the
	 * `scanned_files` value `off` belongs to) and `logged` (audit rows written for this scan);
	 * and `db` once the file phase is over: where the database phase is, an array of `source`
	 * (a source id of {@see DatabaseScanner::SOURCES}) and the position keys the
	 * database scanner keeps (`last` as a decimal string, `matched`, `w`) with, for posts, `phase`.
	 *
	 * @param mixed $raw Column value (JSON text).
	 * @return array<string, mixed>
	 */
	public static function parse_cursor( $raw ): array {
		$data = is_string( $raw ) && '' !== $raw ? json_decode( $raw, true ) : null;
		if ( ! is_array( $data ) ) {
			return array();
		}
		$out = array();
		foreach ( array( 'off', 'n', 'logged' ) as $key ) {
			if ( isset( $data[ $key ] ) && is_numeric( $data[ $key ] ) ) {
				$out[ $key ] = max( 0, (int) $data[ $key ] );
			}
		}
		if ( isset( $data['db'] ) && is_array( $data['db'] ) && isset( $data['db']['source'] ) && is_string( $data['db']['source'] ) && DatabaseScanner::source_index( $data['db']['source'] ) >= 0 ) {
			$db = array( 'source' => $data['db']['source'] );
			foreach ( array( 'matched', 'w' ) as $key ) {
				if ( isset( $data['db'][ $key ] ) && is_numeric( $data['db'][ $key ] ) ) {
					$db[ $key ] = max( 0, (int) $data['db'][ $key ] );
				}
			}
			// The last id passed can be zero, negative or larger than an integer: it stays a decimal string.
			if ( isset( $data['db']['last'] ) && ( is_string( $data['db']['last'] ) || is_int( $data['db']['last'] ) ) && 1 === preg_match( '/^-?[0-9]{1,20}$/', (string) $data['db']['last'] ) ) {
				$db['last'] = (string) $data['db']['last'];
			}
			if ( isset( $data['db']['phase'] ) && 'wpcode' === $data['db']['phase'] ) {
				$db['phase'] = 'wpcode';
			}
			$out['db'] = $db;
		}
		return $out;
	}

	/**
	 * Which part of a scan a progress row is in: `database` while the content of the database
	 * is being read (the last part of a running scan), `files` otherwise.
	 *
	 * @param array<string, mixed> $row A scan_state row.
	 */
	public static function phase_of( array $row ): string {
		$cursor = self::parse_cursor( $row['cursor'] ?? '' );
		return 'running' === ( $row['status'] ?? '' ) && isset( $cursor['db'] ) ? 'database' : 'files';
	}

	/**
	 * A value that changes whenever a scan has moved on: files scanned, and in the database
	 * phase the source and the position in it. A driver that gets the same token twice running
	 * made no progress (another driver holds the scan).
	 *
	 * @param array<string, mixed> $row A scan_state row.
	 */
	public static function progress_token( array $row ): string {
		$cursor = self::parse_cursor( $row['cursor'] ?? '' );
		$token  = (string) (int) ( $row['scanned_files'] ?? 0 );
		if ( isset( $cursor['db'] ) ) {
			$db     = $cursor['db'];
			$token .= ':' . DatabaseScanner::source_index( $db['source'] ) . ':' . ( $db['phase'] ?? '' ) . ':' . ( $db['last'] ?? '' ) . ':' . (int) ( $db['matched'] ?? 0 );
		}
		return $token . ':' . (string) ( $row['status'] ?? '' );
	}

	/**
	 * The row with the `phase` and `progress_token` a dashboard needs added.
	 *
	 * @param array<string, mixed> $row A scan_state row.
	 * @return array<string, mixed>
	 */
	public static function with_phase( array $row ): array {
		$row['phase']          = self::phase_of( $row );
		$row['progress_token'] = self::progress_token( $row );
		return $row;
	}

	/**
	 * The stored cursor of a scan (empty array when there is none).
	 *
	 * @return array<string, mixed>
	 */
	public function get_cursor( string $scan_id ): array {
		$row = $this->get( $scan_id );
		return $row ? self::parse_cursor( $row['cursor'] ?? '' ) : array();
	}

	/**
	 * Store a cursor on its own (progress() writes it together with the counters).
	 *
	 * @param array<string, mixed> $cursor Cursor.
	 */
	public function set_cursor( string $scan_id, array $cursor ): void {
		global $wpdb;
		$wpdb->update( // phpcs:ignore WordPress.DB
			$this->table(),
			array( 'cursor' => (string) wp_json_encode( $cursor ) ),
			array( 'scan_id' => $scan_id )
		);
	}

	/**
	 * Move a scan on, but only if nobody else has since: the counters and the cursor are written
	 * in one statement that applies when the stored cursor is still the one this caller read and
	 * the scan is still running. A caller that lost the scan to another driver (for example after
	 * a stolen lock) therefore changes nothing.
	 *
	 * @param string               $scan_id  Scan id.
	 * @param int                  $scanned  Files scanned.
	 * @param int                  $findings Findings so far.
	 * @param array<string, mixed> $cursor   New cursor.
	 * @param string               $expected The cursor column as the caller read it ('' for none).
	 * @return string|null The stored cursor text, or null when the scan had moved on.
	 */
	public function advance( string $scan_id, int $scanned, int $findings, array $cursor, string $expected ): ?string {
		global $wpdb;
		$encoded = (string) wp_json_encode( $cursor );
		$changed = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- compare-and-set on the scan's own row.
			$wpdb->prepare(
				"UPDATE %i SET scanned_files = %d, findings = %d, `cursor` = %s, updated_at = %s WHERE scan_id = %s AND status = 'running' AND IFNULL(`cursor`, '') = %s",
				$this->table(),
				$scanned,
				$findings,
				$encoded,
				gmdate( 'Y-m-d H:i:s' ),
				$scan_id,
				$expected
			)
		);
		return 1 === (int) $changed ? $encoded : null;
	}

	/**
	 * Finish a scan the way {@see advance()} moves it: only if it is still running with the
	 * cursor the caller read. The history entry is written only by the caller that finished it.
	 *
	 * @param array<string, mixed> $cursor Final cursor.
	 * @return bool True when this call completed the scan.
	 */
	public function complete( string $scan_id, int $scanned, int $findings, array $cursor, string $expected ): bool {
		global $wpdb;
		$now     = gmdate( 'Y-m-d H:i:s' );
		$changed = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- compare-and-set on the scan's own row.
			$wpdb->prepare(
				"UPDATE %i SET scanned_files = %d, findings = %d, `cursor` = %s, status = 'completed', finished_at = %s, updated_at = %s WHERE scan_id = %s AND status = 'running' AND IFNULL(`cursor`, '') = %s",
				$this->table(),
				$scanned,
				$findings,
				(string) wp_json_encode( $cursor ),
				$now,
				$now,
				$scan_id,
				$expected
			)
		);
		if ( 1 !== (int) $changed ) {
			return false;
		}
		$this->record_history( $scan_id );
		return true;
	}

	public function finish( string $scan_id, string $status = 'completed' ): void {
		global $wpdb;
		$data = array(
			'status'      => $status,
			'finished_at' => gmdate( 'Y-m-d H:i:s' ),
			'updated_at'  => gmdate( 'Y-m-d H:i:s' ),
		);
		if ( 'completed' === $status ) {
			// A finished scan keeps no position: the byte offset into its (by now deleted) file list would only
			// mislead a later read. What the audit-row cap still needs, the number already logged, stays (KAN-118).
			$cursor         = $this->get_cursor( $scan_id );
			$data['cursor'] = (string) wp_json_encode( array( 'logged' => (int) ( $cursor['logged'] ?? 0 ) ) );
		}
		$wpdb->update( // phpcs:ignore WordPress.DB
			$this->table(),
			$data,
			array( 'scan_id' => $scan_id )
		);

		if ( 'completed' === $status ) {
			$this->record_history( $scan_id );
		}
	}

	/**
	 * How many findings the scan really recorded: the rows carrying its id. The `findings` counter is kept by whoever
	 * drives the scan and can fall behind when a stolen lock lets a second driver pick the scan up mid-way (each
	 * driver adds only what it stored itself), so the total a finished scan reports is this count (KAN-118).
	 */
	public function count_findings( string $scan_id ): int {
		global $wpdb;
		return (int) $wpdb->get_var( // phpcs:ignore WordPress.DB, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name built from $wpdb->prefix, not user input.
			$wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE scan_id = %s', $wpdb->prefix . 'loyalsec_scan_findings', $scan_id )
		);
	}

	/**
	 * Append a compact summary of a completed scan to the rolling history option.
	 *
	 * Stored in the autoloaded `loyalsec_scan_history` option as a list of up to 10 entries
	 * (oldest dropped first), so the dashboard can show recent scans without trawling the
	 * audit log. Findings are bucketed by severity.
	 */
	private function record_history( string $scan_id ): void {
		$row = $this->get( $scan_id );
		if ( ! $row ) {
			return;
		}

		global $wpdb;
		$findings_table = $wpdb->prefix . 'loyalsec_scan_findings';
		$buckets        = array( 'critical' => 0, 'warning' => 0, 'notice' => 0 );
		$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table name built from $wpdb->prefix, not user input.
			$wpdb->prepare(
				"SELECT severity, COUNT(*) AS n FROM %i WHERE scan_id = %s GROUP BY severity", $findings_table,
				$scan_id
			),
			ARRAY_A
		);
		foreach ( (array) $rows as $r ) {
			$sev = (int) ( $r['severity'] ?? 0 );
			$n   = (int) ( $r['n'] ?? 0 );
			if ( $sev >= 40 ) {
				$buckets['critical'] += $n;
			} elseif ( $sev >= 30 ) {
				$buckets['warning'] += $n;
			} else {
				$buckets['notice'] += $n;
			}
		}

		$entry = array(
			'scan_id'       => $scan_id,
			'started_at'    => (string) ( $row['started_at'] ?? '' ),
			'completed_at'  => (string) ( $row['finished_at'] ?? gmdate( 'Y-m-d H:i:s' ) ),
			'files_scanned' => (int) ( $row['scanned_files'] ?? 0 ),
			'findings'      => $buckets,
		);

		$history = get_option( 'loyalsec_scan_history', array() );
		if ( ! is_array( $history ) ) {
			$history = array();
		}
		// Newest first; keep only the most recent 10.
		array_unshift( $history, $entry );
		$history = array_slice( $history, 0, 10 );

		update_option( 'loyalsec_scan_history', $history, true );
	}

	/**
	 * @return array<string, mixed>|null
	 */
	public function get( string $scan_id ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( // phpcs:ignore WordPress.DB
			$wpdb->prepare( "SELECT * FROM %i WHERE scan_id = %s", $this->table(), $scan_id ),
			ARRAY_A
		);
		return $row ?: null;
	}

	/**
	 * Latest scan (any status).
	 *
	 * @return array<string, mixed>|null
	 */
	public function latest(): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM %i ORDER BY started_at DESC LIMIT 1", $this->table() ), ARRAY_A ); // phpcs:ignore WordPress.DB
		return $row ?: null;
	}
}
