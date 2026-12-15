<?php
/**
 * Query/export/prune layer for the audit event table.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Audit;

defined( 'ABSPATH' ) || exit;

/**
 * Read-side repository for the audit log: filtered pagination, CSV export, and pruning.
 */
class LogRepository {

	/** Rows per DELETE in {@see prune()} and {@see clear_all()}. */
	public const PRUNE_BATCH = 5000;

	/** Default row cap (setting `log_max_rows`). */
	public const DEFAULT_MAX_ROWS = 100000;

	/** One-off cron event that continues a prune or clear that ran out of time. */
	public const CONTINUE_HOOK = 'loyalsec_cron_prune_logs_more';

	/** Highest event id a running "clear audit log" deletes up to (0 / absent = none running). */
	public const CLEAR_OPTION = 'loyalsec_log_clear_upto';

	/**
	 * Highest event id deleted by the row cap or a clear rather than by age, so a tamper check
	 * (Pro's audit chain) can tell those deletions from tampering.
	 */
	public const PRUNED_OPTION = 'loyalsec_log_pruned_upto';

	/** Transient caching {@see stats()}'s counts. */
	public const STATS_CACHE = 'loyalsec_log_stats';

	/** Transient holding the event types that fill the log most (kept ten minutes). */
	public const TOP_TYPES_CACHE = 'loyalsec_log_top_types';

	/** How many event types "What fills the log" lists. */
	public const TOP_TYPES = 3;

	private function table(): string {
		global $wpdb;
		return $wpdb->prefix . 'loyalsec_events';
	}

	/**
	 * Filtered, paginated query.
	 *
	 * @param array<string, mixed> $filters search|type|min_severity|ip|page|per_page.
	 * @return array{items:array<int,array<string,mixed>>,total:int,page:int,per_page:int}
	 */
	/**
	 * Read a `since_hours` request value: a whole number of hours, at least 1 and at most the retention window (older rows are
	 * gone anyway). Anything else (empty, text, zero, negative, a decimal) is ignored, so the list is then not narrowed.
	 *
	 * @param mixed $raw            The request value.
	 * @param int   $retention_days Days the log is kept for.
	 * @return int Hours, or 0 for "no time filter".
	 */
	public static function normalize_since_hours( $raw, int $retention_days ): int {
		if ( is_int( $raw ) ) {
			$hours = $raw;
		} elseif ( is_string( $raw ) && 1 === preg_match( '/^[0-9]{1,9}$/', trim( $raw ) ) ) {
			$hours = (int) trim( $raw );
		} else {
			return 0;
		}
		if ( $hours < 1 ) {
			return 0;
		}
		return min( $hours, max( 1, $retention_days ) * 24 );
	}

	/**
	 * The oldest created_at a query returns: the later of the retention cut-off and the `since_hours` cut-off (a plain comparison on
	 * the indexed created_at column, so a narrower time window is never slower).
	 *
	 * @param int $since_days  Retention window in days (0 = none).
	 * @param int $since_hours Narrower window in hours (0 = none).
	 * @param int $now         Current Unix time.
	 */
	public static function since_cutoff( int $since_days, int $since_hours, int $now ): string {
		$oldest = $since_days > 0 ? $now - max( 0, $since_days ) * DAY_IN_SECONDS : 0;
		if ( $since_hours > 0 ) {
			$oldest = max( $oldest, $now - $since_hours * HOUR_IN_SECONDS );
		}
		return $oldest > 0 ? gmdate( 'Y-m-d H:i:s', $oldest ) : '1970-01-01 00:00:00';
	}

	public function query( array $filters ): array {
		global $wpdb;

		// Every filter is always present in the SQL and switched off by an empty value, so the
		// statement itself is a fixed string and every value is bound by prepare(). A
		// comma-separated type list (deep links group several event types under one bucket)
		// matches as a comma-delimited list lookup (INSTR on ",list," for ",value,", which unlike
		// FIND_IN_SET also runs on SQLite); a single type is the one-item case of the same thing.
		$types = array_filter( array_map( 'sanitize_text_field', array_map( 'trim', explode( ',', (string) ( $filters['type'] ?? '' ) ) ) ) );
		$types = implode( ',', str_replace( ',', '', $types ) );

		$min_severity = max( 0, (int) ( $filters['min_severity'] ?? 0 ) );
		$ip           = (string) ( $filters['ip'] ?? '' );

		$cc            = strtoupper( (string) ( $filters['country'] ?? '' ) );
		$country_like  = '' === $cc ? '' : '%"country":"' . $wpdb->esc_like( $cc ) . '"%';
		$country_like2 = '' === $cc ? '' : '%"country_code":"' . $wpdb->esc_like( $cc ) . '"%';

		$search = (string) ( $filters['search'] ?? '' );
		$like   = '' === $search ? '' : '%' . $wpdb->esc_like( $search ) . '%';

		$since = self::since_cutoff( (int) ( $filters['since_days'] ?? 0 ), (int) ( $filters['since_hours'] ?? 0 ), time() );

		// Dashboard pages are capped at 200 rows; a CSV export may take up to 5000 in one go.
		$per_page = max( 1, min( empty( $filters['export'] ) ? 200 : 5000, (int) ( $filters['per_page'] ?? 50 ) ) );
		$page     = max( 1, (int) ( $filters['page'] ?? 1 ) );
		$offset   = ( $page - 1 ) * $per_page;
		// Export paging: rows newer than page 1's newest are left out so pages do not shift.
		$max_id = max( 0, (int) ( $filters['max_id'] ?? 0 ) );

		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- live audit-log reads; caching would show stale security events.
		$total = (int) $wpdb->get_var(
			$wpdb->prepare(
				'SELECT COUNT(*) FROM %i WHERE ( %s = \'\' OR INSTR( CONCAT( \',\', %s, \',\' ), CONCAT( \',\', event_type, \',\' ) ) > 0 ) AND ( %d = 0 OR severity >= %d ) AND ( %s = \'\' OR ip = %s ) AND ( %s = \'\' OR context LIKE %s OR context LIKE %s ) AND ( %s = \'\' OR event_type LIKE %s OR request_uri LIKE %s OR user_agent LIKE %s OR context LIKE %s ) AND created_at >= %s AND ( %d = 0 OR id <= %d )',
				$this->table(),
				$types,
				$types,
				$min_severity,
				$min_severity,
				$ip,
				$ip,
				$country_like,
				$country_like,
				$country_like2,
				$like,
				$like,
				$like,
				$like,
				$like,
				$since,
				$max_id,
				$max_id
			)
		);

		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT * FROM %i WHERE ( %s = \'\' OR INSTR( CONCAT( \',\', %s, \',\' ), CONCAT( \',\', event_type, \',\' ) ) > 0 ) AND ( %d = 0 OR severity >= %d ) AND ( %s = \'\' OR ip = %s ) AND ( %s = \'\' OR context LIKE %s OR context LIKE %s ) AND ( %s = \'\' OR event_type LIKE %s OR request_uri LIKE %s OR user_agent LIKE %s OR context LIKE %s ) AND created_at >= %s AND ( %d = 0 OR id <= %d ) ORDER BY id DESC LIMIT %d OFFSET %d',
				$this->table(),
				$types,
				$types,
				$min_severity,
				$min_severity,
				$ip,
				$ip,
				$country_like,
				$country_like,
				$country_like2,
				$like,
				$like,
				$like,
				$like,
				$like,
				$since,
				$max_id,
				$max_id,
				$per_page,
				$offset
			),
			ARRAY_A
		);
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

		// Decode context for the client. Loop over the variable itself: a by-reference foreach
		// over a cast expression would only change a temporary copy.
		$rows = is_array( $rows ) ? $rows : array();
		foreach ( $rows as &$row ) {
			$row['context']       = isset( $row['context'] ) ? json_decode( (string) $row['context'], true ) : null;
			$row['proxy_headers'] = isset( $row['proxy_headers'] ) ? json_decode( (string) $row['proxy_headers'], true ) : null;
			$row['severity']      = (int) $row['severity'];
			$row['severity_label'] = EventCatalog::severity_label( $row['severity'] );
			// Rows stored before the cron token was dropped at the source still carry it.
			$row['request_uri']   = \LoyalSecurity\Support\RequestUri::strip_cron_token( (string) ( $row['request_uri'] ?? '' ) );
			$row['request_label'] = \LoyalSecurity\Support\RequestUri::label( $row['request_uri'] );
			$ctx             = is_array( $row['context'] ) ? $row['context'] : array();
			$row['country']  = isset( $ctx['country'] ) ? (string) $ctx['country'] : ( isset( $ctx['country_code'] ) ? (string) $ctx['country_code'] : null );
		}
		unset( $row );

		return array(
			'items'    => $rows,
			'total'    => $total,
			'page'     => $page,
			'per_page' => $per_page,
		);
	}

	/**
	 * Export matching rows as a CSV string.
	 *
	 * @param array<string, mixed> $filters Same filters as query() (pagination ignored).
	 */
	public function export_csv( array $filters ): string {
		return $this->export_page( $filters )['content'];
	}

	/**
	 * One page (up to 5,000 rows, newest first) of a CSV export. Page 1 carries the header row;
	 * pass `max_id` from page 1's result on later pages so rows written meanwhile do not shift
	 * the pages. The dashboard joins the pages for a full export.
	 *
	 * @param array<string, mixed> $filters Same filters as query(), plus page and max_id.
	 * @return array{content:string, total:int, page:int, pages:int, max_id:int}
	 */
	public function export_page( array $filters ): array {
		global $wpdb;
		$page                = max( 1, (int) ( $filters['page'] ?? 1 ) );
		$filters['per_page'] = 5000;
		$filters['page']     = $page;
		$filters['export']   = true;
		if ( empty( $filters['max_id'] ) ) {
			$filters['max_id'] = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT MAX(id) FROM %i', $this->table() ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- live export boundary.
		}
		$result = $this->query( $filters );

		$out = fopen( 'php://temp', 'r+' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- in-memory stream (php://temp, not a real file), required by fputcsv() for correct CSV quoting; WP_Filesystem has no CSV-writer equivalent.
		if ( 1 === $page ) {
			fputcsv( $out, array( 'id', 'time', 'type', 'severity', 'user_id', 'ip', 'country', 'method', 'uri', 'user_agent', 'context' ) );
		}
		foreach ( $result['items'] as $row ) {
			fputcsv(
				$out,
				array(
					$row['id'],
					$row['created_at'],
					$row['event_type'],
					$row['severity_label'],
					$row['user_id'],
					$row['ip'],
					$row['country'],
					$row['method'],
					$row['request_uri'],
					$row['user_agent'],
					wp_json_encode( $row['context'] ),
				)
			);
		}
		rewind( $out );
		$csv = (string) stream_get_contents( $out );
		fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- matching close for the in-memory php://temp stream opened above.
		return array(
			'content' => $csv,
			'total'   => (int) $result['total'],
			'page'    => $page,
			'pages'   => max( 1, (int) ceil( $result['total'] / 5000 ) ),
			'max_id'  => (int) $filters['max_id'],
		);
	}

	/**
	 * Prune by age and row cap. Kept for callers of the old name; {@see prune()} does the work.
	 */
	public function prune_to_limit(): void {
		$this->prune();
	}

	/**
	 * Days of events to keep (setting `log_retention_days`, via the filter the audit module adds).
	 */
	public static function retention_days(): int {
		return max( 1, (int) apply_filters( 'loyalsec_log_retention_days', 90 ) );
	}

	/**
	 * Most events to keep, oldest deleted first; 0 = no cap (setting `log_max_rows`).
	 */
	public static function max_rows(): int {
		/**
		 * Filters the audit log's row cap. 0 turns the cap off.
		 *
		 * @since 1.5.4
		 *
		 * @param int $max_rows Default 100000.
		 */
		return max( 0, (int) apply_filters( 'loyalsec_log_max_rows', self::DEFAULT_MAX_ROWS ) );
	}

	/**
	 * Delete in batches, oldest first, until the log is within its limits or the time budget
	 * is spent: first a pending "clear" ({@see clear_all()}), then events past the retention
	 * window, then the oldest events over the row cap. Each batch is a short DELETE bounded by an
	 * indexed boundary, so a large backlog never holds one long lock on the table. When the
	 * budget runs out, a one-off cron event continues a minute later; every step recomputes its
	 * own condition, so resuming needs no saved position.
	 *
	 * @param float $budget Seconds to spend.
	 * @param int   $batch  Rows per DELETE.
	 * @return array{cleared:int, age:int, cap:int, done:bool}
	 */
	public function prune( float $budget = 20.0, int $batch = self::PRUNE_BATCH ): array {
		global $wpdb;
		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- batched maintenance deletes on the plugin's own table; nothing to cache.

		$deadline = microtime( true ) + max( 0.1, $budget );
		$batch    = max( 1, $batch );
		$table    = $this->table();
		$out      = array(
			'cleared' => 0,
			'age'     => 0,
			'cap'     => 0,
			'done'    => false,
		);

		// 1) A "Clear audit log" that did not finish in its own request.
		$upto = (int) get_option( self::CLEAR_OPTION, 0 );
		if ( $upto > 0 ) {
			$step           = $this->delete_upto( $upto, $batch, $deadline );
			$out['cleared'] = $step['deleted'];
			if ( ! $step['done'] ) {
				return $this->resume_later( $out );
			}
			delete_option( self::CLEAR_OPTION );
			$this->reclaim_space();
		}

		// 2) Age. Take the $batch smallest ids among expired rows, then delete expired rows in that
		// id range. Every expired row inside [min, max] is one of those ids, so no DELETE ever
		// exceeds the batch (even when thousands of rows share one second), and the statement
		// stays portable (no DELETE ... LIMIT) with no interpolated id list.
		$cutoff = gmdate( 'Y-m-d H:i:s', time() - self::retention_days() * DAY_IN_SECONDS );
		while ( true ) {
			$ids = array_map( 'intval', (array) $wpdb->get_col(
				$wpdb->prepare( 'SELECT id FROM %i WHERE created_at < %s ORDER BY id ASC LIMIT %d', $table, $cutoff, $batch )
			) );
			if ( ! $ids ) {
				break;
			}
			$out['age'] += (int) $wpdb->query(
				$wpdb->prepare( 'DELETE FROM %i WHERE id >= %d AND id <= %d AND created_at < %s', $table, min( $ids ), max( $ids ), $cutoff )
			);
			if ( count( $ids ) < $batch ) {
				break;
			}
			if ( microtime( true ) >= $deadline ) {
				return $this->resume_later( $out );
			}
		}

		// 3) Row cap: the oldest ids go first.
		$max = self::max_rows();
		if ( $max > 0 ) {
			$excess = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', $table ) ) - $max;
			while ( $excess > 0 ) {
				if ( microtime( true ) >= $deadline ) {
					return $this->resume_later( $out );
				}
				$boundary = (int) $wpdb->get_var(
					$wpdb->prepare( 'SELECT id FROM %i ORDER BY id ASC LIMIT 1 OFFSET %d', $table, min( $excess, $batch ) - 1 )
				);
				if ( $boundary < 1 ) {
					break;
				}
				$deleted     = (int) $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE id <= %d', $table, $boundary ) );
				$this->mark_pruned( $boundary );
				$out['cap'] += $deleted;
				$excess     -= $deleted;
				if ( $deleted < 1 ) {
					break;
				}
			}
		}
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

		$out['done'] = true;
		if ( $out['cleared'] + $out['age'] + $out['cap'] > 0 ) {
			delete_transient( self::STATS_CACHE );
			delete_transient( self::TOP_TYPES_CACHE );
		}
		return $out;
	}

	/**
	 * Delete every event that exists now. Starts in this request and, for a very large table,
	 * finishes in the background ({@see prune()} continues it). Events written afterwards,
	 * including the "log cleared" event the caller writes, are kept.
	 *
	 * @param float $budget Seconds to spend in this request.
	 * @return array{deleted:int, pending:bool}
	 */
	public function clear_all( float $budget = 10.0 ): array {
		global $wpdb;
		$upto = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT MAX(id) FROM %i', $this->table() ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- live maintenance read.
		if ( $upto < 1 ) {
			return array( 'deleted' => 0, 'pending' => false );
		}
		update_option( self::CLEAR_OPTION, $upto, false );
		delete_transient( self::STATS_CACHE );
		delete_transient( self::TOP_TYPES_CACHE );
		$step = $this->delete_upto( $upto, self::PRUNE_BATCH, microtime( true ) + max( 0.1, $budget ) );
		if ( $step['done'] ) {
			delete_option( self::CLEAR_OPTION );
			$this->reclaim_space();
		} else {
			$this->resume_later( array() );
		}
		return array( 'deleted' => $step['deleted'], 'pending' => ! $step['done'] );
	}

	/**
	 * Give the disk space of a fully cleared log back. InnoDB keeps the freed pages inside the
	 * table file, so the size the database reports would stay at its old value. Runs only when a
	 * "Clear audit log" has finished, never mid-batch and never on routine pruning; a failure
	 * (no privilege, SQLite) is ignored. The cached statistics are dropped either way.
	 */
	private function reclaim_space(): void {
		global $wpdb;
		$quiet = $wpdb->suppress_errors( true );
		$wpdb->query( $wpdb->prepare( 'OPTIMIZE TABLE %i', $this->table() ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared -- one maintenance statement after a clear.
		$wpdb->suppress_errors( $quiet );
		delete_transient( self::STATS_CACHE );
		delete_transient( self::TOP_TYPES_CACHE );
	}

	/**
	 * Row count, approximate table size (data + indexes, null where the database cannot say),
	 * the oldest event and the configured limits.
	 *
	 * The counts are cached for five minutes (cleared by a prune or a clear), so opening the
	 * Logs screen does not run COUNT(*) over a large table every time.
	 *
	 * `top_types` lists the event types with the most stored rows (type, rows, share in percent),
	 * from a grouped count kept ten minutes.
	 *
	 * @param bool $fresh Skip the cache (WP-CLI).
	 * @return array{rows:int, bytes:int|null, oldest:string|null, retention_days:int, max_rows:int, clearing:bool, top_types:array<int,array{type:string,rows:int,percent:int}>}
	 */
	public function stats( bool $fresh = false ): array {
		$stats              = $this->base_stats( $fresh );
		$stats['top_types'] = $this->top_types( (int) $stats['rows'], $fresh );
		return $stats;
	}

	/**
	 * The event types with the most stored rows, biggest first. One grouped count over the indexed
	 * type column, limited to TOP_TYPES groups and cached for ten minutes.
	 *
	 * @param int  $total Rows in the table (the share is of this).
	 * @param bool $fresh Skip the cache.
	 * @return array<int, array{type:string, rows:int, percent:int}>
	 */
	public function top_types( int $total, bool $fresh = false ): array {
		$cached = $fresh ? false : get_transient( self::TOP_TYPES_CACHE );
		if ( is_array( $cached ) ) {
			return $cached;
		}
		/**
		 * Filters how many event types "What fills the log" lists.
		 *
		 * @since 1.6.2
		 *
		 * @param int $count Event types (default 3).
		 */
		$limit = max( 1, min( 10, (int) apply_filters( 'loyalsec_audit_top_types', self::TOP_TYPES ) ) );
		global $wpdb;
		$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one grouped count, cached ten minutes.
			$wpdb->prepare( 'SELECT event_type, COUNT(*) AS n FROM %i GROUP BY event_type ORDER BY n DESC LIMIT %d', $this->table(), $limit ),
			ARRAY_A
		);
		$out = array();
		foreach ( is_array( $rows ) ? $rows : array() as $r ) {
			$out[] = array(
				'type'    => (string) $r['event_type'],
				'rows'    => (int) $r['n'],
				'percent' => $total > 0 ? (int) round( 100 * (int) $r['n'] / $total ) : 0,
			);
		}
		set_transient( self::TOP_TYPES_CACHE, $out, 10 * MINUTE_IN_SECONDS );
		return $out;
	}

	/**
	 * The counts, size, oldest event and limits (see {@see stats()}).
	 *
	 * @param bool $fresh Skip the cache.
	 * @return array{rows:int, bytes:int|null, oldest:string|null, retention_days:int, max_rows:int, clearing:bool}
	 */
	private function base_stats( bool $fresh = false ): array {
		$live = array(
			'retention_days' => self::retention_days(),
			'max_rows'       => self::max_rows(),
			'clearing'       => (int) get_option( self::CLEAR_OPTION, 0 ) > 0,
		);
		$cached = $fresh ? false : get_transient( self::STATS_CACHE );
		if ( is_array( $cached ) && isset( $cached['rows'] ) ) {
			return array_merge( $cached, $live );
		}

		global $wpdb;
		$table = $this->table();
		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- live admin statistics.
		$rows   = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', $table ) );
		$oldest = $wpdb->get_var( $wpdb->prepare( 'SELECT MIN(created_at) FROM %i', $table ) );

		// information_schema is MySQL/MariaDB only; elsewhere (SQLite) the size is unknown.
		$quiet = $wpdb->suppress_errors( true );
		$bytes = $wpdb->get_var(
			$wpdb->prepare(
				'SELECT data_length + index_length FROM information_schema.TABLES WHERE table_schema = %s AND table_name = %s',
				(string) $wpdb->dbname,
				$table
			)
		);
		$wpdb->suppress_errors( $quiet );
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

		$counts = array(
			'rows'   => $rows,
			'bytes'  => is_numeric( $bytes ) ? (int) $bytes : null,
			'oldest' => null === $oldest ? null : (string) $oldest,
		);
		set_transient( self::STATS_CACHE, $counts, 5 * MINUTE_IN_SECONDS );
		return array_merge( $counts, $live );
	}

	/**
	 * Delete events with id <= $upto in batches until done or past $deadline.
	 *
	 * @return array{deleted:int, done:bool}
	 */
	private function delete_upto( int $upto, int $batch, float $deadline ): array {
		global $wpdb;
		$table   = $this->table();
		$deleted = 0;
		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- batched maintenance deletes on the plugin's own table.
		while ( true ) {
			$boundary = $wpdb->get_var(
				$wpdb->prepare( 'SELECT id FROM %i WHERE id <= %d ORDER BY id ASC LIMIT 1 OFFSET %d', $table, $upto, max( 1, $batch ) - 1 )
			);
			if ( null === $boundary ) {
				$deleted += (int) $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE id <= %d', $table, $upto ) );
				$this->mark_pruned( $upto );
				return array( 'deleted' => $deleted, 'done' => true );
			}
			$deleted += (int) $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE id <= %d', $table, (int) $boundary ) );
			$this->mark_pruned( (int) $boundary );
			if ( microtime( true ) >= $deadline ) {
				return array( 'deleted' => $deleted, 'done' => false );
			}
		}
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
	}

	/**
	 * Remember the highest id deleted by the cap or a clear ({@see PRUNED_OPTION}).
	 */
	private function mark_pruned( int $id ): void {
		if ( $id > (int) get_option( self::PRUNED_OPTION, 0 ) ) {
			update_option( self::PRUNED_OPTION, $id, false );
		}
	}

	/**
	 * Schedule the continuation of an unfinished prune or clear, and pass the result through.
	 *
	 * @param array<string, mixed> $out Result so far.
	 * @return array<string, mixed>
	 */
	private function resume_later( array $out ): array {
		delete_transient( self::STATS_CACHE );
		delete_transient( self::TOP_TYPES_CACHE );
		if ( function_exists( 'wp_next_scheduled' ) && ! wp_next_scheduled( self::CONTINUE_HOOK ) ) {
			wp_schedule_single_event( time() + MINUTE_IN_SECONDS, self::CONTINUE_HOOK );
		}
		$out['done'] = false;
		return $out;
	}

	/**
	 * Distinct event types present (for filter dropdowns).
	 *
	 * @return string[]
	 */
	public function types(): array {
		global $wpdb;
		$rows = $wpdb->get_col( $wpdb->prepare( "SELECT DISTINCT event_type FROM %i ORDER BY event_type ASC", $this->table() ) ); // phpcs:ignore WordPress.DB
		return is_array( $rows ) ? $rows : array();
	}
}
