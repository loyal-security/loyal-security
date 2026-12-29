<?php
/**
 * Sent-notification history store.
 *
 * Records every alert Loyal Security actually dispatches (or attempts) so the notification
 * centre can show a delivery history: which event, on which channel, to whom, and whether it
 * succeeded. Backed by a dedicated table (`{$prefix}loyalsec_notifications`) created in
 * {@see \LoyalSecurity\Core\Installer}.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Notifications;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Modules\Audit\EventCatalog;

/**
 * Read/write layer for the notification-history table.
 */
class NotificationLog {

	public const STATUS_SENT    = 'sent';
	public const STATUS_FAILED  = 'failed';
	public const STATUS_SKIPPED = 'skipped';

	/**
	 * Fully-qualified table name.
	 */
	public static function table(): string {
		global $wpdb;
		return $wpdb->prefix . 'loyalsec_notifications';
	}

	/**
	 * Record a dispatch attempt.
	 *
	 * @param array{event_id?:int,event_type:string,severity?:int,channel:string,recipient?:string,subject?:string,summary?:string,status?:string} $row Row data.
	 * @return int Inserted id (0 on failure).
	 */
	public function record( array $row ): int {
		global $wpdb;

		$data = array(
			'event_id'   => (int) ( $row['event_id'] ?? 0 ),
			'event_type' => mb_substr( (string) ( $row['event_type'] ?? '' ), 0, 64 ),
			'severity'   => (int) ( $row['severity'] ?? EventCatalog::SEV_INFO ),
			'channel'    => mb_substr( (string) ( $row['channel'] ?? '' ), 0, 20 ),
			'recipient'  => mb_substr( (string) ( $row['recipient'] ?? '' ), 0, 191 ),
			'subject'    => mb_substr( (string) ( $row['subject'] ?? '' ), 0, 255 ),
			'summary'    => mb_substr( (string) ( $row['summary'] ?? '' ), 0, 1000 ),
			'status'     => mb_substr( (string) ( $row['status'] ?? self::STATUS_SENT ), 0, 20 ),
			'created_at' => gmdate( 'Y-m-d H:i:s' ),
		);

		$ok = $wpdb->insert( self::table(), $data ); // phpcs:ignore WordPress.DB

		return $ok ? (int) $wpdb->insert_id : 0;
	}

	/** The most history rows one grouped view reads: the newest ones. */
	public const GROUP_ROWS = 5000;

	/**
	 * Filtered, paginated history query.
	 *
	 * @param array<string, mixed> $filters channel|type|status|recipient|since|page|per_page. `since` is `Y-m-d H:i:s`, UTC.
	 * @return array{items:array<int,array<string,mixed>>,total:int,page:int,per_page:int}
	 */
	public function query( array $filters = array() ): array {
		global $wpdb;

		// Optional filters are switched off by an empty value, so the statement is a fixed string.
		$channel = (string) ( $filters['channel'] ?? '' );
		$type    = (string) ( $filters['type'] ?? '' );
		$status  = (string) ( $filters['status'] ?? '' );
		$to      = (string) ( $filters['recipient'] ?? '' );
		$since   = (string) ( $filters['since'] ?? '' );

		$per_page = max( 1, min( 100, (int) ( $filters['per_page'] ?? 25 ) ) );
		$page     = max( 1, (int) ( $filters['page'] ?? 1 ) );
		$offset   = ( $page - 1 ) * $per_page;

		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- live notification history.
		$total = (int) $wpdb->get_var(
			$wpdb->prepare(
				'SELECT COUNT(*) FROM %i WHERE ( %s = \'\' OR channel = %s ) AND ( %s = \'\' OR event_type = %s ) AND ( %s = \'\' OR status = %s ) AND ( %s = \'\' OR recipient = %s ) AND ( %s = \'\' OR created_at >= %s )',
				$this->tbl(), $channel, $channel, $type, $type, $status, $status, $to, $to, $since, $since
			)
		);

		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SELECT * FROM %i WHERE ( %s = \'\' OR channel = %s ) AND ( %s = \'\' OR event_type = %s ) AND ( %s = \'\' OR status = %s ) AND ( %s = \'\' OR recipient = %s ) AND ( %s = \'\' OR created_at >= %s ) ORDER BY id DESC LIMIT %d OFFSET %d',
				$this->tbl(), $channel, $channel, $type, $type, $status, $status, $to, $to, $since, $since, $per_page, $offset
			),
			ARRAY_A
		);
		// phpcs:enable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

		// Loop over the variable itself: a by-reference foreach over a cast expression would only
		// change a temporary copy.
		$rows = is_array( $rows ) ? $rows : array();
		foreach ( $rows as &$r ) {
			$r['id']             = (int) $r['id'];
			$r['event_id']       = (int) $r['event_id'];
			$r['severity']       = (int) $r['severity'];
			$r['severity_label'] = EventCatalog::severity_label( (int) $r['severity'] );
		}
		unset( $r );

		return array(
			'items'    => $rows,
			'total'    => $total,
			'page'     => $page,
			'per_page' => $per_page,
		);
	}

	/**
	 * History added up by event type, from the newest {@see GROUP_ROWS} rows of the window that pass the filters, so the
	 * work stays the same however long the history is.
	 *
	 * @param array<string, mixed> $filters since (required, `Y-m-d H:i:s`, UTC), channel|type|status|recipient.
	 * @return array<int, array<string, mixed>> Newest first: event_type, emails (rows), times (different events), failed,
	 *                                          skipped, severity, first_at, last_at, latest_id.
	 */
	public function groups( array $filters ): array {
		global $wpdb;
		$channel = (string) ( $filters['channel'] ?? '' );
		$type    = (string) ( $filters['type'] ?? '' );
		$status  = (string) ( $filters['status'] ?? '' );
		$to      = (string) ( $filters['recipient'] ?? '' );
		$since   = (string) ( $filters['since'] ?? '' );

		// The window walks the created_at index from its newest end and stops at the limit. An event sent to several
		// recipients is several rows and one time; a row without an event counts by itself.
		$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- live notification history.
			$wpdb->prepare(
				'SELECT event_type, COUNT(*) AS emails, COUNT(DISTINCT CASE WHEN event_id > 0 THEN event_id ELSE id + 1000000000000 END) AS times, SUM(CASE WHEN status = %s THEN 1 ELSE 0 END) AS failed, SUM(CASE WHEN status = %s THEN 1 ELSE 0 END) AS skipped, MAX(severity) AS severity, MIN(created_at) AS first_at, MAX(created_at) AS last_at, MAX(id) AS latest_id FROM ( SELECT id, event_id, event_type, severity, status, created_at FROM %i WHERE created_at >= %s AND ( %s = \'\' OR channel = %s ) AND ( %s = \'\' OR event_type = %s ) AND ( %s = \'\' OR status = %s ) AND ( %s = \'\' OR recipient = %s ) ORDER BY created_at DESC, id DESC LIMIT %d ) AS recent GROUP BY event_type ORDER BY latest_id DESC',
				self::STATUS_FAILED,
				self::STATUS_SKIPPED,
				$this->tbl(),
				$since,
				$channel,
				$channel,
				$type,
				$type,
				$status,
				$status,
				$to,
				$to,
				self::GROUP_ROWS
			),
			ARRAY_A
		);
		return is_array( $rows ) ? $rows : array();
	}

	/**
	 * Some rows by their ids.
	 *
	 * @param int[] $ids Row ids, at most a page of them.
	 * @return array<int, array<string, mixed>> id => row.
	 */
	public function rows( array $ids ): array {
		global $wpdb;
		$ids = array_values( array_filter( array_map( 'intval', $ids ) ) );
		if ( ! $ids ) {
			return array();
		}
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT id, channel, recipient, subject, summary, status FROM %i WHERE id IN ( ' . implode( ', ', array_fill( 0, count( $ids ), '%d' ) ) . ' )', array_merge( array( $this->tbl() ), $ids ) ), ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared -- placeholders only.
		$out  = array();
		foreach ( (array) $rows as $row ) {
			$out[ (int) $row['id'] ] = $row;
		}
		return $out;
	}

	/**
	 * Emails about one alert (not the collected ones) after a row, newest first. A collected email of alerts the hourly
	 * limit held counts when one of them was critical.
	 *
	 * @param int    $after Row id.
	 * @param string $since `Y-m-d H:i:s`, UTC.
	 * @param int    $limit The most rows.
	 * @return array<int, array<string, mixed>>
	 */
	public function alerts_after( int $after, string $since, int $limit ): array {
		global $wpdb;
		$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- live notification history.
			$wpdb->prepare(
				'SELECT id, event_id, event_type, severity, recipient, subject, summary, status, created_at FROM %i WHERE id > %d AND created_at >= %s AND status <> %s AND event_type <> %s AND ( event_type NOT LIKE %s OR ( event_type = %s AND severity >= %d ) ) ORDER BY id DESC LIMIT %d',
				$this->tbl(),
				$after,
				$since,
				self::STATUS_SKIPPED,
				'notifications.test',
				$wpdb->esc_like( 'notifications.' ) . '%',
				'notifications.held',
				EventCatalog::SEV_CRITICAL,
				$limit
			),
			ARRAY_A
		);
		return is_array( $rows ) ? $rows : array();
	}

	/** The newest row's id, 0 when there is none. */
	public function max_id(): int {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( 'SELECT MAX(id) FROM %i', $this->tbl() ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- live notification history.
	}

	/**
	 * Total rows in the history table.
	 */
	public function count(): int {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i", $this->tbl() ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name built from $wpdb->prefix, not user input; no other value to bind, so there's nothing for prepare() to parameterize.
	}

	/**
	 * Delete all history rows. Returns the number of rows removed.
	 */
	public function clear(): int {
		global $wpdb;
		return (int) $wpdb->query( $wpdb->prepare( "DELETE FROM %i", $this->tbl() ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name built from $wpdb->prefix, not user input; no other value to bind, so there's nothing for prepare() to parameterize.
	}

	/**
	 * Delete history older than $days days.
	 */
	public function prune( int $days ): void {
		global $wpdb;
		$days = max( 1, $days );
		$wpdb->query( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- table name built from $wpdb->prefix, not user input.
			$wpdb->prepare(
				"DELETE FROM %i WHERE created_at < %s", $this->tbl(),
				gmdate( 'Y-m-d H:i:s', time() - $days * DAY_IN_SECONDS )
			)
		);
	}

	/**
	 * Local shorthand for the (escaped, prefix-only) table name in queries.
	 */
	private function tbl(): string {
		return self::table();
	}
}
