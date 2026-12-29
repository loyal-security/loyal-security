<?php
/**
 * Alerts waiting to be sent together.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Notifications;

defined( 'ABSPATH' ) || exit;

/**
 * Store of the alerts that are held back for one combined email: the findings of a scan (`scan`), alerts raised during
 * quiet hours (`quiet`) and the buckets of {@see Center}. One row per thing that happened and per recipient, with a
 * counter for repeats. A row leaves the table only after its email was sent. The `mark` bucket holds notes, not alerts:
 * it is never claimed and never due.
 *
 * Sending is claim first: a runner marks the rows with its own token in one UPDATE, so two runners never send the same
 * row, and a claim left by a runner that died is taken over after {@see STALE}. A claimed row is never merged into.
 *
 * Bounded: after {@see MAX_ROWS} rows in one bucket, further different things of one event type share one overflow row,
 * so they are still counted.
 *
 * Table `{$prefix}loyalsec_outbox`, created by {@see \LoyalSecurity\Core\Installer}.
 */
class Outbox {

	/** Rows per bucket before overflow rows are used. */
	public const MAX_ROWS = 200;

	/** Rows per bucket up to which a critical alert still gets a row of its own. */
	public const MAX_CRITICAL_ROWS = 1000;

	/** Seconds after which a claim is taken to be abandoned. */
	public const STALE = 900;

	/** See bump(). */
	private const SCALE = 1000000;

	/**
	 * Autoloaded: the earliest time anything is due, so a late WP-Cron is noticed without a query.
	 */
	public const DUE_OPTION = 'loyalsec_outbox_due';

	public static function table(): string {
		global $wpdb;
		return $wpdb->prefix . 'loyalsec_outbox';
	}

	/**
	 * Hold one alert.
	 *
	 * @param string               $bucket Bucket.
	 * @param string               $group  What makes two alerts the same thing.
	 * @param array<string, mixed> $item   The alert: event_type, severity and, when known, recipient, event_id, user_id, ip,
	 *                                     title, detail, scan_id, hits, and keep_due (a repeat never moves it later).
	 * @param int                  $due    Unix time to send it.
	 * @return bool False when it could not be stored (the caller sends it at once instead).
	 */
	public function add( string $bucket, string $group, array $item, int $due ): bool {
		global $wpdb;
		$table = self::table();
		$now   = gmdate( 'Y-m-d H:i:s' );
		$type  = mb_substr( (string) $item['event_type'], 0, 64 );
		$scan  = mb_substr( (string) ( $item['scan_id'] ?? '' ), 0, 64 );
		$key   = sha1( $type . '|' . $scan . '|' . $group );
		$to    = mb_substr( (string) ( $item['recipient'] ?? '' ), 0, 191 );
		$hits  = max( 1, (int) ( $item['hits'] ?? 1 ) );
		$keep  = ! empty( $item['keep_due'] );

		$quiet = $wpdb->suppress_errors( true ); // A missing table (a postponed upgrade) is answered by sending at once.
		try {
			if ( $this->merge( $bucket, $key, $to, (int) $item['severity'], $due, $now, $hits, $keep ) ) {
				$this->remember_due( $due );
				return true;
			}
			$row = array(
				'bucket'     => $bucket,
				'recipient'  => $to,
				'group_key'  => $key,
				'event_type' => $type,
				'severity'   => (int) $item['severity'],
				'event_id'   => (int) ( $item['event_id'] ?? 0 ),
				'hits'       => $hits,
				'scan_id'    => $scan,
				'user_id'    => (int) ( $item['user_id'] ?? 0 ),
				'ip'         => mb_substr( (string) ( $item['ip'] ?? '' ), 0, 45 ),
				'title'      => mb_substr( (string) ( $item['title'] ?? '' ), 0, 255 ),
				'detail'     => mb_substr( (string) ( $item['detail'] ?? '' ), 0, 600 ),
				'first_at'   => $now,
				'last_at'    => $now,
				'due_at'     => gmdate( 'Y-m-d H:i:s', $due ),
				'claim'      => '',
				'attempts'   => 0,
			);
			$rows     = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE bucket = %s AND recipient = %s', $table, $bucket, $to ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own queue.
			$critical = (int) $item['severity'] >= \LoyalSecurity\Modules\Audit\EventCatalog::SEV_CRITICAL;
			// The notes about a scan are few and must stay as they are; everything else is bounded.
			$note = 'scan' === $bucket && 'scan.finding' !== $type;
			if ( ! $note && $rows >= ( $critical ? self::MAX_CRITICAL_ROWS : self::MAX_ROWS ) ) {
				// Past the limit alerts are counted on one line, critical ones on their own. Never refused for lack of
				// room: an email for each would use up the hourly limit that other alerts need.
				$row['group_key'] = sha1( $type . '|' . $scan . '|overflow' . ( $critical ? '-critical' : '' ) );
				$row['user_id']   = 0;
				$row['ip']        = '';
				$row['detail']    = '';
				if ( $this->merge( $bucket, $row['group_key'], $to, (int) $item['severity'], $due, $now, $hits, $keep ) ) {
					$this->remember_due( $due );
					return true;
				}
			}
			if ( false === $wpdb->insert( $table, $row ) ) { // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- the plugin's own queue.
				return false;
			}
			$this->remember_due( $due );
			return true;
		} finally {
			$wpdb->suppress_errors( $quiet );
		}
	}

	/**
	 * Count a repeat on a row that is still waiting.
	 */
	private function merge( string $bucket, string $key, string $to, int $severity, int $due, string $now, int $hits, bool $keep_due ): bool {
		global $wpdb;
		$at = gmdate( 'Y-m-d H:i:s', $due );
		return (int) $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own queue.
			$wpdb->prepare(
				"UPDATE %i SET hits = hits + %d, last_at = %s, due_at = CASE WHEN %d = 1 AND due_at < %s THEN due_at ELSE %s END, severity = CASE WHEN severity < %d THEN %d ELSE severity END WHERE bucket = %s AND recipient = %s AND group_key = %s AND claim = ''",
				self::table(),
				$hits,
				$now,
				$keep_due ? 1 : 0,
				$at,
				$at,
				$severity,
				$severity,
				$bucket,
				$to,
				$key
			)
		) > 0;
	}

	/**
	 * Whether a bucket holds a row of this kind, for one scan or (null) any.
	 */
	public function has( string $bucket, string $type, ?string $scan_id = null ): bool {
		global $wpdb;
		$sql  = 'SELECT COUNT(*) FROM %i WHERE bucket = %s AND event_type = %s';
		$args = array( self::table(), $bucket, $type );
		if ( null !== $scan_id ) {
			$sql   .= ' AND scan_id = %s';
			$args[] = $scan_id;
		}
		$quiet = $wpdb->suppress_errors( true );
		$n     = (int) $wpdb->get_var( $wpdb->prepare( $sql, $args ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared -- the plugin's own queue.
		$wpdb->suppress_errors( $quiet );
		return $n > 0;
	}

	/**
	 * Who something is held for.
	 *
	 * @return string[]
	 */
	public function recipients_of( string $bucket, string $type ): array {
		global $wpdb;
		$quiet = $wpdb->suppress_errors( true );
		$out   = $wpdb->get_col( $wpdb->prepare( 'SELECT DISTINCT recipient FROM %i WHERE bucket = %s AND event_type = %s', self::table(), $bucket, $type ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own queue.
		$wpdb->suppress_errors( $quiet );
		return array_map( 'strval', (array) $out );
	}

	/** @return string[] Who has findings of one scan waiting. */
	public function finding_recipients( string $scan_id ): array {
		global $wpdb;
		$quiet = $wpdb->suppress_errors( true );
		$out   = $wpdb->get_col( $wpdb->prepare( 'SELECT DISTINCT recipient FROM %i WHERE bucket = %s AND event_type = %s AND scan_id = %s', self::table(), 'scan', 'scan.finding', $scan_id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own queue.
		$wpdb->suppress_errors( $quiet );
		return array_map( 'strval', (array) $out );
	}

	/**
	 * Forget what is held for one scan, and only that: for every recipient, or for one.
	 */
	public function drop_scan( string $scan_id, ?string $recipient = null ): void {
		global $wpdb;
		$quiet = $wpdb->suppress_errors( true );
		$where = array( 'bucket' => 'scan', 'scan_id' => $scan_id );
		if ( null !== $recipient ) {
			$where['recipient'] = $recipient;
		}
		$wpdb->delete( self::table(), $where ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own queue.
		$wpdb->suppress_errors( $quiet );
		$this->refresh_due();
	}

	/**
	 * Remove the claimed rows that have now failed as often as allowed. The others stay for another try. Only what waits
	 * for a summary or a scan report can be given up, and never a critical line: urgent alerts are kept whatever bucket
	 * they wait in.
	 */
	public function give_up( string $token, int $max_attempts ): void {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE claim = %s AND attempts >= %d AND ( bucket IN ( %s, %s, %s ) OR bucket LIKE %s ) AND severity < %d', self::table(), $token, $max_attempts - 1, 'scan', 'activity', 'digest', $wpdb->esc_like( 'r_' ) . '%', \LoyalSecurity\Modules\Audit\EventCatalog::SEV_CRITICAL ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own queue.
	}

	/**
	 * The buckets of rules with a summary schedule of their own that hold something.
	 *
	 * @return string[]
	 */
	public function rule_buckets(): array {
		global $wpdb;
		$quiet = $wpdb->suppress_errors( true );
		$out   = $wpdb->get_col( $wpdb->prepare( 'SELECT DISTINCT bucket FROM %i WHERE bucket LIKE %s', self::table(), $wpdb->esc_like( 'r_' ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own queue.
		$wpdb->suppress_errors( $quiet );
		return array_map( 'strval', (array) $out );
	}

	/**
	 * Give the critical and warning lines of a claim that have failed as often as allowed to another recipient, to start
	 * again there.
	 */
	public function hand_over( string $token, string $to, int $max_attempts ): void {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( "UPDATE %i SET recipient = %s, attempts = 0, claim = '', claimed_at = NULL, due_at = %s WHERE claim = %s AND attempts >= %d AND severity >= %d", self::table(), mb_substr( $to, 0, 191 ), gmdate( 'Y-m-d H:i:s', time() + self::STALE ), $token, $max_attempts - 1, \LoyalSecurity\Modules\Audit\EventCatalog::SEV_WARNING ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own queue.
		$this->refresh_due();
	}

	/**
	 * Take the waiting rows of a bucket.
	 *
	 * @param string      $bucket    Bucket.
	 * @param string|null $recipient Only this recipient's rows; null for every row not addressed to one of $others.
	 * @param string[]    $others    See $recipient.
	 * @param bool        $due_only  Only rows that are due.
	 * @return array{token:string, rows:array<int, array<string, mixed>>}
	 */
	public function claim( string $bucket, ?string $recipient = null, array $others = array(), bool $due_only = false ): array {
		global $wpdb;
		$token = wp_generate_password( 32, false, false );
		$quiet = $wpdb->suppress_errors( true );
		$sql   = "UPDATE %i SET claim = %s, claimed_at = %s WHERE bucket = %s AND ( claim = '' OR claimed_at < %s )";
		$args  = array( self::table(), $token, gmdate( 'Y-m-d H:i:s' ), $bucket, gmdate( 'Y-m-d H:i:s', time() - self::STALE ) );
		if ( null !== $recipient ) {
			$sql   .= ' AND recipient = %s';
			$args[] = $recipient;
		} elseif ( $others ) {
			$sql .= ' AND recipient NOT IN ( ' . implode( ', ', array_fill( 0, count( $others ), '%s' ) ) . ' )';
			$args = array_merge( $args, array_values( $others ) );
		}
		if ( $due_only ) {
			$sql   .= ' AND due_at <= %s';
			$args[] = gmdate( 'Y-m-d H:i:s' );
		}
		$n = (int) $wpdb->query( $wpdb->prepare( $sql, $args ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared -- atomic claim on the plugin's own queue.
		$rows  = $n > 0 ? $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i WHERE claim = %s ORDER BY severity DESC, id ASC', self::table(), $token ), ARRAY_A ) : array(); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the rows just claimed.
		$wpdb->suppress_errors( $quiet );
		if ( $n > 0 ) {
			$this->refresh_due(); // A runner that dies now leaves a time at which its claim is taken over.
		}
		return array( 'token' => $token, 'rows' => (array) $rows );
	}

	/**
	 * Give some claimed rows back without sending or removing them.
	 *
	 * @param int[] $ids Row ids.
	 * @param int   $due Unix time to look at them again.
	 */
	public function unclaim( array $ids, int $due ): void {
		global $wpdb;
		foreach ( $ids as $id ) {
			$wpdb->update( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own queue.
				self::table(),
				array( 'claim' => '', 'claimed_at' => null, 'due_at' => gmdate( 'Y-m-d H:i:s', $due ) ),
				array( 'id' => (int) $id )
			);
		}
		$this->refresh_due();
	}

	/**
	 * Remove claimed rows: they were sent, or nobody is to be told.
	 */
	public function done( string $token ): void {
		global $wpdb;
		$wpdb->delete( self::table(), array( 'claim' => $token ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own queue.
		$this->refresh_due();
	}

	/**
	 * Give claimed rows back, to be tried again at $due.
	 *
	 * @param string $token   Claim.
	 * @param int    $due     Unix time.
	 * @param bool   $counted Whether this was a failed attempt.
	 */
	public function release( string $token, int $due, bool $counted = false ): void {
		global $wpdb;
		$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own queue.
			$wpdb->prepare(
				"UPDATE %i SET claim = '', claimed_at = NULL, due_at = %s, attempts = attempts + %d WHERE claim = %s",
				self::table(),
				gmdate( 'Y-m-d H:i:s', $due ),
				$counted ? 1 : 0,
				$token
			)
		);
		$this->refresh_due();
	}

	/**
	 * Buckets with something due now.
	 *
	 * @return string[]
	 */
	public function due_buckets(): array {
		global $wpdb;
		$quiet = $wpdb->suppress_errors( true );
		$out   = $wpdb->get_col( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own queue.
			$wpdb->prepare(
				"SELECT DISTINCT bucket FROM %i WHERE bucket <> 'mark' AND ( ( claim = '' AND due_at <= %s ) OR ( claim <> '' AND claimed_at < %s ) )",
				self::table(),
				gmdate( 'Y-m-d H:i:s' ),
				gmdate( 'Y-m-d H:i:s', time() - self::STALE )
			)
		);
		$wpdb->suppress_errors( $quiet );
		if ( ! $out ) {
			$this->refresh_due(); // A later repeat moved the time on.
		}
		return array_map( 'strval', (array) $out );
	}

	/** Alerts held by the hourly limit or a failed send. */
	public function held_count(): int {
		global $wpdb;
		$quiet = $wpdb->suppress_errors( true );
		$n     = (int) $wpdb->get_var( $wpdb->prepare( "SELECT SUM(hits) FROM %i WHERE bucket IN ( 'held', 'retry', 'rheld', 'rretry' )", self::table() ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own queue.
		$wpdb->suppress_errors( $quiet );
		return $n;
	}

	/**
	 * When the oldest waiting row of a recipient's bucket was added (Unix time, 0 when there is none).
	 */
	public function first_at( string $bucket, string $recipient ): int {
		global $wpdb;
		$first = (string) $wpdb->get_var( $wpdb->prepare( "SELECT MIN(first_at) FROM %i WHERE bucket = %s AND recipient = %s AND claim = ''", self::table(), $bucket, $recipient ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own queue.
		return '' === $first ? 0 : (int) strtotime( $first . ' UTC' );
	}

	/**
	 * Move every waiting row of a bucket to one time: of one recipient, or of all but some.
	 *
	 * @param string[] $except Recipients whose rows stay (when $recipient is null).
	 */
	public function set_due( string $bucket, int $due, ?string $recipient = null, array $except = array() ): void {
		global $wpdb;
		$sql  = "UPDATE %i SET due_at = %s WHERE bucket = %s AND claim = ''";
		$args = array( self::table(), gmdate( 'Y-m-d H:i:s', $due ), $bucket );
		if ( null !== $recipient ) {
			$sql   .= ' AND recipient = %s';
			$args[] = $recipient;
		} elseif ( $except ) {
			$sql .= ' AND recipient NOT IN ( ' . implode( ', ', array_fill( 0, count( $except ), '%s' ) ) . ' )';
			$args = array_merge( $args, array_values( $except ) );
		}
		$quiet = $wpdb->suppress_errors( true );
		$wpdb->query( $wpdb->prepare( $sql, $args ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared -- the plugin's own queue.
		$wpdb->suppress_errors( $quiet );
		$this->refresh_due();
	}

	/**
	 * The note of when an urgent thing was told: first_at, and last_at of the last follow-up.
	 *
	 * @return array{first_at:string, last_at:string}|null
	 */
	public function mark( string $recipient, string $thread ): ?array {
		global $wpdb;
		$quiet = $wpdb->suppress_errors( true );
		$row   = $wpdb->get_row( $wpdb->prepare( "SELECT first_at, last_at FROM %i WHERE bucket = 'mark' AND recipient = %s AND group_key = %s ORDER BY id DESC LIMIT 1", self::table(), $recipient, $thread ), ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own queue.
		$wpdb->suppress_errors( $quiet );
		return $row ? $row : null;
	}

	/** Note that an urgent thing has been told now. */
	public function set_mark( string $recipient, string $thread, string $type ): void {
		$this->insert_mark( $recipient, $thread, $type, 1 );
	}

	/** Note that a follow-up about it went out now. */
	public function touch_mark( string $recipient, string $thread ): void {
		global $wpdb;
		$wpdb->update( self::table(), array( 'last_at' => gmdate( 'Y-m-d H:i:s' ) ), array( 'bucket' => 'mark', 'recipient' => $recipient, 'group_key' => $thread ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own queue.
	}

	public function forget_mark( string $recipient, string $thread ): void {
		global $wpdb;
		$wpdb->delete( self::table(), array( 'bucket' => 'mark', 'recipient' => $recipient, 'group_key' => $thread ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own queue.
	}

	/**
	 * Add to a counter that starts again after $window seconds, in one statement, so parallel requests cannot lose or
	 * double a count. The stored number is the window's start times SCALE plus the count.
	 *
	 * @return int The new count; 0 when it cannot be stored.
	 */
	public function bump( string $name, int $n, int $window ): int {
		global $wpdb;
		$now   = time();
		$quiet = $wpdb->suppress_errors( true );
		$done  = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- an atomic counter.
			$wpdb->prepare(
				"INSERT INTO %i (option_name, option_value, autoload) VALUES (%s, %d, 'no') ON DUPLICATE KEY UPDATE option_value = LAST_INSERT_ID( IF( CAST(option_value AS UNSIGNED) < %d, %d, CAST(option_value AS UNSIGNED) + %d ) )",
				$wpdb->options,
				'loyalsec_count_' . $name,
				$now * self::SCALE + $n,
				( $now - $window ) * self::SCALE,
				$now * self::SCALE + $n,
				$n
			)
		);
		$id = (int) $wpdb->insert_id;
		$wpdb->suppress_errors( $quiet );
		if ( ! $done ) {
			return 0;
		}
		return 1 === (int) $done ? $n : $id % self::SCALE;
	}

	/**
	 * Whether this request is the one that may act on something, at most once per $window seconds.
	 */
	public function claim_once( string $name, int $window ): bool {
		global $wpdb;
		$now   = time();
		$quiet = $wpdb->suppress_errors( true );
		$done  = $wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- an atomic claim.
			$wpdb->prepare(
				"INSERT INTO %i (option_name, option_value, autoload) VALUES (%s, %d, 'no') ON DUPLICATE KEY UPDATE option_value = IF( CAST(option_value AS UNSIGNED) <= %d, %d, option_value )",
				$wpdb->options,
				'loyalsec_claim_' . $name,
				$now,
				$now - $window,
				$now
			)
		);
		$wpdb->suppress_errors( $quiet );
		return (int) $done > 0;
	}

	/** Forget every note of one type: the next such alert is told at once again. */
	public function forget_type( string $type ): void {
		global $wpdb;
		$quiet = $wpdb->suppress_errors( true );
		$wpdb->delete( self::table(), array( 'bucket' => 'mark', 'event_type' => $type ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own queue.
		$wpdb->suppress_errors( $quiet );
	}

	/** Give one claimed row back after a failed send, to be tried again at $due. */
	public function retry_row( int $id, int $due ): void {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( "UPDATE %i SET claim = '', claimed_at = NULL, due_at = %s, attempts = attempts + 1 WHERE id = %d", self::table(), gmdate( 'Y-m-d H:i:s', $due ), $id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own queue.
		$this->refresh_due();
	}

	/**
	 * Titles of what still waits to be sent to a recipient.
	 *
	 * @return string[]
	 */
	public function waiting_titles( string $recipient, int $limit ): array {
		global $wpdb;
		return array_map( 'strval', (array) $wpdb->get_col( $wpdb->prepare( "SELECT DISTINCT title FROM %i WHERE recipient = %s AND bucket NOT IN ( 'mark', 'last' ) AND title <> '' LIMIT %d", self::table(), $recipient, $limit ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own queue.
	}

	/** Add to what the kept last alerts of a recipient say. */
	public function add_to_last( string $recipient, string $text ): void {
		global $wpdb;
		$wpdb->query( $wpdb->prepare( "UPDATE %i SET detail = LEFT( CONCAT( detail, %s ), 600 ) WHERE bucket = 'last' AND recipient = %s", self::table(), $text, $recipient ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own queue.
	}

	/* ------------------------------------------------------------------ *
	 * What the screen shows as waiting
	 *
	 * Notes about a scan (that its first finding was dealt with, how it ended) are not waiting mail, so of the `scan`
	 * bucket only the findings are counted.
	 * ------------------------------------------------------------------ */

	/**
	 * The waiting rows, added up by bucket and recipient. The queue is bounded per bucket and recipient, so this is too.
	 *
	 * @return array<int, array<string, mixed>> bucket, recipient, line_count, events, severity, attempts, sending (rows
	 *                                          somebody is sending now), first_at, last_at, due_at.
	 */
	public function waiting_groups(): array {
		global $wpdb;
		$quiet = $wpdb->suppress_errors( true );
		$out   = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own queue.
			$wpdb->prepare(
				"SELECT bucket, recipient, COUNT(*) AS line_count, SUM(hits) AS events, MAX(severity) AS severity, MAX(attempts) AS attempts, SUM(CASE WHEN claim <> '' AND claimed_at >= %s THEN 1 ELSE 0 END) AS sending, MIN(first_at) AS first_at, MAX(last_at) AS last_at, MIN(due_at) AS due_at FROM %i WHERE bucket <> 'mark' AND ( bucket <> 'scan' OR event_type = 'scan.finding' ) GROUP BY bucket, recipient",
				gmdate( 'Y-m-d H:i:s', time() - self::STALE ),
				self::table()
			),
			ARRAY_A
		);
		$wpdb->suppress_errors( $quiet );
		return (array) $out;
	}

	/**
	 * The most serious lines of one waiting email.
	 *
	 * @param string   $bucket     Bucket.
	 * @param string[] $recipients The stored recipients whose rows go into it; with $others, every one but those.
	 * @param bool     $others     See $recipients.
	 * @param int      $limit      The most lines.
	 * @return array<int, array<string, mixed>>
	 */
	public function waiting_lines( string $bucket, array $recipients, bool $others, int $limit ): array {
		global $wpdb;
		list( $where, $args ) = $this->waiting_where( $bucket, $recipients, $others );
		$quiet                = $wpdb->suppress_errors( true );
		$out                  = $wpdb->get_results( $wpdb->prepare( 'SELECT event_type, severity, hits, title, detail, first_at, last_at FROM %i WHERE ' . $where . ' ORDER BY severity DESC, id ASC LIMIT %d', array_merge( array( self::table() ), $args, array( max( 1, $limit ) ) ) ), ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared -- placeholders only.
		$wpdb->suppress_errors( $quiet );
		return (array) $out;
	}

	/**
	 * The rows of one waiting email, as far as following a send needs them.
	 *
	 * @param string[] $recipients See waiting_lines().
	 * @return array<int, array{id:int, attempts:int, sending:bool}>
	 */
	public function waiting_rows( string $bucket, array $recipients, bool $others ): array {
		global $wpdb;
		list( $where, $args ) = $this->waiting_where( $bucket, $recipients, $others );
		$quiet                = $wpdb->suppress_errors( true );
		$rows                 = $wpdb->get_results( $wpdb->prepare( 'SELECT id, attempts, claim, claimed_at FROM %i WHERE ' . $where, array_merge( array( self::table() ), $args ) ), ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared -- placeholders only.
		$wpdb->suppress_errors( $quiet );
		return $this->followed( (array) $rows );
	}

	/**
	 * What is left of some rows.
	 *
	 * @param int[] $ids Row ids.
	 * @return array<int, array{id:int, attempts:int, sending:bool}>
	 */
	public function rows_by_ids( array $ids ): array {
		global $wpdb;
		$ids = array_values( array_filter( array_map( 'intval', $ids ) ) );
		if ( ! $ids ) {
			return array();
		}
		$quiet = $wpdb->suppress_errors( true );
		$rows  = $wpdb->get_results( $wpdb->prepare( 'SELECT id, attempts, claim, claimed_at FROM %i WHERE id IN ( ' . implode( ', ', array_fill( 0, count( $ids ), '%d' ) ) . ' )', array_merge( array( self::table() ), $ids ) ), ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared -- placeholders only.
		$wpdb->suppress_errors( $quiet );
		return $this->followed( (array) $rows );
	}

	/** @return array{0:string, 1:array<int, string>} Condition and its values. */
	private function waiting_where( string $bucket, array $recipients, bool $others ): array {
		$where = "bucket = %s AND bucket <> 'mark' AND ( bucket <> 'scan' OR event_type = 'scan.finding' )";
		$args  = array( $bucket );
		if ( $recipients ) {
			$where .= ' AND recipient ' . ( $others ? 'NOT IN' : 'IN' ) . ' ( ' . implode( ', ', array_fill( 0, count( $recipients ), '%s' ) ) . ' )';
			$args   = array_merge( $args, array_values( $recipients ) );
		} elseif ( ! $others ) {
			$where .= ' AND 1 = 0';
		}
		return array( $where, $args );
	}

	/** @return array<int, array{id:int, attempts:int, sending:bool}> */
	private function followed( array $rows ): array {
		$stale = gmdate( 'Y-m-d H:i:s', time() - self::STALE );
		return array_map(
			static function ( array $row ) use ( $stale ): array {
				return array(
					'id'       => (int) $row['id'],
					'attempts' => (int) $row['attempts'],
					'sending'  => '' !== (string) $row['claim'] && (string) $row['claimed_at'] >= $stale,
				);
			},
			$rows
		);
	}

	/** Remove one row. */
	public function remove( int $id ): void {
		global $wpdb;
		$wpdb->delete( self::table(), array( 'id' => $id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own queue.
		$this->refresh_due();
	}

	/** Delete notes that no longer matter. */
	public function prune_marks(): void {
		global $wpdb;
		$old   = gmdate( 'Y-m-d H:i:s', time() - DAY_IN_SECONDS );
		$quiet = $wpdb->suppress_errors( true );
		$wpdb->query( $wpdb->prepare( "DELETE FROM %i WHERE bucket = 'mark' AND first_at < %s AND last_at < %s", self::table(), $old, $old ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own queue.
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE option_name LIKE %s AND CAST(option_value AS UNSIGNED) < %d', $wpdb->options, $wpdb->esc_like( 'loyalsec_count_' ) . '%', ( time() - DAY_IN_SECONDS ) * self::SCALE ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own counters.
		// A claim holds for its window, the longest of which is a day.
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE option_name LIKE %s AND CAST(option_value AS UNSIGNED) < %d', $wpdb->options, $wpdb->esc_like( 'loyalsec_claim_2fa_' ) . '%', time() - DAY_IN_SECONDS ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own claims.
		$wpdb->suppress_errors( $quiet );
	}

	private function insert_mark( string $recipient, string $key, string $type, int $hits ): void {
		global $wpdb;
		$now   = gmdate( 'Y-m-d H:i:s' );
		$quiet = $wpdb->suppress_errors( true );
		$wpdb->insert( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- the plugin's own queue.
			self::table(),
			array(
				'bucket'     => 'mark',
				'recipient'  => $recipient,
				'group_key'  => $key,
				'event_type' => mb_substr( $type, 0, 64 ),
				'hits'       => $hits,
				'first_at'   => $now,
				'last_at'    => $now,
				'due_at'     => $now,
			)
		);
		$wpdb->suppress_errors( $quiet );
	}

	/**
	 * Note a due time, when it is earlier than the one noted.
	 */
	private function remember_due( int $due ): void {
		$known = (int) get_option( self::DUE_OPTION, 0 );
		if ( $known <= 0 || $due < $known ) {
			update_option( self::DUE_OPTION, $due, true );
		}
	}

	/**
	 * Work the noted due time out again after rows left or moved.
	 */
	private function refresh_due(): void {
		global $wpdb;
		// A claimed row is due again when its claim runs out.
		$next = (string) $wpdb->get_var( $wpdb->prepare( "SELECT MIN(CASE WHEN claim = '' THEN due_at ELSE DATE_ADD(claimed_at, INTERVAL %d SECOND) END) FROM %i WHERE bucket <> 'mark'", self::STALE, self::table() ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own queue.
		if ( '' === $next ) {
			delete_option( self::DUE_OPTION );
			return;
		}
		update_option( self::DUE_OPTION, (int) strtotime( $next . ' UTC' ), true );
	}
}
