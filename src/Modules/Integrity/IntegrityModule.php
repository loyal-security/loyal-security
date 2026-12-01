<?php
/**
 * File Integrity Monitoring module.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Integrity;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Core\AbstractModule;
use LoyalSecurity\Core\Cron;
use LoyalSecurity\Modules\Audit\EventCatalog;
use LoyalSecurity\Modules\Scanner\Finding;

/**
 * Coordinates core/plugin/theme integrity verification and records drift as findings so it
 * appears alongside malware results in the dashboard and incident workflow.
 */
class IntegrityModule extends AbstractModule {

	public function id(): string {
		return 'integrity';
	}

	public function title(): string {
		return __( 'File Integrity Monitoring', 'loyal-security' );
	}

	public function default_settings(): array {
		return array(
			'enabled'         => true,
			'verify_core'     => true,
			'verify_plugins'  => true,
			'verify_themes'   => true,
			'verify_mu'       => true,
			'scheduled'       => true,
		);
	}

	/** Findings the current run() recorded that were not already open. */
	private int $new_findings = 0;

	public function register_hooks(): void {
		add_action( Cron::REFRESH_SUMS, array( $this, 'run_scheduled' ) );
		add_action( 'upgrader_process_complete', array( $this, 'refresh_after_update' ), 20, 2 );
		// A deleted plugin or theme leaves no reference worth keeping: drop its baseline rows.
		add_action( 'deleted_plugin', array( Baseline::class, 'on_deleted_plugin' ), 10, 2 );
		add_action( 'deleted_theme', array( Baseline::class, 'on_deleted_theme' ), 10, 2 );
		add_action( self::CONTINUE_HOOK, array( $this, 'continue_job' ), 10, 1 );
		add_action( 'loyalsec_integrity_job_lost', array( $this, 'on_job_lost' ), 10, 1 );
		add_action( self::ALERT_RETRY_HOOK, array( $this, 'retry_alert' ) );
		add_filter( 'loyalsec_notify_unrecorded_event', array( self::class, 'notify_unrecorded' ), 10, 2 );
	}

	/**
	 * Whether the notification channels may send an `integrity.changed` event whose audit row could
	 * not be written. Only the LAST attempt of {@see self::alert_new_findings()} sets it (see there).
	 *
	 * @var bool
	 */
	private static bool $mail_unrecorded = false;

	/**
	 * `loyalsec_notify_unrecorded_event` filter: the integrity alert is retried by this module when
	 * its audit row could not be written (see alert_new_findings()), so the notification channels
	 * must not also send it for a failed attempt: the owner would get it once per attempt, up to
	 * five times, and an attempt that was never recorded would already count as sent elsewhere.
	 * The LAST attempt is the exception: after it the batch is given up and nothing retries, so
	 * that attempt's notification is the only one the owner can still get (a broken audit table is
	 * no reason to lose a warning about the site). Every attempt before it stays vetoed, so a
	 * permanently broken table yields exactly one mail.
	 *
	 * @param bool   $notify Whether to notify (the default).
	 * @param string $type   Event type.
	 */
	public static function notify_unrecorded( $notify, $type = '' ): bool {
		if ( EventCatalog::INTEGRITY_CHANGED === $type ) {
			return (bool) $notify && self::$mail_unrecorded;
		}
		return (bool) $notify;
	}

	/**
	 * `upgrader_process_complete`: re-take the baseline of each plugin or theme WordPress just
	 * updated (or reinstalled from a zip), for those that have one. A premium plugin or a theme
	 * otherwise showed every legitimate update as tampering, with a critical alert. Changes
	 * made outside WordPress's updater are still reported.
	 *
	 * @param mixed $upgrader Upgrader instance (unused).
	 * @param mixed $extra    Details of what was upgraded.
	 */
	public function refresh_after_update( $upgrader, $extra = array() ): void {
		unset( $upgrader );
		if ( ! is_array( $extra ) || ! in_array( $extra['action'] ?? '', array( 'update', 'install' ), true ) ) {
			return;
		}
		$type = (string) ( $extra['type'] ?? '' );
		// A job's step that was reading these files meanwhile must not report the new version as
		// drift: it checks this mark (before and after the baseline below is re-taken).
		if ( in_array( $type, array( 'plugin', 'theme', 'core' ), true ) ) {
			self::mark_updated();
		}
		// This runs at the end of a plugin/theme update screen: a failure here must never turn a
		// finished update into a fatal error, and one item failing must not skip the others of a bulk
		// update. A baseline that was not refreshed is not silent: the next integrity run reports
		// that plugin or theme as changed since its last baseline.
		$targets = array();
		$checker = null;
		if ( 'plugin' === $type ) {
			$targets = isset( $extra['plugins'] ) ? (array) $extra['plugins'] : array( $extra['plugin'] ?? '' );
		} elseif ( 'theme' === $type ) {
			$targets = isset( $extra['themes'] ) ? (array) $extra['themes'] : array( $extra['theme'] ?? '' );
		}
		foreach ( array_filter( array_map( 'strval', $targets ) ) as $target ) {
			try {
				$checker = 'plugin' === $type ? new PluginChecksums() : new ThemeChecksums();
				$checker->refresh_baseline( $target );
			} catch ( \Throwable $e ) {
				global $wpdb;
				// A throw inside the snapshot can leave its transaction open, which would roll back
				// everything WordPress writes later in this request. ROLLBACK is a no-op otherwise.
				if ( isset( $wpdb ) && is_object( $wpdb ) ) {
					$wpdb->query( 'ROLLBACK' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- transaction control, no data and nothing to cache.
				}
				\LoyalSecurity\Support\Debug::log( 'integrity baseline refresh after an update failed for ' . $type . ' "' . $target . '": ' . $e->getMessage() );
			}
		}
		if ( in_array( $type, array( 'plugin', 'theme', 'core' ), true ) ) {
			self::mark_updated();
		}
	}

	/** Option holding the time (float seconds) WordPress last finished updating core, a plugin or a theme. */
	private const UPDATED_OPTION = 'loyalsec_integrity_updated';

	/** Option holding the id of the newest integrity finding whose alert has been sent. */
	private const ALERTED_OPTION = 'loyalsec_integrity_alerted_id';

	/** Option holding the time an integrity check last stopped without finishing (cleared when one completes). */
	public const STALLED_OPTION = 'loyalsec_integrity_stalled';


	/** An alert claimed this long ago (seconds) and never finished belongs to a worker that died; the next caller takes it over. Longer than the slowest mail send (PHPMailer waits up to 300 s). */
	private const ALERT_CLAIM_STALE = 330;

	/** Option holding the ids of the jobs that were ended without finishing (newest last), so each is reported once. */
	private const ENDED_OPTION = 'loyalsec_integrity_ended';

	/** Most ended job ids remembered. */
	private const ENDED_KEEP = 8;

	/** Event that retries an alert another caller claimed and may never have sent. */
	public const ALERT_RETRY_HOOK = 'loyalsec_integrity_alert_retry';

	/**
	 * Option holding "<findings>|<time>" for alerts that were given up (the audit event could not be
	 * recorded after every attempt). It drives a dashboard notice that only a later successful alert
	 * or the admin's dismiss clears; a completed check does not.
	 */
	public const ALERT_LOST_OPTION = 'loyalsec_integrity_alert_lost';

	/** Attempts at sending one batch of findings before it is given up (a logger that never works must not loop for ever). */
	private const ALERT_MAX_TRIES = 5;

	/** Seconds to wait before the next attempt, by number of attempts made so far. */
	private const ALERT_BACKOFF = array( 120, 300, 900, 1800 );

	/**
	 * Split the alert mark. Idle: "<last alerted id>|0|0|<time the mark was set>" (a bare
	 * "<last alerted id>" is read the same way); after a failed attempt two more parts follow: the
	 * attempts made and the time before which no caller may try again. While one caller is sending
	 * the alert for the findings above the mark:
	 * "<last alerted id>|<claimed up to id>|<claim time>|<mark time>|<attempts, this one included>|0".
	 *
	 * @param string $raw Stored value.
	 * @return array{0:int,1:int,2:int,3:int,4:int,5:int} Last alerted id, claimed id, claim time, time the mark was set, attempts, not-before time.
	 */
	private static function parse_mark( string $raw ): array {
		$parts = explode( '|', $raw );
		$out   = array( max( 0, (int) $parts[0] ) );
		for ( $i = 1; $i <= 5; $i++ ) {
			$out[ $i ] = isset( $parts[ $i ] ) ? ( 2 === $i || 5 === $i ? (int) $parts[ $i ] : max( 0, (int) $parts[ $i ] ) ) : 0;
		}
		return $out;
	}

	/**
	 * Make sure something will look at the alert again once a claim could have gone stale: a
	 * one-off event just after the claim expires. A caller that finds someone else's fresh claim
	 * drops its own batch, and the claimer may have died; without this nothing would send either
	 * batch until the next check (up to a week later). The event does nothing when there is
	 * nothing left to alert; when the claim is still fresh it schedules itself again.
	 *
	 * @param int $claimed When the claim in question was made.
	 */
	private function schedule_alert_retry( int $claimed ): void {
		$this->schedule_alert_retry_at( $claimed + self::ALERT_CLAIM_STALE + 5 );
	}

	/**
	 * Schedule the retry event for a given time, unless one is already waiting.
	 */
	private function schedule_alert_retry_at( int $when ): void {
		if ( function_exists( 'wp_next_scheduled' ) && ! wp_next_scheduled( self::ALERT_RETRY_HOOK ) ) {
			wp_schedule_single_event( max( $when, time() + 5 ), self::ALERT_RETRY_HOOK );
		}
	}

	/**
	 * The retry event: send any alert still owed. Hooked to {@see self::ALERT_RETRY_HOOK}.
	 */
	public function retry_alert(): void {
		try {
			$this->alert_new_findings( '', 0, true );
		} catch ( \Throwable $e ) {
			\LoyalSecurity\Support\Debug::log( 'integrity alert retry failed: ' . $e->getMessage() ); // The next attempt, after a longer wait, is already scheduled (see alert_failed()).
		}
	}

	/**
	 * Give a batch up: move the mark past it, and leave a dashboard notice that stays (see
	 * {@see self::ALERT_LOST_OPTION}) together with a line in the debug log. The findings
	 * themselves stay open in the scanner.
	 *
	 * @param string $expected What the mark holds now (the compare-and-set only wins from there).
	 * @param int    $max      Highest finding id of the batch.
	 * @param int    $new      Findings in the batch.
	 * @param int    $tries    Attempts made.
	 */
	private function give_up_alert( string $expected, int $max, int $new, int $tries ): void {
		if ( ! IntegrityJob::cas_option( self::ALERTED_OPTION, $expected, $max . '|0|0|' . time() ) ) {
			return;
		}
		if ( function_exists( 'wp_clear_scheduled_hook' ) ) {
			wp_clear_scheduled_hook( self::ALERT_RETRY_HOOK );
		}
		$earlier = (int) explode( '|', (string) get_option( self::ALERT_LOST_OPTION, '' ) )[0];
		update_option( self::ALERT_LOST_OPTION, ( $earlier + $new ) . '|' . time(), false );
		\LoyalSecurity\Support\Debug::log( 'integrity alert for ' . $new . ' findings given up after ' . $tries . ' attempts; they are still listed in the scanner' );
	}

	/**
	 * An attempt to log the alert wrote no audit row: give the batch back so a later attempt sends
	 * it. The mark records when that may happen ("not before": 2, 5, 15, 30 minutes after the
	 * attempts so far) and EVERY caller respects it, so a burst of callers (the finish step, the
	 * job's completion, its report, the next check) makes one attempt, not five. After
	 * {@see self::ALERT_MAX_TRIES} attempts the batch is given up ({@see self::give_up_alert()}).
	 *
	 * @param string $claim  The claim this caller holds.
	 * @param int    $stored The mark before the claim.
	 * @param int    $marked When that mark was set.
	 * @param int    $tries  Attempts made, this one included.
	 * @param int    $max    Highest finding id of the batch.
	 * @param int    $new    Findings in the batch.
	 */
	private function alert_failed( string $claim, int $stored, int $marked, int $tries, int $max, int $new ): void {
		if ( $tries >= self::ALERT_MAX_TRIES ) {
			$this->give_up_alert( $claim, $max, $new, $tries );
			return;
		}
		$delay = self::ALERT_BACKOFF[ min( $tries, count( self::ALERT_BACKOFF ) ) - 1 ];
		if ( ! IntegrityJob::cas_option( self::ALERTED_OPTION, $claim, $stored . '|0|0|' . $marked . '|' . $tries . '|' . ( time() + $delay ) ) ) {
			return; // The claim is no longer ours (taken over): whoever holds it owns the retry.
		}
		if ( function_exists( 'wp_clear_scheduled_hook' ) ) {
			wp_clear_scheduled_hook( self::ALERT_RETRY_HOOK ); // The claim scheduled one for its own expiry; the backoff replaces it.
		}
		if ( function_exists( 'wp_schedule_single_event' ) ) {
			wp_schedule_single_event( time() + $delay, self::ALERT_RETRY_HOOK );
		}
	}

	/**
	 * Send the alert for integrity findings that have not been alerted yet, once.
	 *
	 * The alert used to be sent only when a run finished; a job that is cut off (replaced, stopped,
	 * state lost) recorded its findings, and the next job then saw them as already open and stayed
	 * quiet. So the alert is driven by the findings: every open one newer than the last alerted
	 * finding is reported, whichever job finds it.
	 *
	 * The mark moves in two compare-and-set steps around the event: the batch is CLAIMED
	 * ("last|up-to|time|..."), the event is logged, then the mark is set to the claimed id. Two
	 * drivers cannot both claim (exactly once in normal operation); a driver that dies between the
	 * steps leaves a claim that goes stale after {@see self::ALERT_CLAIM_STALE} seconds and is taken
	 * over. Every claim, and every caller that finds a fresh claim of someone else's and so drops
	 * its own batch, schedules a retry just after the claim would go stale
	 * ({@see self::schedule_alert_retry()}), so a lost alert is delayed by about one claim lifetime.
	 * The claim lifetime is longer than the slowest mail send (PHPMailer's default timeout is 300
	 * seconds), so a logger stuck in a hung SMTP call is not taken over while it is still working;
	 * past that an alert can be sent twice. The price of all this is at most a duplicate, never a
	 * lost alert.
	 *
	 * What counts as "sent" is the audit row, not the absence of an error: the event is logged first
	 * and its listeners (mail, add-ons) run after, and one of them throwing leaves a row and
	 * possibly mails already out. When a row was written the batch is NOT given back (the failure is
	 * only noted in the debug log); when none was (the logger threw first, or returned 0) it is
	 * given back, to be tried again after a growing wait ({@see self::alert_failed()}).
	 *
	 * The attempt is counted in the claim BEFORE the logger runs, so a process that dies inside it
	 * (a fatal error in a listener, memory exhausted) still uses one up: repeated deaths end in
	 * giving the batch up ({@see self::give_up_alert()}) instead of repeating for ever.
	 *
	 * The shared logger runs its listeners even when it could not write the row (id 0), and the
	 * notification dispatcher would then mail it for every failed attempt. The filter
	 * {@see self::notify_unrecorded()} vetoes that for the first four attempts and lets the LAST
	 * one through: if the audit table stays broken the owner gets exactly one mail, from the
	 * attempt after which the batch is given up. An attempt whose row is written mails once, as
	 * always, and ends the sequence. Known limit: if the fifth attempt dies inside the logger the
	 * mail may or may not have gone out; the next caller gives the batch up and sets the notice.
	 *
	 * The highest finding id is read BEFORE the count and the count stops at it, so a finding stored
	 * in between waits for the next alert and is never marked alerted unseen.
	 *
	 * A mark above the highest finding id has two causes. Closed findings age out of the table
	 * (and the newest one may be among them): the findings that remain were alerted before, so
	 * nothing is reported. Or the id counter went backwards (a table restore, a restart that reused
	 * ids): new findings sit below the mark. The two are told apart by the table-wide highest id
	 * (any source; an id at or above the mark means the counter did not go back) and then by the
	 * time: only open findings created after the mark was set are reported, and the mark restarts
	 * from zero. A mark without a time (older value), or dated in the future (not believed, like
	 * every future stamp here), reports every open finding. Known limit: after a restore, if
	 * findings of other sources push the table-wide highest id past the mark before integrity
	 * findings with lower ids appear, those are not reported by this alert.
	 *
	 * @param string $scan_id    Scan id for the event ('' when unknown).
	 * @param int    $changed    Changes the run counted.
	 * @param bool   $incomplete Whether the check that found them did not finish.
	 * @return int Findings reported.
	 * @throws \Throwable When the logger failed before writing the audit row (the batch is given back first).
	 */
	private function alert_new_findings( string $scan_id, int $changed, bool $incomplete ): int {
		global $wpdb;
		$table = $this->findings_table();
		$cur   = IntegrityJob::read_option( self::ALERTED_OPTION );
		list( $last, $pending, $since, $marked, $tries, $not_before ) = self::parse_mark( $cur );
		$age = time() - $since;
		if ( $pending > 0 && $age >= -60 && $age < self::ALERT_CLAIM_STALE ) {
			$this->schedule_alert_retry( $since ); // Not ours to send, and the claimer may be dead: look again when the claim expires.
			return 0;
		}
		if ( $not_before > time() && $not_before <= time() + HOUR_IN_SECONDS ) {
			$this->schedule_alert_retry_at( $not_before ); // A failed attempt is being waited out: no caller tries before the time is up.
			return 0;
		}
		$max = (int) $wpdb->get_var( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- table name from $wpdb->prefix; the scope is a constant.
			$wpdb->prepare( "SELECT MAX(id) FROM %i WHERE ( category = 'integrity' OR LEFT( rule, 13 ) = 'malware-core/' )", $table )
		);
		$stored = $last;
		$after  = ''; // Only findings created at or after this time count (a mark that went stale).
		if ( $max < $last ) {
			$table_max = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT MAX(id) FROM %i', $table ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- as above.
			if ( $table_max >= $last ) {
				return 0; // Older findings were pruned; the counter did not go back.
			}
			$last  = 0; // The counter went back (or the table is empty): the mark is not believed.
			$after = ( $marked > 0 && $marked <= time() + 60 ) ? gmdate( 'Y-m-d H:i:s', $marked ) : '';
		}
		if ( $max <= $last ) {
			return 0;
		}
		if ( '' === $after ) {
			$new = (int) $wpdb->get_var( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- as above.
				$wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE id > %d AND id <= %d AND status = 'open' AND ( category = 'integrity' OR LEFT( rule, 13 ) = 'malware-core/' )", $table, $last, $max )
			);
		} else {
			$new = (int) $wpdb->get_var( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- as above.
				$wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE id > %d AND id <= %d AND status = 'open' AND created_at >= %s AND ( category = 'integrity' OR LEFT( rule, 13 ) = 'malware-core/' )", $table, $last, $max, $after )
			);
			if ( $new < 1 ) {
				return 0; // Nothing created since the mark was set: the findings under it were alerted before.
			}
		}
		if ( $new > 0 && $tries >= self::ALERT_MAX_TRIES ) {
			$this->give_up_alert( $cur, $max, $new, $tries ); // The attempts are used up (one of them died inside the logger).
			return 0;
		}
		$now     = time();
		$attempt = $tries + 1;
		$claim   = $last . '|' . $max . '|' . $now . '|' . $marked . '|' . $attempt . '|0';
		if ( ! IntegrityJob::cas_option( self::ALERTED_OPTION, $cur, $claim ) ) {
			return 0; // Another driver took this batch.
		}
		$this->schedule_alert_retry( $now ); // If this process dies from here to the end, the retry finds the stale claim.
		if ( $new > 0 ) {
			$context = array( 'scan_id' => $scan_id, 'changed' => $changed, 'new' => $new );
			if ( $incomplete ) {
				$context['incomplete'] = true;
			}
			// Did the audit row get written? The logger writes it, then runs the listeners.
			$wrote  = false;
			$listen = static function ( $type, $data = null, $id = 0 ) use ( &$wrote ) {
				if ( EventCatalog::INTEGRITY_CHANGED === $type && (int) $id > 0 ) {
					$wrote = true;
				}
			};
			add_action( 'loyalsec_event_logged', $listen, 0, 3 );
			$id      = 0;
			$failure = null;

			self::$mail_unrecorded = $attempt >= self::ALERT_MAX_TRIES; // The last attempt may be mailed even without an audit row (see notify_unrecorded()).
			try {
				$id = (int) $this->logger()->log( EventCatalog::INTEGRITY_CHANGED, $context );
			} catch ( \Throwable $e ) {
				$failure = $e;
			}
			self::$mail_unrecorded = false;
			remove_action( 'loyalsec_event_logged', $listen, 0 );
			if ( $id <= 0 && ! $wrote ) {
				$this->alert_failed( $claim, $stored, $marked, $attempt, $max, $new );
				if ( null !== $failure ) {
					throw $failure;
				}
				return 0;
			}
			if ( null !== $failure ) {
				\LoyalSecurity\Support\Debug::log( 'integrity alert: a listener failed after the event was logged: ' . $failure->getMessage() ); // The row exists: not sent again.
			}
			delete_option( self::ALERT_LOST_OPTION ); // A later alert got through: the "could not be recorded" notice is over.
		}
		IntegrityJob::cas_option( self::ALERTED_OPTION, $claim, $max . '|0|0|' . time() );
		return $new;
	}

	/**
	 * Before a check starts: the very first time, take the findings already in the table as alerted;
	 * every later time, send the alert for any that an earlier, cut-off check left unreported.
	 */
	private function before_job(): void {
		global $wpdb;
		if ( '' === IntegrityJob::read_option( self::ALERTED_OPTION ) ) {
			$max = (int) $wpdb->get_var( $wpdb->prepare( "SELECT MAX(id) FROM %i WHERE ( category = 'integrity' OR LEFT( rule, 13 ) = 'malware-core/' )", $this->findings_table() ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- live findings state.
			IntegrityJob::cas_option( self::ALERTED_OPTION, '', $max . '|0|0|' . time() );
			return;
		}
		try {
			$this->alert_new_findings( '', 0, true );
		} catch ( \Throwable $e ) {
			\LoyalSecurity\Support\Debug::log( 'integrity alert failed: ' . $e->getMessage() ); // The batch was given back; the next check sends it.
		}
	}

	/**
	 * Remember that a job was ended without finishing. True for the first caller only: a job is
	 * reported once however many callers (the 6-hour end, a replacement, a lost state, the daily
	 * clean-up) notice it.
	 */
	private function claim_end( string $job_id ): bool {
		for ( $try = 0; $try < 4; $try++ ) {
			$raw = IntegrityJob::read_option( self::ENDED_OPTION );
			$ids = '' === $raw ? array() : explode( ',', $raw );
			if ( in_array( $job_id, $ids, true ) ) {
				return false;
			}
			$ids[] = $job_id;
			if ( IntegrityJob::cas_option( self::ENDED_OPTION, $raw, implode( ',', array_slice( $ids, -self::ENDED_KEEP ) ) ) ) {
				return true;
			}
		}
		return true; // Contended four times over: a possible second report beats none.
	}

	/**
	 * Whether a job was ended without finishing (by anyone). A driver that sees this stops and saves
	 * nothing, so it can never bring an ended job back to "running".
	 */
	private function job_ended( string $job_id ): bool {
		return '' !== $job_id && in_array( $job_id, explode( ',', IntegrityJob::read_option( self::ENDED_OPTION ) ), true );
	}

	/**
	 * What a check that ended without finishing leaves behind besides its job state: the alert for
	 * what it found and an audit event. Each part is tried on its own; a failing one is only logged.
	 */
	private function report_incomplete( string $scan_id, int $changed, string $reason ): void {
		try {
			$this->alert_new_findings( $scan_id, $changed, true );
		} catch ( \Throwable $e ) {
			\LoyalSecurity\Support\Debug::log( 'integrity alert failed: ' . $e->getMessage() );
		}
		try {
			$this->logger()->log( EventCatalog::INTEGRITY_INCOMPLETE, array( 'scan_id' => $scan_id, 'reason' => $reason ) );
		} catch ( \Throwable $e ) {
			\LoyalSecurity\Support\Debug::log( 'integrity event failed: ' . $e->getMessage() ); // The notice stays.
		}
	}

	/**
	 * A check ended without finishing: leave a notice that stays until a check completes (first, so
	 * it exists whatever happens next), then, for the first caller to report this job, alert for
	 * what it found and record an audit event.
	 *
	 * @param string $job_id  The job ('' when unknown: always reported).
	 * @param string $scan_id Scan id.
	 * @param int    $changed Changes counted.
	 * @param string $reason  Short reason for the event.
	 * @return bool True when this call reported it.
	 */
	private function end_incomplete( string $job_id, string $scan_id, int $changed, string $reason ): bool {
		update_option( self::STALLED_OPTION, (string) time(), false );
		if ( '' !== $job_id && ! $this->claim_end( $job_id ) ) {
			return false;
		}
		$this->report_incomplete( $scan_id, $changed, $reason );
		return true;
	}

	private static function mark_updated(): void {
		update_option( self::UPDATED_OPTION, (string) microtime( true ), false );
	}

	/** Longest total time (seconds) a job waits for WordPress to finish an update; after it the job goes ahead and says so. */
	private const WAIT_LIMIT = 600;

	/** A job older than this (seconds) is ended by the background worker instead of being queued again. */
	private const JOB_MAX_AGE = 6 * HOUR_IN_SECONDS;

	/**
	 * Whether maintenance mode is on and recent. WordPress itself ignores a `.maintenance` file older
	 * than ten minutes (a crashed update leaves one behind), and so does this; so does one dated in
	 * the future.
	 */
	private function maintenance_active(): bool {
		$file = ABSPATH . '.maintenance';
		if ( ! is_file( $file ) ) {
			return false;
		}
		$stamp = 0;
		$raw   = (int) @filesize( $file ) <= 4096 ? (string) \LoyalSecurity\Support\Filesystem::read( $file ) : ''; // phpcs:ignore WordPress.PHP.NoSilencedErrors -- a file that vanishes is "not there".
		if ( 1 === preg_match( '/\$upgrading\s*=\s*(\d+)/', $raw, $found ) ) {
			$stamp = (int) $found[1];
		} else {
			$stamp = (int) @filemtime( $file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- see above.
		}
		$now = time();
		return $stamp <= $now + 60 && ( $now - $stamp ) < 10 * MINUTE_IN_SECONDS;
	}

	/**
	 * Whether WordPress is updating something right now: recent maintenance mode or a fresh updater
	 * lock. A lock dated in the future, or older than WordPress's own timeout for it, is ignored.
	 */
	private function update_in_progress(): bool {
		if ( $this->maintenance_active() ) {
			return true;
		}
		$now = time();
		foreach ( array( 'auto_updater.lock' => HOUR_IN_SECONDS, 'core_updater.lock' => 15 * MINUTE_IN_SECONDS ) as $lock => $timeout ) {
			$stamp = (int) IntegrityJob::read_option( $lock );
			if ( $stamp > $now - $timeout && $stamp <= $now + 60 ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether an update finished or maintenance mode is on since $t0 (seconds, as microtime()). A
	 * mark dated more than a minute ahead is not believed.
	 */
	private function overlapped( float $t0 ): bool {
		$mark = (float) IntegrityJob::read_option( self::UPDATED_OPTION );
		return ( $mark > $t0 && $mark <= microtime( true ) + 60 ) || $this->maintenance_active();
	}

	private function findings_table(): string {
		global $wpdb;
		return $wpdb->prefix . 'loyalsec_scan_findings';
	}

	/** Event that continues a job in the background. */
	public const CONTINUE_HOOK = 'loyalsec_integrity_continue';

	/** Share of the time a driver spends working; it waits for the rest (filter `loyalsec_integrity_duty_cycle`). */
	private const DUTY_CYCLE = 0.8;

	/** Longest single wait (seconds) after one step. */
	private const MAX_PAUSE = 2.0;

	/** Longest slice (seconds), whatever the filter says. */
	private const MAX_SLICE = 60.0;

	/** A job updated this recently (seconds) already has a driver; the background worker leaves it alone. */
	private const DRIVER_FRESH_SECONDS = 20;

	/** Smallest gap (seconds) between two progress updates written to the job store. */
	private const REPORT_EVERY = 1.5;

	/** @var callable|null Test seam: returns the current time in seconds (float). */
	private $clock = null;

	/** @var callable|null Test seam: waits the given number of seconds (float). */
	private $sleeper = null;

	/** Whether the engine is saving its state (a background job) or running in memory (run()). */
	private bool $persisting = false;

	/** The slice's deadline, for steps that can stop part-way (null: none). */
	private ?float $unit_deadline = null;

	/** Set when the lock was taken over while a step ran: the slice stops and saves nothing. */
	private bool $lock_lost = false;

	/** @var array<string,string>|null Core checksums of the job in {@see self::$manifest_id}. */
	private ?array $manifest = null;

	private string $manifest_id = '';

	/** The lock value this driver holds while it works on a job. */
	private string $lock_value = '';

	/** @var array<string,string>|null Plugin file => version as WordPress lists them now, built once per slice. */
	private ?array $plugins_memo = null;

	/** @var array<string,string>|null Theme source => directory, built once per request. */
	private ?array $theme_roots = null;

	private float $last_report = 0.0;

	/* --------------------------------------------------------------------------------------
	 * Synchronous entry points (tests, CLI, `sync=1`, hosts without private storage).
	 * ----------------------------------------------------------------------------------- */

	/**
	 * Run a full integrity check and store findings.
	 *
	 * Drives the same steps a background job runs, all in this call and without a time budget.
	 *
	 * @return array<string, mixed>
	 */
	public function run(): array {
		$this->before_job();
		$state = $this->new_state( 'run', $this->new_id() );
		$this->advance( $state, null, false );
		return is_array( $state['result'] ) ? $state['result'] : array();
	}

	/**
	 * Snapshot baselines for themes/custom code (operator-initiated), in this call.
	 */
	public function snapshot_baselines(): int {
		$state = $this->new_state( 'snapshot', $this->new_id() );
		$this->advance( $state, null, false );
		return (int) $state['recorded'];
	}

	/**
	 * Run a check or a snapshot in this call, unless a background job is running or another driver
	 * holds the lock.
	 *
	 * @param string $kind `run` or `snapshot`.
	 * @return array<string,mixed>|null The result, or null when busy.
	 */
	public function run_exclusive( string $kind ): ?array {
		$current = IntegrityJob::current_id();
		if ( '' !== $current && IntegrityJob::is_active( $current ) ) {
			return null;
		}
		$lock = '';
		if ( ! IntegrityJob::lock_take( $lock ) ) {
			return null;
		}
		try {
			return 'snapshot' === $kind ? array( 'recorded' => $this->snapshot_baselines() ) : $this->run();
		} finally {
			IntegrityJob::lock_release( $lock );
		}
	}

	/* --------------------------------------------------------------------------------------
	 * Background jobs.
	 * ----------------------------------------------------------------------------------- */

	/**
	 * Start a background check or snapshot, or return the one that is already running.
	 *
	 * @param string $kind        `run` or `snapshot`.
	 * @param bool   $first_slice Also do a short first slice of work before returning.
	 * @return array{job_id:string,status:string,kind:string,existing:bool,job:array<string,mixed>|null}
	 *         `status` is `unavailable` when the plugin has nowhere private to keep a job's state.
	 */
	public function start_job( string $kind = 'run', bool $first_slice = false ): array {
		$kind = 'snapshot' === $kind ? 'snapshot' : 'run';
		if ( '' === IntegrityJob::dir() ) {
			return array( 'job_id' => '', 'status' => 'unavailable', 'kind' => $kind, 'existing' => false, 'job' => null );
		}

		$current = IntegrityJob::current_id();
		if ( '' !== $current && IntegrityJob::is_active( $current ) ) {
			return $this->existing_job( $current );
		}

		$this->before_job();
		$job_id = \LoyalSecurity\Support\JobStore::create( 'integrity', array( 'kind' => $kind ) );
		$state  = $this->new_state( $kind, $job_id );
		$this->persisting = true;
		$saved            = IntegrityJob::write( $state );
		$this->persisting = false;
		if ( ! $saved ) {
			\LoyalSecurity\Support\JobStore::fail( $job_id, __( 'The integrity check could not save its progress.', 'loyal-security' ) );
			return array( 'job_id' => '', 'status' => 'unavailable', 'kind' => $kind, 'existing' => false, 'job' => null );
		}

		$stale  = '';
		$winner = IntegrityJob::claim_current( $job_id, $stale );
		if ( '' !== $winner ) {
			IntegrityJob::delete( $job_id ); // Another start won the race.
			return $this->existing_job( $winner );
		}
		if ( '' !== $stale ) {
			$this->mark_failed( $stale, __( 'This integrity task was replaced because it stopped making progress.', 'loyal-security' ), false, true );
		}

		\LoyalSecurity\Support\JobStore::progress( $job_id, 0, __( 'Starting…', 'loyal-security' ) );
		$this->schedule_continue( $job_id, 60 );

		$job = $first_slice ? $this->advance_job( $job_id, 'start' ) : $this->job_snapshot( $job_id );
		return array( 'job_id' => $job_id, 'status' => (string) ( $job['status'] ?? 'running' ), 'kind' => $kind, 'existing' => false, 'job' => $job );
	}

	/**
	 * @return array{job_id:string,status:string,kind:string,existing:bool,job:array<string,mixed>|null}
	 */
	private function existing_job( string $job_id ): array {
		$state = IntegrityJob::read( $job_id );
		$job   = $this->job_snapshot( $job_id, $state );
		return array( 'job_id' => $job_id, 'status' => (string) ( $job['status'] ?? 'running' ), 'kind' => (string) ( $state['kind'] ?? 'run' ), 'existing' => true, 'job' => $job );
	}

	/**
	 * Work on a job for about one slice. Never throws; returns the job as the dashboard sees it.
	 *
	 * @param string $job_id  Job id.
	 * @param string $context `cron`, `request` or `start` (picks the default time budget).
	 * @return array<string,mixed>
	 */
	public function advance_job( string $job_id, string $context = 'request' ): array {
		if ( ! IntegrityJob::valid_id( $job_id ) ) {
			return array( 'status' => 'error', 'pct' => 0, 'step' => __( 'Unknown integrity task.', 'loyal-security' ) );
		}
		$state = IntegrityJob::read( $job_id );
		if ( null === $state ) {
			return $this->lose_job( $job_id );
		}
		if ( 'running' !== $state['status'] ) {
			return $this->job_snapshot( $job_id, $state );
		}

		$lock = '';
		if ( ! IntegrityJob::lock_take( $lock ) ) {
			$job         = $this->job_snapshot( $job_id, $state );
			$job['busy'] = true;
			return $job;
		}

		$this->lock_value = $lock;
		try {
			$state = IntegrityJob::read( $job_id ); // Fresh, now that this driver is the only one.
			if ( null === $state ) {
				return $this->lose_job( $job_id );
			}
			if ( 'running' !== $state['status'] ) {
				return $this->job_snapshot( $job_id, $state );
			}

			// WordPress replaces files while it updates; checking them then would call the new
			// version drift. Wait for it, but never for long: after WAIT_LIMIT seconds in all the job
			// goes ahead and says so (a monitoring job must not stop silently). While it waits it keeps
			// stamping its state, so it is visibly alive.
			if ( $this->update_in_progress() ) {
				if ( $state['wait_since'] > time() + 60 ) {
					$state['wait_since'] = time(); // A start time from the future is not believed.
				}
				if ( 0 === $state['wait_since'] || ( time() - $state['wait_since'] ) < self::WAIT_LIMIT ) {
					if ( 0 === $state['wait_since'] ) {
						$state['wait_since'] = time();
					}
					IntegrityJob::write( $state );
					\LoyalSecurity\Support\JobStore::progress( $job_id, $this->percent( $state ), __( 'Waiting for an update to finish…', 'loyal-security' ) );
					$job            = $this->job_snapshot( $job_id, $state );
					$job['busy']    = true;
					$job['waiting'] = true;
					$this->schedule_continue( $job_id, 30 );
					return $job;
				}
				$state['waited'] = 1;
			}

			$seconds = $this->lift_limits( $this->slice_seconds( $context ), $context );

			// A step that was running when the last driver died (a time limit, a killed worker) is
			// skipped and reported, so one bad step can never wedge the job.
			if ( null !== $state['inflight'] ) {
				$this->unit_failed( $state, (int) $state['inflight'], 'interrupted' );
				$state['inflight'] = null;
				++$state['cursor'];
			}

			$this->lock_lost = false;
			$finished        = $this->advance( $state, $this->now() + $seconds, true, $lock, $job_id );
			if ( $this->lock_lost ) {
				$this->lock_lost = false;
				return $this->job_snapshot( $job_id ); // Another driver owns the job now; it saves the state.
			}

			if ( $this->job_ended( $job_id ) ) {
				return $this->job_snapshot( $job_id ); // Ended by someone else meanwhile: save nothing.
			}
			if ( $finished ) {
				$state['status'] = 'done';
			}
			if ( ! IntegrityJob::write( $state ) ) {
				throw new \RuntimeException( 'state not saved' );
			}
			if ( $finished ) {
				$this->complete_job( $job_id, $state );
			} else {
				$this->report( $job_id, $state, true );
				$this->schedule_continue( $job_id, 'cron' === $context ? 10 : 60 );
			}
		} catch ( \Throwable $e ) {
			\LoyalSecurity\Support\Debug::log( 'integrity job ' . $job_id . ' stopped: ' . $e->getMessage() );
			$this->mark_failed( $job_id, __( 'The integrity task stopped unexpectedly.', 'loyal-security' ) );
		} finally {
			IntegrityJob::lock_release( $this->lock_value );
			$this->lock_value = '';
		}
		return $this->job_snapshot( $job_id );
	}

	/**
	 * Background worker (WP-Cron): advance a running job and queue itself again until it is done.
	 * Steps aside while a dashboard is driving the job.
	 *
	 * @param mixed $job_id Job id.
	 */
	public function continue_job( $job_id ): void {
		$job_id = is_string( $job_id ) ? $job_id : '';
		if ( ! IntegrityJob::valid_id( $job_id ) ) {
			return;
		}
		$state = IntegrityJob::read( $job_id );
		if ( null === $state ) {
			$this->lose_job( $job_id );
			return;
		}
		if ( 'running' !== $state['status'] ) {
			return;
		}
		if ( time() - $state['created'] > self::JOB_MAX_AGE ) {
			$this->mark_failed( $job_id, __( 'This integrity task ran for too long and was stopped. Run it again.', 'loyal-security' ) );
			return;
		}
		$age = time() - $state['updated'];
		if ( $age >= 0 && $age < self::DRIVER_FRESH_SECONDS ) {
			$this->schedule_continue( $job_id, 30 );
			return;
		}
		$job = $this->advance_job( $job_id, 'cron' );
		if ( in_array( $job['status'] ?? '', array( 'queued', 'running' ), true ) ) {
			$this->schedule_continue( $job_id, 30 );
		}
	}

	/**
	 * Weekly event: start the check (unless one is running) and work on it for one cron slice.
	 */
	public function run_scheduled(): void {
		if ( ! $this->is_enabled() || ! $this->setting( 'scheduled', true ) ) {
			return;
		}
		$started = $this->start_job( 'run', false );
		if ( 'unavailable' === $started['status'] ) {
			$this->run(); // Nowhere to keep a job's state: do it in this request, as before.
			return;
		}
		if ( ! empty( $started['existing'] ) ) {
			return; // A job is running; it has its own driver.
		}
		$this->advance_job( $started['job_id'], 'cron' );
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
		time_nanosleep( (int) floor( $seconds ), min( 999999999, (int) round( ( $seconds - floor( $seconds ) ) * 1000000000 ) ) ); // The job driver's deliberate pacing between steps, only while a background job runs.
	}

	/**
	 * How long to wait after a step that took $took seconds so that the share of time spent working
	 * is $duty (0.1 to 1.0; 1.0 means no waiting). Never more than MAX_PAUSE.
	 */
	public static function pause_for( float $took, float $duty ): float {
		$duty = max( 0.1, min( 1.0, $duty ) );
		if ( $duty >= 1.0 || $took <= 0 ) {
			return 0.0;
		}
		return min( self::MAX_PAUSE, $took * ( 1.0 / $duty - 1.0 ) );
	}

	/**
	 * Time budget of one slice.
	 *
	 * @param string $context `cron`, `request` or `start`.
	 */
	private function slice_seconds( string $context ): float {
		$default = 'cron' === $context ? 40.0 : ( 'start' === $context ? 3.0 : 10.0 );
		/**
		 * Filters how many seconds one slice of an integrity job works (never more than 60).
		 *
		 * @param float  $seconds Default 40 (background), 10 (dashboard), 3 (the request that starts a job).
		 * @param string $context `cron`, `request` or `start`.
		 */
		return max( 0.5, min( self::MAX_SLICE, (float) apply_filters( 'loyalsec_integrity_slice_seconds', $default, $context ) ) );
	}

	/**
	 * Best-effort lift of the host's execution limit for the slice; keeps the budget inside the
	 * limit when it cannot be lifted.
	 *
	 * @return float The budget to use.
	 */
	private function lift_limits( float $seconds, string $context ): float {
		if ( function_exists( 'ignore_user_abort' ) ) {
			@ignore_user_abort( true ); // phpcs:ignore WordPress.PHP.NoSilencedErrors -- a closed tab must not cut a step in half.
		}
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 'cron' === $context ? 0 : (int) ceil( $seconds ) + 30 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, Squiz.PHP.DiscouragedFunctions.Discouraged -- bounded background driver; the slice below keeps its own budget.
		}
		$max = (int) ini_get( 'max_execution_time' );
		if ( $max > 0 && $seconds > 0.6 * $max ) {
			$seconds = max( 1.0, 0.6 * $max );
		}
		return $seconds;
	}

	private function schedule_continue( string $job_id, int $delay ): void {
		if ( function_exists( 'wp_next_scheduled' ) && ! wp_next_scheduled( self::CONTINUE_HOOK, array( $job_id ) ) ) {
			wp_schedule_single_event( time() + $delay, self::CONTINUE_HOOK, array( $job_id ) );
		}
	}

	private function new_id(): string {
		$id = \LoyalSecurity\Support\Storage::random_hex( 8 );
		return '' !== $id ? $id : substr( md5( uniqid( '', true ) ), 0, 16 );
	}

	/* --------------------------------------------------------------------------------------
	 * Job bookkeeping: what the dashboard sees, completion and failure.
	 * ----------------------------------------------------------------------------------- */

	/**
	 * The integrity job that is running now, as the dashboard reads it, or null (KAN-119). With WP-Cron off nothing
	 * continues a job in the background, so the panel asks for it when it opens and carries it on from there.
	 *
	 * @return array<string,mixed>|null The job snapshot plus its `job_id`.
	 */
	public function active_job(): ?array {
		$id = IntegrityJob::current_id();
		if ( '' === $id || ! IntegrityJob::is_active( $id ) ) {
			return null;
		}
		$job = $this->job_snapshot( $id );
		if ( in_array( (string) ( $job['status'] ?? '' ), array( 'done', 'error' ), true ) ) {
			return null;
		}
		$job['job_id'] = $id;
		if ( empty( $job['kind'] ) ) {
			$state       = IntegrityJob::read( $id );
			$job['kind'] = null !== $state ? (string) $state['kind'] : 'run';
		}
		return $job;
	}

	/**
	 * A job as the dashboard reads it (the job store's copy, or one rebuilt from the state file
	 * when that has expired).
	 *
	 * @param array<string,mixed>|null $state Its state, when already read.
	 * @return array<string,mixed>
	 */
	private function job_snapshot( string $job_id, ?array $state = null ): array {
		$job = \LoyalSecurity\Support\JobStore::get( $job_id );
		if ( is_array( $job ) ) {
			$job['cron_disabled'] = defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON;
			return $job;
		}
		$state = $state ?? IntegrityJob::read( $job_id );
		if ( null === $state ) {
			return array( 'id' => $job_id, 'type' => 'integrity', 'status' => 'error', 'pct' => 0, 'step' => __( 'The integrity task was not found.', 'loyal-security' ), 'steps' => array(), 'result' => null, 'error' => __( 'The integrity task was not found.', 'loyal-security' ) );
		}
		$status = 'done' === $state['status'] ? 'done' : ( 'failed' === $state['status'] ? 'error' : 'running' );
		return array(
			'id'      => $job_id,
			'type'    => 'integrity',
			'kind'    => $state['kind'],
			'status'  => $status,
			'pct'     => 'done' === $status ? 100 : $this->percent( $state ),
			'step'    => 'done' === $status ? $this->done_text( $state ) : $this->step_text( $state ),
			'steps'   => array(),
			'result'  => 'done' === $status ? ( $state['result'] ?? null ) : null,
			'error'   => 'error' === $status ? ( $state['error'] ?? __( 'The integrity task stopped unexpectedly.', 'loyal-security' ) ) : null,
			'created' => $state['created'],
			'cron_disabled' => defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON,
		);
	}

	/**
	 * A job whose state file is gone or unusable: fail it cleanly (and report it, once, while it is
	 * the running job or its job store entry still says it was running).
	 *
	 * @return array<string,mixed>
	 */
	private function lose_job( string $job_id ): array {
		$message = __( 'The integrity task lost its progress and was stopped. Run it again.', 'loyal-security' );
		$this->mark_failed( $job_id, $message );
		$job = \LoyalSecurity\Support\JobStore::get( $job_id );
		return is_array( $job ) ? $job : array( 'id' => $job_id, 'type' => 'integrity', 'status' => 'error', 'pct' => 0, 'step' => $message, 'steps' => array(), 'result' => null, 'error' => $message );
	}

	/**
	 * The daily clean-up found the running job without state (or with state nobody touched for a
	 * day): end it loudly. Hooked to `loyalsec_integrity_job_lost`.
	 *
	 * @param mixed $job_id Job id.
	 */
	public function on_job_lost( $job_id ): void {
		if ( ! is_string( $job_id ) || ! IntegrityJob::valid_id( $job_id ) ) {
			return;
		}
		$state = IntegrityJob::read( $job_id );
		if ( null === $state || 'running' === $state['status'] ) { // A job that finished or was ended already only has a stale pointer: the clean-up releases it.
			$this->mark_failed( $job_id, __( 'The integrity task lost its progress and was stopped. Run it again.', 'loyal-security' ), true, true );
		}
	}

	/**
	 * Mark a job failed everywhere, and report it ONCE: the first caller to claim the job's end
	 * logs the audit event and alerts; every other caller (the 6-hour end, a replacement, the clean-up)
	 * only tidies. A job with no state file counts as lost when it is the running job, when the
	 * caller knows it was running ($lost) or when its job store entry is still unfinished; a
	 * finished job whose files were cleaned up long ago is not reported.
	 *
	 * @param string $job_id  Job id.
	 * @param string $message Text for the job store.
	 * @param bool   $release Forget the running-job pointer if it names this job.
	 * @param bool   $lost    The caller knows the job was running (it was the running job).
	 */
	private function mark_failed( string $job_id, string $message, bool $release = true, bool $lost = false ): void {
		$state   = IntegrityJob::read( $job_id );
		$running = null !== $state && 'running' === $state['status'];
		if ( null === $state ) {
			$known   = \LoyalSecurity\Support\JobStore::get( $job_id );
			$running = $lost || IntegrityJob::current_id() === $job_id || ( is_array( $known ) && ! in_array( $known['status'] ?? '', array( 'error', 'done' ), true ) );
		}
		if ( $running ) {
			// A job that stops short is never quiet: a notice stays until a check completes, its
			// findings are alerted and an audit event is logged. Claiming the end first is the
			// compare-and-set that makes this happen once and tells a driver that is still working
			// to stop (see job_ended()); the failed state is saved whoever claimed.
			update_option( self::STALLED_OPTION, (string) time(), false );
			$owner = $this->claim_end( $job_id );
			if ( null !== $state ) {
				$state['status'] = 'failed';
				$state['error']  = $message;
				$this->persisting = true;
				IntegrityJob::write( $state );
				$this->persisting = false;
			}
			if ( $owner ) {
				$this->report_incomplete( null === $state ? '' : $state['scan_id'], null === $state ? 0 : $state['changed'], null === $state ? 'lost' : 'stopped' );
			}
		}
		\LoyalSecurity\Support\JobStore::fail( $job_id, $message );
		IntegrityJob::delete_manifest( $job_id );
		if ( $release ) {
			IntegrityJob::release_current( $job_id );
		}
		if ( function_exists( 'wp_clear_scheduled_hook' ) ) {
			wp_clear_scheduled_hook( self::CONTINUE_HOOK, array( $job_id ) );
		}
	}

	/**
	 * Finish a job: alert for any finding the last step did not, hand the (capped) result to the job
	 * store and let go of the pointer and lock files. A job whose last step did not complete (no
	 * result) is finished but flagged: its result gets a valid shape, an audit event is logged and the
	 * notice that a check did not finish stays.
	 *
	 * @param array<string,mixed> $state Final state.
	 */
	private function complete_job( string $job_id, array $state ): void {
		$incomplete = false;
		if ( ! is_array( $state['result'] ?? null ) ) {
			$incomplete = true;
			if ( ! $state['errors'] ) {
				$state['errors'][] = array( 'u' => 'snapshot' === $state['kind'] ? 'snap_finish' : 'finish', 'm' => 'failed' );
			}
			$this->persisting = true;
			$state['result']  = $this->build_result( $state );
			$this->persisting = false;
			IntegrityJob::write( $state ); // The saved copy carries the same result the dashboard gets.
		}
		// The last step sends this alert itself; sending it again is safe (it is claimed) and
		// covers a driver that died or failed in that step.
		try {
			$this->alert_new_findings( $state['scan_id'], $state['changed'], false );
		} catch ( \Throwable $e ) {
			\LoyalSecurity\Support\Debug::log( 'integrity alert failed: ' . $e->getMessage() );
			$incomplete = true;
		}
		$result = (array) $state['result'];
		// The job store keeps this in one options row: shrink the lists until it is small.
		$cap = IntegrityJob::RESULT_CAP;
		while ( $cap > 5 && strlen( (string) wp_json_encode( $result ) ) > 400000 ) {
			$cap    = (int) floor( $cap / 4 );
			$cut    = 0;
			$result = IntegrityJob::compact( $result, $cap, $cut );
			if ( $cut > 0 ) {
				$result['truncated'] = (int) ( $result['truncated'] ?? 0 ) + $cut;
			}
		}
		\LoyalSecurity\Support\JobStore::complete( $job_id, $this->done_text( $state ), $result );
		if ( $incomplete ) {
			$this->end_incomplete( $job_id, $state['scan_id'], $state['changed'], 'unfinished' );
		} else {
			delete_option( self::STALLED_OPTION );
		}
		IntegrityJob::release_current( $job_id );
		IntegrityJob::delete_manifest( $job_id );
		if ( function_exists( 'wp_clear_scheduled_hook' ) ) {
			wp_clear_scheduled_hook( self::CONTINUE_HOOK, array( $job_id ) );
		}
	}

	private function done_text( array $state ): string {
		$errors = count( $state['errors'] ) + ( $state['deep_lost'] > 0 ? 1 : 0 ) + ( $state['deep_failed'] > 0 ? 1 : 0 ) + ( $state['overlaps'] > 0 ? 1 : 0 ) + ( $state['waited'] > 0 ? 1 : 0 );
		if ( $errors > 0 ) {
			/* translators: %s: number of steps that could not finish. */
			return sprintf( _n( 'Finished, but %s step could not be completed.', 'Finished, but %s steps could not be completed.', $errors, 'loyal-security' ), $errors );
		}
		return 'snapshot' === $state['kind'] ? __( 'Baseline recorded.', 'loyal-security' ) : __( 'Integrity check complete.', 'loyal-security' );
	}

	/**
	 * @param array<string,mixed> $state State.
	 */
	private function percent( array $state ): int {
		$total = max( 1, count( $state['units'] ) );
		return max( 0, min( 99, (int) floor( 100 * $state['cursor'] / $total ) ) );
	}

	/**
	 * What the job is doing now, in words.
	 *
	 * @param array<string,mixed> $state State.
	 */
	private function step_text( array $state ): string {
		$unit = $state['units'][ $state['cursor'] ] ?? null;
		if ( ! is_array( $unit ) ) {
			return __( 'Finishing…', 'loyal-security' );
		}
		switch ( $unit['t'] ) {
			case 'core_manifest':
				return __( 'Fetching the official WordPress checksums…', 'loyal-security' );
			case 'core_chunk':
				$chunks = 0;
				foreach ( $state['units'] as $u ) {
					if ( 'core_chunk' === $u['t'] ) {
						++$chunks;
					}
				}
				/* translators: 1: number of the group of core files being checked, 2: number of groups. */
				return sprintf( __( 'Checking WordPress core files (%1$s of %2$s)…', 'loyal-security' ), $unit['n'] + 1, $chunks );
			case 'core_unknown':
				return __( 'Looking for unexpected files in the WordPress core folders…', 'loyal-security' );
			case 'plugin':
				/* translators: %s: plugin folder name. */
				return sprintf( __( 'Checking plugin %s…', 'loyal-security' ), $this->label( $unit['f'] ) );
			case 'theme':
				/* translators: %s: theme folder name. */
				return sprintf( __( 'Checking theme %s…', 'loyal-security' ), substr( $unit['s'], 6 ) );
			case 'mu_plugins':
				return __( 'Checking must-use plugins…', 'loyal-security' );
			case 'mu_dropins':
				return __( 'Checking drop-ins…', 'loyal-security' );
			case 'core_deep':
				return __( 'Scanning changed WordPress core files…', 'loyal-security' );
			case 'snap_theme':
				/* translators: %s: theme folder name. */
				return sprintf( __( 'Recording the baseline of theme %s…', 'loyal-security' ), substr( $unit['s'], 6 ) );
			case 'snap_mu':
				return __( 'Recording the baseline of must-use plugins…', 'loyal-security' );
			case 'snap_dropins':
				return __( 'Recording the baseline of drop-ins…', 'loyal-security' );
			case 'snap_plugin':
				/* translators: %s: plugin folder name. */
				return sprintf( __( 'Recording the baseline of plugin %s…', 'loyal-security' ), $this->label( $unit['f'] ) );
		}
		return __( 'Finishing…', 'loyal-security' );
	}

	/**
	 * A short name for a plugin file: its folder, or the file itself when it sits alone.
	 */
	private function label( string $file ): string {
		return '.' === dirname( $file ) ? basename( $file ) : dirname( $file );
	}

	/**
	 * Send progress to the job store, at most every {@see self::REPORT_EVERY} seconds unless forced.
	 *
	 * @param array<string,mixed> $state State.
	 */
	private function report( string $job_id, array $state, bool $force ): void {
		$now = $this->now();
		if ( ! $force && ( $now - $this->last_report ) < self::REPORT_EVERY ) {
			return;
		}
		$this->last_report = $now;
		\LoyalSecurity\Support\JobStore::progress( $job_id, $this->percent( $state ), $this->step_text( $state ) );
	}

	/* --------------------------------------------------------------------------------------
	 * The step engine.
	 * ----------------------------------------------------------------------------------- */

	/**
	 * The plan of a new job.
	 *
	 * @param string $kind `run` or `snapshot`.
	 * @return array<string,mixed>
	 */
	private function new_state( string $kind, string $id ): array {
		$settings = array();
		foreach ( array( 'verify_core', 'verify_plugins', 'verify_themes', 'verify_mu' ) as $key ) {
			$settings[ $key ] = (bool) $this->setting( $key, true );
		}
		$res   = array( 'core' => null, 'plugins' => null, 'themes' => null, 'mu' => null );
		$units = array();

		if ( 'run' === $kind ) {
			if ( $settings['verify_core'] ) {
				$units[] = array( 't' => 'core_manifest' );
			}
			if ( $settings['verify_plugins'] ) {
				$res['plugins'] = array( 'verified' => 0, 'unverifiable' => array(), 'modified' => array(), 'manifest' => array() );
				foreach ( $this->installed_plugins() as $file => $version ) {
					$units[] = array( 't' => 'plugin', 'f' => $file, 'v' => $version );
				}
			}
			if ( $settings['verify_themes'] ) {
				$res['themes'] = array();
				foreach ( array_keys( $this->theme_roots() ) as $source ) {
					$units[] = array( 't' => 'theme', 's' => $source );
				}
			}
			if ( $settings['verify_mu'] ) {
				$res['mu'] = array();
				$units[]   = array( 't' => 'mu_plugins' );
				$units[]   = array( 't' => 'mu_dropins' );
			}
			if ( $settings['verify_core'] ) {
				$units[] = array( 't' => 'core_deep', 'n' => 0 );
			}
			$units[] = array( 't' => 'finish' );
		} else {
			foreach ( array_keys( $this->theme_roots() ) as $source ) {
				$units[] = array( 't' => 'snap_theme', 's' => $source );
			}
			$units[] = array( 't' => 'snap_mu' );
			$units[] = array( 't' => 'snap_dropins' );
			foreach ( $this->installed_plugins() as $file => $version ) {
				$units[] = array( 't' => 'snap_plugin', 'f' => $file, 'v' => $version );
			}
			$units[] = array( 't' => 'snap_finish' );
		}

		return array(
			'v'            => IntegrityJob::FORMAT,
			'id'           => $id,
			'kind'         => $kind,
			'status'       => 'running',
			'scan_id'      => 'fim_' . gmdate( 'YmdHis' ),
			'created'      => time(),
			'updated'      => time(),
			'cursor'       => 0,
			'total'        => count( $units ),
			'units'        => $units,
			'inflight'     => null,
			'settings'     => $settings,
			'new_findings' => 0,
			'changed'      => 0,
			'truncated'    => 0,
			'recorded'     => 0,
			'errors'       => array(),
			'deep'         => array(),
			'deep_bytes'   => 0,
			'deep_lost'    => 0,
			'deep_failed'  => 0,
			'core_ver'     => '',
			'core_restarts' => 0,
			'wait_since'   => 0,
			'waited'       => 0,
			'core_changed_n' => 0,
			'overlaps'     => 0,
			'counts'       => array( 'core_modified' => 0, 'core_missing' => 0, 'core_unknown' => 0, 'plugins_modified' => 0 ),
			'res'          => $res,
			'result'       => null,
		);
	}

	/**
	 * Installed plugins as plugin file => version.
	 *
	 * @return array<string,string>
	 */
	private function installed_plugins(): array {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$out = array();
		foreach ( get_plugins() as $file => $data ) {
			if ( IntegrityJob::safe_relative( (string) $file ) ) {
				$out[ (string) $file ] = isset( $data['Version'] ) ? (string) $data['Version'] : '';
			}
		}
		return $out;
	}

	/**
	 * Theme source => directory, built once per request.
	 *
	 * @return array<string,string>
	 */
	private function theme_roots(): array {
		if ( null === $this->theme_roots ) {
			$this->theme_roots = ( new ThemeChecksums() )->roots();
		}
		return $this->theme_roots;
	}

	/**
	 * Run steps until the plan is done or the time is up. At least one step runs per call.
	 *
	 * @param array<string,mixed> $state    State; advanced in place.
	 * @param float|null          $deadline When to stop starting steps (null: run to the end).
	 * @param bool                $persist  Save the state after every step and pace the work (a job), or work in memory (run()).
	 * @param string              $lock     The lock value to keep fresh while persisting.
	 * @param string              $job_id   Job id, for progress updates.
	 * @return bool True when the plan is complete.
	 */
	private function advance( array &$state, ?float $deadline, bool $persist, string &$lock = '', string $job_id = '' ): bool {
		$this->persisting    = $persist;
		$this->unit_deadline = $deadline;
		$this->plugins_memo  = null;
		if ( '' !== $lock ) {
			$this->lock_value = $lock;
		}
		$duty                = $persist ? (float) apply_filters( 'loyalsec_integrity_duty_cycle', self::DUTY_CYCLE ) : 1.0;
		$ran                 = 0;
		$estimate            = 0.0;

		try {
			if ( $persist ) {
				// A step that hashes a large plugin or core can run past the lock's life: the checks call tick() after
				// each file and this keeps the lock fresh from inside the step (KAN-119). The result is not latched
				// here: one failed refresh (a database hiccup) must not discard a good slice, and a real takeover is
				// found by the heartbeat at the end of the step, as before. At least a second apart, whatever the filter says.
				IntegrityJob::set_tick(
					function (): void {
						$this->heartbeat();
					},
					max( 1.0, (float) apply_filters( 'loyalsec_integrity_tick_seconds', (float) IntegrityJob::TICK_SECONDS ) )
				);
			}
			while ( $state['cursor'] < count( $state['units'] ) ) {
				if ( null !== $deadline && $ran > 0 && ( $deadline - $this->now() ) <= $estimate ) {
					break; // Another step of this size would overrun the budget.
				}
				$i = $state['cursor'];

				if ( $persist ) {
					$state['inflight'] = $i;
					if ( ! IntegrityJob::write( $state ) ) {
						throw new \RuntimeException( 'state not saved' );
					}
				}

				$started            = $this->now();
				$this->new_findings = 0;
				$done               = true;
				try {
					$done = $this->run_unit( $state, $i );
				} catch ( \Throwable $e ) {
					\LoyalSecurity\Support\Debug::log( 'integrity step ' . (string) ( $state['units'][ $i ]['t'] ?? '?' ) . ' failed: ' . $e->getMessage() );
					$this->unit_failed( $state, $i, 'failed' );
				}
				$state['new_findings'] += $this->new_findings;
				$state['inflight']      = null;
				if ( $done ) {
					$state['cursor'] = $i + 1;
				}
				$took     = max( 0.0, $this->now() - $started );
				$estimate = max( $took, $estimate * 0.5 );
				++$ran;

				if ( $persist ) {
					if ( ! $this->heartbeat() || $this->job_ended( $job_id ) ) {
						$this->lock_lost = true; // Taken over, or ended by someone else: this slice's work is discarded, not saved (an ended job is never brought back to "running").
						return false;
					}
					if ( ! IntegrityJob::write( $state ) ) {
						throw new \RuntimeException( 'state not saved' );
					}
					if ( '' !== $job_id ) {
						$this->report( $job_id, $state, false );
					}
					$left = null === $deadline ? 0.0 : max( 0.0, $deadline - $this->now() );
					$this->pause( min( self::pause_for( $took, $duty ), $left ) );
				}
			}
		} finally {
			IntegrityJob::set_tick( null );
			$this->unit_deadline = null;
			$this->persisting    = false;
		}
		return $state['cursor'] >= count( $state['units'] );
	}

	/**
	 * Note that a step could not finish. The public text names the step, never the cause (that goes
	 * to the debug log).
	 *
	 * @param array<string,mixed> $state State.
	 */
	private function unit_failed( array &$state, int $index, string $why ): void {
		$unit  = $state['units'][ $index ] ?? array( 't' => '?' );
		$label = (string) $unit['t'];
		if ( isset( $unit['f'] ) ) {
			$label .= ':' . $this->label( (string) $unit['f'] );
		} elseif ( isset( $unit['s'] ) ) {
			$label .= ':' . substr( (string) $unit['s'], 6 );
		}
		if ( count( $state['errors'] ) < IntegrityJob::MAX_ERRORS ) {
			$state['errors'][] = array( 'u' => mb_substr( $label, 0, 120 ), 'm' => 'interrupted' === $why ? 'interrupted' : 'failed' );
		}
	}

	private function run_unit( array &$state, int $i ): bool {
		$u = $state['units'][ $i ];

		switch ( $u['t'] ) {
			case 'skip':
				// A step whose saved description did not look right (see IntegrityJob::validate()).
				if ( count( $state['errors'] ) < IntegrityJob::MAX_ERRORS ) {
					$state['errors'][] = array( 'u' => (string) $u['l'], 'm' => 'failed' );
				}
				return true;
			case 'core_manifest':
				return $this->unit_core_manifest( $state, $i );
			case 'core_chunk':
				return $this->unit_core_chunk( $state, $i, (int) $u['n'] );
			case 'core_unknown':
				return $this->unit_core_unknown( $state, $i, (string) $u['a'] );
			case 'plugin':
				return $this->unit_plugin( $state, (string) $u['f'] );
			case 'theme':
				return $this->unit_theme( $state, (string) $u['s'] );
			case 'mu_plugins':
				$this->guarded(
					$state,
					static function () {
						$mu = ( new MuPluginChecksums() )->verify_mu_plugins();
						return null === $mu ? null : array( $mu );
					},
					function ( $data ) use ( &$state ) {
						$state['res']['mu'][] = $data[0];
						$state['changed']    += $this->record_mu( $state['scan_id'], $data[0] );
					}
				);
				return true;
			case 'mu_dropins':
				$this->guarded(
					$state,
					static function () {
						return array( ( new MuPluginChecksums() )->verify_dropins() );
					},
					function ( $data ) use ( &$state ) {
						$state['res']['mu'][] = $data[0];
						$state['changed']    += $this->record_mu( $state['scan_id'], $data[0] );
					}
				);
				return true;
			case 'core_deep':
				return $this->unit_core_deep( $state, $i );
			case 'finish':
				return $this->unit_finish( $state );

			case 'snap_theme':
				$this->guarded(
					$state,
					function () use ( $u ) {
						$roots = $this->theme_roots();
						return isset( $roots[ $u['s'] ] ) ? array( ( new ThemeChecksums() )->snapshot_source( $u['s'], $roots[ $u['s'] ] ) ) : null;
					},
					function ( $data ) use ( &$state ) {
						$state['recorded'] += $data[0];
					}
				);
				return true;
			case 'snap_mu':
				$this->guarded(
					$state,
					static function () {
						return array( ( new MuPluginChecksums() )->snapshot_mu_plugins() );
					},
					function ( $data ) use ( &$state ) {
						$state['recorded'] += $data[0];
					}
				);
				return true;
			case 'snap_dropins':
				$this->guarded(
					$state,
					static function () {
						return array( ( new MuPluginChecksums() )->snapshot_dropins() );
					},
					function ( $data ) use ( &$state ) {
						$state['recorded'] += $data[0];
					}
				);
				return true;
			case 'snap_plugin':
				$this->guarded(
					$state,
					function () use ( $u ) {
						$version = $this->plugin_version( (string) $u['f'] );
						return null === $version ? null : array( ( new PluginChecksums() )->snapshot_file( (string) $u['f'], $version ) );
					},
					function ( $data ) use ( &$state ) {
						$state['recorded'] += $data[0];
					}
				);
				return true;
			case 'snap_finish':
				$state['result'] = array( 'recorded' => $state['recorded'] );
				$this->add_problems( $state, $state['result'], false );
				return true;
		}
		return true;
	}

	/**
	 * Compute a step's findings and record them. When a WordPress update touched the files meanwhile
	 * the step is computed once more; if it overlaps again it is recorded anyway and counted in the
	 * result's notes (what it shows may be a change the update made). Nothing is ever skipped. In a
	 * synchronous run (no job) it just computes and applies, as the old code did.
	 *
	 * @param array<string,mixed> $state   State.
	 * @param callable            $compute Returns an array of data, or null when there is nothing to do (the item is gone).
	 * @param callable            $apply   Records the data.
	 * @return bool Always true (kept for callers that chain on it).
	 */
	private function guarded( array &$state, callable $compute, callable $apply ): bool {
		for ( $try = 0; $try < 2; $try++ ) {
			$t0   = microtime( true );
			$data = $compute();
			if ( null === $data ) {
				return true;
			}
			if ( ! $this->persisting || ! $this->overlapped( $t0 ) ) {
				$apply( $data );
				return true;
			}
		}
		// Still overlapping an update: report what the files show anyway (a false alert is better than
		// silence) and say so in the result.
		++$state['overlaps'];
		$apply( $data );
		return true;
	}

	/**
	 * The installed version of a plugin, as WordPress lists it now (null when it is gone).
	 */
	private function plugin_version( string $file ): ?string {
		if ( null === $this->plugins_memo ) {
			$this->plugins_memo = array();
			if ( ! function_exists( 'get_plugins' ) ) {
				require_once ABSPATH . 'wp-admin/includes/plugin.php';
			}
			foreach ( get_plugins() as $f => $data ) {
				$this->plugins_memo[ (string) $f ] = isset( $data['Version'] ) ? (string) $data['Version'] : '';
			}
		}
		return $this->plugins_memo[ $file ] ?? null;
	}

	/**
	 * Refresh the lock; false when it was taken over.
	 */
	private function heartbeat(): bool {
		return '' === $this->lock_value || IntegrityJob::lock_refresh( $this->lock_value );
	}

	/**
	 * Add what a job could not finish to a result: `errors` (steps that failed) and `notes` (counts).
	 *
	 * @param array<string,mixed> $state  State.
	 * @param array<string,mixed> $result Result, extended.
	 * @param bool                $counts Also add the real totals (see unit_finish()).
	 */
	private function add_problems( array $state, array &$result, bool $counts ): void {
		if ( $state['errors'] ) {
			$result['errors'] = $state['errors'];
		}
		$notes = array();
		foreach ( array( 'deep_lost', 'deep_failed', 'overlaps' ) as $key ) {
			if ( $state[ $key ] > 0 ) {
				$notes[ $key ] = $state[ $key ];
			}
		}
		if ( $state['waited'] > 0 ) {
			$notes['waited_for_update'] = 1;
		}
		if ( $notes ) {
			$result['notes'] = $notes;
		}
		if ( $counts && $this->persisting ) {
			$result['counts'] = $state['counts'];
		}
	}

	/**
	 * The official core checksums: fetched once, kept for the job, and the core steps planned.
	 *
	 * @param array<string,mixed> $state State.
	 */
	private function unit_core_manifest( array &$state, int $i ): bool {
		$sums = ( new CoreChecksums() )->fetch_manifest();
		if ( null === $sums ) {
			$state['res']['core'] = CoreChecksums::failure();
			return true;
		}
		$state['res']['core'] = array( 'checked' => 0, 'modified' => array(), 'missing' => array(), 'unknown' => array(), 'error' => '' );
		$state['core_ver']    = isset( $GLOBALS['wp_version'] ) ? (string) $GLOBALS['wp_version'] : '';

		if ( $this->persisting && ! IntegrityJob::write_manifest( $state['id'], $sums ) ) {
			throw new \RuntimeException( 'core checksums not saved' );
		}
		$this->manifest    = $sums;
		$this->manifest_id = $state['id'];

		$plan   = array();
		$chunks = (int) ceil( count( $sums ) / CoreChecksums::CHUNK_FILES );
		for ( $n = 0; $n < $chunks; $n++ ) {
			$plan[] = array( 't' => 'core_chunk', 'n' => $n );
		}
		foreach ( CoreChecksums::UNKNOWN_AREAS as $area ) {
			$plan[] = array( 't' => 'core_unknown', 'a' => $area );
		}
		array_splice( $state['units'], $i + 1, 0, $plan );
		$state['total'] = count( $state['units'] );
		return true;
	}

	/**
	 * @param array<string,mixed> $state State.
	 * @return array<string,string>
	 */
	private function core_manifest( array $state ): array {
		if ( $this->manifest_id !== $state['id'] || null === $this->manifest ) {
			$this->manifest = IntegrityJob::read_manifest( $state['id'] );
			if ( null === $this->manifest ) {
				$this->manifest_id = '';
				throw new \RuntimeException( 'core checksums are gone' );
			}
			$this->manifest_id = $state['id'];
		}
		return $this->manifest;
	}

	private function note_deep( array &$state, string $rel ): void {
		$enc = base64_encode( $rel ); // Any file name, whatever its bytes.
		if ( $this->persisting ) {
			// A saved job keeps this list small. What does not fit is counted and shown in the result;
			// the finding for the file itself is recorded either way.
			if ( strlen( $rel ) > IntegrityJob::MAX_DEEP_PATH || count( $state['deep'] ) >= IntegrityJob::MAX_DEEP || $state['deep_bytes'] + strlen( $enc ) > IntegrityJob::MAX_DEEP_BYTES ) {
				++$state['deep_lost'];
				return;
			}
			$state['deep_bytes'] += strlen( $enc );
		}
		$state['deep'][] = $enc;
	}

	private function unit_core_chunk( array &$state, int $i, int $n ): bool {
		if ( $this->core_changed( $state ) ) {
			return $this->restart_core( $state, $i );
		}
		$slice   = array_slice( $this->core_manifest( $state ), $n * CoreChecksums::CHUNK_FILES, CoreChecksums::CHUNK_FILES, true );
		$this->guarded(
			$state,
			static function () use ( $slice ) {
				return array( ( new CoreChecksums() )->verify_chunk( $slice ) );
			},
			function ( $data ) use ( &$state, $slice ) {
				$r = $data[0];
				$state['res']['core']['checked'] += $r['checked'];
				// Files of this slice that were open findings and now match the official checksum.
				$this->resolve_cleared( $state['scan_id'], array( 'integrity-core-modified', 'integrity-core-missing' ), array_keys( $slice ), array_merge( $r['modified'], $r['missing'] ) );
				foreach ( $r['modified'] as $file ) {
					$state['res']['core']['modified'][] = $file;
					++$state['counts']['core_modified'];
					$this->record( $state['scan_id'], $file, 'integrity-core-modified', 32, __( 'Core file modified vs WordPress.org checksum', 'loyal-security' ) );
					$state['changed']++;
					$state['core_changed_n']++;
					$this->note_deep( $state, $file );
				}
				foreach ( $r['missing'] as $file ) {
					$state['res']['core']['missing'][] = $file;
					++$state['counts']['core_missing'];
					$this->record( $state['scan_id'], $file, 'integrity-core-missing', 24, __( 'Core file missing', 'loyal-security' ) );
					$state['changed']++;
					$state['core_changed_n']++;
				}
			}
		);
		return true;
	}

	/**
	 * Whether WordPress core was updated since the checksums were fetched (so they describe other files).
	 *
	 * @param array<string,mixed> $state State.
	 */
	private function core_changed( array &$state ): bool {
		if ( '' === $state['core_ver'] || ! isset( $GLOBALS['wp_version'] ) || (string) $GLOBALS['wp_version'] === $state['core_ver'] ) {
			return false;
		}
		if ( $state['core_restarts'] >= 2 ) {
			// It keeps changing: check against the current files with the checksums at hand, and say so.
			$state['core_ver'] = (string) $GLOBALS['wp_version'];
			++$state['overlaps'];
			return false;
		}
		return true;
	}

	/**
	 * Start the core check over: fetch the checksums again and redo the steps after this one. Findings
	 * already recorded stay. After two restarts the core check is given up and reported.
	 *
	 * @param array<string,mixed> $state State.
	 */
	private function restart_core( array &$state, int $i ): bool {
		$head = array_slice( $state['units'], 0, $i + 1 );
		$tail = array_values(
			array_filter(
				array_slice( $state['units'], $i + 1 ),
				static function ( $u ) {
					return ! in_array( $u['t'], array( 'core_chunk', 'core_unknown' ), true );
				}
			)
		);
		++$state['core_restarts'];
		$head[] = array( 't' => 'core_manifest' );
		// The core pass starts from nothing: its counters, its share of the changes and its files for
		// the malware check (the list holds core files only). Findings already recorded stay.
		$state['counts']['core_modified'] = 0;
		$state['counts']['core_missing']  = 0;
		$state['counts']['core_unknown']  = 0;
		$state['changed']                 = max( 0, $state['changed'] - $state['core_changed_n'] );
		$state['core_changed_n']          = 0;
		$state['deep']                    = array();
		$state['deep_bytes']              = 0;
		$state['deep_lost']               = 0;
		$state['units'] = array_merge( $head, $tail );
		$state['total'] = count( $state['units'] );
		return true;
	}

	private function unit_core_unknown( array &$state, int $i, string $area ): bool {
		if ( $this->core_changed( $state ) ) {
			return $this->restart_core( $state, $i );
		}
		$sums    = $this->core_manifest( $state );
		$this->guarded(
			$state,
			static function () use ( $area, $sums ) {
				return array( ( new CoreChecksums() )->unknown_in( $area, $sums ) );
			},
			function ( $data ) use ( &$state ) {
				foreach ( $data[0] as $file ) {
					$state['res']['core']['unknown'][] = $file;
					++$state['counts']['core_unknown'];
					$this->record( $state['scan_id'], $file, 'integrity-core-unknown', 30, __( 'Unexpected file in a WordPress core location (not part of the official distribution)', 'loyal-security' ) );
					$state['changed']++;
					$state['core_changed_n']++;
					$this->note_deep( $state, $file );
				}
			}
		);
		return true;
	}

	private function unit_plugin( array &$state, string $file ): bool {
		$this->guarded(
			$state,
			function () use ( $file ) {
				$version = $this->plugin_version( $file ); // As installed now, not as it was when the job started.
				return null === $version ? null : array( ( new PluginChecksums() )->verify_file( $file, $version ) );
			},
			function ( $data ) use ( &$state ) {
				$this->apply_plugin( $state, $data[0] );
			}
		);
		return true;
	}

	/**
	 * Record one plugin's result.
	 *
	 * @param array<string,mixed> $state State.
	 * @param array<string,mixed> $one   Result of {@see PluginChecksums::verify_file()}.
	 */
	private function apply_plugin( array &$state, array $one ): void {
		$id = $state['scan_id'];

		if ( $one['verified'] ) {
			++$state['res']['plugins']['verified'];
		}
		if ( $one['verified'] && ! empty( $one['slug'] ) ) {
			$still = array();
			foreach ( $one['modified'] as $m ) {
				$still[] = $m['slug'] . '/' . $m['file'];
			}
			$slug_dir = \LoyalSecurity\Support\Paths::plugin( (string) $one['slug'] );
			$this->resolve_cleared(
				$id,
				array( 'integrity-plugin-modified' ),
				null,
				$still,
				(string) $one['slug'] . '/',
				static function ( $finding_path ) use ( $one, $slug_dir ) {
					return $slug_dir . '/' . substr( (string) $finding_path, strlen( (string) $one['slug'] ) + 1 );
				},
				(array) ( $one['checked'] ?? array() )
			);
		}
		foreach ( $one['modified'] as $m ) {
			$state['res']['plugins']['modified'][] = $m;
			++$state['counts']['plugins_modified'];
			$this->record( $id, $m['slug'] . '/' . $m['file'], 'integrity-plugin-modified', 28, __( 'Plugin file modified vs WordPress.org checksum', 'loyal-security' ) );
			$state['changed']++;
		}
		// A premium plugin whose vendor signs its builds carries its own file list, so it is
		// verifiable against the release itself rather than only against a snapshot taken on
		// this site — see ManifestChecksums. This runs for plugins WordPress.org cannot
		// verify, and unlike the baseline it works from the moment of install, with no
		// operator action and no network call.
		if ( null !== $one['manifest'] ) {
			$state['res']['plugins']['manifest'][] = $one['manifest'];
			$state['changed']                     += $this->record_manifest_findings( $id, array( $one['manifest'] ) );
		}
		// Plugins not on WordPress.org (premium/custom) can't be checksum-verified, but
		// they're still watched via the same custom-baseline drift detection themes use —
		// see PluginChecksums::baseline_diff(). Only meaningful once a baseline exists;
		// "no baseline yet" itself is surfaced to the operator by the dashboard, not as a
		// finding (it isn't evidence of tampering, just an unsnapshotted plugin).
		if ( null !== $one['unverifiable'] ) {
			$u = $one['unverifiable'];
			$state['res']['plugins']['unverifiable'][] = $u;
			if ( ! empty( $u['has_baseline'] ) ) {
				$still = array();
				foreach ( array_merge( $u['modified'], $u['added'] ) as $rel ) {
					$still[] = $u['slug'] . '/' . $rel;
				}
				$u_dir = \LoyalSecurity\Support\Paths::plugin( (string) $u['slug'] );
				$this->resolve_cleared(
					$id,
					array( 'integrity-plugin-unverifiable-drift' ),
					null,
					$still,
					(string) $u['slug'] . '/',
					static function ( $finding_path ) use ( $u, $u_dir ) {
						return array( $u_dir . '/' . substr( (string) $finding_path, strlen( (string) $u['slug'] ) + 1 ), $u_dir );
					}
				);
				foreach ( array_merge( $u['modified'], $u['added'] ) as $rel ) {
					$this->record( $id, $u['slug'] . '/' . $rel, 'integrity-plugin-unverifiable-drift', 26, __( 'Unverifiable (non-WordPress.org) plugin file changed vs baseline', 'loyal-security' ) );
					$state['changed']++;
				}
			}
		}
	}

	private function unit_theme( array &$state, string $source ): bool {
		$this->guarded(
			$state,
			function () use ( $source ) {
				$roots = $this->theme_roots();
				return isset( $roots[ $source ] ) ? array( ( new ThemeChecksums() )->verify_source( $source, $roots[ $source ] ) ) : null; // Null: deleted since the job started.
			},
			function ( $data ) use ( &$state ) {
				$t                        = $data[0];
				$state['res']['themes'][] = $t;
				if ( empty( $t['has_baseline'] ) ) {
					return;
				}
				$still = array();
				foreach ( array_merge( $t['modified'], $t['added'] ) as $rel ) {
					$still[] = $t['source'] . '/' . $rel;
				}
				$theme_root = (string) ( $this->theme_roots()[ $t['source'] ] ?? '' );
				$this->resolve_cleared(
					$state['scan_id'],
					array( 'integrity-theme-drift' ),
					null,
					$still,
					(string) $t['source'] . '/',
					static function ( $finding_path ) use ( $t, $theme_root ) {
						return '' === $theme_root ? '' : array( rtrim( $theme_root, '/\\' ) . '/' . substr( (string) $finding_path, strlen( (string) $t['source'] ) + 1 ), rtrim( $theme_root, '/\\' ) );
					}
				);
				foreach ( array_merge( $t['modified'], $t['added'] ) as $rel ) {
					$this->record( $state['scan_id'], $t['source'] . '/' . $rel, 'integrity-theme-drift', 20, __( 'Theme file changed vs baseline', 'loyal-security' ) );
					$state['changed']++;
				}
			}
		);
		return true;
	}

	/**
	 * Record the drift of the mu-plugins tree or the drop-ins.
	 *
	 * @param array<string,mixed> $m One entry of {@see MuPluginChecksums::verify_all()}.
	 * @return int Findings recorded.
	 */
	private function record_mu( string $scan_id, array $m ): int {
		if ( empty( $m['has_baseline'] ) ) {
			return 0;
		}
		$changed   = 0;
		$is_dropin = 'dropins' === ( $m['source'] ?? '' );
		$still     = array();
		foreach ( array_merge( $m['added'], $m['modified'] ) as $rel ) {
			$still[] = $this->mu_finding_path( $m['source'], $rel );
		}
		$this->resolve_cleared(
			$scan_id,
			$is_dropin ? array( 'integrity-dropin-added', 'integrity-dropin-modified' ) : array( 'integrity-mu-added', 'integrity-mu-modified' ),
			null,
			$still,
			$is_dropin ? 'dropin:' : 'mu:',
			static function ( $finding_path ) use ( $is_dropin ) {
				$rel  = substr( (string) $finding_path, $is_dropin ? 7 : 3 ); // 'dropin:' / 'mu:'
				$root = $is_dropin ? \LoyalSecurity\Support\Paths::content() : \LoyalSecurity\Support\Paths::mu_plugins();
				// Drop-ins are checked by name (is_file / hash_file, which follow a link), not by the tree walk, so only
				// the mu-plugins tree gets the walker check.
				return $is_dropin ? $root . '/' . $rel : array( $root . '/' . $rel, $root );
			}
		);
		// A newly-appeared executing drop-in is a strong backdoor signal, so it scores
		// higher than an mu-plugin edit and higher for "added" than "modified".
		foreach ( $m['added'] as $rel ) {
			$rule  = $is_dropin ? 'integrity-dropin-added' : 'integrity-mu-added';
			$score = $is_dropin ? 34 : 26;
			$desc  = $is_dropin
				? __( 'New auto-executing drop-in appeared (not present at baseline) — verify it is legitimate', 'loyal-security' )
				: __( 'New must-use plugin file appeared vs baseline', 'loyal-security' );
			$this->record( $scan_id, $this->mu_finding_path( $m['source'], $rel ), $rule, $score, $desc );
			$changed++;
		}
		foreach ( $m['modified'] as $rel ) {
			$rule  = $is_dropin ? 'integrity-dropin-modified' : 'integrity-mu-modified';
			$score = $is_dropin ? 30 : 24;
			$desc  = $is_dropin ? __( 'Drop-in file changed vs baseline', 'loyal-security' ) : __( 'Must-use plugin file changed vs baseline', 'loyal-security' );
			$this->record( $scan_id, $this->mu_finding_path( $m['source'], $rel ), $rule, $score, $desc );
			$changed++;
		}
		return $changed;
	}

	private function unit_core_deep( array &$state, int $i ): bool {
		$total = count( $state['deep'] );
		$n     = (int) $state['units'][ $i ]['n'];
		if ( $n >= $total ) {
			return true;
		}
		$scanner = new \LoyalSecurity\Modules\Scanner\HeuristicScanner();
		$abspath = untrailingslashit( \LoyalSecurity\Support\Paths::root() );
		$start   = $n;
		for ( ; $n < $total; $n++ ) {
			if ( $n > $start && null !== $this->unit_deadline && $this->now() >= $this->unit_deadline ) {
				break;
			}
			if ( $this->persisting && ! $this->heartbeat() ) {
				$this->lock_lost = true; // Taken over while scanning: stop, the other driver continues.
				break;
			}
			$rel = base64_decode( (string) $state['deep'][ $n ], true );
			if ( false === $rel || ! IntegrityJob::safe_deep( $rel ) ) {
				++$state['deep_failed'];
				continue;
			}
			try {
				$found = $this->deep_scan_file( $state['scan_id'], $scanner, $abspath, $rel );
			} catch ( \Throwable $e ) {
				\LoyalSecurity\Support\Debug::log( 'integrity deep scan of one file failed: ' . $e->getMessage() );
				++$state['deep_failed']; // One file must not cost the rest of them.
				continue;
			}
			$state['changed']   += $found;
			$this->new_findings += $found; // Only ever inserts findings not already open.
		}
		$state['units'][ $i ]['n'] = $n;
		return $n >= $total;
	}

	/**
	 * @param array<string,mixed> $state State.
	 */
	private function unit_finish( array &$state ): bool {
		// Alert only when this run found something not already open; a change the owner has
		// not dealt with yet should not send the same critical email every run. (complete_job()
		// sends it again if this step dies or fails: the alert is claimed, so a repeat is harmless.)
		$this->alert_new_findings( $state['scan_id'], $state['changed'], false );
		$state['result'] = $this->build_result( $state );
		return true;
	}

	/**
	 * The result of a run or a snapshot, in the shape the dashboard reads.
	 *
	 * @param array<string,mixed> $state State.
	 * @return array<string,mixed>
	 */
	private function build_result( array &$state ): array {
		if ( 'snapshot' === $state['kind'] ) {
			$result = array( 'recorded' => $state['recorded'] );
			$this->add_problems( $state, $result, false );
			return $result;
		}
		$res = $state['res'];
		if ( $this->persisting ) {
			$dropped          = 0;
			$res              = IntegrityJob::compact( $res, IntegrityJob::RESULT_CAP, $dropped );
			$state['truncated'] += $dropped;
		}
		$result = array(
			'scan_id' => $state['scan_id'],
			'core'    => $res['core'],
			'plugins' => $res['plugins'],
			'themes'  => $res['themes'],
			'mu'      => $res['mu'],
			'changed' => $state['changed'],
		);
		$this->add_problems( $state, $result, true );
		if ( $state['truncated'] > 0 ) {
			$result['truncated'] = $state['truncated'];
		}
		return $result;
	}

	/**
	 * Record findings from verification against a release's own signed manifest.
	 *
	 * The two layers are reported separately on purpose, because they call for different
	 * actions. A broken *signature* means the file list and its signature disagree, so nothing
	 * in that folder can be trusted at all — per-file results are suppressed in that case,
	 * since an attacker able to rewrite the manifest would simply list their own hashes and
	 * every file would read as official. A *file* that disagrees with a manifest whose
	 * signature holds is the precise, actionable case: this file is not what the vendor
	 * shipped.
	 *
	 * A manifest older than signing (`legacy`), or a host without libsodium (`unsupported`),
	 * still gets its files compared. The comparison is then unauthenticated and would not stop
	 * someone who rewrote the manifest too, but it costs nothing and still catches the common
	 * case of a file edited by something that never knew the manifest was there.
	 *
	 * @param string                           $scan_id   Owning scan id.
	 * @param array<int, array<string, mixed>> $manifests Results from PluginChecksums::verify_all().
	 * @return int Findings recorded.
	 */
	private function record_manifest_findings( string $scan_id, array $manifests ): int {
		$changed = 0;

		foreach ( $manifests as $m ) {
			$slug      = (string) ( $m['slug'] ?? '' );
			$signature = (string) ( $m['signature'] ?? 'unsupported' );
			$identity  = (string) ( $m['identity'] ?? 'unknown' );
			if ( '' === $slug ) {
				continue;
			}

			if ( 'invalid' === $signature ) {
				$this->record(
					$scan_id,
					$slug . '/' . ManifestChecksums::MANIFEST_FILE,
					'integrity-plugin-signature-invalid',
					36,
					__( 'The signature on this plugin\'s file list does not match the list itself — the plugin folder has been altered', 'loyal-security' )
				);
				$changed++;
				continue;
			}

			if ( 'missing' === $signature ) {
				$this->record(
					$scan_id,
					$slug . '/' . ReleaseSignature::SIGNATURE_FILE,
					'integrity-plugin-signature-missing',
					30,
					__( 'This release should carry a signed file list and does not — the signature has been removed', 'loyal-security' )
				);
				$changed++;
				continue;
			}

			if ( 'mismatch' === $identity ) {
				$this->record(
					$scan_id,
					$slug . '/' . ManifestChecksums::MANIFEST_FILE,
					'integrity-plugin-manifest-foreign',
					34,
					__( 'This plugin\'s file list belongs to a different plugin or version — it has been replaced with one from elsewhere', 'loyal-security' )
				);
				$changed++;
				continue;
			}

			$official = 'valid' === $signature
				? __( 'Plugin file does not match the vendor\'s signed release', 'loyal-security' )
				: __( 'Plugin file does not match the file list shipped with this release', 'loyal-security' );

			foreach ( (array) ( $m['modified'] ?? array() ) as $rel ) {
				$this->record( $scan_id, $slug . '/' . $rel, 'integrity-plugin-manifest-mismatch', 30, $official );
				$changed++;
			}
			foreach ( (array) ( $m['added'] ?? array() ) as $rel ) {
				$this->record(
					$scan_id,
					$slug . '/' . $rel,
					'integrity-plugin-manifest-unlisted',
					30,
					__( 'File is not part of this plugin\'s release — it was added after packaging', 'loyal-security' )
				);
				$changed++;
			}
			foreach ( (array) ( $m['missing'] ?? array() ) as $rel ) {
				$this->record(
					$scan_id,
					$slug . '/' . $rel,
					'integrity-plugin-manifest-missing-file',
					22,
					__( 'File shipped with this plugin release is missing', 'loyal-security' )
				);
				$changed++;
			}
		}

		return $changed;
	}

	/**
	 * Build a stable, human-readable finding path for an mu-plugin / drop-in drift, prefixed so
	 * the dashboard treats it as a logical (non-disk) location rather than probing file_exists()
	 * on a relative path. See the `$db_prefixes` list in ScannerModule::findings().
	 */
	private function mu_finding_path( string $source, string $rel ): string {
		return ( 'dropins' === $source ? 'dropin:' : 'mu:' ) . $rel;
	}

	/**
	 * Close open integrity findings of files this run checked again and found clean, so a file that
	 * was restored (or reinstalled, or updated) stops being reported. Only the checked scope is touched:
	 * either the exact paths in $scope, or everything under $prefix; findings the run reported again
	 * ($still) stay open. A finding is closed only when the file is proven clean or proven gone:
	 *  - with $abs (finding path => absolute path), a file that exists and was not reported counts as clean
	 *    (and, with $only, only when this check really compared it), and a file that does not exist counts as
	 *    gone only when the folder that would hold it can be read (an unreadable folder looks empty);
	 *  - without $abs the check itself vouches for every path of $scope (the core manifest slice).
	 * Callers only pass a scope whose check really completed.
	 *
	 * @param string        $scan_id Owning run.
	 * @param string[]      $rules   Finding rules that this check produces.
	 * @param string[]|null $scope   Exact relative paths that were checked, or null to use $prefix.
	 * @param string[]      $still   Paths the run reports as changed.
	 * @param string        $prefix  Finding-path prefix of the checked scope.
	 * @param callable|null $abs     Maps a finding path to the absolute path of its file ('' when unknown).
	 * @param string[]|null $only    Finding paths this check compared (null: no such list).
	 * @return int Findings resolved.
	 */
	private function resolve_cleared( string $scan_id, array $rules, ?array $scope, array $still, string $prefix = '', ?callable $abs = null, ?array $only = null ): int {
		global $wpdb;
		if ( ! $rules || ( null === $scope && '' === $prefix ) || ( null !== $scope && ! $scope ) ) {
			return 0;
		}
		$table      = $this->findings_table();
		$rule_marks = implode( ',', array_fill( 0, count( $rules ), '%s' ) );
		if ( null === $scope ) {
			$sql  = "SELECT id, path, rule FROM %i WHERE status = 'open' AND rule IN ( $rule_marks ) AND path LIKE %s LIMIT 2000";
			$args = array_merge( array( $table ), $rules, array( $wpdb->esc_like( $prefix ) . '%' ) );
		} else {
			$path_marks = implode( ',', array_fill( 0, count( $scope ), '%s' ) );
			$sql        = "SELECT id, path, rule FROM %i WHERE status = 'open' AND rule IN ( $rule_marks ) AND path IN ( $path_marks )";
			$args       = array_merge( array( $table ), $rules, array_values( $scope ) );
		}
		$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.NotPrepared -- live findings state; the placeholder lists are built from the number of values.
			$wpdb->prepare( $sql, $args ), // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber
			ARRAY_A
		);
		if ( ! $rows ) {
			return 0;
		}
		$still_set = array_flip( $still );
		$only_set  = null === $only ? null : array_flip( $only );
		$resolved  = array();
		foreach ( $rows as $row ) {
			$path = (string) $row['path'];
			// The database may compare names without regard to case ("Foo/" matches "foo/"): the scope is exact.
			if ( null === $scope && 0 !== strpos( $path, $prefix ) ) {
				continue;
			}
			if ( isset( $still_set[ $path ] ) ) {
				continue;
			}
			if ( null !== $abs ) {
				$where = $abs( $path );
				$root  = is_array( $where ) ? (string) ( $where[1] ?? '' ) : '';
				$file  = is_array( $where ) ? (string) ( $where[0] ?? '' ) : (string) $where;
				if ( '' === $file ) {
					continue;
				}
				if ( is_file( $file ) ) {
					if ( null !== $only_set && ! isset( $only_set[ $path ] ) ) {
						continue; // The file is there but this check never compared it.
					}
					// A baseline diff only lists what the file walker reaches: a link, a file in a folder it
					// cannot read or skips (cache, node_modules, .git) is not "clean", it was not looked at.
					if ( '' !== $root && ! self::walker_reaches( $file, $root ) ) {
						continue;
					}
				} else {
					$dir = dirname( $file );
					if ( file_exists( $file ) || ! is_dir( $dir ) || ! is_readable( $dir ) ) {
						continue; // Not provably gone: the folder cannot be read, or the name is not a plain file.
					}
				}
			}
			if ( $wpdb->update( $table, array( 'status' => 'resolved' ), array( 'id' => (int) $row['id'], 'status' => 'open' ) ) ) { // phpcs:ignore WordPress.DB.DirectDatabaseQuery
				$resolved[] = $path;
			}
		}
		if ( $resolved ) {
			$this->logger()->log(
				EventCatalog::INTEGRITY_RESOLVED,
				array(
					'scan_id' => $scan_id,
					'count'   => count( $resolved ),
					'paths'   => array_slice( $resolved, 0, 10 ),
				)
			);
		}
		return count( $resolved );
	}

	/**
	 * Whether the file walker behind the baseline diff (FileWalker without cache folders, php/js/css/phtml/inc only)
	 * would list this file: a regular, readable file, not a link, under readable folders that are not links and not
	 * skipped by name.
	 *
	 * @param string $file Absolute path of the file.
	 * @param string $root Absolute path of the folder the walk starts in.
	 */
	private static function walker_reaches( string $file, string $root ): bool {
		if ( is_link( $file ) || ! is_file( $file ) || ! is_readable( $file ) ) {
			return false;
		}
		if ( ! in_array( strtolower( pathinfo( $file, PATHINFO_EXTENSION ) ), array( 'php', 'js', 'css', 'phtml', 'inc' ), true ) ) {
			return false;
		}
		$root = rtrim( str_replace( '\\', '/', $root ), '/' );
		$norm = str_replace( '\\', '/', $file );
		if ( 0 !== strpos( $norm, $root . '/' ) ) {
			return false;
		}
		$dir = $root;
		foreach ( explode( '/', dirname( substr( $norm, strlen( $root ) + 1 ) ) ) as $segment ) {
			if ( '' === $segment || '.' === $segment ) {
				continue;
			}
			if ( in_array( $segment, array( 'node_modules', '.git', '.svn' ), true ) || 'cache' === strtolower( $segment ) ) {
				return false;
			}
			$dir .= '/' . $segment;
			if ( is_link( $dir ) || ! is_dir( $dir ) || ! is_readable( $dir ) ) {
				return false;
			}
		}
		return true;
	}

	private function record( string $scan_id, string $path, string $rule, int $score, string $desc ): void {
		global $wpdb;
		// One open finding per file and rule: every scheduled run used to add another copy.
		$open = $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- live findings state.
			$wpdb->prepare( "SELECT id FROM %i WHERE status = 'open' AND path = %s AND rule = %s LIMIT 1", $this->findings_table(), $path, $rule )
		);
		if ( $open ) {
			return;
		}
		$finding = new Finding( $path, $rule, 'integrity', $score, 0, $desc );
		if ( false !== $wpdb->insert( $this->findings_table(), $finding->to_row( $scan_id ) ) ) { // phpcs:ignore WordPress.DB
			++$this->new_findings;
		}
	}

	/**
	 * Malware-scan one untrusted core file and record any signature hits as malware findings,
	 * preserving the line + snippet so the code inspector can show exactly what was found.
	 *
	 * @param string                                          $scan_id Owning scan id.
	 * @param \LoyalSecurity\Modules\Scanner\HeuristicScanner $scanner Scanner.
	 * @param string                                          $abspath WordPress root, no trailing slash.
	 * @param string                                          $rel     Path relative to ABSPATH.
	 * @return int Findings recorded.
	 */
	private function deep_scan_file( string $scan_id, \LoyalSecurity\Modules\Scanner\HeuristicScanner $scanner, string $abspath, string $rel ): int {
		global $wpdb;
		$table = $this->findings_table();
		$n     = 0;
		$abs   = $abspath . '/' . ltrim( $rel, '/\\' );
		foreach ( $scanner->scan_file( $abs, 3145728, false ) as $f ) {
			// Re-home the finding on the relative path and tag it as core malware.
			$rule = 'malware-core/' . $f->rule;
			// Skip if an identical open finding already exists (repeat integrity runs).
			$exists = $wpdb->get_var( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- table name built from $wpdb->prefix, not user input.
				$wpdb->prepare(
					"SELECT id FROM %i WHERE status = 'open' AND path = %s AND rule = %s AND line = %d LIMIT 1", $table,
					$rel,
					$rule,
					(int) $f->line
				)
			);
			if ( $exists ) {
				continue;
			}
			$finding = new Finding( $rel, $rule, 'malware', max( 35, $f->score ), $f->line, $f->snippet );
			$wpdb->insert( $table, $finding->to_row( $scan_id ) ); // phpcs:ignore WordPress.DB
			$n++;
		}
		return $n;
	}
}
