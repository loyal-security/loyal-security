<?php
/**
 * Central audit logger — writes security-relevant events to a dedicated table.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Audit;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Core\Settings;
use LoyalSecurity\Support\Ip;
use LoyalSecurity\Waf\EventThrottle;

/**
 * The single write path for the audit trail. Resolved as a shared service so every
 * module can record events without coupling to the Audit module's internals.
 */
class Logger {

	private Settings $settings;

	public function __construct( Settings $settings ) {
		$this->settings = $settings;
	}

	/**
	 * Fully-qualified events table name.
	 */
	public static function table(): string {
		global $wpdb;
		return $wpdb->prefix . 'loyalsec_events';
	}

	/**
	 * Record an event.
	 *
	 * @param string               $type     One of {@see EventCatalog} constants.
	 * @param array<string, mixed> $context  Arbitrary structured context (stored as JSON).
	 * @param int|null             $severity Override severity; defaults from the catalogue.
	 * @return int Inserted row id (0 on failure).
	 */
	public function log( string $type, array $context = array(), ?int $severity = null ): int {
		global $wpdb;

		$given_severity = $severity;
		$severity   = $severity ?? EventCatalog::default_severity( $type );
		$ip_headers = \LoyalSecurity\Support\RequestVars::ip_headers();
		$ip         = ( new \LoyalSecurity\Modules\Firewall\IpResolver( $this->settings ) )->current();

		// Repeats of a noisy event from one client are counted, not written (see EventThrottle);
		// a closed window's count comes back as one summary row. Suppressed events never reach
		// the table or the `loyalsec_event_logged` hook.
		$verdict = self::throttle()->check( $type, (string) $ip, $context );
		foreach ( $verdict['summaries'] as $summary ) {
			$this->write_summary( $summary );
		}
		if ( ! $verdict['allow'] ) {
			return 0;
		}

		// Counted under the old name above (the pre-WordPress firewall shares that counter), stored under its own.
		if ( self::is_refusal( $type, $context ) ) {
			$type     = 'waf.ban.refused';
			$severity = $given_severity ?? EventCatalog::default_severity( $type );
		}

		$user_id = function_exists( 'get_current_user_id' ) ? get_current_user_id() : 0;

		$data = array(
			'event_type'  => $type,
			'severity'    => $severity,
			'user_id'     => $user_id,
			'ip'          => $ip,
			'request_uri' => mb_substr( \LoyalSecurity\Support\RequestVars::uri(), 0, 512 ),
			'method'      => '' !== \LoyalSecurity\Support\RequestVars::text( 'REQUEST_METHOD' ) ? \LoyalSecurity\Support\RequestVars::method() : '',
			'user_agent'  => mb_substr( \LoyalSecurity\Support\RequestVars::user_agent(), 0, 512 ),
			'context'     => wp_json_encode( $this->scrub( $context ) ),
			'created_at'  => gmdate( 'Y-m-d H:i:s' ),
		);

		// Capture useful reverse-proxy headers for forensics.
		$fwd = array();
		foreach ( Ip::PROXY_HEADERS as $header ) {
			if ( ! empty( $ip_headers[ $header ] ) ) {
				$fwd[ $header ] = mb_substr( (string) $ip_headers[ $header ], 0, 255 );
			}
		}
		if ( $fwd ) {
			$data['proxy_headers'] = wp_json_encode( $fwd );
		}

		$ok = $wpdb->insert( self::table(), $data ); // phpcs:ignore WordPress.DB

		$id = $ok ? (int) $wpdb->insert_id : 0;
		if ( 0 === $id ) {
			\LoyalSecurity\Support\Debug::log( 'audit row not written for "' . $type . '": ' . $wpdb->last_error );
		}

		/**
		 * Fires after an event is logged. Used for real-time alerting/notifications.
		 *
		 * It also fires when the audit row could not be written, with `$id` 0: listeners that run
		 * a feature off the event (a finished scan or backup, an alert about the site) must not
		 * lose it because the audit table is unwell. A listener that needs a stored row (a link to
		 * it, an audit-based count) must check `$id > 0`. The notification dispatcher still
		 * alerts such an event unless `loyalsec_notify_unrecorded_event` says otherwise.
		 *
		 * @param string $type
		 * @param array  $data
		 * @param int    $id    Inserted row id, 0 when the insert failed.
		 */
		do_action( 'loyalsec_event_logged', $type, $data, $id );

		return $id;
	}

	/**
	 * Whether a `waf.ban.added` call is in fact a banned address being turned away again. A new ban always says what
	 * kind it is (`type`), so an admin who types "active_ban" as the reason of a ban is not mistaken for one.
	 *
	 * @param string               $type    Event type.
	 * @param array<string, mixed> $context Event context.
	 */
	public static function is_refusal( string $type, array $context ): bool {
		return 'waf.ban.added' === $type && 'active_ban' === ( $context['reason'] ?? '' ) && ! isset( $context['type'] );
	}

	/**
	 * Write a row that describes something other than the current request: a "suppressed X
	 * similar events" summary for a closed throttle window, or a note about the log itself. The
	 * usual hook fires for it (once per window, so alerts still learn a flood went on).
	 *
	 * @param array<string, mixed> $summary type, ip, ts (UTC 'Y-m-d H:i:s') and context.
	 * @return int Inserted row id (0 on failure).
	 */
	public function write_summary( array $summary ): int {
		global $wpdb;

		$type = (string) ( $summary['type'] ?? '' );
		if ( '' === $type ) {
			return 0;
		}
		if ( 'waf.ban.added' === $type && 'waf.ban.added:active_ban' === ( $summary['context']['throttle_key'] ?? '' ) ) {
			$type = 'waf.ban.refused';
		}
		$data = array(
			'event_type'  => $type,
			'severity'    => EventCatalog::default_severity( $type ),
			'user_id'     => 0,
			'ip'          => (string) ( $summary['ip'] ?? '' ),
			'request_uri' => '',
			'method'      => '',
			'user_agent'  => '',
			// `via: summary` tells request-scoped listeners (Live Traffic) this row is not about
			// the request that happens to be running.
			'context'     => wp_json_encode( array_merge( array( 'via' => 'summary' ), (array) ( $summary['context'] ?? array() ) ) ),
			'created_at'  => (string) ( $summary['ts'] ?? gmdate( 'Y-m-d H:i:s' ) ),
		);
		$ok = $wpdb->insert( self::table(), $data ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- audit-log write.
		$id = $ok ? (int) $wpdb->insert_id : 0;
		if ( $id ) {
			/** This action is documented in src/Modules/Audit/Logger.php */
			do_action( 'loyalsec_event_logged', $type, $data, $id );
		}
		return $id;
	}

	/**
	 * Write the summaries of throttle windows that closed without a later event to carry them
	 * (a flood that simply stopped), and delete stale throttle state. Called from the
	 * once-a-minute import of pre-WordPress events (FirewallModule::reconcile_prepend_log()).
	 *
	 * @return int Summary rows written.
	 */
	public function flush_throttle(): int {
		$n = 0;
		foreach ( self::throttle()->flush_closed() as $summary ) {
			if ( $this->write_summary( $summary ) ) {
				++$n;
			}
		}
		return $n;
	}

	/**
	 * The shared throttle, keyed to the plugin's private storage directory (resolved once).
	 */
	private static function throttle(): EventThrottle {
		static $throttle = null;
		if ( null === $throttle ) {
			$dir      = function_exists( 'wp_upload_dir' ) ? \LoyalSecurity\Modules\Firewall\BanStore::storage_dir() : '';
			$throttle = new EventThrottle( $dir );
		}
		return $throttle;
	}

	/**
	 * Remove obviously sensitive keys from context before persistence.
	 *
	 * @param array<string, mixed> $context Raw context.
	 * @return array<string, mixed>
	 */
	private function scrub( array $context ): array {
		$blocked = array( 'pass', 'pwd', 'password', 'pass1', 'pass2', 'secret', 'token', 'nonce', 'auth_key' );
		foreach ( $context as $key => $value ) {
			foreach ( $blocked as $needle ) {
				if ( false !== stripos( (string) $key, $needle ) ) {
					$context[ $key ] = '***redacted***';
					continue 2;
				}
			}
			if ( is_string( $value ) && strlen( $value ) > 2000 ) {
				$context[ $key ] = substr( $value, 0, 2000 ) . '…';
			}
		}
		return $context;
	}
}
