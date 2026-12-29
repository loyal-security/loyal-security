<?php
/**
 * WordPress personal-data exporters and erasers for what Loyal Security stores about a person (KAN-224).
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Core;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Modules\Audit\EventCatalog;

/**
 * Tools > Export Personal Data and Tools > Erase Personal Data call these. Nothing here runs on a visitor request: the
 * two filters only add callbacks to an array, and the callbacks are called by those two WordPress screens (or their
 * background steps), one page at a time.
 *
 * What the plugin stores, and what happens to it (the owner's decision, 2026-12-08):
 *
 * | Store                                   | Linked to a person by              | Export | Erase                                           |
 * | audit log (events table)                | user id column, user id / username  | yes    | anonymised: the entry stays, the person goes    |
 * |                                         | / email in the details              |        |                                                 |
 * | login attempts                          | username (or email) typed           | yes    | deleted                                         |
 * | notification history                    | recipient email address             | yes    | anonymised (the address is replaced)            |
 * | alerts waiting to be emailed (outbox)   | user id, user name / email in text  | yes    | account, IP address and details are removed     |
 * | passkeys, trusted devices, last         | user meta                           | yes    | deleted (single site, or the main site of a     |
 * | activity                                |                                     |        | network: user meta belongs to the whole network)|
 * | two-factor settings                     | user id                             | summary| kept: it protects the account (the secret is    |
 * |                                         |                                     |        | never exported); removed when 2FA is turned off |
 * | consent record for bypass reports       | user id                             | yes    | kept: it is the proof of the consent            |
 * | bans, rate-limit and traffic files,     | an IP address only                  | no     | kept: an IP address cannot be tied to a person  |
 * | firewall counters                       |                                     |        | by an email address; a ban is protection, and   |
 * |                                         |                                     |        | temporary ones end by themselves                |
 * | plugin settings (alert recipients,      | chosen by an administrator          | no     | kept, said so in the eraser's messages          |
 * | allowed IP addresses)                   |                                     |        |                                                 |
 *
 * The erasure itself is recorded: one audit entry (`privacy.erased`) with counts and a short code derived from the
 * address, never the address.
 *
 * The marker an anonymised audit entry carries (a contract: Pro's audit chain reads it):
 *
 *     context.privacy_erased = array of subject refs, e.g. ["3fa9c1d27b40"]
 *
 * Each ref is {@see PersonalData::subject_ref()} of one person the entry was anonymised for. An entry that names two
 * people (an administrator changed another user's role) is anonymised once per person and ends up with two refs; an entry
 * is skipped by an erasure only when it already carries THAT person's ref. The marker is added to the entry's details
 * JSON, so the row's `context` column changes together with `ip`, `user_agent`, `request_uri`, `proxy_headers` and
 * `user_id`: the columns Pro's audit chain hashes.
 *
 * Before each row is changed (once per row and person, not per batch) the action
 * `loyalsec_privacy_before_anonymise( int $row_id, string $subject_ref )` fires, while the row still has its original
 * content, so a listener (Pro) can store what it needs to tell this change from tampering.  * A write that then fails leaves
 * the row as it was; the listener must tolerate that, and is told: the action
 * `loyalsec_privacy_anonymise_failed( int $row_id, string $subject_ref )` fires right after the failed write for that
 * row (never when the write worked), so a tombstone stored by the before-action can be dropped.
 *
 * Both callbacks are stateless and page by page: an export page reads at most {@see PersonalData::EXPORT_PAGE_SIZE} rows
 * after the last id of the page before (kept for an hour in a transient, with a LIMIT/OFFSET fallback when it is gone),
 * and an erase step changes at most {@see PersonalData::ERASE_BATCH} rows per table. A row that was anonymised carries
 * `privacy_erased` in its details, so the next step does not pick it up again.
 *
 * The tables are the current site's (`$wpdb->prefix`), so on a network each site is processed on its own. User meta is
 * network-wide and is only removed while processing on the main site.
 */
final class PersonalData {

	/** Rows per export page. */
	public const EXPORT_PAGE_SIZE = 50;

	/** Rows per erase step and table. */
	public const ERASE_BATCH = 200;

	/** Rows the database hands over at a time while the audit log is searched for a person. */
	private const SCAN_CHUNK = 200;

	/** Key added to the details of an anonymised audit entry. Pro's audit chain reads it to tell an erasure from tampering. */
	public const ERASED_MARK = 'privacy_erased';

	/**
	 * The audit entry that records an erasure. The literal of EventCatalog::PRIVACY_ERASED (new in 1.6.2): during an update
	 * from 1.6.1 this class can load next to the previous EventCatalog, which lacks the constant (KAN-237).
	 */
	public const ERASED_EVENT = 'privacy.erased';

	/** What an erased name or address becomes inside an audit entry. */
	public const ERASED_TEXT = '[erased]';

	/** Detail keys that hold a login name or an email address. */
	private const IDENT_KEYS = array( 'username', 'login', 'user_login', 'email', 'user_email' );

	/** Detail keys that hold a user id. */
	private const USER_ID_KEYS = array( 'user_id', 'profile_update' );

	/** Passkey list in user meta (Auth\Passkey). */
	private const META_PASSKEYS = '_loyalsec_passkeys';

	/** Trusted-device list in user meta (Auth\TrustedDevice). */
	private const META_DEVICES = '_loyalsec_trusted_devices';

	/** Last-activity timestamp in user meta (Auth\SessionManager). */
	private const META_ACTIVITY = 'loyalsec_last_activity';

	/** Option with the consent for bypass reports (Telemetry\BypassReporter). */
	private const CONSENT_OPTION = 'loyalsec_telemetry_consent';

	private const CURSOR_PREFIX = 'loyalsec_pdc_';

	private const TOTALS_PREFIX = 'loyalsec_pdt_';

	/** Detail keys that hold an IP address or a browser: someone else's unless the request was the person's own. */
	private const REQUEST_KEYS = array( 'ip', 'client_ip', 'remote_ip', 'user_agent', 'ua' );

	/**
	 * Event types where the request's IP address and browser are the person's own when the row has no user id (a request
	 * that carries a user id is the person's own only when it is theirs, see {@see PersonalData::is_own_request()}):
	 * signing in, second factor, passkeys, trusted devices, sessions, and a commenter's address. For every other type that
	 * names the person in its details (an administrator created or changed the account, say) the request was someone
	 * else's, so its IP address and browser are neither exported to nor anonymised for this person.
	 *
	 * Every type here was checked at the place it is written for "could the sender be someone other than the person":
	 * login.success, 2fa.success, device.trusted, passkey.login_success (the sender passed the password and second factor
	 * or holds the passkey), breach.detected (written after the password was accepted), 2fa.enrolled / 2fa.disabled /
	 * passkey.registered / passkey.removed / device.trust_revoked (from signed-in requests, so the user id column decides
	 * and this list is not consulted), step_up_passed (Pro: the code emailed to the account was entered, so the sender reads the
	 * person's mail), comment.bulk_insert / comment.suspicious_url (the commenter's own address, as
	 * WordPress's comment exporter treats it), logout and password.rejected (no writer today). The ones written during a
	 * login with the account only in the details are in {@see PersonalData::STRANGER_EVENTS}.
	 */
	private const ACTOR_EVENTS = array(
		'auth.login.success',
		'auth.login.failed',
		'auth.login.blocked',
		'auth.logout',
		'auth.2fa.enrolled',
		'auth.2fa.disabled',
		'auth.2fa.success',
		'auth.password.rejected',
		'auth.breach.detected',
		'auth.device.trusted',
		'auth.device.trust_revoked',
		'auth.passkey.registered',
		'auth.passkey.removed',
		'auth.passkey.login_success',
		'auth.passkey.login_failed',
		'auth.step_up_passed', // Pro: the code that was emailed to the account was entered correctly.
		'audit.comment.bulk_insert',
		'audit.comment.suspicious_url',
	);

	/**
	 * Events written for a failed sign-in: anyone can type another person's user name, so the IP address of such an entry
	 * is not shown in an export (it may be a stranger's). An erasure still cuts it to a network address: it may have been
	 * the person's own mistyped attempt, and reducing a possible stranger's address loses little.
	 */
	private const STRANGER_EVENTS = array(
		'auth.login.failed',
		'auth.login.blocked',
		'auth.passkey.login_failed',
		// Written during a login, before anyone is signed in (user id column 0, the account only in the details): the sender
		// knows the password but failed the second factor, or its sign-in was refused because a session already existed.
		'auth.2fa.failed',
		'auth.session.destroyed',
		// Pro's sign-in from a new country, written after the password was right but before the emailed code was entered (or after
		// it was entered wrong too often): the sender knows the password and may be a stranger.
		'auth.step_up_sent',
		'auth.step_up_locked',
	);

	/** The entry of a self-registration (the visitor has no user id yet; the new id is in the details). */
	private const SELF_REGISTRATION = 'wp.user.created';

	/** Most comments of a person looked up to find the log entries about them. */
	public const MAX_COMMENTS = 50;

	/** Action fired before each audit entry is anonymised (see the class comment). */
	public const BEFORE_ANONYMISE_ACTION = 'loyalsec_privacy_before_anonymise';

	/** Action fired when the change after the before-action could not be written (see the class comment). */
	public const FAILED_ACTION = 'loyalsec_privacy_anonymise_failed';

	/**
	 * Hook the exporters and erasers. Cheap (two add_filter calls), so registered on every request: the callbacks only run
	 * from the privacy tools.
	 */
	public static function register_hooks(): void {
		add_filter( 'wp_privacy_personal_data_exporters', array( __CLASS__, 'register_exporters' ) );
		add_filter( 'wp_privacy_personal_data_erasers', array( __CLASS__, 'register_erasers' ) );
		add_action( 'delete_user', array( __CLASS__, 'on_user_deleted' ) );
	}

	/**
	 * `delete_user`: remove the two-factor row of a deleted account (WordPress removes the user meta itself; this table is
	 * the plugin's own and nothing else cleaned it up).
	 *
	 * @param mixed $user_id Deleted user.
	 */
	public static function on_user_deleted( $user_id ): void {
		global $wpdb;
		$user_id = (int) $user_id;
		if ( $user_id < 1 ) {
			return;
		}
		$wpdb->delete( $wpdb->prefix . 'loyalsec_twofa', array( 'user_id' => $user_id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own table.
	}

	/**
	 * @param mixed $exporters Registered exporters.
	 * @return array<string, mixed>
	 */
	public static function register_exporters( $exporters ): array {
		$exporters = is_array( $exporters ) ? $exporters : array();

		$exporters['loyalsec-account']       = array(
			'exporter_friendly_name' => __( 'Loyal Security: sign-in protection', 'loyal-security' ),
			'callback'               => array( __CLASS__, 'export_account' ),
		);
		$exporters['loyalsec-events']        = array(
			'exporter_friendly_name' => __( 'Loyal Security: security log', 'loyal-security' ),
			'callback'               => array( __CLASS__, 'export_events' ),
		);
		$exporters['loyalsec-login-attempts'] = array(
			'exporter_friendly_name' => __( 'Loyal Security: sign-in attempts', 'loyal-security' ),
			'callback'               => array( __CLASS__, 'export_login_attempts' ),
		);
		$exporters['loyalsec-notifications'] = array(
			'exporter_friendly_name' => __( 'Loyal Security: alerts sent', 'loyal-security' ),
			'callback'               => array( __CLASS__, 'export_notifications' ),
		);
		return $exporters;
	}

	/**
	 * @param mixed $erasers Registered erasers.
	 * @return array<string, mixed>
	 */
	public static function register_erasers( $erasers ): array {
		$erasers = is_array( $erasers ) ? $erasers : array();

		$erasers['loyalsec'] = array(
			'eraser_friendly_name' => __( 'Loyal Security', 'loyal-security' ),
			'callback'             => array( __CLASS__, 'erase' ),
		);
		return $erasers;
	}

	/* ------------------------------------------------------------------ */
	/* Retention, for the privacy-policy text                              */
	/* ------------------------------------------------------------------ */

	/**
	 * The retention this site actually uses, read from the same places the daily prune reads. Shared with the
	 * suggested privacy-policy text so the text cannot drift from the code.
	 *
	 * @param Settings|null $settings Settings (defaults to the plugin's).
	 * @return array<string, int> events_days, events_max (0 = no cap), attempts_days, attempts_max (0 = no cap),
	 *                            notifications_days, notifications_max (0 = no cap), traffic_entries.
	 */
	public static function retention( ?Settings $settings = null ): array {
		if ( null === $settings ) {
			$settings = \LoyalSecurity\Plugin::instance()->container()->make( 'settings' );
		}

		$notif_days = (int) $settings->get( 'notifications', 'history_retention_days', 90 ); // Same fallback as NotificationsModule::prune_history().
		$traffic    = (int) $settings->get( 'traffic', 'buffer_size', 500 );

		return array(
			'events_days'       => \LoyalSecurity\Modules\Audit\LogRepository::retention_days(),
			'events_max'        => \LoyalSecurity\Modules\Audit\LogRepository::max_rows(),
			'attempts_days'     => max( 1, (int) apply_filters( 'loyalsec_login_attempts_retention_days', 30 ) ),
			'attempts_max'      => max( 0, (int) apply_filters( 'loyalsec_login_attempts_max_rows', StorageBounds::LOGIN_ATTEMPTS_MAX ) ),
			'notifications_days' => $notif_days > 0 ? $notif_days : 90,
			'notifications_max' => max( 0, (int) apply_filters( 'loyalsec_notifications_max_rows', StorageBounds::NOTIFICATIONS_MAX ) ),
			'traffic_entries'   => self::traffic_entries( $traffic ),
		);
	}

	/**
	 * How many requests Live Traffic really keeps for a `buffer_size` setting: TrafficModule::buffer() limits it to
	 * 50-5000 and TrafficBuffer's constructor then to 100-2000.
	 *
	 * @param int $buffer_size The setting.
	 */
	public static function traffic_entries( int $buffer_size ): int {
		return max( 100, min( 2000, max( 50, min( 5000, $buffer_size ) ) ) );
	}

	/* ------------------------------------------------------------------ */
	/* Who is asking about                                                  */
	/* ------------------------------------------------------------------ */

	/**
	 * Resolve the address WordPress passes in: the user it belongs to (if any), their login name and the address itself.
	 * A person without an account (a commenter, someone who typed an address into the login form) is still matched by the
	 * address.
	 *
	 * @param string $email Address of the request.
	 * @return array{email:string, user_id:int, login:string}
	 */
	public static function subject( string $email ): array {
		$email = trim( $email );
		$user  = '' !== $email ? get_user_by( 'email', $email ) : false;
		return array(
			'email'   => $email,
			'user_id' => $user ? (int) $user->ID : 0,
			'login'   => $user ? (string) $user->user_login : '',
		);
	}

	/**
	 * The login name and the address, the two strings a record can name a person by.
	 *
	 * @param array{email:string, user_id:int, login:string} $s Subject.
	 * @return string[]
	 */
	private static function identifiers( array $s ): array {
		$out = array();
		foreach ( array( $s['login'], $s['email'] ) as $v ) {
			if ( '' !== $v && ! in_array( strtolower( $v ), array_map( 'strtolower', $out ), true ) ) {
				$out[] = $v;
			}
		}
		return $out;
	}

	/**
	 * A short code for the audit entry of an erasure: tells two requests for the same address apart without storing it.
	 *
	 * @param string $email Address.
	 */
	public static function subject_ref( string $email ): string {
		return substr( hash( 'sha256', wp_salt( 'auth' ) . '|privacy|' . strtolower( trim( $email ) ) ), 0, 12 );
	}

	/* ------------------------------------------------------------------ */
	/* Matching audit entries                                               */
	/* ------------------------------------------------------------------ */

	/**
	 * What selects the audit entries about a person: made by their account (the user id column), or naming their user id,
	 * login name or address in the details, or (while the comment exists) a suspicious-link entry about one of their
	 * comments. An address in a recipient list (`context.to`: a string, a comma-separated list or an array, each possibly
	 * written `Name <address>`) counts only as a whole address.
	 *
	 * The database only narrows the rows down, with plain LIKE conditions on the details (no regular expression: MySQL 8
	 * gives up on one over a very long details text and answers with an error); {@see PersonalData::row_names_person()}
	 * decides in PHP. Everything is passed to a fixed SQL text as values (see events_rows()), so no SQL is assembled here.
	 *
	 * @param array{email:string, user_id:int, login:string} $s Subject.
	 * @return array{uid:int, uflag:int, ulike:string, plike:string, lflag:int, llike:string, eflag:int, elike:string, cflag:int, ids:int[]}|null Null when the subject has no identifier.
	 */
	private static function event_match( array $s ): ?array {
		global $wpdb;

		if ( $s['user_id'] < 1 && '' === $s['login'] && '' === $s['email'] ) {
			return null;
		}
		$ids = self::comment_ids( $s );
		return array(
			'uid'   => $s['user_id'] > 0 ? $s['user_id'] : -1, // The column is unsigned: -1 matches no row.
			'uflag' => $s['user_id'] > 0 ? 1 : 0,
			// The key, then the number anywhere after it: 7 as a number or a string, compact or pretty-printed JSON (PHP decides).
			'ulike' => $s['user_id'] > 0 ? '%"user\_id"%' . (int) $s['user_id'] . '%' : '',
			'plike' => $s['user_id'] > 0 ? '%"profile\_update"%' . (int) $s['user_id'] . '%' : '',
			'lflag' => '' !== $s['login'] ? 1 : 0,
			'llike' => '' !== $s['login'] ? '%' . $wpdb->esc_like( (string) wp_json_encode( $s['login'] ) ) . '%' : '',
			'eflag' => '' !== $s['email'] ? 1 : 0,
			// Without the quotes: the address can be inside a recipient list. Written as the log writes it (JSON escapes).
			'elike' => '' !== $s['email'] ? '%' . $wpdb->esc_like( substr( (string) wp_json_encode( $s['email'] ), 1, -1 ) ) . '%' : '',
			'cflag' => $ids ? 1 : 0,
			'ids'   => $ids,
		);
	}

	/**
	 * Whether the details of an entry name the person: the same test the anonymiser applies, so that an entry found is an
	 * entry that is changed (scrubbing it would change something).
	 *
	 * @param array<string, mixed>                           $row Entry (user id column, type, details).
	 * @param array{email:string, user_id:int, login:string} $s   Subject.
	 * @param int[]                                          $comment_ids Ids of the person's comments (see comment_ids()).
	 */
	private static function row_names_person( array $row, array $s, array $comment_ids ): bool {
		if ( $s['user_id'] > 0 && (int) ( $row['user_id'] ?? 0 ) === $s['user_id'] ) {
			return true;
		}
		$ctx = json_decode( (string) ( $row['context'] ?? '' ), true );
		if ( ! is_array( $ctx ) ) {
			return false;
		}
		if ( $comment_ids && EventCatalog::COMMENT_SUSPICIOUS === (string) ( $row['event_type'] ?? '' ) && in_array( (int) ( $ctx['comment_id'] ?? 0 ), $comment_ids, true ) ) {
			return true;
		}
		return self::scrub_context( $ctx, $s, false ) !== $ctx;
	}

	/**
	 * One batch of audit entries about the person, ordered by id after the given id. One fixed SQL text for the export and
	 * the eraser, every value bound. The database narrows the rows down in chunks; entries that merely contain the address
	 * somewhere are dropped here, so the batch holds only the person's entries.
	 *
	 * @param array{email:string, user_id:int, login:string} $s        Subject.
	 * @param int                                            $after    Rows after this id.
	 * @param int                                            $limit    Most rows.
	 * @param int                                            $offset   Rows to skip (the fallback of a lost page cursor).
	 * @param string                                         $skip_ref When not empty, entries already marked for this person are left out.
	 * @return array<int, array<string, mixed>>
	 * @throws \RuntimeException When the database answers with an error: the caller must not take that for "nothing found".
	 */
	private static function events_rows( array $s, int $after, int $limit, int $offset, string $skip_ref ): array {
		global $wpdb;

		$m = self::event_match( $s );
		if ( null === $m ) {
			return array();
		}
		$skip    = '' !== $skip_ref;
		$out     = array();
		$skipped = 0;
		$cursor  = $after;
		while ( true ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-off privacy-tool read of the plugin's own table.
			$chunk = $wpdb->get_results(
				$wpdb->prepare(
					'SELECT id, event_type, severity, user_id, ip, method, request_uri, user_agent, context, proxy_headers, created_at FROM %i WHERE id > %d AND ( user_id = %d OR ( %d = 1 AND context LIKE %s ) OR ( %d = 1 AND context LIKE %s ) OR ( %d = 1 AND context LIKE %s ) OR ( %d = 1 AND context LIKE %s ) OR ( %d = 1 AND event_type = %s ) ) AND ( %d = 0 OR context IS NULL OR context NOT LIKE %s ) ORDER BY id ASC LIMIT %d',
					$wpdb->prefix . 'loyalsec_events',
					$cursor,
					$m['uid'],
					$m['uflag'],
					$m['ulike'],
					$m['uflag'],
					$m['plike'],
					$m['lflag'],
					$m['llike'],
					$m['eflag'],
					$m['elike'],
					$m['cflag'],
					'audit.comment.suspicious_url',
					$skip ? 1 : 0,
					'%' . $wpdb->esc_like( '"' . $skip_ref . '"' ) . '%',
					self::SCAN_CHUNK
				),
				ARRAY_A
			);
			if ( ! is_array( $chunk ) || '' !== (string) $wpdb->last_error ) {
				throw new \RuntimeException( 'The security log could not be searched.' );
			}
			foreach ( $chunk as $row ) {
				$cursor = (int) $row['id'];
				if ( ! self::row_names_person( $row, $s, $m['ids'] ) ) {
					continue;
				}
				if ( $skipped < $offset ) {
					++$skipped;
					continue;
				}
				$out[] = $row;
				if ( count( $out ) >= $limit ) {
					return $out;
				}
			}
			if ( count( $chunk ) < self::SCAN_CHUNK ) {
				return $out;
			}
		}
	}
	/**
	 * The ids of the comments left with the person's address (newest first, a bounded number), as the log entries about a
	 * suspicious link name the comment and not the commenter. Empty when the comments are gone.
	 *
	 * @param array{email:string, user_id:int, login:string} $s Subject.
	 * @return int[]
	 */
	private static function comment_ids( array $s ): array {
		if ( '' === $s['email'] || ! function_exists( 'get_comments' ) ) {
			return array();
		}
		$ids = get_comments(
			array(
				'author_email' => $s['email'],
				'status'       => array( 'approve', 'hold', 'spam', 'trash' ),
				'fields'       => 'ids',
				'number'       => self::MAX_COMMENTS,
				'orderby'      => 'comment_ID',
				'order'        => 'DESC',
			)
		);
		return is_array( $ids ) ? array_values( array_filter( array_map( 'intval', $ids ) ) ) : array();
	}

	/**
	 * The subject refs an audit entry was already anonymised for (the shape of the marker is in the class comment).
	 *
	 * @param array<string, mixed> $ctx Decoded details.
	 * @return string[]
	 */
	public static function erased_refs( array $ctx ): array {
		$marks = $ctx[ self::ERASED_MARK ] ?? array();
		return is_array( $marks ) ? array_values( array_map( 'strval', $marks ) ) : array();
	}

	/**
	 * Whether the request that wrote an audit entry was the person's own, so that its IP address and browser may be
	 * exported to them (see {@see PersonalData::ACTOR_EVENTS}). A request made by a signed-in user is that user's: an
	 * administrator who resets someone's two-factor sign-in is not the person. Only an entry without a user id (a visitor
	 * who was not signed in yet) is judged by its type, and one already anonymised for somebody else is not trusted again.
	 *
	 * @param array<string, mixed>                           $row Entry.
	 * @param array{email:string, user_id:int, login:string} $s   Subject.
	 */
	public static function is_own_request( array $row, array $s ): bool {
		$uid = (int) ( $row['user_id'] ?? 0 );
		if ( $uid > 0 ) {
			return $s['user_id'] > 0 && $uid === $s['user_id'];
		}
		$type = (string) ( $row['event_type'] ?? '' );
		if ( in_array( $type, self::STRANGER_EVENTS, true ) ) {
			return false;
		}
		$ctx = json_decode( (string) ( $row['context'] ?? '' ), true );
		$ctx = is_array( $ctx ) ? $ctx : array();
		if ( array() !== self::erased_refs( $ctx ) ) {
			return false;
		}
		if ( self::SELF_REGISTRATION === $type ) {
			return $s['user_id'] > 0 && (int) ( $ctx['user_id'] ?? 0 ) === $s['user_id'];
		}
		return in_array( $type, self::ACTOR_EVENTS, true );
	}

	/**
	 * A failed or blocked sign-in with no user id: its sender may be a stranger (see {@see PersonalData::STRANGER_EVENTS}).
	 *
	 * @param array<string, mixed> $row Entry.
	 */
	public static function is_stranger_attempt( array $row ): bool {
		if ( (int) ( $row['user_id'] ?? 0 ) > 0 || ! in_array( (string) ( $row['event_type'] ?? '' ), self::STRANGER_EVENTS, true ) ) {
			return false;
		}
		$ctx = json_decode( (string) ( $row['context'] ?? '' ), true );
		return array() === self::erased_refs( is_array( $ctx ) ? $ctx : array() );
	}
	/* ------------------------------------------------------------------ */
	/* Paging                                                               */
	/* ------------------------------------------------------------------ */

	/**
	 * One page of rows, ordered by id: the rows after the last id of the previous page when that is remembered, else
	 * LIMIT/OFFSET. One row more than a page is read to know whether there is a next page.
	 *
	 * @param callable $fetch Reads rows: fn( int $after, int $limit, int $offset ): array, each a fixed SQL text with bound values.
	 * @param string   $key   Identifies this export (address + table) for the page cursor.
	 * @param int      $page  1-based page.
	 * @param int      $size  Rows per page.
	 * @return array{rows:array<int, array<string, mixed>>, more:bool}
	 */
	private static function page_rows( callable $fetch, string $key, int $page, int $size ): array {
		$page  = max( 1, $page );
		$after = 1 === $page ? 0 : self::cursor( $key, $page - 1 );

		$rows = null === $after ? $fetch( 0, $size + 1, ( $page - 1 ) * $size ) : $fetch( $after, $size + 1, 0 );
		$rows = is_array( $rows ) ? $rows : array();
		$more = count( $rows ) > $size;
		$rows = array_slice( $rows, 0, $size );
		if ( $rows ) {
			self::remember( $key, $page, (int) end( $rows )['id'] );
		}
		return array( 'rows' => $rows, 'more' => $more );
	}
	/**
	 * The last id of an earlier page of this export, or null when it is not remembered any more.
	 *
	 * @param string $key  Export key.
	 * @param int    $page Page whose last id is wanted.
	 */
	private static function cursor( string $key, int $page ): ?int {
		$map = get_transient( self::CURSOR_PREFIX . md5( $key ) );
		return is_array( $map ) && isset( $map[ $page ] ) ? (int) $map[ $page ] : null;
	}

	/**
	 * @param string $key     Export key.
	 * @param int    $page    Page just read.
	 * @param int    $last_id Its last id.
	 */
	private static function remember( string $key, int $page, int $last_id ): void {
		$name = self::CURSOR_PREFIX . md5( $key );
		$map  = get_transient( $name );
		$map  = is_array( $map ) ? $map : array();
		$map[ $page ] = $last_id;
		set_transient( $name, $map, HOUR_IN_SECONDS );
	}

	/* ------------------------------------------------------------------ */
	/* Exporters                                                            */
	/* ------------------------------------------------------------------ */

	/**
	 * Audit entries about the person, one page.
	 *
	 * @param string $email_address Address of the request.
	 * @param int    $page          1-based page.
	 * @return array{data:array<int, array<string, mixed>>, done:bool}
	 */
	public static function export_events( $email_address, $page = 1 ): array {
		$s = self::subject( (string) $email_address );
		if ( null === self::event_match( $s ) ) {
			return array( 'data' => array(), 'done' => true );
		}

		try {
			$res = self::page_rows(
				static fn( int $after, int $limit, int $offset ): array => self::events_rows( $s, $after, $limit, $offset, '' ),
				'events|' . strtolower( $s['email'] ),
				(int) $page,
				self::EXPORT_PAGE_SIZE
			);
		} catch ( \RuntimeException $e ) {
			unset( $e );
			// The database refused the search: an export that looks complete but leaves entries out would be wrong, so it says so.
			return array(
				'data' => array(
					array(
						'group_id'          => 'loyalsec-events',
						'group_label'       => __( 'Loyal Security: security log', 'loyal-security' ),
						'group_description' => __( 'Events recorded by the security plugin that name this account, user name or email address.', 'loyal-security' ),
						'item_id'           => 'loyalsec-events-incomplete-' . (int) $page,
						'data'              => array(
							array(
								'name'  => __( 'Note', 'loyal-security' ),
								'value' => __( 'The security log could not be searched completely because the database returned an error, so entries about you may be missing from this export. Create a new export request for this address, and ask the site\'s host if it keeps failing.', 'loyal-security' ),
							),
						),
					),
				),
				'done' => true,
			);
		}
		$items = array();
		foreach ( $res['rows'] as $row ) {
			$items[] = self::event_item( $row, $s );
		}
		return array( 'data' => $items, 'done' => ! $res['more'] );
	}
	/**
	 * One audit entry as an export item. The request details (IP address, browser, address) are only included when the
	 * request was the person's own.
	 *
	 * @param array<string, mixed>                           $row Entry.
	 * @param array{email:string, user_id:int, login:string} $s   Subject.
	 * @return array<string, mixed>
	 */
	public static function event_item( array $row, array $s ): array {
		$ctx = json_decode( (string) ( $row['context'] ?? '' ), true );
		$ctx = is_array( $ctx ) ? $ctx : array();
		unset( $ctx[ self::ERASED_MARK ] );
		$own = self::is_own_request( $row, $s );
		if ( ! $own ) {
			// The details can repeat the sender's address and browser: not the person's own, so not shown.
			foreach ( self::REQUEST_KEYS as $key ) {
				unset( $ctx[ $key ] );
			}
		}

		$data = array(
			array( 'name' => __( 'Date (UTC)', 'loyal-security' ), 'value' => (string) $row['created_at'] ),
			array( 'name' => __( 'Event', 'loyal-security' ), 'value' => (string) $row['event_type'] ),
			array( 'name' => __( 'Severity', 'loyal-security' ), 'value' => EventCatalog::severity_label( (int) $row['severity'] ) ),
		);
		if ( $s['user_id'] > 0 && (int) $row['user_id'] === $s['user_id'] ) {
			$data[] = array( 'name' => __( 'User account ID', 'loyal-security' ), 'value' => (string) (int) $row['user_id'] );
		}
		if ( self::is_stranger_attempt( $row ) ) {
			$data[] = array( 'name' => __( 'Note', 'loyal-security' ), 'value' => __( 'This sign-in attempt used your user name or email address. Anyone can type them, so the sender may not have been you, and its IP address and browser are not shown.', 'loyal-security' ) );
		}
		if ( $own ) {
			$data[] = array( 'name' => __( 'IP address', 'loyal-security' ), 'value' => (string) $row['ip'] );
			if ( '' !== (string) $row['user_agent'] ) {
				$data[] = array( 'name' => __( 'Browser', 'loyal-security' ), 'value' => (string) $row['user_agent'] );
			}
			if ( '' !== (string) $row['request_uri'] ) {
				$data[] = array( 'name' => __( 'Request', 'loyal-security' ), 'value' => trim( (string) $row['method'] . ' ' . (string) $row['request_uri'] ) );
			}
			if ( '' !== (string) $row['proxy_headers'] ) {
				$data[] = array( 'name' => __( 'Forwarding headers', 'loyal-security' ), 'value' => (string) $row['proxy_headers'] );
			}
		}
		if ( $ctx ) {
			$data[] = array( 'name' => __( 'Details', 'loyal-security' ), 'value' => mb_substr( (string) wp_json_encode( $ctx ), 0, 2000 ) );
		}

		return array(
			'group_id'          => 'loyalsec-events',
			'group_label'       => __( 'Loyal Security: security log', 'loyal-security' ),
			'group_description' => __( 'Events recorded by the security plugin that name this account, user name or email address.', 'loyal-security' ),
			'item_id'           => 'loyalsec-event-' . (int) $row['id'],
			'data'              => $data,
		);
	}

	/**
	 * The login names and addresses an attempt can be matched by: the person's own, minus any that is another account's
	 * login name (an account whose login is `alice@x.test` is not Alice, whose address that is): those attempts are not
	 * the person's.
	 *
	 * @param array{email:string, user_id:int, login:string} $s Subject.
	 * @return string[] One or two.
	 */
	private static function attempt_identifiers( array $s ): array {
		$out = array();
		foreach ( self::identifiers( $s ) as $ident ) {
			$owner = function_exists( 'get_user_by' ) ? get_user_by( 'login', $ident ) : false;
			if ( $owner && (int) $owner->ID !== $s['user_id'] ) {
				continue;
			}
			$out[] = $ident;
		}
		return $out;
	}

	/**
	 * Sign-in attempts made with the person's user name or email address, one page.
	 *
	 * @param string $email_address Address of the request.
	 * @param int    $page          1-based page.
	 * @return array{data:array<int, array<string, mixed>>, done:bool}
	 */
	public static function export_login_attempts( $email_address, $page = 1 ): array {
		global $wpdb;

		$s      = self::subject( (string) $email_address );
		$idents = self::attempt_identifiers( $s );
		if ( ! $idents ) {
			return array( 'data' => array(), 'done' => true );
		}
		$first  = $idents[0];
		$second = $idents[1] ?? $idents[0];
		$lower  = array_map( 'strtolower', self::identifiers( $s ) );

		$res   = self::page_rows(
			static function ( int $after, int $limit, int $offset ) use ( $wpdb, $first, $second ): array {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-off privacy-tool read of the plugin's own table.
				$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT id, ip, username, success, created_at FROM %i WHERE id > %d AND username IN ( %s, %s ) ORDER BY id ASC LIMIT %d OFFSET %d', $wpdb->prefix . 'loyalsec_login_attempts', $after, $first, $second, $limit, $offset ), ARRAY_A );
				return is_array( $rows ) ? $rows : array();
			},
			'attempts|' . strtolower( $s['email'] ),
			(int) $page,
			self::EXPORT_PAGE_SIZE
		);
		$items = array();
		foreach ( $res['rows'] as $row ) {
			// A successful sign-in has the person's own address only when it was typed as their login or address (or they have
			// no account, so there is no other owner of the name); a failed one may be a stranger's.
			$ok   = (int) $row['success'] > 0 && ( $s['user_id'] < 1 || in_array( strtolower( (string) $row['username'] ), $lower, true ) );
			$data = array(
				array( 'name' => __( 'Date (UTC)', 'loyal-security' ), 'value' => (string) $row['created_at'] ),
				array( 'name' => __( 'User name or email address used', 'loyal-security' ), 'value' => (string) $row['username'] ),
			);
			if ( $ok ) {
				$data[] = array( 'name' => __( 'IP address', 'loyal-security' ), 'value' => (string) $row['ip'] );
				$data[] = array( 'name' => __( 'Result', 'loyal-security' ), 'value' => __( 'Signed in', 'loyal-security' ) );
			} else {
				// Anyone can type another person's user name: the sender of a failed attempt may be a stranger.
				$data[] = array( 'name' => __( 'Result', 'loyal-security' ), 'value' => __( 'Failed. The sender may not have been you, so its IP address is not shown.', 'loyal-security' ) );
			}
			$items[] = array(
				'group_id'          => 'loyalsec-login-attempts',
				'group_label'       => __( 'Loyal Security: sign-in attempts', 'loyal-security' ),
				'group_description' => __( 'Attempts to sign in to this site with this user name or email address.', 'loyal-security' ),
				'item_id'           => 'loyalsec-attempt-' . (int) $row['id'],
				'data'              => $data,
			);
		}
		return array( 'data' => $items, 'done' => ! $res['more'] );
	}
	/**
	 * Alerts that were sent to the person's address, one page.
	 *
	 * @param string $email_address Address of the request.
	 * @param int    $page          1-based page.
	 * @return array{data:array<int, array<string, mixed>>, done:bool}
	 */
	public static function export_notifications( $email_address, $page = 1 ): array {
		global $wpdb;

		$s = self::subject( (string) $email_address );
		if ( '' === $s['email'] ) {
			return array( 'data' => array(), 'done' => true );
		}

		$like  = '%' . $wpdb->esc_like( $s['email'] ) . '%';
		$res   = self::page_rows(
			static function ( int $after, int $limit, int $offset ) use ( $wpdb, $like ): array {
				// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-off privacy-tool read of the plugin's own table.
				$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT id, event_type, channel, recipient, subject, status, created_at FROM %i WHERE id > %d AND recipient LIKE %s ORDER BY id ASC LIMIT %d OFFSET %d', $wpdb->prefix . 'loyalsec_notifications', $after, $like, $limit, $offset ), ARRAY_A );
				return is_array( $rows ) ? $rows : array();
			},
			'notifications|' . strtolower( $s['email'] ),
			(int) $page,
			self::EXPORT_PAGE_SIZE
		);
		$items = array();
		foreach ( 1 === max( 1, (int) $page ) ? self::waiting_alerts_of( $s ) : array() as $row ) {
			$items[] = array(
				'group_id'          => 'loyalsec-outbox',
				'group_label'       => __( 'Loyal Security: alerts waiting to be sent', 'loyal-security' ),
				'group_description' => __( 'Security alerts about you that are held back to be emailed together.', 'loyal-security' ),
				'item_id'           => 'loyalsec-outbox-' . (int) $row['id'],
				'data'              => array(
					array( 'name' => __( 'Date (UTC)', 'loyal-security' ), 'value' => (string) $row['first_at'] ),
					array( 'name' => __( 'Alert', 'loyal-security' ), 'value' => (string) $row['event_type'] ),
					array( 'name' => __( 'Details', 'loyal-security' ), 'value' => empty( $row['about'] ) ? '' : (string) $row['detail'] ),
					array( 'name' => __( 'IP address', 'loyal-security' ), 'value' => empty( $row['about'] ) ? '' : (string) $row['ip'] ),
				),
			);
		}
		foreach ( 1 === max( 1, (int) $page ) ? self::recipient_entries_of( $s['email'] ) : array() as $entry ) {
			$items[] = array(
				'group_id'          => 'loyalsec-recipient',
				'group_label'       => __( 'Loyal Security: alert recipient', 'loyal-security' ),
				'group_description' => __( 'This address is set to receive the site\'s security alerts.', 'loyal-security' ),
				'item_id'           => 'loyalsec-recipient-' . $entry['id'],
				'data'              => array(
					array( 'name' => __( 'Receives', 'loyal-security' ), 'value' => implode( ', ', $entry['levels'] ) ),
					array( 'name' => __( 'Categories', 'loyal-security' ), 'value' => $entry['categories'] ? implode( ', ', $entry['categories'] ) : __( 'All', 'loyal-security' ) ),
				),
			);
		}
		foreach ( 1 === max( 1, (int) $page ) ? self::rules_naming( $s ) : array() as $rule ) {
			$items[] = array(
				'group_id'          => 'loyalsec-notification-rules',
				'group_label'       => __( 'Loyal Security: notification rules', 'loyal-security' ),
				'group_description' => __( 'Rules an administrator wrote about which alerts are sent, that name you.', 'loyal-security' ),
				'item_id'           => 'loyalsec-notification-rule-' . $rule['id'],
				'data'              => array(
					array( 'name' => __( 'Rule', 'loyal-security' ), 'value' => (string) $rule['name'] ),
					array( 'name' => __( 'User names in its condition', 'loyal-security' ), 'value' => implode( ', ', (array) ( $rule['if']['account']['users'] ?? array() ) ) ),
					array( 'name' => __( 'Subject', 'loyal-security' ), 'value' => (string) $rule['then']['subject'] ),
					array( 'name' => __( 'Note', 'loyal-security' ), 'value' => (string) $rule['then']['note'] ),
				),
			);
		}
		foreach ( $res['rows'] as $row ) {
			// The SQL only narrowed it down: joe@x.com also matches mrjoe@x.com. Only a whole address is the person's.
			if ( ! self::recipient_matches( (string) $row['recipient'], $s['email'] ) ) {
				continue;
			}
			$items[] = array(
				'group_id'          => 'loyalsec-notifications',
				'group_label'       => __( 'Loyal Security: alerts sent', 'loyal-security' ),
				'group_description' => __( 'Security alerts the plugin sent to this email address.', 'loyal-security' ),
				'item_id'           => 'loyalsec-notification-' . (int) $row['id'],
				'data'              => array(
					array( 'name' => __( 'Date (UTC)', 'loyal-security' ), 'value' => (string) $row['created_at'] ),
					array( 'name' => __( 'Alert', 'loyal-security' ), 'value' => (string) $row['event_type'] ),
					array( 'name' => __( 'Subject', 'loyal-security' ), 'value' => (string) $row['subject'] ),
					array( 'name' => __( 'Sent to', 'loyal-security' ), 'value' => (string) $row['recipient'] ),
					array( 'name' => __( 'Status', 'loyal-security' ), 'value' => (string) $row['status'] ),
				),
			);
		}
		return array( 'data' => $items, 'done' => ! $res['more'] );
	}

	/**
	 * What the plugin keeps against the person's account: two-factor status (never the secret or the codes), passkeys
	 * (name and dates, never the key), trusted devices, last activity and the consent for bypass reports. One page.
	 *
	 * @param string $email_address Address of the request.
	 * @param int    $page          Unused (everything fits one page).
	 * @return array{data:array<int, array<string, mixed>>, done:bool}
	 */
	public static function export_account( $email_address, $page = 1 ): array {
		global $wpdb;
		unset( $page );

		$s = self::subject( (string) $email_address );
		if ( $s['user_id'] < 1 ) {
			return array( 'data' => array(), 'done' => true );
		}
		$uid = $s['user_id'];

		$data = array();

		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-off privacy-tool read of the plugin's own table.
		$twofa = $wpdb->get_row( $wpdb->prepare( 'SELECT enabled, backup_codes, confirmed_at, last_used FROM %i WHERE user_id = %d', $wpdb->prefix . 'loyalsec_twofa', $uid ), ARRAY_A );
		if ( is_array( $twofa ) ) {
			$codes  = json_decode( (string) ( $twofa['backup_codes'] ?? '' ), true );
			$data[] = array( 'name' => __( 'Two-factor sign-in', 'loyal-security' ), 'value' => (int) $twofa['enabled'] ? __( 'Turned on', 'loyal-security' ) : __( 'Set-up not finished', 'loyal-security' ) );
			if ( ! empty( $twofa['confirmed_at'] ) ) {
				$data[] = array( 'name' => __( 'Two-factor turned on (UTC)', 'loyal-security' ), 'value' => (string) $twofa['confirmed_at'] );
			}
			if ( is_array( $codes ) ) {
				$data[] = array( 'name' => __( 'Unused backup codes', 'loyal-security' ), 'value' => (string) count( $codes ) );
			}
			if ( (int) $twofa['last_used'] > 0 ) {
				$data[] = array( 'name' => __( 'Two-factor last used (UTC)', 'loyal-security' ), 'value' => gmdate( 'Y-m-d H:i:s', (int) $twofa['last_used'] ) );
			}
		}

		$passkeys = get_user_meta( $uid, self::META_PASSKEYS, true );
		foreach ( is_array( $passkeys ) ? $passkeys : array() as $key ) {
			if ( ! is_array( $key ) ) {
				continue;
			}
			$line = (string) ( $key['label'] ?? '' ) . ' - ' . gmdate( 'Y-m-d H:i:s', (int) ( $key['created_at'] ?? 0 ) );
			if ( (int) ( $key['last_used_at'] ?? 0 ) > 0 ) {
				$line .= ' - ' . gmdate( 'Y-m-d H:i:s', (int) $key['last_used_at'] );
			}
			$data[] = array( 'name' => __( 'Passkey (name, registered, last used, UTC)', 'loyal-security' ), 'value' => $line );
		}

		$devices = get_user_meta( $uid, self::META_DEVICES, true );
		foreach ( is_array( $devices ) ? $devices : array() as $device ) {
			if ( ! is_array( $device ) ) {
				continue;
			}
			$data[] = array(
				'name'  => __( 'Trusted device (browser, trusted from, trusted until, UTC)', 'loyal-security' ),
				'value' => (string) ( $device['user_agent'] ?? '' ) . ' - ' . gmdate( 'Y-m-d H:i:s', (int) ( $device['issued_at'] ?? 0 ) ) . ' - ' . gmdate( 'Y-m-d H:i:s', (int) ( $device['expires_at'] ?? 0 ) ),
			);
		}

		$activity = (int) get_user_meta( $uid, self::META_ACTIVITY, true );
		if ( $activity > 0 ) {
			$data[] = array( 'name' => __( 'Last activity seen (UTC)', 'loyal-security' ), 'value' => gmdate( 'Y-m-d H:i:s', $activity ) );
		}

		$consent = get_option( self::CONSENT_OPTION, array() );
		if ( is_array( $consent ) && ! empty( $consent['given'] ) && (int) ( $consent['user_id'] ?? 0 ) === $uid ) {
			$data[] = array(
				'name'  => __( 'Agreed to anonymous firewall-bypass reports (UTC)', 'loyal-security' ),
				'value' => (int) ( $consent['timestamp'] ?? 0 ) > 0 ? gmdate( 'Y-m-d H:i:s', (int) $consent['timestamp'] ) : __( 'Yes', 'loyal-security' ),
			);
		}

		if ( ! $data ) {
			return array( 'data' => array(), 'done' => true );
		}
		return array(
			'data' => array(
				array(
					'group_id'          => 'loyalsec-account',
					'group_label'       => __( 'Loyal Security: sign-in protection', 'loyal-security' ),
					'group_description' => __( 'What the security plugin keeps against this account.', 'loyal-security' ),
					'item_id'           => 'loyalsec-account-' . $uid,
					'data'              => $data,
				),
			),
			'done' => true,
		);
	}

	/* ------------------------------------------------------------------ */
	/* Eraser                                                               */
	/* ------------------------------------------------------------------ */

	/**
	 * Anonymise, delete or keep what the plugin holds about the person (see the table in the class comment). Called page
	 * by page until it answers `done`: every call changes at most one batch per table and the next call finds what is
	 * left (changed rows no longer match), so it needs no state of its own beyond running totals for the audit entry.
	 *
	 * @param string $email_address Address of the request.
	 * @param int    $page          1-based page (not needed: the work found is the cursor).
	 * @return array{items_removed:bool, items_retained:bool, messages:string[], done:bool}
	 */
	public static function erase( $email_address, $page = 1 ): array {
		unset( $page );

		$s = self::subject( (string) $email_address );
		if ( '' === $s['email'] ) {
			return array( 'items_removed' => false, 'items_retained' => false, 'messages' => array(), 'done' => true );
		}

		/**
		 * Filters how many rows of each table one step of the personal-data eraser changes (20 to 2000).
		 *
		 * @since 1.6.2
		 *
		 * @param int $batch Default 200.
		 */
		$batch = max( 20, min( 2000, (int) apply_filters( 'loyalsec_privacy_erase_batch', self::ERASE_BATCH ) ) );

		$ref   = self::subject_ref( $s['email'] );
		$state = self::state( $ref );

		// Pro anchors the audit-log entries off-site and has to be told before one is anonymised. A Pro that cannot be told
		// (older than 1.11.5) would take the change for tampering, so the entries wait; everything else is erased now.
		$held_back = self::events_held_back_by_pro();

		$step = array(
			'events'        => $held_back ? array( 'found' => 0, 'changed' => 0, 'failed' => 0, 'last' => $state['events_after'], 'unread' => 0 ) : self::erase_events( $s, $batch, $ref, $state['events_after'] ),
			'attempts'      => self::erase_login_attempts( $s, $batch ),
			'notifications' => self::erase_notifications( $s, $batch, $state['notif_after'] ),
		);
		$state = self::add_totals( $ref, $state, $step );

		self::erase_from_rules( $s );

		// The note that mail to this address failed.
		$failing = (array) get_option( 'loyalsec_mail_failing', array() );
		if ( isset( $failing[ strtolower( $s['email'] ) ] ) ) {
			unset( $failing[ strtolower( $s['email'] ) ] );
			update_option( 'loyalsec_mail_failing', $failing, false );
		}

		$more = false;
		foreach ( $step as $n ) {
			$more = $more || $n['found'] >= $batch;
		}
		// A row that cannot be written would be found again by every step: stop and say so instead of going round forever.
		if ( $more && 0 === $state['failed'] ) {
			return array( 'items_removed' => $state['events'] + $state['attempts'] + $state['notifications'] > 0, 'items_retained' => false, 'messages' => array(), 'done' => false );
		}

		// Everything matching has been dealt with: the account's own data, then the record of the erasure.
		$meta     = array( 'passkeys' => 0, 'devices' => 0, 'activity' => 0 );
		$messages = array();
		if ( $s['user_id'] > 0 ) {
			if ( ! is_multisite() || is_main_site() ) {
				$meta = self::erase_user_meta( $s['user_id'] );
			} else {
				$messages[] = __( 'Passkeys and trusted devices belong to the whole network. They are removed when this request is processed on the main site.', 'loyal-security' );
			}
		}

		$removed    = $state['events'] + $state['attempts'] + $state['notifications'] > 0 || array_sum( $meta ) > 0;
		$incomplete = $state['failed'] > 0 || $held_back;
		$retained   = $incomplete || self::keeps_account_data( $s );
		$state['held_back'] = $held_back ? 1 : 0;

		if ( $held_back ) {
			$messages[] = __( 'Loyal Security Pro is older than this version supports: update Loyal Security Pro, then create a new erasure request for this address to finish the log entries. The security log entries about this person were left as they were.', 'loyal-security' );
		}
		$unread = (int) ( $step['events']['unread'] ?? 0 );
		if ( $unread > 0 ) {
			$messages[] = __( 'The security log could not be searched because the database returned an error, so entries about this person may still be there, unchanged. Create a new erasure request for this address, and ask the site\'s host if it keeps failing.', 'loyal-security' );
		}
		if ( $state['failed'] > $unread ) {
			$messages[] = __( 'Some entries could not be changed because the database refused the change. They were left as they were. Create a new erasure request for this address, and ask the site\'s host if it keeps failing.', 'loyal-security' );
		}
		if ( $state['events'] > 0 ) {
			$messages[] = __( 'Security log entries about this person were anonymised: the IP address and browser details were reduced or removed, and the account, user name and email address were replaced. The entries stay as a record of what happened on the site.', 'loyal-security' );
		}
		$messages[] = sprintf(
			/* translators: %d: how many comments are looked at (50). */
			__( 'Log entries about a suspicious comment are found through the comments of this address that still exist, and only for the most recent %d of them.', 'loyal-security' ),
			self::MAX_COMMENTS
		);
		if ( $state['attempts'] > 0 ) {
			$messages[] = __( 'Sign-in attempts made with this user name or email address were deleted.', 'loyal-security' );
		}
		if ( $state['notifications'] > 0 ) {
			$messages[] = __( 'The email address was removed from the history of alerts the plugin sent.', 'loyal-security' );
		}
		if ( array_sum( $meta ) > 0 ) {
			$messages[] = __( 'Passkeys, trusted devices and the last-activity record of this account were deleted.', 'loyal-security' );
		}
		$messages[] = __( 'Kept on purpose: blocked IP addresses and the firewall\'s short-lived request records (they hold an IP address only and cannot be matched to a person by an email address; temporary blocks end by themselves and an administrator can remove any block under Firewall), the two-factor settings of the account (they protect it, and are removed when two-factor is turned off or the account is deleted), the addresses of administrators the firewall remembers as allowed (they expire by themselves, and an administrator can remove them under Firewall), and settings an administrator chose (for example alert recipients).', 'loyal-security' );
		$messages[] = __( 'Not changed, because they are not tied to an email address and cannot be searched for one: Live Traffic (the latest requests to the site, each with the address requested including its query string, the visitor\'s IP address and the page they came from, in a private file where older ones are overwritten), the private file of suspicious requests that were let through (kept for firewall-bypass reports, each with its IP address, address, parameters and body, when that is turned on), and the record of the administrator\'s consent to bypass reports (their user ID and the date, kept as the proof of it).', 'loyal-security' );
		$messages[] = __( 'Not covered: copies of the security log that Pro keeps outside this site are not changed by this tool and have to be handled where they are stored.', 'loyal-security' );

		self::record_erasure( $ref, $state, $meta );
		delete_transient( self::TOTALS_PREFIX . md5( $ref ) );
		delete_transient( self::CURSOR_PREFIX . md5( 'events|' . strtolower( $s['email'] ) ) );

		return array( 'items_removed' => $removed, 'items_retained' => $retained, 'messages' => $messages, 'done' => true );
	}
	/**
	 * Whether the audit-log entries have to wait: Loyal Security Pro is active, does not announce that it recognises an
	 * erased entry (see {@see ProStatus::CAP_ERASURE_TOMBSTONES}) and has an audit chain to protect. Without Pro, with a Pro
	 * that does, or with the chain off (the default), nothing waits.
	 * The entries are the only thing Pro anchors; every other table is the free plugin's own.
	 */
	private static function events_held_back_by_pro(): bool {
		if ( ! class_exists( ProStatus::class ) || ! method_exists( ProStatus::class, 'holds_back_erasure' ) ) {
			return false;
		}
		return ( new ProStatus() )->holds_back_erasure();
	}

	/**
	 * Anonymise one batch of audit entries about the person. An entry is skipped only when it already carries this
	 * person's ref in its marker. Batches move on by id, so an entry that cannot be changed is not read again.
	 *
	 * @param array{email:string, user_id:int, login:string} $s     Subject.
	 * @param int                                            $batch Most entries to change.
	 * @param string                                         $ref   {@see PersonalData::subject_ref()}.
	 * @param int                                            $after Last entry id looked at in the step before.
	 * @return array{found:int, changed:int, failed:int, last:int, unread:int} unread: 1 when the search for entries failed.
	 */
	private static function erase_events( array $s, int $batch, string $ref, int $after ): array {
		global $wpdb;

		$out = array( 'found' => 0, 'changed' => 0, 'failed' => 0, 'last' => $after, 'unread' => 0 );
		try {
			$rows = self::events_rows( $s, $after, $batch, 0, $ref );
		} catch ( \RuntimeException $e ) {
			unset( $e );
			// The search itself failed (the database answered with an error): nothing was looked at, so this is not "nothing found".
			$out['failed'] = 1;
			$out['unread'] = 1;
			return $out;
		}

		$table        = $wpdb->prefix . 'loyalsec_events';
		$out['found'] = count( $rows );
		foreach ( $rows as $row ) {
			$out['last'] = (int) $row['id'];
			/**
			 * Fires before an audit entry is anonymised for a person, while it still has its original content (once per
			 * entry and person, not per batch). Pro's audit chain uses it to tell this change from tampering.
			 *
			 * @since 1.6.2
			 *
			 * @param int    $row_id      Row id in the events table.
			 * @param string $subject_ref Short code of the person ({@see PersonalData::subject_ref()}).
			 */
			do_action( self::BEFORE_ANONYMISE_ACTION, (int) $row['id'], $ref );

			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- anonymising one audit row of the plugin's own table.
			if ( false !== $wpdb->update( $table, self::anonymised_event( $row, $s ), array( 'id' => (int) $row['id'] ) ) ) {
				++$out['changed'];
			} else {
				++$out['failed'];
				/**
				 * Fires when the change announced by the before-action could not be written: the entry is as it was.
				 *
				 * @since 1.6.2
				 *
				 * @param int    $row_id      Row id in the events table.
				 * @param string $subject_ref Short code of the person.
				 */
				do_action( self::FAILED_ACTION, (int) $row['id'], $ref );
			}
		}
		return $out;
	}
	/**
	 * The columns of an audit entry after anonymisation. The IP address, browser, query string and forwarding headers
	 * only change when the request was the person's own; the person's id, user name and address inside the details
	 * always do. The entry is marked with {@see PersonalData::ERASED_MARK}.
	 *
	 * @param array<string, mixed>                           $row Entry.
	 * @param array{email:string, user_id:int, login:string} $s   Subject.
	 * @return array<string, mixed> Columns to write.
	 */
	public static function anonymised_event( array $row, array $s ): array {
		$ctx = json_decode( (string) ( $row['context'] ?? '' ), true );
		$ctx = is_array( $ctx ) ? $ctx : array();
		// A failed sign-in with this name may be the person's own or a stranger's: its address is cut to a network address
		// either way (see STRANGER_EVENTS).
		$own = self::is_own_request( $row, $s ) || self::is_stranger_attempt( $row );

		$out = array();
		if ( $own ) {
			$out['ip']            = self::anonymise_ip( (string) ( $row['ip'] ?? '' ) );
			$out['user_agent']    = '';
			$out['request_uri']   = self::strip_query( (string) ( $row['request_uri'] ?? '' ) );
			$out['proxy_headers'] = null;
		}
		if ( $s['user_id'] > 0 && (int) ( $row['user_id'] ?? 0 ) === $s['user_id'] ) {
			$out['user_id'] = 0;
		}

		$ctx = self::scrub_context( $ctx, $s, $own );
		if ( $own && EventCatalog::COMMENT_SUSPICIOUS === (string) ( $row['event_type'] ?? '' ) && isset( $ctx['url'] ) ) {
			$ctx['url'] = self::ERASED_TEXT; // The commenter's own web address.
		}
		$refs = self::erased_refs( $ctx );
		$ref  = self::subject_ref( $s['email'] );
		if ( ! in_array( $ref, $refs, true ) ) {
			$refs[] = $ref;
		}
		$ctx[ self::ERASED_MARK ] = $refs;
		$out['context']           = wp_json_encode( $ctx );
		return $out;
	}

	/**
	 * Replace the person's identifiers inside an entry's details.
	 *
	 * @param array<string, mixed>                           $ctx Details.
	 * @param array{email:string, user_id:int, login:string} $s   Subject.
	 * @param bool                                           $own Whether the request was the person's own (their IP address is then anonymised too).
	 * @return array<string, mixed>
	 */
	public static function scrub_context( array $ctx, array $s, bool $own ): array {
		$idents = array_map( 'strtolower', self::identifiers( $s ) );
		foreach ( $ctx as $key => $value ) {
			if ( in_array( $key, self::IDENT_KEYS, true ) && is_string( $value ) && in_array( strtolower( $value ), $idents, true ) ) {
				$ctx[ $key ] = self::ERASED_TEXT;
			} elseif ( in_array( $key, self::USER_ID_KEYS, true ) && $s['user_id'] > 0 && is_numeric( $value ) && (int) $value === $s['user_id'] ) {
				$ctx[ $key ] = 0;
			} elseif ( 'ip' === $key && $own && is_string( $value ) ) {
				$ctx[ $key ] = self::anonymise_ip( $value );
			} elseif ( ( 'to' === $key || 'address' === $key ) && '' !== $s['email'] ) {
				$ctx[ $key ] = self::scrub_recipients( $value, $s['email'] );
			} elseif ( is_array( $value ) ) {
				// Details nested one level down name the person the same way (an entry is found by the same test).
				$ctx[ $key ] = self::scrub_context( $value, $s, false );
			}
		}
		return $ctx;
	}

	/**
	 * The person's address replaced, as a whole address, inside a recipient value: a string (one address or a list) or an
	 * array of them.
	 *
	 * @param mixed  $value Recipient value of an entry's details.
	 * @param string $email Address.
	 * @return mixed
	 */
	private static function scrub_recipients( $value, string $email ) {
		if ( is_string( $value ) ) {
			return self::replace_recipient( $value, $email );
		}
		if ( is_array( $value ) ) {
			foreach ( $value as $k => $v ) {
				$value[ $k ] = is_string( $v ) || is_array( $v ) ? self::scrub_recipients( $v, $email ) : $v;
			}
		}
		return $value;
	}

	/**
	 * An IP address with its host part removed: the last number of an IPv4 address, everything after the first 48 bits
	 * of an IPv6 address. Anything that is not an IP address becomes empty.
	 *
	 * @param string $ip Address.
	 */
	public static function anonymise_ip( string $ip ): string {
		if ( false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return '';
		}
		$bin = inet_pton( $ip );
		if ( false === $bin ) {
			return '';
		}
		if ( 16 === strlen( $bin ) && 0 === strncmp( $bin, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12 ) ) {
			$bin = substr( $bin, 12 ); // IPv4 written as IPv6.
		}
		if ( 4 === strlen( $bin ) ) {
			$bin[3] = "\0";
			return (string) inet_ntop( $bin );
		}
		return (string) inet_ntop( substr( $bin, 0, 6 ) . str_repeat( "\0", 10 ) );
	}

	/**
	 * A request address without its query string (where a name, an address or a token may be).
	 *
	 * @param string $uri Request address.
	 */
	public static function strip_query( string $uri ): string {
		$pos = strpos( $uri, '?' );
		return false === $pos ? $uri : substr( $uri, 0, $pos );
	}

	/**
	 * Delete one batch of sign-in attempts made with the person's user name or address (not one made with a name that is
	 * another account's login).
	 *
	 * @param array{email:string, user_id:int, login:string} $s     Subject.
	 * @param int                                            $batch Most rows to delete.
	 * @return array{found:int, changed:int, failed:int}
	 */
	private static function erase_login_attempts( array $s, int $batch ): array {
		global $wpdb;

		$out    = array( 'found' => 0, 'changed' => 0, 'failed' => 0 );
		$idents = self::attempt_identifiers( $s );
		if ( ! $idents ) {
			return $out;
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-off privacy-tool delete in the plugin's own table.
		$deleted = $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE username IN ( %s, %s ) ORDER BY id ASC LIMIT %d', $wpdb->prefix . 'loyalsec_login_attempts', $idents[0], $idents[1] ?? $idents[0], $batch ) );
		if ( false === $deleted ) {
			$out['failed'] = 1;
		} else {
			$out['found']   = (int) $deleted;
			$out['changed'] = (int) $deleted;
		}
		return $out;
	}
	/**
	 * Whether a recipient field (one address, or several separated by commas, semicolons or spaces, each possibly written
	 * `Name <address>`) holds exactly this address. Compared as whole addresses, case-insensitively: joe@x.com is not
	 * mrjoe@x.com or joe@x.com.au.
	 *
	 * @param string $recipients Recipient field.
	 * @param string $email      Address.
	 */
	public static function recipient_matches( string $recipients, string $email ): bool {
		$email = trim( $email );
		if ( '' === $email ) {
			return false;
		}
		foreach ( preg_split( '/[,;\s]+/', $recipients, -1, PREG_SPLIT_NO_EMPTY ) ?: array() as $token ) {
			if ( 0 === strcasecmp( trim( $token, "<>\"'" ), $email ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * The recipient field with the person's address replaced, whole addresses only.
	 *
	 * @param string $recipients Recipient field.
	 * @param string $email      Address.
	 */
	public static function replace_recipient( string $recipients, string $email ): string {
		// `Bob Jones <bob@x.test>` and `"Jones, Bob" <bob@x.test>`: the name goes with the address, it names the person too.
		$named = preg_replace( '/(^|[,;\r\n])([ \t]*)(?:"[^"]*"|[^,;<>"@\r\n]*?)[ \t]*<\s*' . preg_quote( trim( $email ), '/' ) . '\s*>/i', '$1$2<' . self::ERASED_TEXT . '>', $recipients );
		$recipients = is_string( $named ) ? $named : $recipients;

		$parts = preg_split( '/([,;\s]+)/', $recipients, -1, PREG_SPLIT_DELIM_CAPTURE );
		if ( ! is_array( $parts ) ) {
			return $recipients;
		}
		foreach ( $parts as $i => $part ) {
			if ( '' !== $part && self::recipient_matches( $part, $email ) ) {
				$parts[ $i ] = str_ireplace( trim( $email ), self::ERASED_TEXT, $part );
			}
		}
		return implode( '', $parts );
	}

	/**
	 * Replace the person's address in one batch of notification-history rows. The SQL only narrows the rows down (a
	 * substring match); an address that merely contains this one is left alone. Rows that were narrowed down but are not
	 * the person's stay as they are, so the batch moves on by id and not by "what is left".
	 *
	 * @param array{email:string, user_id:int, login:string} $s     Subject.
	 * @param int                                            $batch Most rows to look at.
	 * @param int                                            $after Last row id looked at in the step before.
	 * @return array{found:int, changed:int, failed:int, last:int}
	 */
	private static function erase_notifications( array $s, int $batch, int $after ): array {
		global $wpdb;

		$out = array( 'found' => 0, 'changed' => 0, 'failed' => 0, 'last' => $after );
		if ( '' === $s['email'] ) {
			return $out;
		}
		foreach ( self::waiting_alerts_of( $s ) as $row ) {
			// A row only addressed to the person is about somebody else: the address goes, what it says stays.
			$values = empty( $row['about'] ) ? array() : array( 'user_id' => 0, 'ip' => '', 'detail' => '' );
			if ( ! empty( $row['addressed'] ) ) {
				$values['recipient'] = '';
			}
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own table.
			if ( false !== $wpdb->update( $wpdb->prefix . 'loyalsec_outbox', $values, array( 'id' => (int) $row['id'] ) ) ) {
				++$out['changed'];
			} else {
				++$out['failed'];
			}
		}
		$table = $wpdb->prefix . 'loyalsec_notifications';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-off privacy-tool read of the plugin's own table.
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT id, recipient FROM %i WHERE id > %d AND recipient LIKE %s ORDER BY id ASC LIMIT %d', $table, $after, '%' . $wpdb->esc_like( $s['email'] ) . '%', $batch ), ARRAY_A );

		if ( ! is_array( $rows ) || '' !== (string) $wpdb->last_error ) {
			++$out['failed']; // The search failed: nothing was looked at, which is not "nothing found".
			return $out;
		}
		foreach ( $rows as $row ) {
			++$out['found'];
			$out['last'] = (int) $row['id'];
			if ( ! self::recipient_matches( (string) $row['recipient'], $s['email'] ) ) {
				continue;
			}
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- anonymising one history row of the plugin's own table.
			if ( false !== $wpdb->update( $table, array( 'recipient' => self::replace_recipient( (string) $row['recipient'], $s['email'] ) ), array( 'id' => (int) $row['id'] ) ) ) {
				++$out['changed'];
			} else {
				++$out['failed'];
			}
		}
		return $out;
	}
	/**
	 * Held alerts that are about this person. The table is small (bounded), so it is read in one go.
	 *
	 * @param array{email:string, user_id:int, login:string} $s Subject.
	 * @return array<int, array<string, mixed>>
	 */
	private static function waiting_alerts_of( array $s ): array {
		global $wpdb;

		$quiet = $wpdb->suppress_errors( true ); // The table does not exist until the database upgrade has run.
		$rows  = $wpdb->get_results( $wpdb->prepare( 'SELECT * FROM %i ORDER BY id ASC LIMIT %d', $wpdb->prefix . 'loyalsec_outbox', 2000 ), ARRAY_A ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-off privacy-tool read of the plugin's own table.
		$wpdb->suppress_errors( $quiet );

		$names = array_filter( array( (string) $s['email'], (string) ( $s['login'] ?? '' ) ) );
		$out   = array();
		foreach ( (array) $rows as $row ) {
			$mine = $s['user_id'] > 0 && (int) $row['user_id'] === $s['user_id'];
			foreach ( $names as $name ) {
				// Whole names only: joe is not mrjoe or joe@example.org.
				$mine = $mine || 1 === preg_match( '/(?<![\w.@+-])' . preg_quote( $name, '/' ) . '(?![\w@+-]|\.\w)/iu', (string) $row['detail'] );
			}
			// Alerts that are waiting to be sent to the person's address.
			$addressed = '' !== (string) $s['email'] && 0 === strcasecmp( (string) ( $row['recipient'] ?? '' ), (string) $s['email'] );
			if ( $mine || $addressed ) {
				$row['about']     = $mine;
				$row['addressed'] = $addressed;
				$out[]            = $row;
			}
		}
		return $out;
	}

	/** Whether a text holds one of the names as a whole: joe is not mrjoe or joe@example.org. */
	private static function mentions( string $text, array $s ): bool {
		foreach ( self::identifiers( $s ) as $name ) {
			if ( 1 === preg_match( '/(?<![\w.@+-])' . preg_quote( $name, '/' ) . '(?![\w@+-]|\.\w)/iu', $text ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Notification rules that name the person, in a condition or in their wording.
	 *
	 * @param array{email:string, user_id:int, login:string} $s Subject.
	 * @return array<int, array<string, mixed>>
	 */
	private static function rules_naming( array $s ): array {
		if ( ! class_exists( \LoyalSecurity\Modules\Notifications\RuleStore::class ) ) {
			return array();
		}
		$out   = array();
		$names = array_map( 'strtolower', self::identifiers( $s ) );
		foreach ( \LoyalSecurity\Modules\Notifications\RuleStore::read()['rules'] as $rule ) {
			$users = array_map( 'strtolower', (array) ( $rule['if']['account']['users'] ?? array() ) );
			if ( array_intersect( $users, $names ) || self::mentions( $rule['name'] . ' ' . $rule['then']['subject'] . ' ' . $rule['then']['note'], $s ) ) {
				$out[] = $rule;
			}
		}
		return $out;
	}

	/**
	 * Take the person's names out of the notification rules. A rule whose user condition would be left empty is switched
	 * off rather than left to apply to everybody.
	 *
	 * @param array{email:string, user_id:int, login:string} $s Subject.
	 */
	private static function erase_from_rules( array $s ): void {
		$named = array_column( self::rules_naming( $s ), 'id' );
		if ( ! $named ) {
			return;
		}
		$stored = \LoyalSecurity\Modules\Notifications\RuleStore::read();
		$names  = array_map( 'strtolower', self::identifiers( $s ) );
		$rules  = $stored['rules'];
		foreach ( $rules as $i => $rule ) {
			if ( ! in_array( $rule['id'], $named, true ) ) {
				continue;
			}
			if ( ! empty( $rule['if']['account'] ) ) {
				$users = array_values(
					array_filter(
						$rule['if']['account']['users'],
						static function ( $user ) use ( $names ) {
							return ! in_array( strtolower( (string) $user ), $names, true );
						}
					)
				);
				if ( $users !== $rule['if']['account']['users'] ) {
					$rules[ $i ]['if']['account']['users'] = $users;
					if ( ! $users && ! $rule['if']['account']['roles'] ) {
						$rules[ $i ]['if']['account'] = null;
						$rules[ $i ]['on']            = false;
					}
				}
			}
			foreach ( self::identifiers( $s ) as $name ) {
				$pattern             = '/(?<![\w.@+-])' . preg_quote( $name, '/' ) . '(?![\w@+-]|\.\w)/iu';
				$rules[ $i ]['name'] = (string) preg_replace( $pattern, '[removed]', $rules[ $i ]['name'] );
				foreach ( array( 'subject', 'note' ) as $key ) {
					$rules[ $i ]['then'][ $key ] = (string) preg_replace( $pattern, '[removed]', $rules[ $i ]['then'][ $key ] );
				}
			}
		}
		\LoyalSecurity\Modules\Notifications\RuleStore::save( $rules, $stored['rev'], true );
	}

	/**
	 * The notification recipient entries that have this address (settings an administrator chose).
	 *
	 * @return array<int, array<string, mixed>>
	 */
	private static function recipient_entries_of( string $email ): array {
		if ( ! class_exists( \LoyalSecurity\Modules\Notifications\Recipients::class ) ) {
			return array();
		}
		$out = array();
		foreach ( \LoyalSecurity\Modules\Notifications\Recipients::current() as $entry ) {
			if ( self::recipient_matches( (string) $entry['email'], $email ) ) {
				$out[] = $entry;
			}
		}
		return $out;
	}

	/**
	 * Delete the person's passkeys, trusted devices and last-activity record (user meta).
	 *
	 * @param int $user_id User.
	 * @return array{passkeys:int, devices:int, activity:int} What was removed.
	 */
	private static function erase_user_meta( int $user_id ): array {
		$out = array( 'passkeys' => 0, 'devices' => 0, 'activity' => 0 );

		$passkeys = get_user_meta( $user_id, self::META_PASSKEYS, true );
		if ( is_array( $passkeys ) && $passkeys ) {
			$out['passkeys'] = count( $passkeys );
			delete_user_meta( $user_id, self::META_PASSKEYS );
		}

		$devices = get_user_meta( $user_id, self::META_DEVICES, true );
		if ( is_array( $devices ) && $devices ) {
			$out['devices'] = count( $devices );
		}
		if ( '' !== $devices && array() !== $devices ) {
			// Changes the trust epoch too, so no cookie issued earlier is honoured again, and deletes the list.
			( new \LoyalSecurity\Modules\Auth\TrustedDevice() )->revoke_all_for_user( $user_id );
		}

		if ( '' !== (string) get_user_meta( $user_id, self::META_ACTIVITY, true ) ) {
			$out['activity'] = 1;
			delete_user_meta( $user_id, self::META_ACTIVITY );
		}
		return $out;
	}

	/**
	 * Whether something that stays by design belongs to this person: their two-factor row or the consent they gave.
	 *
	 * @param array{email:string, user_id:int, login:string} $s Subject.
	 */
	private static function keeps_account_data( array $s ): bool {
		global $wpdb;

		if ( $s['user_id'] < 1 ) {
			return false;
		}
		$consent = get_option( self::CONSENT_OPTION, array() );
		if ( is_array( $consent ) && ! empty( $consent['given'] ) && (int) ( $consent['user_id'] ?? 0 ) === $s['user_id'] ) {
			return true;
		}
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-off privacy-tool read of the plugin's own table.
		return null !== $wpdb->get_var( $wpdb->prepare( 'SELECT user_id FROM %i WHERE user_id = %d', $wpdb->prefix . 'loyalsec_twofa', $s['user_id'] ) );
	}

	/**
	 * The running totals of one erasure across its steps.
	 *
	 * @param string $ref {@see PersonalData::subject_ref()}.
	 * @return array{events:int, attempts:int, notifications:int, failed:int, notif_after:int, events_after:int}
	 */
	private static function state( string $ref ): array {
		$saved = get_transient( self::TOTALS_PREFIX . md5( $ref ) );
		$saved = is_array( $saved ) ? $saved : array();
		return array(
			'events'        => (int) ( $saved['events'] ?? 0 ),
			'attempts'      => (int) ( $saved['attempts'] ?? 0 ),
			'notifications' => (int) ( $saved['notifications'] ?? 0 ),
			'failed'        => (int) ( $saved['failed'] ?? 0 ),
			'notif_after'   => (int) ( $saved['notif_after'] ?? 0 ),
			'events_after'  => (int) ( $saved['events_after'] ?? 0 ),
		);
	}

	/**
	 * Add one step to the running totals and keep them for the next step.
	 *
	 * @param string                                                         $ref   {@see PersonalData::subject_ref()}.
	 * @param array{events:int, attempts:int, notifications:int, failed:int, notif_after:int} $state Totals so far.
	 * @param array<string, array<string, int>>                              $step  Result of each table in this step.
	 * @return array{events:int, attempts:int, notifications:int, failed:int, notif_after:int}
	 */
	private static function add_totals( string $ref, array $state, array $step ): array {
		foreach ( array( 'events', 'attempts', 'notifications' ) as $k ) {
			$state[ $k ]      += (int) $step[ $k ]['changed'];
			$state['failed'] += (int) $step[ $k ]['failed'];
		}
		$state['notif_after']  = (int) ( $step['notifications']['last'] ?? $state['notif_after'] );
		$state['events_after'] = (int) ( $step['events']['last'] ?? $state['events_after'] );
		set_transient( self::TOTALS_PREFIX . md5( $ref ), $state, HOUR_IN_SECONDS );
		return $state;
	}
	/**
	 * The audit entry of the erasure: counts and a short code, never the address.
	 *
	 * @param string             $ref    {@see PersonalData::subject_ref()}.
	 * @param array<string, int> $totals Rows changed per table (and $totals['failed'], rows that could not be changed).
	 * @param array<string, int> $meta   User meta removed.
	 */
	private static function record_erasure( string $ref, array $totals, array $meta ): void {
		try {
			\LoyalSecurity\Plugin::instance()->container()->make( 'logger' )->log(
				self::ERASED_EVENT,
				array(
					'subject_ref'             => $ref,
					'events_anonymised'       => (int) $totals['events'],
					'login_attempts_deleted'  => (int) $totals['attempts'],
					'notifications_anonymised' => (int) $totals['notifications'],
					// Not "passkeys_*": the logger blanks any detail whose name contains "pass".
					'security_keys_deleted'   => (int) $meta['passkeys'],
					'trusted_devices_deleted' => (int) $meta['devices'],
					// Not a clean claim when a row could not be written: says so.
					'rows_failed'             => (int) $totals['failed'],
					'incomplete'              => (int) ( $totals['failed'] > 0 || ! empty( $totals['held_back'] ) ),
					// Log entries left for a later run because the Pro plugin cannot be told about the change yet.
					'events_held_back'        => (int) ! empty( $totals['held_back'] ),
				),
				10
			);
		} catch ( \Throwable $e ) {
			unset( $e ); // The erasure is done; a log that cannot be written must not make the request fail.
		}
	}
}
