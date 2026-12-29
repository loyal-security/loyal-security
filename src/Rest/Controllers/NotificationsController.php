<?php
/**
 * Notifications REST controller.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Rest\Controllers;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Rest\AbstractController;
use LoyalSecurity\Modules\Notifications\Center;
use LoyalSecurity\Modules\Notifications\Dispatcher;
use LoyalSecurity\Modules\Notifications\NotificationLog;
use LoyalSecurity\Modules\Notifications\Outbox;
use LoyalSecurity\Modules\Notifications\Recipients;
use LoyalSecurity\Modules\Notifications\Registry;
use LoyalSecurity\Modules\Notifications\RuleStore;
use LoyalSecurity\Modules\Notifications\EventGuide;
use LoyalSecurity\Modules\Audit\Logger;
use LoyalSecurity\Modules\Audit\EventCatalog;
use LoyalSecurity\Core\Settings;
use LoyalSecurity\Plugin;
use WP_REST_Request;

/**
 * REST endpoints for the Notifications module.
 *
 * Routes:
 *   POST /notifications/test-email     — send a test email immediately
 *   GET  /notifications/status         — throttle counter + history summary
 *   GET  /notifications/history        — paginated sent-notification history (with guidance)
 *   POST /notifications/history/clear  — clear the history
 *   POST /notifications/mute           — mute an event type
 *   POST /notifications/unmute         — un-mute an event type
 *   GET  /notifications/guide          — resolved guidance for a single event type
 *   GET  /notifications/overview       — unseen urgent alerts, next summary, waiting counts, delivery health
 *   POST /notifications/seen           — mark alerts as seen
 *   GET  /notifications/waiting        — emails that have not gone yet, with their lines
 *   POST /notifications/send-now       — send one of them now, within the hourly limit
 *   GET  /notifications/history/groups — the history added up by kind of alert, with filters and counts
 *   GET  /notifications/levels       — the category tree with the delivery level of every line
 *
 * The last six are described in docs/handoff-2026-12-23-notifications-step5.md ("B4 endpoints" and "B2").
 */
class NotificationsController extends AbstractController {

	/** Waiting emails per page, at most, and lines listed for each. */
	private const WAITING_PER_PAGE     = 20;
	private const WAITING_PER_PAGE_MAX = 50;
	private const WAITING_LINES        = 20;

	/** Unseen alerts: how far back, the most emails read, and how many are listed. */
	private const UNSEEN_DAYS = 30;
	private const UNSEEN_ROWS = 500;
	private const UNSEEN_LIST = 5;

	/** The user meta of the seen mark; the site id follows, as the table it points into is the site's. */
	private const SEEN_META = 'loyalsec_notif_seen_';

	/** Seconds a due email may be late before WP-Cron is said not to be running. */
	private const CRON_LATE = 900;

	public function register_routes(): void {
		$ns = $this->namespace();

		foreach ( array(
			'/notifications/overview'       => array( 'GET', 'get_overview' ),
			'/notifications/seen'           => array( 'POST', 'mark_seen' ),
			'/notifications/waiting'        => array( 'GET', 'get_waiting' ),
			'/notifications/send-now'       => array( 'POST', 'send_waiting' ),
			'/notifications/history/groups' => array( 'GET', 'get_history_groups' ),
			'/notifications/levels'         => array( 'GET', 'get_levels' ),
		) as $route => $how ) {
			register_rest_route(
				$ns,
				$route,
				array(
					'methods'             => $how[0],
					'callback'            => array( $this, $how[1] ),
					'permission_callback' => array( $this, 'permission_check' ),
				)
			);
		}

		register_rest_route(
			$ns,
			'/notifications/history',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'get_history' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);

		register_rest_route(
			$ns,
			'/notifications/history/clear',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'clear_history' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);

		register_rest_route(
			$ns,
			'/notifications/mute',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'mute' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);

		register_rest_route(
			$ns,
			'/notifications/unmute',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'unmute' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);

		register_rest_route(
			$ns,
			'/notifications/guide',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'get_guide' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);

		register_rest_route(
			$ns,
			'/notifications/false-positive',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'mark_false_positive' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);

		register_rest_route(
			$ns,
			'/notifications/test-email',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'test_email' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);

		register_rest_route(
			$ns,
			'/notifications/status',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'get_status' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);
	}

	public function test_email( WP_REST_Request $request ) {
		$module = Plugin::instance()->module( 'notifications' );
		if ( ! $module ) {
			return $this->fail( 'module_disabled', __( 'Notifications module is not active.', 'loyal-security' ), 503 );
		}

		/** @var \LoyalSecurity\Modules\Notifications\NotificationsModule $module */
		$dispatcher = new Dispatcher( $module );
		$addresses  = $dispatcher->center()->recipients();
		$params     = (array) $request->get_json_params();
		$to         = isset( $params['email'] ) && is_string( $params['email'] ) ? sanitize_text_field( $params['email'] ) : '';
		if ( '' === $to ) {
			$to = $addresses[0];
		} elseif ( ! in_array( strtolower( $to ), array_map( 'strtolower', $addresses ), true ) ) {
			return $this->fail( 'loyalsec_not_a_recipient', __( 'Save the recipient first, then send the test.', 'loyal-security' ), 400 );
		}
		$sent = $dispatcher->send_test_email( $to );

		if ( ! $sent ) {
			return $this->fail(
				'mail_failed',
				__( 'wp_mail() returned false. Check your server mail configuration.', 'loyal-security' ),
				500
			);
		}

		return $this->ok( array( 'sent_to' => $to ) );
	}

	public function get_status( WP_REST_Request $request ) {
		$module = Plugin::instance()->module( 'notifications' );
		if ( ! $module ) {
			return $this->ok( array( 'active' => false ) );
		}

		/** @var \LoyalSecurity\Modules\Notifications\NotificationsModule $module */
		$email_count   = (int) get_transient( 'loyalsec_notif_throttle_email' );
		$max           = (int) $module->get_setting( 'throttle_max', 10 );
		$to            = (string) $module->get_setting( 'email_to', '' ) ?: (string) get_option( 'admin_email' );

		return $this->ok(
			array(
				'active'        => true,
				'email_to'      => $to,
				'admin_email'   => (string) get_option( 'admin_email' ),
				'throttle_max'  => $max,
				'email_sent'    => $email_count,
				'held'          => ( new \LoyalSecurity\Modules\Notifications\Outbox() )->held_count(),
				'history_count' => ( new NotificationLog() )->count(),
				'muted'         => array_values( (array) $module->get_setting( 'muted_events', array() ) ),
				'categories'    => $this->recipient_categories(),
				'failing'       => (object) get_option( 'loyalsec_mail_failing', array() ),
				'scheduled_scans' => class_exists( 'LoyalSecurityPro\\Plugin' ),
				'recipients_rev'  => $this->recipients_revision( $module ),
				'languages'       => $this->languages(),
			)
		);
	}

	/** What a save of the recipients names, so that it cannot undo one made in between. */
	private function recipients_revision( $module ): string {
		if ( ! method_exists( \LoyalSecurity\Modules\Notifications\Recipients::class, 'revision' ) ) {
			return ''; // An update is replacing the files.
		}
		$settings = array();
		foreach ( array( 'email_to', 'main_levels', 'main_categories', 'recipients', 'main_language' ) as $key ) {
			$settings[ $key ] = $module->get_setting( $key );
		}
		return \LoyalSecurity\Modules\Notifications\Recipients::revision( $settings );
	}

	/**
	 * What a recipient's language can be set to. Names come from the list WordPress already holds; nothing is fetched.
	 *
	 * @return array<int, array{id:string, label:string}> '' first: the recipient's profile language, else the site's.
	 */
	private function languages(): array {
		$out = array( array( 'id' => '', 'label' => __( 'Automatic', 'loyal-security' ) ) );
		if ( ! method_exists( \LoyalSecurity\Modules\Notifications\Recipients::class, 'languages' ) ) {
			return $out;
		}
		$known = get_site_transient( 'available_translations' );
		foreach ( \LoyalSecurity\Modules\Notifications\Recipients::languages() as $locale ) {
			$name  = 'en_US' === $locale ? 'English (United States)' : (string) ( $known[ $locale ]['native_name'] ?? $locale );
			$out[] = array( 'id' => $locale, 'label' => $name );
		}
		return $out;
	}

	/**
	 * The categories a recipient can pick: those of features this site has.
	 *
	 * @return array<int, array{id:string, label:string}>
	 */
	private function recipient_categories(): array {
		$hidden = $this->hidden_categories();
		$out    = array();
		foreach ( \LoyalSecurity\Modules\Notifications\Registry::categories() as $id => $category ) {
			if ( ! in_array( $id, $hidden, true ) ) {
				$out[] = array( 'id' => $id, 'label' => $category['label'] );
			}
		}
		return $out;
	}

	/** @return string[] Categories of features this site does not have. */
	private function hidden_categories(): array {
		$hidden = array();
		if ( ! class_exists( 'WooCommerce', false ) ) {
			$hidden[] = 'shop';
		}
		if ( ! class_exists( 'LoyalSecurityPro\\Plugin', false ) ) {
			$hidden[] = 'sentinel';
		}
		return $hidden;
	}

	/* ------------------------------------------------------------------ *
	 * Delivery levels
	 * ------------------------------------------------------------------ */

	/**
	 * Category, group and type with the level of each line, as {@see Registry::delivery()} works it out. `own` is what is
	 * set on the line, `level` what happens now ("mixed" when the types below differ), `inherited` what the line gets
	 * with nothing set on it or below it. Saved with POST /settings/notifications { levels }.
	 */
	public function get_levels( WP_REST_Request $request ) {
		$module = Plugin::instance()->module( 'notifications' );
		if ( ! $module ) {
			return $this->inactive();
		}
		if ( ! $this->is_ready() || ! method_exists( Registry::class, 'delivery' ) || ! class_exists( \LoyalSecurity\Modules\Notifications\RuleEngine::class ) ) {
			return $this->updating();
		}

		$settings = array();
		foreach ( array( 'levels', 'muted_events', 'summary_events', 'email_categories' ) as $key ) {
			$settings[ $key ] = (array) $module->get_setting( $key, array() );
		}
		$levels             = Registry::clean_levels( $settings['levels'] );
		$settings['levels'] = $levels;
		$by_default         = \LoyalSecurity\Modules\Notifications\NotificationsModule::default_muted_events();

		$types = array();
		foreach ( Registry::types() as $type => $def ) {
			if ( ! \LoyalSecurity\Modules\Notifications\RuleEngine::excluded( (string) $type ) ) {
				$types[ $def['category'] ][ $def['group'] ][ (string) $type ] = $def;
			}
		}

		// The one level of a set of types with some lines not set, or "mixed".
		$level_of = static function ( array $defs, array $without ) use ( $settings ): string {
			$settings['levels'] = array_diff_key( $settings['levels'], array_flip( $without ) );
			$found              = array();
			foreach ( $defs as $type => $def ) {
				$found[ Registry::delivery( (string) $type, $def, $settings )['level'] ] = true;
			}
			return 1 === count( $found ) ? (string) key( $found ) : 'mixed';
		};
		$line     = static function ( string $key, string $id, string $label, array $defs, array $without ) use ( $levels, $level_of ): array {
			return array(
				'key'       => $key,
				'id'        => $id,
				'label'     => $label,
				'own'       => $levels[ $key ] ?? null,
				'level'     => $level_of( $defs, array() ),
				'inherited' => $level_of( $defs, $without ),
				'safety'    => (bool) array_filter( array_map( array( Registry::class, 'is_safety' ), array_map( 'strval', array_keys( $defs ) ) ) ),
			);
		};

		$hidden     = $this->hidden_categories();
		$categories = array();
		foreach ( Registry::categories() as $category => $info ) {
			$groups   = array();
			$all      = array();
			$all_keys = array( 'cat:' . $category );
			foreach ( $info['groups'] as $group => $label ) {
				$defs = $types[ $category ][ $group ] ?? array();
				if ( ! $defs ) {
					continue;
				}
				$keys  = array( 'grp:' . $category . '/' . $group );
				$lines = array();
				foreach ( $defs as $type => $def ) {
					$key     = 'type:' . $type;
					$keys[]  = $key;
					$title   = (string) EventGuide::for_event( (string) $type, array(), EventCatalog::default_severity( (string) $type ) )['title'];
					$lines[] = $line( $key, (string) $type, $title, array( $type => $def ), array( $key ) ) + array(
						'source'   => Registry::delivery( (string) $type, $def, $settings )['source'],
						// By hand: a type muted by default and still in the summary does not count.
						'muted'    => in_array( (string) $type, $settings['muted_events'], true )
							&& ! ( in_array( (string) $type, $by_default, true ) && in_array( (string) $type, $settings['summary_events'], true ) ),
						'activity' => ! empty( $def['activity'] ),
						// With nothing chosen anywhere: a saved group or category level hides it from `level`.
						'default'  => (string) ( $def['level'] ?? Registry::URGENT ),
					);
				}
				$groups[] = $line( $keys[0], (string) $group, $label, $defs, $keys ) + array( 'types' => $lines );
				$all     += $defs;
				$all_keys = array_merge( $all_keys, $keys );
			}
			$categories[] = $line( $all_keys[0], (string) $category, $info['label'], $all, $all_keys ) + array(
				'hidden' => in_array( $category, $hidden, true ),
				'groups' => $groups,
			);
		}

		$min = (int) $module->get_setting( 'email_min_severity', 30 );
		return $this->ok(
			array(
				'levels'           => (object) $levels,
				'min_severity'     => $min,
				'critical_only'    => $min >= EventCatalog::SEV_CRITICAL,
				'email_categories' => array_values( $settings['email_categories'] ),
				'categories'       => $categories,
			)
		);
	}

	/* ------------------------------------------------------------------ *
	 * History
	 * ------------------------------------------------------------------ */

	/**
	 * Paginated sent-notification history, each row enriched with plain-language guidance
	 * (title, meaning, false-positive note, remediation steps, decoded facts).
	 */
	public function get_history( WP_REST_Request $request ) {
		$filters = array(
			'channel'  => (string) $request->get_param( 'channel' ),
			'type'     => (string) $request->get_param( 'type' ),
			'status'   => (string) $request->get_param( 'status' ),
			'page'     => (int) $request->get_param( 'page' ) ?: 1,
			'per_page' => (int) $request->get_param( 'per_page' ) ?: 25,
		);

		// Optional, for opening one line of the grouped view.
		if ( null !== $request->get_param( 'recipient' ) || null !== $request->get_param( 'days' ) ) {
			if ( ! $this->is_ready() ) {
				return $this->updating(); // The earlier log class would leave the filter out without saying.
			}
			$to   = $this->address_param( $request );
			$days = $this->int_param( $request, 'days', 0, 1, 365 );
			if ( null === $to || null === $days ) {
				return $this->invalid();
			}
			$filters['recipient'] = $to;
			$filters['since']     = $days > 0 ? $this->since( $days ) : '';
		}

		$log    = new NotificationLog();
		$result = $log->query( $filters );

		// Batch-load the original audit context for the rows on this page so the guidance
		// can show the real facts (which option changed, which IP, etc.).
		$contexts = $this->load_contexts( wp_list_pluck( $result['items'], 'event_id' ) );

		// Pre-load whitelist state for false-positive badges (one settings read).
		$settings     = $this->container->make( 'settings' );
		$ajax_wl      = array_values( array_filter( (array) $settings->get( 'firewall', 'ajax_action_whitelist', array() ) ) );
		$ip_wl        = array_values( array_filter( (array) $settings->get( 'firewall', 'ip_whitelist', array() ) ) );

		$rules = $this->rule_names();

		foreach ( $result['items'] as &$row ) {
			$row                   = $this->with_rule( $row, $rules );
			$row['safety']         = $this->is_safety_type( (string) $row['event_type'] );
			$eid                   = (int) $row['event_id'];
			$ctx                   = $contexts[ $eid ] ?? array();
			$row['guide']          = EventGuide::for_event( (string) $row['event_type'], $ctx, (int) $row['severity'] );
			$row['context']        = $ctx; // Raw context forwarded to the false-positive endpoint.
			$row['false_positive'] = $this->get_whitelist_status( (string) $row['event_type'], $ctx, $ajax_wl, $ip_wl );
		}
		unset( $row );

		$module          = Plugin::instance()->module( 'notifications' );
		$result['muted'] = $module ? array_values( (array) $module->get_setting( 'muted_events', array() ) ) : array();

		return $this->ok( $result );
	}

	/**
	 * Fetch decoded context for a set of audit-event ids in one query.
	 *
	 * @param array<int, mixed> $ids Event ids.
	 * @return array<int, array<string, mixed>> id => decoded context.
	 */
	private function load_contexts( array $ids ): array {
		global $wpdb;

		$ids = array_values( array_unique( array_filter( array_map( 'intval', $ids ) ) ) );
		if ( empty( $ids ) ) {
			return array();
		}

		$table        = Logger::table();
		// Integer ids: match as a comma-delimited list (INSTR, portable to SQLite unlike
		// FIND_IN_SET) so the statement stays a fixed string.
		$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- per-request context lookup.
			$wpdb->prepare( 'SELECT id, context FROM %i WHERE INSTR( CONCAT( \',\', %s, \',\' ), CONCAT( \',\', id, \',\' ) ) > 0', $table, implode( ',', $ids ) ),
			ARRAY_A
		);

		$out = array();
		foreach ( (array) $rows as $r ) {
			$decoded              = json_decode( (string) $r['context'], true );
			$out[ (int) $r['id'] ] = is_array( $decoded ) ? $decoded : array();
		}
		return $out;
	}

	/**
	 * Clear the entire sent-notification history.
	 */
	public function clear_history( WP_REST_Request $request ) {
		$removed = ( new NotificationLog() )->clear();
		// Row numbers can start again after this, so no administrator's mark means anything any more.
		delete_metadata( 'user', 0, $this->seen_key(), '', true );
		return $this->ok( array( 'cleared' => $removed ) );
	}

	/**
	 * Alerts a rule of the owner's sent carry its id in front of the summary: take it off and name the rule.
	 *
	 * @param array<string, mixed>  $row   A history row.
	 * @param array<string, string> $rules From rule_names().
	 * @return array<string, mixed> With `rule` and `rule_id` when a rule sent it.
	 */
	private function with_rule( array $row, array $rules ): array {
		if ( preg_match( '/^\{rule:(u[a-z0-9]{1,12})\} /', (string) ( $row['summary'] ?? '' ), $found ) ) {
			$row['summary'] = substr( (string) $row['summary'], strlen( $found[0] ) );
			$row['rule']    = $rules[ $found[1] ] ?? __( 'a rule that has since been removed', 'loyal-security' );
			$row['rule_id'] = $found[1];
		}
		return $row;
	}

	/** {@see Registry::is_safety()}; false while an update swaps the files and the earlier class is loaded. */
	private function is_safety_type( string $type ): bool {
		return method_exists( Registry::class, 'is_safety' ) && Registry::is_safety( $type );
	}

	/** @return array<string, string> Rule id => name. */
	private function rule_names(): array {
		return class_exists( RuleStore::class ) ? array_column( RuleStore::read()['rules'], 'name', 'id' ) : array();
	}

	/* ------------------------------------------------------------------ *
	 * Grouped history
	 * ------------------------------------------------------------------ */

	/**
	 * One line per kind of alert ("Attack blocked x 98") over a bounded window of the history.
	 */
	public function get_history_groups( WP_REST_Request $request ) {
		if ( ! $this->is_ready() ) {
			return $this->updating();
		}
		$days     = $this->int_param( $request, 'days', 30, 1, 365 );
		$page     = $this->int_param( $request, 'page', 1, 1, 100000 );
		$per_page = $this->int_param( $request, 'per_page', 25, 1, 100 );
		$status   = $this->text_param( $request, 'status', '/^(sent|failed|skipped)?$/D' );
		$channel  = $this->text_param( $request, 'channel', '/^[a-z_]{0,20}$/D' );
		$type     = $this->text_param( $request, 'type', '/^[a-z0-9_.]{0,64}$/D' );
		$category = $this->text_param( $request, 'category', '/^[a-z_]{0,20}$/D' );
		$to       = $this->address_param( $request );
		$tree     = Registry::categories();
		if ( in_array( null, array( $days, $page, $per_page, $status, $channel, $type, $category, $to ), true ) || ( '' !== $category && ! isset( $tree[ $category ] ) ) ) {
			return $this->invalid();
		}

		$log     = new NotificationLog();
		$scanned = 0;
		$counts  = array(
			'sent'       => 0,
			'failed'     => 0,
			'skipped'    => 0,
			'categories' => array(),
		);
		$groups  = array();
		foreach ( $log->groups(
			array(
				'since'     => $this->since( $days ),
				'status'    => $status,
				'channel'   => $channel,
				'type'      => $type,
				'recipient' => $to,
			)
		) as $group ) {
			$emails            = (int) $group['emails'];
			$scanned          += $emails;
			$def               = Registry::classify( (string) $group['event_type'], array(), (int) $group['severity'] );
			$group['category'] = (string) $def['category'];
			// Counted before the category is picked, so the choice of categories stays complete.
			$counts['categories'][ $group['category'] ] = ( $counts['categories'][ $group['category'] ] ?? 0 ) + $emails;
			if ( '' !== $category && $category !== $group['category'] ) {
				continue;
			}
			$counts['failed']  += (int) $group['failed'];
			$counts['skipped'] += (int) $group['skipped'];
			$counts['sent']    += $emails - (int) $group['failed'] - (int) $group['skipped'];
			$groups[]           = $group;
		}
		$counts['categories'] = (object) $counts['categories'];

		$shown = array_slice( $groups, ( $page - 1 ) * $per_page, $per_page );
		$rows  = $log->rows( array_column( $shown, 'latest_id' ) );
		$rules = $this->rule_names();
		$items = array();
		foreach ( $shown as $group ) {
			$severity = (int) $group['severity'];
			$latest   = $rows[ (int) $group['latest_id'] ] ?? array();
			if ( $latest ) {
				$latest       = $this->with_rule( $latest, $rules );
				$latest['id'] = (int) $latest['id'];
			}
			$items[] = array(
				'type'           => (string) $group['event_type'],
				'title'          => (string) EventGuide::for_event( (string) $group['event_type'], array(), $severity )['title'],
				'category'       => $group['category'],
				'category_label' => (string) ( $tree[ $group['category'] ]['label'] ?? $group['category'] ),
				'count'          => (int) $group['times'],
				'emails'         => (int) $group['emails'],
				'failed'         => (int) $group['failed'],
				'skipped'        => (int) $group['skipped'],
				'severity'       => $severity,
				'severity_label' => EventCatalog::severity_label( $severity ),
				'safety'         => $this->is_safety_type( (string) $group['event_type'] ),
				'latest'         => (object) $latest,
			) + $this->time_fields( 'first', (string) $group['first_at'] ) + $this->time_fields( 'last', (string) $group['last_at'] );
		}

		return $this->ok(
			array(
				'items'     => $items,
				'total'     => count( $groups ),
				'page'      => $page,
				'per_page'  => $per_page,
				'days'      => $days,
				'scanned'   => $scanned,
				'truncated' => $scanned >= NotificationLog::GROUP_ROWS,
				'counts'    => $counts,
			)
		);
	}

	/* ------------------------------------------------------------------ *
	 * Overview
	 * ------------------------------------------------------------------ */

	public function get_overview( WP_REST_Request $request ) {
		$module = Plugin::instance()->module( 'notifications' );
		if ( ! $module ) {
			return $this->inactive();
		}
		$center = $this->is_ready() ? ( new Dispatcher( $module ) )->center() : null;
		if ( ! $center || ! method_exists( $center, 'digest_due' ) || ! method_exists( $center, 'recipients' ) ) {
			return $this->updating();
		}
		$enabled = (bool) $module->get_setting( 'enabled', true );
		$email   = (bool) $module->get_setting( 'email_enabled', true );

		$waiting = array(
			'emails'   => 0,
			'lines'    => 0,
			'events'   => 0,
			'held'     => 0,
			'retrying' => 0,
		);
		$next    = array(
			'at'         => 0,
			'lines'      => 0,
			'events'     => 0,
			'recipients' => array(),
		);
		foreach ( $this->waiting_list( $center->recipients() ) as $group ) {
			++$waiting['emails'];
			$waiting['lines']  += $group['lines'];
			$waiting['events'] += $group['events'];
			if ( 'held' === $group['kind'] ) {
				$waiting['held'] += $group['events'];
			} elseif ( 'retry' === $group['kind'] ) {
				$waiting['retrying'] += $group['events'];
			}
			if ( 'digest' === $group['bucket'] ) {
				$next['at']           = $next['at'] ? min( $next['at'], $group['due'] ) : $group['due'];
				$next['lines']        = max( $next['lines'], $group['lines'] );
				$next['events']       = max( $next['events'], $group['events'] );
				$next['recipients'][] = array(
					'email'  => $group['recipient'],
					'lines'  => $group['lines'],
					'events' => $group['events'],
				);
			}
		}
		$next['at']        = $next['at'] ? $next['at'] : $center->digest_due();
		$next['at_text']   = Center::when( gmdate( 'Y-m-d H:i:s', $next['at'] ) );
		$next['frequency'] = (string) $module->get_setting( 'digest_frequency', 'daily' );

		return $this->ok(
			array(
				'enabled'       => $enabled,
				'email_enabled' => $email,
				'unseen'        => $this->unseen(),
				'next_summary'  => $next,
				'waiting'       => $waiting,
				'health'        => $this->health( $enabled && $email, $center->recipients(), $waiting ),
			)
		);
	}

	/**
	 * Whether alerts are getting out.
	 *
	 * @param bool               $on         Notifications and email are switched on.
	 * @param string[]           $recipients The main address first.
	 * @param array<string, int> $waiting    Counts of what waits.
	 * @return array<string, mixed>
	 */
	private function health( bool $on, array $recipients, array $waiting ): array {
		$main    = (int) get_option( 'loyalsec_mail_failures', 0 );
		$all     = (array) get_option( 'loyalsec_mail_failing', array() );
		$failing = array();
		$worst   = $main;
		// Only addresses that are recipients now.
		foreach ( array_slice( $recipients, 1 ) as $address ) {
			$failures = (int) ( $all[ strtolower( $address ) ] ?? 0 );
			if ( $failures > 0 ) {
				$failing[] = array(
					'email'    => $address,
					'failures' => $failures,
				);
				$worst     = max( $worst, $failures );
			}
		}
		// The earliest thing due: long past means nothing is sending it.
		$due  = (int) get_option( Outbox::DUE_OPTION, 0 );
		$late = $due > 0 && $due < time() - self::CRON_LATE;

		if ( ! $on ) {
			$state = 'off';
		} elseif ( $late || $worst >= 3 ) {
			$state = 'problem';
		} elseif ( $worst > 0 || $waiting['held'] || $waiting['retrying'] ) {
			$state = 'warning';
		} else {
			$state = 'ok';
		}
		return array(
			'state'         => $state,
			'main_failures' => $main,
			'failing'       => $failing,
			'held'          => $waiting['held'],
			'retrying'      => $waiting['retrying'],
			'cron_late'     => $late,
			'overdue_since' => $late ? $due : null,
			'cron_disabled' => defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON,
		);
	}

	/**
	 * Alerts emailed on their own that this administrator has not marked as seen, each event once however many it went to.
	 *
	 * @return array<string, mixed>
	 */
	private function unseen(): array {
		$log    = new NotificationLog();
		$latest = $log->max_id();
		$seen   = $this->seen_id( $latest );
		$rows   = $log->alerts_after( $seen, $this->since( self::UNSEEN_DAYS ), self::UNSEEN_ROWS );
		$rules  = $this->rule_names();

		$events = array();
		foreach ( $rows as $row ) {
			$key = (int) $row['event_id'] > 0 ? 'e' . $row['event_id'] : $row['event_type'] . '|' . $row['subject'] . '|' . substr( (string) $row['created_at'], 0, 16 );
			if ( ! isset( $events[ $key ] ) ) {
				$events[ $key ] = array(
					'row'        => $this->with_rule( $row, $rules ),
					'recipients' => array(),
					'sent'       => false,
				);
			}
			$events[ $key ]['recipients'][ strtolower( (string) $row['recipient'] ) ] = (string) $row['recipient'];
			$events[ $key ]['sent'] = $events[ $key ]['sent'] || NotificationLog::STATUS_SENT === $row['status'];
		}

		$shown    = array_slice( array_values( $events ), 0, self::UNSEEN_LIST );
		$contexts = $this->load_contexts( array_map( static fn( array $event ) => $event['row']['event_id'], $shown ) );
		$items    = array();
		foreach ( $shown as $event ) {
			$row      = $event['row'];
			$severity = (int) $row['severity'];
			$item     = array(
				'id'             => (int) $row['id'],
				'event_type'     => (string) $row['event_type'],
				'title'          => (string) EventGuide::for_event( (string) $row['event_type'], $contexts[ (int) $row['event_id'] ] ?? array(), $severity )['title'],
				'subject'        => (string) $row['subject'],
				'severity'       => $severity,
				'severity_label' => EventCatalog::severity_label( $severity ),
				'recipients'     => array_values( $event['recipients'] ),
				'status'         => $event['sent'] ? NotificationLog::STATUS_SENT : NotificationLog::STATUS_FAILED,
			) + $this->time_fields( '', (string) $row['created_at'] );
			if ( isset( $row['rule'] ) ) {
				$item['rule']    = $row['rule'];
				$item['rule_id'] = $row['rule_id'];
			}
			$items[] = $item;
		}

		return array(
			'count'     => count( $events ),
			'more'      => count( $rows ) >= self::UNSEEN_ROWS,
			'items'     => $items,
			'seen_id'   => $seen,
			'latest_id' => $latest,
		);
	}

	/** This administrator's mark; one beyond the newest row is left over from before the table started again. */
	private function seen_id( int $latest ): int {
		$seen = (int) get_user_meta( get_current_user_id(), $this->seen_key(), true );
		return $seen > $latest ? 0 : $seen;
	}

	private function seen_key(): string {
		return self::SEEN_META . get_current_blog_id();
	}

	/**
	 * Body: `{ "up_to": <history row id> }`, the `latest_id` of the overview that was looked at.
	 */
	public function mark_seen( WP_REST_Request $request ) {
		$body = $request->get_json_params();
		if ( ! is_array( $body ) || array( 'up_to' ) !== array_keys( $body ) || ! is_int( $body['up_to'] ) || $body['up_to'] < 0 ) {
			return $this->invalid();
		}
		if ( ! $this->is_ready() ) {
			return $this->updating();
		}
		$latest = ( new NotificationLog() )->max_id();
		$seen   = max( $this->seen_id( $latest ), min( $body['up_to'], $latest ) );
		update_user_meta( get_current_user_id(), $this->seen_key(), $seen );
		return $this->ok( array( 'seen_id' => $seen ) );
	}

	/* ------------------------------------------------------------------ *
	 * Waiting emails, and sending one now
	 * ------------------------------------------------------------------ */

	public function get_waiting( WP_REST_Request $request ) {
		$page     = $this->int_param( $request, 'page', 1, 1, 100000 );
		$per_page = $this->int_param( $request, 'per_page', self::WAITING_PER_PAGE, 1, self::WAITING_PER_PAGE_MAX );
		if ( null === $page || null === $per_page ) {
			return $this->invalid();
		}
		$module = Plugin::instance()->module( 'notifications' );
		if ( ! $module ) {
			return $this->inactive();
		}
		$center = $this->is_ready() ? ( new Dispatcher( $module ) )->center() : null;
		if ( ! $center || ! method_exists( $center, 'recipients' ) ) {
			return $this->updating();
		}

		$recipients = $center->recipients();
		$on         = $module->get_setting( 'enabled', true ) && $module->get_setting( 'email_enabled', true );
		$all        = $this->waiting_list( $recipients );
		$outbox     = new Outbox();
		$items      = array();
		foreach ( array_slice( $all, ( $page - 1 ) * $per_page, $per_page ) as $group ) {
			list( $addresses, $others ) = $this->stored_for( $group['bucket'], $group['recipient'], $recipients );
			$entries                    = array();
			foreach ( $outbox->waiting_lines( $group['bucket'], $addresses, $others, self::WAITING_LINES ) as $line ) {
				$entries[] = array(
					'event_type'     => (string) $line['event_type'],
					'title'          => (string) $line['title'],
					'detail'         => (string) $line['detail'],
					'hits'           => (int) $line['hits'],
					'severity'       => (int) $line['severity'],
					'severity_label' => EventCatalog::severity_label( (int) $line['severity'] ),
				) + $this->time_fields( '', (string) $line['first_at'] );
			}
			$rule    = 0 === strpos( $group['bucket'], 'r_' ) && method_exists( Center::class, 'rule_name' ) ? Center::rule_name( substr( $group['bucket'], 2 ) ) : '';
			$items[] = array(
				'bucket'         => $group['bucket'],
				'kind'           => $group['kind'],
				'reason'         => $group['reason'],
				'recipient'      => $group['recipient'],
				'rule'           => '' !== $rule ? $rule : null,
				'lines'          => $group['lines'],
				'events'         => $group['events'],
				'severity'       => $group['severity'],
				'severity_label' => EventCatalog::severity_label( $group['severity'] ),
				'attempts'       => $group['attempts'],
				'sending'        => $group['sending'],
				'can_send'       => $on && 'last' !== $group['bucket'] && ! $group['sending'],
				'first_at'       => $group['first'],
				'first_text'     => Center::when( gmdate( 'Y-m-d H:i:s', $group['first'] ) ),
				'last_at'        => $group['last'],
				'last_text'      => Center::when( gmdate( 'Y-m-d H:i:s', $group['last'] ) ),
				'due_at'         => $group['due'],
				'due_text'       => Center::when( gmdate( 'Y-m-d H:i:s', $group['due'] ) ),
				'entries'        => $entries,
				'more'           => max( 0, $group['lines'] - count( $entries ) ),
			);
		}

		return $this->ok(
			array(
				'items'    => $items,
				'total'    => count( $all ),
				'page'     => $page,
				'per_page' => $per_page,
			)
		);
	}

	/**
	 * The emails that have not gone yet: one per bucket and recipient, the soonest first. What is addressed to somebody
	 * who is not a recipient (any more) goes out with the main address's, and is counted there.
	 *
	 * @param string[] $recipients The main address first.
	 * @return array<int, array<string, mixed>>
	 */
	private function waiting_list( array $recipients ): array {
		$known = array();
		foreach ( $recipients as $address ) {
			$known[ strtolower( $address ) ] = $address;
		}
		$out = array();
		foreach ( ( new Outbox() )->waiting_groups() as $row ) {
			$bucket = (string) $row['bucket'];
			$stored = (string) $row['recipient'];
			// A last alert goes to the old address it was written for.
			$to    = 'last' === $bucket ? $stored : ( $known[ strtolower( $stored ) ] ?? $recipients[0] );
			$key   = $bucket . '|' . strtolower( $to );
			$due   = (int) strtotime( $row['due_at'] . ' UTC' );
			$first = (int) strtotime( $row['first_at'] . ' UTC' );
			if ( ! isset( $out[ $key ] ) ) {
				$out[ $key ] = array(
					'bucket'    => $bucket,
					'recipient' => $to,
					'lines'     => 0,
					'events'    => 0,
					'severity'  => 0,
					'attempts'  => 0,
					'sending'   => false,
					'first'     => $first,
					'last'      => 0,
					'due'       => $due,
				);
			}
			$group             = &$out[ $key ];
			$group['lines']   += (int) $row['line_count'];
			$group['events']  += (int) $row['events'];
			$group['severity'] = max( $group['severity'], (int) $row['severity'] );
			$group['attempts'] = max( $group['attempts'], (int) $row['attempts'] );
			$group['sending']  = $group['sending'] || (int) $row['sending'] > 0;
			$group['first']    = min( $group['first'], $first );
			$group['last']     = max( $group['last'], (int) strtotime( $row['last_at'] . ' UTC' ) );
			$group['due']      = min( $group['due'], $due );
			unset( $group );
		}
		foreach ( $out as &$group ) {
			list( $group['kind'], $group['reason'] ) = $this->why_waiting( $group['bucket'] );
			if ( $group['attempts'] > 0 && 'last' !== $group['bucket'] ) {
				$group['reason'] = 'send_failed';
			}
		}
		unset( $group );
		$out = array_values( $out );
		usort(
			$out,
			static function ( array $a, array $b ): int {
				return array( $a['due'], $a['bucket'], $a['recipient'] ) <=> array( $b['due'], $b['bucket'], $b['recipient'] );
			}
		);
		return $out;
	}

	/** @return array{0:string, 1:string} What kind of email a bucket becomes, and why it waits. */
	private function why_waiting( string $bucket ): array {
		if ( 0 === strpos( $bucket, 'r_' ) ) {
			return array( 'rule_summary', 'rule_summary' );
		}
		$all = array(
			'repeat'   => array( 'followup', 'followup' ),
			'rrepeat'  => array( 'followup', 'followup' ),
			'activity' => array( 'activity', 'activity' ),
			'digest'   => array( 'digest', 'summary' ),
			'held'     => array( 'held', 'hourly_limit' ),
			'rheld'    => array( 'held', 'hourly_limit' ),
			'retry'    => array( 'retry', 'send_failed' ),
			'rretry'   => array( 'retry', 'send_failed' ),
			'quiet'    => array( 'quiet', 'quiet_hours' ),
			'last'     => array( 'last', 'last_alert' ),
		);
		return $all[ $bucket ] ?? array( $bucket, $bucket ); // burst, scan.
	}

	/**
	 * Which stored rows one recipient's email of a bucket takes, as the sending code claims them.
	 *
	 * @param string[] $recipients The main address first.
	 * @return array{0:string[], 1:bool} Addresses, and whether it is every row but theirs.
	 */
	private function stored_for( string $bucket, string $to, array $recipients ): array {
		return 'last' !== $bucket && $to === $recipients[0] ? array( array_slice( $recipients, 1 ), true ) : array( array( $to ), false );
	}

	/**
	 * Send one waiting email now. Body: `{ "bucket": ..., "recipient": ... }` as listed by the waiting route.
	 *
	 * The schedule and quiet hours are passed over, the hourly limit is not. The rows are claimed by the same code that
	 * sends them by itself, so nothing goes twice, and they leave the queue only once sent.
	 */
	public function send_waiting( WP_REST_Request $request ) {
		$body = $request->get_json_params();
		if ( ! is_array( $body ) || 2 !== count( $body ) || ! is_string( $body['bucket'] ?? null ) || ! is_string( $body['recipient'] ?? null )
			|| ! preg_match( '/^(repeat|activity|digest|held|retry|burst|quiet|scan|rrepeat|rheld|rretry|r_[a-z0-9]{1,18})$/D', $body['bucket'] ) ) {
			return $this->invalid();
		}
		$module = Plugin::instance()->module( 'notifications' );
		if ( ! $module ) {
			return $this->inactive();
		}
		if ( ! $this->is_ready() ) {
			return $this->updating();
		}
		$dispatcher = new Dispatcher( $module );
		foreach ( array( 'center', 'flush_scan', 'flush_due', 'flush_quiet', 'allow_for', 'refund_for', 'allow_rule', 'refund_rule', 'window_end', 'is_quiet_now' ) as $method ) {
			if ( ! method_exists( $dispatcher, $method ) ) {
				return $this->updating();
			}
		}
		$center = $dispatcher->center();
		if ( ! method_exists( $center, 'flush' ) || ! method_exists( $center, 'recipients' ) ) {
			return $this->updating();
		}
		$recipients = $center->recipients();
		$to         = '';
		foreach ( $recipients as $address ) {
			if ( 0 === strcasecmp( $address, $body['recipient'] ) ) {
				$to = $address;
				break;
			}
		}
		if ( '' === $to ) {
			return $this->invalid();
		}
		// Sending while switched off would empty the queue without an email.
		if ( ! $module->get_setting( 'enabled', true ) || ! $module->get_setting( 'email_enabled', true ) ) {
			return $this->fail( 'loyalsec_notifications_off', __( 'Email notifications are switched off. Turn them on to send what is waiting.', 'loyal-security' ), 409 );
		}

		$bucket                     = $body['bucket'];
		$outbox                     = new Outbox();
		list( $addresses, $others ) = $this->stored_for( $bucket, $to, $recipients );
		$rows                       = $outbox->waiting_rows( $bucket, $addresses, $others );
		if ( ! $rows ) {
			return $this->sent_result( 'nothing', 0 );
		}
		$free = array_filter( $rows, static fn( array $row ) => ! $row['sending'] );
		if ( ! $free ) {
			return $this->sent_result( 'busy', count( $rows ) );
		}

		$ruled = 0 === strpos( $bucket, 'r_' ) || in_array( $bucket, array( 'rrepeat', 'rheld', 'rretry' ), true );
		// Summaries, activity and repeats are ordinary mail; what else waits keeps its weight (Dispatcher::reserved()).
		$critical = ! preg_match( '/^(digest|activity|repeat|rrepeat|r_.*)$/D', $bucket )
			&& (int) ( $this->waiting_group( $recipients, $bucket, $to )['severity'] ?? 0 ) >= EventCatalog::SEV_CRITICAL;
		if ( ! ( $ruled ? $dispatcher->allow_rule( $to, $critical ) : $dispatcher->allow_for( $to, $critical ) ) ) {
			return $this->sent_result( 'held', count( $free ), 'hourly_limit', $dispatcher->window_end() );
		}

		$before   = array_column( $free, 'attempts', 'id' );
		$failures = $this->failures_of( $to, $recipients );
		try {
			if ( 'quiet' === $bucket ) {
				$dispatcher->flush_quiet( true, array( $to ) );
			} elseif ( 'scan' === $bucket ) {
				$dispatcher->flush_scan( false, true, '', array( $to ) );
			} else {
				$center->flush( $bucket, true, array( $to ) );
			}
		} catch ( \Throwable $e ) {
			Dispatcher::caught( 'waiting email not sent', $e ); // The rows stay; a claim left behind runs out.
		}

		$left   = $outbox->rows_by_ids( array_keys( $before ) );
		$result = 'held';
		if ( $this->failures_of( $to, $recipients ) > $failures ) {
			$result = 'failed';
		} elseif ( ! $left ) {
			$result = 'sent';
		} elseif ( array_filter( array_column( $left, 'sending' ) ) ) {
			$result = 'busy';
		} else {
			foreach ( $left as $row ) {
				if ( $row['attempts'] > $before[ $row['id'] ] ) {
					$result = 'failed';
				}
			}
		}
		// The room taken from the hourly limit is given back when no email went.
		if ( 'sent' !== $result ) {
			$ruled ? $dispatcher->refund_rule( $to ) : $dispatcher->refund_for( $to );
		}

		if ( 'held' !== $result ) {
			return $this->sent_result( $result, count( $before ) );
		}
		$quiet = 'quiet' === $bucket && $dispatcher->is_quiet_now();
		$group = $this->waiting_group( $recipients, $bucket, $to );
		return $this->sent_result( 'held', count( $before ), $quiet ? 'quiet_hours' : 'hourly_limit', (int) ( $group['due'] ?? 0 ) );
	}

	/** One waiting email as {@see waiting_list()} describes it, or nothing. */
	private function waiting_group( array $recipients, string $bucket, string $to ): array {
		foreach ( $this->waiting_list( $recipients ) as $waiting ) {
			if ( $waiting['bucket'] === $bucket && $waiting['recipient'] === $to ) {
				return $waiting;
			}
		}
		return array();
	}

	/** Sends in a row that have failed to an address, as {@see Dispatcher} counts them. */
	private function failures_of( string $to, array $recipients ): int {
		if ( in_array( strtolower( $to ), array_map( 'strtolower', array_slice( $recipients, 1 ) ), true ) ) {
			return (int) ( ( (array) get_option( 'loyalsec_mail_failing', array() ) )[ strtolower( $to ) ] ?? 0 );
		}
		return (int) get_option( 'loyalsec_mail_failures', 0 );
	}

	/**
	 * @param string $result   sent, failed, held, busy or nothing.
	 * @param int    $lines    Lines concerned.
	 * @param string $reason   For held: hourly_limit or quiet_hours.
	 * @param int    $retry_at For held: when it is looked at again.
	 */
	private function sent_result( string $result, int $lines, string $reason = '', int $retry_at = 0 ) {
		return $this->ok(
			array(
				'result'     => $result,
				'lines'      => $lines,
				'reason'     => '' !== $reason ? $reason : null,
				'retry_at'   => $retry_at > 0 ? $retry_at : null,
				'retry_text' => $retry_at > 0 ? Center::when( gmdate( 'Y-m-d H:i:s', $retry_at ) ) : '',
			)
		);
	}

	/* ------------------------------------------------------------------ *
	 * Parameters, times, and what cannot be answered
	 * ------------------------------------------------------------------ */

	/** Whether the queue and history classes of this release are the ones loaded; an update can leave the earlier ones. */
	private function is_ready(): bool {
		return method_exists( Outbox::class, 'waiting_groups' ) && method_exists( NotificationLog::class, 'groups' )
			&& class_exists( Registry::class ) && class_exists( Recipients::class ) && method_exists( Center::class, 'when' ) && method_exists( Dispatcher::class, 'center' );
	}

	/** A whole number within bounds, the fallback when absent, null when it is anything else. */
	private function int_param( WP_REST_Request $request, string $name, int $fallback, int $min, int $max ): ?int {
		$value = $request->get_param( $name );
		if ( null === $value ) {
			return $fallback;
		}
		if ( ( ! is_int( $value ) && ! is_string( $value ) ) || ! preg_match( '/^\d{1,9}$/D', (string) $value ) ) {
			return null;
		}
		return (int) $value >= $min && (int) $value <= $max ? (int) $value : null;
	}

	/** A string that fits the pattern, '' when absent, null when it is anything else. */
	private function text_param( WP_REST_Request $request, string $name, string $pattern ): ?string {
		$value = $request->get_param( $name ) ?? '';
		return is_string( $value ) && preg_match( $pattern, $value ) ? $value : null;
	}

	/** The `recipient` filter: an address as it is stored (or the main setting's list), '' when absent. */
	private function address_param( WP_REST_Request $request ): ?string {
		$value = $request->get_param( 'recipient' ) ?? '';
		return is_string( $value ) && strlen( $value ) <= 191 && ( '' === $value || Recipients::valid_main( $value ) ) ? $value : null;
	}

	private function since( int $days ): string {
		return gmdate( 'Y-m-d H:i:s', time() - $days * DAY_IN_SECONDS );
	}

	/**
	 * A stored UTC time as Unix time and as site time: `at` and `at_text`, or with a name `<name>_at` and `<name>_text`.
	 *
	 * @return array<string, int|string>
	 */
	private function time_fields( string $name, string $utc ): array {
		$at = (int) strtotime( $utc . ' UTC' );
		return '' === $name
			? array( 'at' => $at, 'at_text' => Center::when( $utc ) )
			: array( $name . '_at' => $at, $name . '_text' => Center::when( $utc ) );
	}

	private function invalid() {
		return $this->fail( 'invalid_request', __( 'The request holds a value that is not allowed.', 'loyal-security' ), 400 );
	}

	private function inactive() {
		return $this->fail( 'module_disabled', __( 'Notifications module is not active.', 'loyal-security' ), 503 );
	}

	private function updating() {
		return $this->fail( 'loyalsec_updating', __( 'The plugin is being updated. Reload the page in a moment.', 'loyal-security' ), 503 );
	}

	/* ------------------------------------------------------------------ *
	 * Mute / un-mute
	 * ------------------------------------------------------------------ */

	/**
	 * Add an event type to the mute list (no more alerts of this kind on any channel).
	 */
	public function mute( WP_REST_Request $request ) {
		$type = $this->clean_type( $request );
		if ( '' === $type ) {
			return $this->fail( 'invalid_type', __( 'A valid event type is required.', 'loyal-security' ), 400 );
		}
		return $this->ok( array( 'muted' => $this->set_muted( $type, true ) ) );
	}

	/**
	 * Remove an event type from the mute list.
	 */
	public function unmute( WP_REST_Request $request ) {
		$type = $this->clean_type( $request );
		if ( '' === $type ) {
			return $this->fail( 'invalid_type', __( 'A valid event type is required.', 'loyal-security' ), 400 );
		}
		return $this->ok( array( 'muted' => $this->set_muted( $type, false ) ) );
	}

	/* ------------------------------------------------------------------ *
	 * False-positive / whitelist resolution
	 * ------------------------------------------------------------------ */

	/**
	 * Mark a specific alert as a false positive and apply the appropriate firewall
	 * whitelist action (e.g. whitelist an AJAX action, add an IP to the allow-list).
	 * The action taken depends on the event type; unknown types fall back to muting.
	 */
	public function mark_false_positive( WP_REST_Request $request ) {
		$body       = $request->get_json_params() ?: array();
		$event_type = isset( $body['event_type'] ) ? sanitize_text_field( (string) $body['event_type'] ) : '';
		$context    = isset( $body['context'] ) && is_array( $body['context'] ) ? $body['context'] : array();

		if ( '' === $event_type ) {
			return $this->fail( 'invalid_type', __( 'event_type is required.', 'loyal-security' ), 400 );
		}

		$result = $this->apply_false_positive( $event_type, $context );
		if ( is_wp_error( $result ) ) {
			return $this->fail( $result->get_error_code(), $result->get_error_message(), 400 );
		}

		$logger = $this->container->make( 'logger' );
		$logger->log(
			EventCatalog::SETTING_CHANGED,
			array(
				'module'     => 'notifications',
				'action'     => 'false_positive',
				'event_type' => $event_type,
				'resolution' => $result['action'],
				'value'      => $result['value'],
			)
		);

		return $this->ok( $result );
	}

	/**
	 * Dispatch to the correct whitelist action for a given event type.
	 *
	 * @param string               $event_type EventCatalog constant.
	 * @param array<string, mixed> $context    Decoded event context.
	 * @return array{action:string,value:string,description:string}|\WP_Error
	 */
	private function apply_false_positive( string $event_type, array $context ) {
		switch ( $event_type ) {

			case EventCatalog::NOPRIV_AJAX_CALL:
				$action = isset( $context['action'] ) ? sanitize_key( (string) $context['action'] ) : '';
				if ( '' === $action ) {
					return new \WP_Error( 'no_action', __( 'AJAX action name not found in context.', 'loyal-security' ) );
				}
				return $this->whitelist_ajax_action( $action );

			case EventCatalog::WAF_BLOCK:
			case EventCatalog::WAF_BRUTEFORCE:
			case EventCatalog::WAF_DDOS:
			case EventCatalog::WAF_RATE_LIMIT:
			case EventCatalog::WAF_BOT_BLOCK:
				$ip = isset( $context['ip'] ) ? (string) $context['ip'] : '';
				if ( '' === $ip || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
					return new \WP_Error( 'no_ip', __( 'A valid IP address was not found in the event context.', 'loyal-security' ) );
				}
				return $this->whitelist_ip( $ip );

			default:
				// Unknown type: fall back to muting the alert type.
				$muted = $this->set_muted( $event_type, true );
				return array(
					'action'      => 'muted',
					'value'       => $event_type,
					'description' => sprintf(
						/* translators: event type */
						__( 'Alerts of type "%s" are now muted. They will still be recorded in the audit log but will not send notifications.', 'loyal-security' ),
						$event_type
					),
					'muted'       => $muted,
				);
		}
	}

	/**
	 * Add an AJAX action name to the firewall's ajax_action_whitelist setting.
	 * Future unauthenticated calls to this action will not be logged.
	 *
	 * @return array{action:string,value:string,description:string}
	 */
	private function whitelist_ajax_action( string $action ): array {
		$settings = $this->container->make( 'settings' );
		$current  = array_values( array_unique( array_filter( (array) $settings->get( 'firewall', 'ajax_action_whitelist', array() ) ) ) );
		if ( ! in_array( $action, $current, true ) ) {
			$current[] = $action;
			$settings->update_module( 'firewall', array( 'ajax_action_whitelist' => $current ) );
		}
		return array(
			'action'      => 'whitelisted_ajax_action',
			'value'       => $action,
			'description' => sprintf(
				/* translators: AJAX action name */
				__( 'AJAX action "%s" is now whitelisted — it will no longer generate alerts. The feature on your site still works normally.', 'loyal-security' ),
				$action
			),
		);
	}

	/**
	 * Add an IP to the firewall's ip_whitelist setting.
	 * The IP will bypass all firewall checks on future requests.
	 *
	 * The address first gets the save-time check every other path that writes this list has (KAN-172,
	 * {@see \LoyalSecurity\Modules\Firewall\WhitelistRanges::check_entry()}). The alerts it serves carry a plain
	 * address, but a range is refused or normalised the same way, and the range cap is kept.
	 *
	 * @return array{action:string,value:string,description:string}|\WP_Error
	 */
	private function whitelist_ip( string $ip ) {
		$checked = \LoyalSecurity\Modules\Firewall\WhitelistRanges::check_entry( $ip );
		if ( null !== $checked['error'] ) {
			return new \WP_Error( 'loyalsec_bad_range', $checked['message'] );
		}
		$ip = $checked['value'];
		if ( \LoyalSecurity\Modules\Firewall\BanStore::is_proxy_address( $ip ) ) {
			return array(
				'action'      => 'refused_proxy_ip',
				'value'       => $ip,
				'description' => sprintf(
					/* translators: IP address */
					__( 'IP %s belongs to a proxy or CDN in front of your site (such as Cloudflare), so it was not allowlisted: that would let every visitor routed through it skip the firewall.', 'loyal-security' ),
					$ip
				),
			);
		}
		$settings = $this->container->make( 'settings' );
		$current  = array_values( array_unique( array_filter( (array) $settings->get( 'firewall', 'ip_whitelist', array() ) ) ) );
		if ( ! in_array( $ip, $current, true ) ) {
			$ranges = count( array_filter( $current, static fn( $e ) => is_string( $e ) && false !== strpos( $e, '/' ) ) );
			if ( false !== strpos( $ip, '/' ) && $ranges >= \LoyalSecurity\Modules\Firewall\WhitelistRanges::MAX_RANGES ) {
				return new \WP_Error(
					'loyalsec_too_many_ranges',
					/* translators: %d: the most IP ranges the allowed list can hold. */
					sprintf( __( 'Too many IP ranges. The allowed list can hold at most %d ranges; use fewer, narrower ones.', 'loyal-security' ), \LoyalSecurity\Modules\Firewall\WhitelistRanges::MAX_RANGES )
				);
			}
			$current[] = $ip;
			$settings->update_module( 'firewall', array( 'ip_whitelist' => $current ) );
		}
		return array(
			'action'      => 'whitelisted_ip',
			'value'       => $ip,
			'description' => sprintf(
				/* translators: IP address */
				__( 'IP %s has been added to the firewall whitelist. It will bypass all firewall checks on future requests.', 'loyal-security' ),
				$ip
			),
		);
	}

	/**
	 * Return a resolved whitelist record if the subject of this event is already whitelisted,
	 * so the history UI can show a "✅ Already whitelisted" badge instead of an action button.
	 *
	 * @param string   $type    Event type.
	 * @param string[] $ctx     Decoded event context.
	 * @param string[] $ajax_wl Current ajax_action_whitelist.
	 * @param string[] $ip_wl   Current ip_whitelist.
	 * @return array{action:string,value:string}|null
	 */
	private function get_whitelist_status( string $type, array $ctx, array $ajax_wl, array $ip_wl ): ?array {
		switch ( $type ) {
			case EventCatalog::NOPRIV_AJAX_CALL:
				$action = isset( $ctx['action'] ) ? (string) $ctx['action'] : '';
				if ( '' !== $action && in_array( $action, $ajax_wl, true ) ) {
					return array( 'action' => 'whitelisted_ajax_action', 'value' => $action );
				}
				return null;

			case EventCatalog::WAF_BLOCK:
			case EventCatalog::WAF_BRUTEFORCE:
			case EventCatalog::WAF_DDOS:
			case EventCatalog::WAF_RATE_LIMIT:
			case EventCatalog::WAF_BOT_BLOCK:
				$ip = isset( $ctx['ip'] ) ? (string) $ctx['ip'] : '';
				if ( '' !== $ip && in_array( $ip, $ip_wl, true ) ) {
					return array( 'action' => 'whitelisted_ip', 'value' => $ip );
				}
				return null;

			default:
				return null;
		}
	}

	/**
	 * Read, mutate, and persist the muted-events list. Returns the new list.
	 *
	 * @return string[]
	 */
	private function set_muted( string $type, bool $mute ): array {
		/** @var Settings $settings */
		$settings = $this->container->make( 'settings' );
		$current  = array_values( array_filter( array_map( 'strval', (array) $settings->get( 'notifications', 'muted_events', array() ) ) ) );

		if ( $mute ) {
			if ( ! in_array( $type, $current, true ) ) {
				$current[] = $type;
			}
		} else {
			$current = array_values( array_diff( $current, array( $type ) ) );
		}

		$values = array( 'muted_events' => $current );
		if ( $mute ) {
			// Muted by hand: not part of the email summary either.
			$module                   = Plugin::instance()->module( 'notifications' );
			$soft                     = $module ? (array) $module->get_setting( 'summary_events', array() ) : array();
			$values['summary_events'] = array_values( array_diff( $soft, array( $type ) ) );
		}
		// The type's own level would speak louder than the mute, or keep an un-muted type in the dashboard.
		$levels = $settings->get( 'notifications', 'levels', array() );
		$own    = 'type:' . $type;
		if ( is_array( $levels ) && isset( $levels[ $own ] ) && ( $mute || 'dashboard' === $levels[ $own ] ) ) {
			unset( $levels[ $own ] );
			$values['levels'] = $levels;
		}
		$settings->update_module( 'notifications', $values );

		/** @var Logger $logger */
		$logger = $this->container->make( 'logger' );
		$logger->log(
			EventCatalog::SETTING_CHANGED,
			array( 'module' => 'notifications', 'action' => $mute ? 'mute' : 'unmute', 'event_type' => $type )
		);

		return $current;
	}

	/**
	 * Resolve guidance for a single event type (used by the UI for the muted list labels).
	 */
	public function get_guide( WP_REST_Request $request ) {
		$type = $this->clean_type( $request );
		if ( '' === $type ) {
			return $this->fail( 'invalid_type', __( 'A valid event type is required.', 'loyal-security' ), 400 );
		}
		return $this->ok( EventGuide::for_event( $type, array(), (int) EventCatalog::default_severity( $type ) ) );
	}

	/**
	 * Sanitise an incoming event-type parameter (JSON body or query).
	 */
	private function clean_type( WP_REST_Request $request ): string {
		$type = (string) $request->get_param( 'type' );
		if ( '' === $type ) {
			$body = $request->get_json_params();
			$type = is_array( $body ) && isset( $body['type'] ) ? (string) $body['type'] : '';
		}
		$type = preg_replace( '/[^a-z0-9_.]/', '', strtolower( $type ) ) ?? '';
		return substr( $type, 0, 64 );
	}
}
