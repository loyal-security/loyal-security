<?php
/**
 * Human guidance for security events.
 *
 * Turns a raw event type (e.g. `audit.option.critical`) plus its recorded context into
 * something a non-expert site owner can act on:
 *
 *   - title    A plain-language headline.
 *   - meaning  What actually happened and why it matters.
 *   - legit    When this is normal / how to tell a false positive from a real threat.
 *   - fix      Concrete next steps ("what to do").
 *   - facts    What was recorded, in words ({@see EventDetails}).
 *   - verdict  Whether the reader has to act, and `button` the screen to do it on ({@see GuideTexts}).
 *
 * This is the single source of truth shared by the e-mail template
 * ({@see Dispatcher::email_body()}) and the dashboard notification centre (exposed via
 * {@see \LoyalSecurity\Rest\Controllers\NotificationsController}). Keep it dependency-light
 * and side-effect-free.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Notifications;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Modules\Audit\EventCatalog;

/**
 * Static catalogue of per-event guidance.
 */
final class EventGuide {

	/**
	 * Labels of the context keys that are shown ({@see EventDetails}).
	 *
	 * @return array<string, string>
	 */
	private static function key_labels(): array {
		return EventDetails::labels();
	}

	/**
	 * Resolve full guidance for a single event.
	 *
	 * @param string               $type     Event type constant.
	 * @param array<string, mixed> $context  Decoded context (associative array).
	 * @param int                  $severity Numeric severity.
	 * @param array<string, mixed> $row      The event row, when the alert is about this one event: who did it.
	 * @return array<string, mixed> title, icon, severity_label, verdict, verdict_label, verdict_line, meaning, legit, fix,
	 *                              facts, button (label, url) and by (who to name in a subject).
	 */
	public static function for_event( string $type, array $context = array(), int $severity = 10, array $row = array() ): array {
		$entry   = self::lookup( $type, $context );
		$action  = GuideTexts::actions()[ $type ] ?? array( GuideTexts::INFO, 'logs' );
		$verdict = $action[0];
		$object  = self::object_of( $type, $context );
		if ( '' !== $object && empty( $context['throttle_summary'] ) ) {
			$entry['title'] .= ': ' . $object;
		}

		// A cleanup, repair or lockdown that left something undone asks for action.
		if ( in_array( $type, array( 'incident.cleanup.completed', 'incident.recovered', 'incident.core.repaired', 'incident.plugin.repaired', 'incident.lockdown' ), true )
			&& ( ! empty( $context['failed'] ) || ! empty( $context['manual_review'] ) || ! empty( $context['scan_incomplete'] )
				|| ( isset( $context['ok'] ) && ! $context['ok'] ) || in_array( 'failed', (array) ( $context['actions'] ?? array() ), true ) ) ) {
			$verdict = GuideTexts::ACT;
		}

		// While the firewall only watches, nothing is stopped and no text says it was.
		if ( 0 === strpos( $type, 'waf.' ) && ( ! empty( $context['audit_only'] ) || ! empty( $context['detection_only'] ) ) ) {
			$watched = GuideTexts::watched();
			$verdict = GuideTexts::INFO;
			/* translators: %s: what was noticed, e.g. "a rate limit was reached". */
			$entry['title']   = sprintf( __( 'Watching only: %s', 'loyal-security' ), $watched[ $type ] ?? __( 'a firewall rule matched', 'loyal-security' ) );
			$entry['meaning'] = __( 'This protection is only watching for now, so the request was let through and noted.', 'loyal-security' );
			$entry['legit']   = __( 'Real visitors can appear here. That is what watching is for.', 'loyal-security' );
			$entry['fix']     = array( __( 'Look at a few of these. If they are all unwanted, switch the protection to blocking under Firewall.', 'loyal-security' ) );
		}

		$target = (int) ( $context['user_id'] ?? 0 );
		$button = GuideTexts::button( $action[1] );
		// The result of the check, with the records it is about, is on the Compliance screen.
		if ( 'audit.tamper_detected' === $type ) {
			$button = array(
				'label' => __( 'See the check result', 'loyal-security' ),
				'url'   => (string) admin_url( 'admin.php?page=loyal-security#/compliance' ),
			);
		}
		if ( 'user' === $action[1] && $target > 0 ) {
			$button['url'] = (string) admin_url( 'user-edit.php?user_id=' . $target );
		}

		if ( 'post' === $action[1] && ! empty( $context['post_id'] ) ) {
			$button['url'] = (string) admin_url( 'post.php?post=' . (int) $context['post_id'] . '&action=edit' );
		}

		$by    = '';
		$actor = (int) ( $row['user_id'] ?? 0 );
		if ( $actor > 0 && $actor !== $target && preg_match( '/^(wp\.(plugin|theme|core|user|file|app_password)|audit\.option|settings\.|under_attack\.|firewall\.|hardening\.(reverted|login_url))/', $type ) ) {
			$user = get_userdata( $actor );
			$by   = $user ? (string) $user->user_login : '';
		}

		$labels = self::verdicts();
		return array(
			'title'          => $entry['title'],
			'icon'           => $entry['icon'],
			'severity_label' => EventCatalog::severity_display( $severity ),
			'verdict'        => $verdict,
			'verdict_label'  => $labels[ $verdict ][0],
			'verdict_line'   => $labels[ $verdict ][1],
			'meaning'        => $entry['meaning'],
			'legit'          => $entry['legit'],
			'fix'            => $entry['fix'],
			'facts'          => EventDetails::facts( $type, $context, $row ),
			'button'         => $button,
			'by'             => $by,
		);
	}

	/**
	 * The first words of an alert: whether the reader has to do something.
	 *
	 * @return array<string, array{0:string, 1:string}> Verdict => short label, sentence.
	 */
	private static function verdicts(): array {
		return array(
			GuideTexts::ACT     => array( __( 'Action needed', 'loyal-security' ), __( 'Please look at this and follow the steps below.', 'loyal-security' ) ),
			GuideTexts::CHECK   => array( __( 'Check this', 'loyal-security' ), __( 'If you or a colleague did this on purpose, there is nothing to do.', 'loyal-security' ) ),
			GuideTexts::BLOCKED => array( __( 'Blocked, nothing to do', 'loyal-security' ), __( 'It was stopped by the plugin.', 'loyal-security' ) ),
			GuideTexts::INFO    => array( __( 'Nothing to do', 'loyal-security' ), __( 'This is for your information.', 'loyal-security' ) ),
		);
	}

	/** The thing an alert is about, for its title and subject. */
	private static function object_of( string $type, array $context ): string {
		$text = static function ( string ...$keys ) use ( $context ): string {
			foreach ( $keys as $key ) {
				if ( isset( $context[ $key ] ) && is_scalar( $context[ $key ] ) && '' !== (string) $context[ $key ] ) {
					return (string) $context[ $key ];
				}
			}
			return '';
		};
		$account = static function () use ( $context, $text ): string {
			$name = $text( 'username', 'login' );
			if ( '' === $name && ! empty( $context['user_id'] ) ) {
				$user = get_userdata( (int) $context['user_id'] );
				$name = $user ? (string) $user->user_login : '';
			}
			return $name;
		};
		switch ( $type ) {
			case 'wp.user.admin_created':
			case 'auth.2fa.disabled':
			case 'wp.app_password.created':
			case 'intel.travel.detected':
				return $account();
			case 'wp.user.role':
				$name = $account();
				$role = $text( 'new_role' );
				return '' !== $name && '' !== $role ? $name . ' → ' . EventDetails::role( $role ) : $name;
			case 'wp.theme.switched':
				return $text( 'theme' );
			case 'wp.core.updated':
				return $text( 'version' );
			case 'pro.csp_unknown_script':
				return EventDetails::defang( $text( 'domain' ), true );
			case 'wp.file.edited':
				$file = $text( 'file', 'path' );
				return '' === $file ? '' : EventDetails::file( $file );
			case 'threatintel.vuln.found':
				return EventDetails::defang( $text( 'name', 'slug', 'plugin' ) );
			case 'scanner.vuln_autopatched':
			case 'scanner.vuln_autopatch_failed':
				$plugin = $text( 'plugin' );
				return '' === $plugin ? '' : EventDetails::plugin( $plugin );
			case 'integrity.changed':
				// Whose files these are, not their paths: the list below has those.
				$owners = array_unique( array_map( array( EventDetails::class, 'owner' ), EventDetails::changed_files( $text( 'scan_id' ) ) ) );
				return implode( ', ', array_slice( $owners, 0, 3 ) );
		}
		return '';
	}

	/**
	 * Look up guidance by exact type, then by category prefix, then a generic fallback.
	 * Certain entries are refined with values pulled from the context.
	 *
	 * @param string               $type    Event type.
	 * @param array<string, mixed> $context Decoded context.
	 * @return array{title:string,icon:string,meaning:string,legit:string,fix:string[]}
	 */
	private static function lookup( string $type, array $context ): array {
		$map = array_merge( self::map(), GuideTexts::map() );

		if ( isset( $map[ $type ] ) ) {
			$entry = $map[ $type ];
		} else {
			$entry = self::category_fallback( $type );
		}

		// Context-aware refinement for the highest-noise events.
		if ( EventCatalog::CRITICAL_OPTION_CHANGED === $type ) {
			$option = isset( $context['option'] ) ? (string) $context['option'] : '';
			$entry  = self::refine_critical_option( $entry, $option );
		}

		if ( ( EventCatalog::PLUGIN_ACTIVATED === $type || EventCatalog::PLUGIN_DEACTIVATED === $type ) && ! empty( $context['plugin'] ) && empty( $context['throttle_summary'] ) ) {
			$name = self::plugin_name( (string) $context['plugin'] );
			/* translators: %s: plugin name. */
			$title          = EventCatalog::PLUGIN_ACTIVATED === $type ? __( 'Plugin activated: %s', 'loyal-security' ) : __( 'Plugin deactivated: %s', 'loyal-security' );
			$entry['title'] = sprintf( $title, $name );
		}

		if ( EventCatalog::NOPRIV_AJAX_CALL === $type ) {
			$entry = self::refine_nopriv_ajax( $entry, $context );
		}

		if ( 'audit.tamper_detected' === $type ) {
			$entry = self::refine_audit_seal( $entry, $context );
		}

		if ( ! empty( $context['throttle_summary'] ) ) {
			$entry = self::refine_throttle_summary( $entry, $context );
		}

		return $entry;
	}

	/**
	 * The daily check of the audit log against its seals: what was wrong, from the first problem it recorded, and why that
	 * matters. Only what was recorded is said: an add-on that sends no numbers gets no numbers.
	 *
	 * @param array{title:string,icon:string,meaning:string,legit:string,fix:string[]} $entry   Base entry.
	 * @param array<string, mixed>                                                      $context problems and first.
	 * @return array{title:string,icon:string,meaning:string,legit:string,fix:string[]}
	 */
	private static function refine_audit_seal( array $entry, array $context ): array {
		$first  = is_array( $context['first'] ?? null ) ? $context['first'] : array();
		$kind   = (string) ( $first['kind'] ?? '' );
		$seq    = (int) ( $first['seq'] ?? 0 );
		$from   = (int) ( $first['from_id'] ?? 0 );
		$to     = (int) ( $first['to_id'] ?? 0 );
		$sealed = (int) ( $first['anchored'] ?? 0 );
		$found  = isset( $first['found'] ) ? (int) $first['found'] : -1;
		$counts = 'ok' === ( $first['copy'] ?? '' ) && is_array( $first['counts'] ?? null ) ? array_map( 'intval', $first['counts'] ) : array();
		$gone   = (int) ( $counts['deleted'] ?? 0 );
		$edited = (int) ( $counts['changed'] ?? 0 );
		$extra  = (int) ( $counts['added'] ?? 0 );
		$range  = $from > 0 && $to >= $from;
		$what   = array();
		$wrong  = '';

		if ( 'chain_break' === $kind && $seq > 0 ) {
			$wrong  = 'seals';
			/* translators: %d: number of a seal. */
			$what[] = sprintf( __( 'The seals themselves do not fit together: seal %d does not continue the one before it.', 'loyal-security' ), $seq );
		} elseif ( $range && $sealed > 0 && $found >= 0 && $found < $sealed && 0 === $edited + $extra ) {
			$wrong = 'missing';
			$n     = $sealed - $found;
			// Ids with no gap between them: the difference is exact. Otherwise records may also have been put in.
			$what[] = $sealed === $to - $from + 1
				/* translators: 1: records missing, 2: records sealed, 3: first event number, 4: last event number. */
				? sprintf( _n( '%1$d of %2$d sealed records is missing from the log (events %3$d to %4$d).', '%1$d of %2$d sealed records are missing from the log (events %3$d to %4$d).', $n, 'loyal-security' ), $n, $sealed, $from, $to )
				/* translators: 1: records missing, 2: records sealed, 3: first event number, 4: last event number. */
				: sprintf( _n( 'At least %1$d of %2$d sealed records is missing from the log (events %3$d to %4$d).', 'At least %1$d of %2$d sealed records are missing from the log (events %3$d to %4$d).', $n, 'loyal-security' ), $n, $sealed, $from, $to );
		} elseif ( $range && $gone + $edited + $extra > 0 ) {
			$wrong = $gone > 0 ? 'missing' : ( $edited > 0 ? 'changed' : 'added' );
			$parts = array();
			if ( $gone > 0 ) {
				/* translators: %d: number of records. */
				$parts[] = sprintf( _n( '%d record was removed', '%d records were removed', $gone, 'loyal-security' ), $gone );
			}
			if ( $edited > 0 ) {
				/* translators: %d: number of records. */
				$parts[] = sprintf( _n( '%d record was changed', '%d records were changed', $edited, 'loyal-security' ), $edited );
			}
			if ( $extra > 0 ) {
				/* translators: %d: number of records. */
				$parts[] = sprintf( _n( '%d record was added', '%d records were added', $extra, 'loyal-security' ), $extra );
			}
			/* translators: 1: first event number, 2: last event number, 3: what differs, e.g. "3 records were removed, 1 record was changed". */
			$what[] = sprintf( __( 'Compared with the off-site copy of events %1$d to %2$d: %3$s.', 'loyal-security' ), $from, $to, implode( ', ', $parts ) );
		} elseif ( $range && $sealed > 0 && $found === $sealed ) {
			// As many as were sealed: one may have been edited, or one removed and another put in its place.
			$wrong  = 'altered';
			/* translators: 1: records sealed, 2: first event number, 3: last event number. */
			$what[] = sprintf( _n( 'At least one of %1$d sealed record was changed or replaced after it was sealed (events %2$d to %3$d).', 'At least one of %1$d sealed records was changed or replaced after it was sealed (events %2$d to %3$d).', $sealed, 'loyal-security' ), $sealed, $from, $to );
		} elseif ( $range && $sealed > 0 && $found > $sealed ) {
			$wrong  = 'added';
			/* translators: 1: records in the log now, 2: first event number, 3: last event number, 4: records sealed. */
			$what[] = sprintf( _n( 'There is %1$d record in events %2$d to %3$d, but only %4$d were sealed.', 'There are %1$d records in events %2$d to %3$d, but only %4$d were sealed.', $found, 'loyal-security' ), $found, $from, $to, $sealed );
		} elseif ( $range ) {
			/* translators: 1: first event number, 2: last event number. */
			$what[] = sprintf( __( 'The problem is in events %1$d to %2$d.', 'loyal-security' ), $from, $to );
			if ( is_string( $first['detail'] ?? null ) && '' !== $first['detail'] ) {
				$what[] = sanitize_text_field( $first['detail'] );
			}
		} else {
			$what[] = $entry['meaning'];
		}

		if ( 'mismatch' === ( $first['copy'] ?? '' ) ) {
			$what[] = __( 'The off-site copy of these events does not match the seal either, so it cannot show what was there.', 'loyal-security' );
		}

		$when  = static function ( $value ): string {
			return is_string( $value ) && preg_match( '/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/', $value ) ? Center::when( $value ) : '';
		};
		$after = $when( $first['after_at'] ?? null );
		$last  = $when( $first['last_at'] ?? null );
		if ( '' !== $after && '' !== $last && $first['after_at'] > $first['last_at'] ) {
			$after = $last = ''; // Dates that cannot be right are not told.
		}
		if ( '' !== $after && '' !== $last ) {
			/* translators: 1: date and time, 2: date and time. */
			$what[] = sprintf( __( 'They were recorded between %1$s and %2$s.', 'loyal-security' ), $after, $last );
		} elseif ( '' !== $last ) {
			/* translators: %s: date and time. */
			$what[] = sprintf( __( 'The last of them was recorded at %s.', 'loyal-security' ), $last );
		}
		$ids = array_slice( array_filter( array_map( 'intval', array_filter( (array) ( $first['missing'] ?? array() ), 'is_numeric' ) ) ), 0, 10 );
		if ( $ids ) {
			/* translators: %s: event numbers. */
			$what[] = sprintf( __( 'Missing: events %s.', 'loyal-security' ), implode( ', ', $ids ) );
		}
		$others = (int) ( $context['problems'] ?? 0 ) - 1;
		if ( $others > 0 ) {
			/* translators: %d: number of other sealed ranges. */
			$what[] = sprintf( _n( '%d other sealed range also has problems.', '%d other sealed ranges also have problems.', $others, 'loyal-security' ), $others );
		}
		$what[] = __( 'This matters because someone who breaks into a site may delete or edit log records to hide what they did.', 'loyal-security' );

		$titles = array(
			'missing' => __( 'Records are missing from the audit log', 'loyal-security' ),
			'changed' => __( 'Audit log records were changed', 'loyal-security' ),
			'altered' => __( 'Audit log records were changed or replaced', 'loyal-security' ),
			'added'   => __( 'Records were added to the audit log', 'loyal-security' ),
			'seals'   => __( 'The audit log seals do not fit together', 'loyal-security' ),
		);

		$entry['title']   = $titles[ $wrong ] ?? $entry['title'];
		$entry['meaning'] = implode( ' ', $what );
		$entry['legit']   = __( 'A database restore, a migration or a manual edit of the log table causes this too. If one of those was done since these records were written, this is expected.', 'loyal-security' );
		$entry['fix']     = array(
			__( 'Ask whether anyone restored, moved or edited the database since these records were written, your host included.', 'loyal-security' ),
			__( 'Open the check result to see the affected records, then look at what else the Audit Log shows around that time.', 'loyal-security' ),
			__( 'If nobody did, treat the site as compromised: check who can reach the database and the hosting account, change those passwords and run a malware scan.', 'loyal-security' ),
		);
		return $entry;
	}

	/**
	 * What to say about an alert that was raised on the cron URL. Only the plugin's own checks drop the address and the
	 * URL: nobody's request caused what they found. Anyone can request wp-cron.php, so every other alert keeps both and
	 * only gains a line saying it was raised in a background run.
	 *
	 * @param string               $type    Event type.
	 * @param array<string, mixed> $data    Event row.
	 * @param bool                 $running The run that logged the event is the one asking.
	 * @return array{0:string, 1:string, 2:bool}|array{} Label, value and whether they stand in for address and URL;
	 *                                                  empty when the alert was not raised in a background run.
	 */
	public static function background_row( string $type, array $data, bool $running ): array {
		$uri = (string) ( $data['request_uri'] ?? '' );
		if ( '' === $uri ) {
			// A system cron through the command line has no URL.
			$cron = $running && function_exists( 'wp_doing_cron' ) && wp_doing_cron() && false === strpos( (string) ( is_string( $data['context'] ?? '' ) ? ( $data['context'] ?? '' ) : '' ), '"via":"summary"' );
		} else {
			$cron = \LoyalSecurity\Support\RequestUri::is_cron( $uri );
		}
		if ( ! $cron ) {
			return array();
		}
		// Exact names: a type that is not listed keeps the address, also when its name starts like one that is.
		$audit    = __( 'the daily audit log check', 'loyal-security' );
		$scan     = __( 'a malware scan', 'loyal-security' );
		$files    = __( 'a file integrity check', 'loyal-security' );
		$vuln     = __( 'a vulnerability check', 'loyal-security' );
		$uptime   = __( 'the uptime check', 'loyal-security' );
		$sentinel = __( 'the scheduled Sentinel AI review', 'loyal-security' );
		$backup   = __( 'the backup task', 'loyal-security' );
		$checks   = array(
			'audit.tamper_detected'              => $audit,
			'audit.erasure_unverified'           => $audit,
			'scan.started'                       => $scan,
			'scan.completed'                     => $scan,
			'scan.finding'                       => $scan,
			'scan.incomplete'                    => $scan,
			'integrity.changed'                  => $files,
			'integrity.incomplete'               => $files,
			'integrity.resolved'                 => $files,
			'scanner.vuln_autopatched'           => $vuln,
			'scanner.vuln_autopatch_failed'      => $vuln,
			'scanner.vuln_autoupdate_blocked'    => $vuln,
			'monitoring.site.down'               => $uptime,
			'monitoring.site.recovered'          => $uptime,
			'hardening.exposure.finding'         => __( 'the exposed files check', 'loyal-security' ),
			'sentinel.case.opened'               => $sentinel,
			'sentinel.verdict'                   => $sentinel,
			'sentinel.action.taken'              => $sentinel,
			'sentinel.action.queued'             => $sentinel,
			'sentinel.action.reversed'           => $sentinel,
			'sentinel.false_positive'            => $sentinel,
			'sentinel.rate_limited'              => $sentinel,
			'sentinel.cleanup'                   => $sentinel,
			'sentinel.analysis_failed'           => $sentinel,
			'incident.backup.created'            => $backup,
			'incident.backup.restored'           => $backup,
			'incident.backup.storage_high'       => $backup,
			'incident.backup.incomplete_removed' => $backup,
			'backup.offsite_upload'              => $backup,
			'backup.offsite_fetch'               => $backup,
			'backup.offsite_failed'              => $backup,
			'agency.hub_sites_stale'             => __( 'the scheduled Agency Hub check', 'loyal-security' ),
		);
		// Sentinel also applies the owner's rules inside the request that broke one, which anybody can address to
		// wp-cron.php: these drop the address only when the log entry names somebody else as the one acted against.
		$live = array( 'sentinel.verdict', 'sentinel.action.taken', 'sentinel.action.queued', 'sentinel.rate_limited' );
		$own  = '' === $uri || ! in_array( $type, $live, true ) || self::is_another_address( $data );
		if ( $own && isset( $checks[ $type ] ) ) {
			return array( __( 'Found by', 'loyal-security' ), $checks[ $type ], true );
		}
		return array( __( 'Triggered by', 'loyal-security' ), \LoyalSecurity\Support\RequestUri::cron_label(), false );
	}

	/**
	 * Whether the address a log entry names (an address or a range) is clearly not the one of the request that wrote it.
	 * False whenever that cannot be told, so that the request's address is then shown.
	 *
	 * @param array<string, mixed> $data Event row.
	 */
	private static function is_another_address( array $data ): bool {
		$context = $data['context'] ?? array();
		$context = is_array( $context ) ? $context : json_decode( (string) $context, true );
		$named   = is_array( $context ) && is_string( $context['ip'] ?? null ) ? trim( $context['ip'] ) : '';
		$bytes   = static function ( string $ip ): string {
			$packed = false !== filter_var( $ip, FILTER_VALIDATE_IP ) ? (string) inet_pton( $ip ) : '';
			// An IPv4 address written as IPv6 is that IPv4 address.
			return 16 === strlen( $packed ) && 0 === strpos( $packed, str_repeat( "\0", 10 ) . "\xff\xff" ) ? substr( $packed, 12 ) : $packed;
		};
		$there   = $bytes( explode( '/', $named )[0] );
		$here    = $bytes( (string) ( $data['ip'] ?? '' ) );
		if ( '' === $there || '' === $here || $there === $here ) {
			return false;
		}
		if ( false !== strpos( $named, '/' ) && \LoyalSecurity\Support\Ip::cidr_match( (string) inet_ntop( $here ), $named ) ) {
			return false;
		}
		// One IPv6 client has a whole /64 to choose from.
		return 16 !== strlen( $here ) || 16 !== strlen( $there ) || substr( $here, 0, 8 ) !== substr( $there, 0, 8 );
	}

	/**
	 * A plugin's display name, else its file.
	 *
	 * @param string $file Plugin file, relative to the plugins folder.
	 */
	private static function plugin_name( string $file ): string {
		$path = WP_PLUGIN_DIR . '/' . $file;
		if ( 0 !== validate_file( $file ) || ! is_readable( $path ) ) {
			return $file;
		}
		$data = get_file_data( $path, array( 'name' => 'Plugin Name' ) );
		return '' !== $data['name'] ? $data['name'] : $file;
	}

	/**
	 * A summary row written by the audit log's throttle in place of many repeats of one event.
	 *
	 * @param array{title:string,icon:string,meaning:string,legit:string,fix:string[]} $entry   Base entry.
	 * @param array<string, mixed>                                                      $context Summary context.
	 * @return array{title:string,icon:string,meaning:string,legit:string,fix:string[]}
	 */
	private static function refine_throttle_summary( array $entry, array $context ): array {
		$n    = (int) ( $context['suppressed'] ?? 0 );
		$what = 'waf.ban.added:active_ban' === ( $context['throttle_key'] ?? '' )
			? __( 'Repeat requests from a banned IP', 'loyal-security' )
			: $entry['title'];

		$entry['title'] = sprintf(
			/* translators: 1: event name, 2: number of repeats. */
			_n( '%1$s: %2$s more repeat suppressed', '%1$s: %2$s more repeats suppressed', $n, 'loyal-security' ),
			$what,
			number_format_i18n( $n )
		);
		$entry['meaning'] = sprintf(
			/* translators: 1: number of events, 2: start time, 3: end time (UTC). */
			_n( '%1$s more event like this (%2$s to %3$s UTC) was handled as usual but not stored one by one, to keep the audit log small. The first ones were logged and alerted on normally.', '%1$s more events like this (%2$s to %3$s UTC) were handled as usual but not stored one by one, to keep the audit log small. The first ones were logged and alerted on normally.', $n, 'loyal-security' ),
			number_format_i18n( $n ),
			(string) ( $context['window_start'] ?? '' ),
			(string) ( $context['window_end'] ?? '' )
		) . ' ' . $entry['meaning'];
		return $entry;
	}

	/**
	 * Refine the "critical option changed" guidance based on *which* option changed —
	 * the difference between "someone edited your admin e-mail" and "a plugin list changed"
	 * matters a lot to the reader.
	 *
	 * @param array{title:string,icon:string,meaning:string,legit:string,fix:string[]} $entry Base entry.
	 * @param string                                                                    $option Option key.
	 * @return array{title:string,icon:string,meaning:string,legit:string,fix:string[]}
	 */
	private static function refine_critical_option( array $entry, string $option ): array {
		$known = array(
			'siteurl'         => __( 'the site address (WordPress Address / Site Address)', 'loyal-security' ),
			'home'            => __( 'the site home URL', 'loyal-security' ),
			'admin_email'     => __( 'the site administrator e-mail', 'loyal-security' ),
			'active_plugins'  => __( 'the list of active plugins', 'loyal-security' ),
			'template'        => __( 'the active theme (parent template)', 'loyal-security' ),
			'stylesheet'      => __( 'the active theme (stylesheet)', 'loyal-security' ),
			'users_can_register' => __( 'the open-registration setting', 'loyal-security' ),
			'default_role'    => __( 'the default role for new users', 'loyal-security' ),
		);

		if ( isset( $known[ $option ] ) ) {
			/* translators: %s: WordPress option name, e.g. admin_email. */
			$entry['title']   = sprintf( __( 'Critical setting changed: %s', 'loyal-security' ), EventDetails::option( $option ) );
			$entry['meaning'] = sprintf(
				/* translators: %s: description of the setting, e.g. "the site administrator e-mail". */
				__( 'A security-sensitive WordPress setting — %s — was just modified. Attackers change these to redirect traffic, hijack password-reset e-mails, or auto-activate a malicious plugin, so every change is reported.', 'loyal-security' ),
				$known[ $option ]
			);
		} elseif ( '' !== $option ) {
			/* translators: %s: WordPress option name, e.g. admin_email. */
			$entry['title'] = sprintf( __( 'Critical setting changed: %s', 'loyal-security' ), EventDetails::option( $option ) );
		}

		return $entry;
	}

	/**
	 * Make the nopriv-AJAX guidance specific to the actual action and whether it is registered.
	 *
	 * @param array{title:string,icon:string,meaning:string,legit:string,fix:string[]} $entry   Base entry.
	 * @param array<string,mixed>                                                       $context Decoded context.
	 * @return array{title:string,icon:string,meaning:string,legit:string,fix:string[]}
	 */
	private static function refine_nopriv_ajax( array $entry, array $context ): array {
		$action     = isset( $context['action'] ) ? (string) $context['action'] : '';
		$registered = isset( $context['registered'] ) ? (bool) $context['registered'] : null;

		if ( '' !== $action ) {
			$entry['title'] = $registered
				/* translators: %s: AJAX action name. */
				? sprintf( __( 'Unauthenticated AJAX call: %s (registered)', 'loyal-security' ), $action )
				/* translators: %s: AJAX action name. */
				: sprintf( __( 'Unregistered AJAX probe: %s', 'loyal-security' ), $action );
		}

		if ( null !== $registered ) {
			if ( $registered ) {
				// Registered calls only reach here when the admin enabled monitor_registered_nopriv_ajax.
				$entry['legit'] = sprintf(
					/* translators: %s: AJAX action name. */
					__( 'The action "%s" IS registered by a plugin — this is an expected public endpoint. It appears here only because you enabled monitoring of all nopriv AJAX calls. You can whitelist this action to remove it from future alerts.', 'loyal-security' ),
					$action
				);
				array_unshift(
					$entry['fix'],
					/* translators: %s: AJAX action name. */
					sprintf( __( '✅ "%s" is registered — if it is a plugin feature you recognise, click "Whitelist this AJAX action" below.', 'loyal-security' ), $action )
				);
			} else {
				$entry['legit'] = sprintf(
					/* translators: %s: AJAX action name. */
					__( '🚨 The action "%s" is NOT registered by any active plugin. Nothing on your site should be responding to this — it is almost certainly a scanner or attacker probing for unprotected backdoors or previously removed plugins.', 'loyal-security' ),
					$action
				);
				array_unshift(
					$entry['fix'],
					/* translators: %s: AJAX action name. */
					sprintf( __( '🚨 "%s" has no handler — this is a probe. Check whether it repeats from the same IP and ban it if so.', 'loyal-security' ), $action )
				);
			}
		}

		return $entry;
	}

	/**
	 * An event type that an older EventCatalog may not define (KAN-199).
	 *
	 * While WordPress replaces the plugin's files, the request that does it still runs the OLD classes. If the
	 * first alert it dispatches comes after the files were swapped (an upload-over install, `wp plugin install
	 * --force`), this file is loaded fresh against the OLD EventCatalog, and a constant added since is a fatal
	 * "undefined constant". The ones added in 1.6.0 are looked up here; the literal is the same string the
	 * catalogue holds.
	 *
	 * @param string $name  Constant name in EventCatalog.
	 * @param string $value Its value.
	 */
	private static function type( string $name, string $value ): string {
		$const = EventCatalog::class . '::' . $name;
		return defined( $const ) ? (string) constant( $const ) : $value;
	}

	/**
	 * The full per-type guidance catalogue.
	 *
	 * @return array<string, array{title:string,icon:string,meaning:string,legit:string,fix:string[]}>
	 */
	private static function map(): array {
		return array(

			/* ---- Critical option / settings changes ------------------------ */
			EventCatalog::CRITICAL_OPTION_CHANGED => array(
				'title'   => __( 'A critical setting was changed', 'loyal-security' ),
				'icon'    => '⚙️',
				'meaning' => __( 'A security-sensitive WordPress option was modified. These settings control who can log in, where the site lives, and which code runs, so unexpected changes can indicate a compromise.', 'loyal-security' ),
				'legit'   => __( 'This is almost always YOU or another administrator making a normal change (updating the admin e-mail, activating a plugin, editing site settings). It is a false positive if the timing lines up with something you just did in wp-admin.', 'loyal-security' ),
				'fix'     => array(
					__( 'Check the "When" and user against your own recent activity — did you or a teammate just change a setting?', 'loyal-security' ),
					__( 'Open the Audit Log and filter by this event to see the user account and IP behind the change.', 'loyal-security' ),
					__( 'If you do NOT recognise it: change all administrator passwords, review Users for unfamiliar accounts, and run a full malware scan.', 'loyal-security' ),
					__( 'If it was expected: there is nothing to do. You can change how this alert type reaches you on the What to send tab of Notifications.', 'loyal-security' ),
				),
			),
			EventCatalog::SUSPICIOUS_OPTION => array(
				'title'   => __( 'A setting was changed to a suspicious value', 'loyal-security' ),
				'icon'    => '⚠️',
				'meaning' => __( 'A WordPress option was updated with content that looks like injected code or a malicious redirect (e.g. a <script> tag or PHP in a value that should be plain text).', 'loyal-security' ),
				'legit'   => __( 'Rarely legitimate. Some page-builder or widget plugins do store markup in options — compare the value against what that plugin normally saves.', 'loyal-security' ),
				'fix'     => array(
					__( 'Review the "New value" below — does it contain script tags, iframes, or encoded PHP?', 'loyal-security' ),
					__( 'If it looks injected, restore the option to a known-good value and run a full malware scan.', 'loyal-security' ),
					__( 'Check recently modified files under Scanner → Integrity for the source of the injection.', 'loyal-security' ),
				),
			),
			EventCatalog::SETTING_CHANGED => array(
				'title'   => __( 'Loyal Security settings changed', 'loyal-security' ),
				'icon'    => '🛠️',
				'meaning' => __( 'A setting inside Loyal Security itself was updated.', 'loyal-security' ),
				'legit'   => __( 'Normal whenever you adjust the plugin configuration.', 'loyal-security' ),
				'fix'     => array( __( 'No action needed unless you did not make this change — if so, review admin accounts.', 'loyal-security' ) ),
			),

			/* ---- Firewall / WAF -------------------------------------------- */
			EventCatalog::WAF_BLOCK => array(
				'title'   => __( 'An attack was blocked by the firewall', 'loyal-security' ),
				'icon'    => '🛡️',
				'meaning' => __( 'An incoming request matched a known attack pattern (such as SQL injection or cross-site scripting) and was blocked before it reached your site.', 'loyal-security' ),
				'legit'   => __( 'The request was already stopped, so your site was not harmed. False positives happen when a legitimate action (e.g. an admin pasting code into a post, or a plugin sending an unusual request) trips a rule.', 'loyal-security' ),
				'fix'     => array(
					__( 'No action is required — the request was blocked automatically.', 'loyal-security' ),
					__( 'If a legitimate user reports being blocked, note the IP and rule below and add an allow-rule under Firewall.', 'loyal-security' ),
					__( 'Repeated attacks from one IP: consider a permanent ban under Firewall → Bans.', 'loyal-security' ),
				),
			),
			EventCatalog::WAF_BAN_ADDED => array(
				'title'   => __( 'An IP address was banned', 'loyal-security' ),
				'icon'    => '⛔',
				'meaning' => __( 'An address was added to the ban list. Its requests are now refused until the ban ends or you lift it.', 'loyal-security' ),
				'legit'   => __( 'Normal after repeated attacks, or when you or another administrator add a ban. Check the address below if a real visitor reports being locked out.', 'loyal-security' ),
				'fix'     => array(
					__( 'No action is required if you do not recognise the address.', 'loyal-security' ),
					__( 'If it belongs to you or a real visitor, lift the ban under Firewall > Bans and add the address to the allow list.', 'loyal-security' ),
				),
			),
			'waf.ban.refused' => array(
				'title'   => __( 'A banned visitor was refused', 'loyal-security' ),
				'icon'    => '🚫',
				'meaning' => __( 'An address that is already banned tried again and was turned away.', 'loyal-security' ),
				'legit'   => __( 'This is the ban doing its job.', 'loyal-security' ),
				'fix'     => array( __( 'No action is needed. If the address is one of yours, lift the ban under Firewall > Bans.', 'loyal-security' ) ),
			),
			'notifications.summary' => array(
				'title'   => __( 'Security summary', 'loyal-security' ),
				'icon'    => '📋',
				'meaning' => __( 'What happened since the last summary: first what needs your attention, then the counts, then the rest.', 'loyal-security' ),
				'legit'   => '',
				'fix'     => array( __( 'Look at anything listed as needing attention; the Audit Log has the full record.', 'loyal-security' ) ),
			),
			'notifications.activity' => array(
				'title'   => __( 'Your recent activity', 'loyal-security' ),
				'icon'    => '📝',
				'meaning' => __( 'Changes made by a signed-in administrator, collected and sent together.', 'loyal-security' ),
				'legit'   => __( 'Expected if you or a colleague made these changes.', 'loyal-security' ),
				'fix'     => array( __( 'If nobody on your team made them, change the administrator passwords and check the Audit Log.', 'loyal-security' ) ),
			),
			'notifications.followup' => array(
				'title'   => __( 'Repeats of an earlier alert', 'loyal-security' ),
				'icon'    => '🔁',
				'meaning' => __( 'These happened again after you were told the first time. They are counted here, not sent one by one.', 'loyal-security' ),
				'legit'   => '',
				'fix'     => array( __( 'Follow the advice of the first alert if you have not yet.', 'loyal-security' ) ),
			),
			'notifications.held' => array(
				'title'   => __( 'Held alerts', 'loyal-security' ),
				'icon'    => '📥',
				'meaning' => __( 'These alerts could not go out when they happened, because of your hourly email limit or a failed send.', 'loyal-security' ),
				'legit'   => '',
				'fix'     => array( __( 'Read them as you would the original alerts.', 'loyal-security' ) ),
			),
			'notifications.recipient_changed' => array(
				'title'   => __( 'Security alerts were reduced, redirected or turned off', 'loyal-security' ),
				'icon'    => '📭',
				'meaning' => __( 'The notification settings were changed so that fewer security alerts reach this address, or none. This message cannot be switched off, so that nobody can quietly silence your alerts.', 'loyal-security' ),
				'legit'   => __( 'Expected if you or a colleague changed the notification settings.', 'loyal-security' ),
				'fix'     => array( __( 'If nobody on your team changed this, sign in, restore the setting and change the administrator passwords.', 'loyal-security' ) ),
			),
			'attack.surge' => array(
				'title'   => __( 'Many attacks are being blocked', 'loyal-security' ),
				'icon'    => '🌊',
				'meaning' => __( 'The firewall blocked many requests in a short time. The site may be slower while it lasts.', 'loyal-security' ),
				'legit'   => __( 'A penetration test or a very aggressive crawler can look like this.', 'loyal-security' ),
				'fix'     => array( __( 'Look at the Audit Log for the addresses involved.', 'loyal-security' ), __( 'If the site is struggling, switch on Under-Attack Mode.', 'loyal-security' ) ),
			),
			'settings.protection_weakened' => array(
				'title'   => __( 'A protection was switched off or lowered', 'loyal-security' ),
				'icon'    => '🔓',
				'meaning' => __( 'A security setting was changed so that the site is less protected than before.', 'loyal-security' ),
				'legit'   => __( 'Expected if you changed it on purpose, for example while looking for a conflict.', 'loyal-security' ),
				'fix'     => array( __( 'Confirm who changed it and switch it back on if it was not intended.', 'loyal-security' ) ),
			),
			'pro.csp_unknown_script' => array(
				'title'   => __( 'Your visitors are loading a script from an unusual domain', 'loyal-security' ),
				'icon'    => '🧩',
				'meaning' => __( 'Browsers on your site were asked to load a script or frame from a domain this site does not normally use.', 'loyal-security' ),
				'legit'   => __( 'Expected if you just added a service such as analytics, chat or a payment option.', 'loyal-security' ),
				'fix'     => array( __( 'If you did not add it, check your theme, plugins and database for injected code.', 'loyal-security' ) ),
			),
			'scanner.db_cleaned' => array(
				'title'   => __( 'Unsafe database content was cleaned', 'loyal-security' ),
				'icon'    => '🧹',
				'meaning' => __( 'An administrator removed unsafe content from the database. A copy was kept so it can be restored.', 'loyal-security' ),
				'legit'   => __( 'Expected if you or a colleague cleaned a scan finding.', 'loyal-security' ),
				'fix'     => array( __( 'Check the affected page; restore the copy if something is missing.', 'loyal-security' ) ),
			),
			'sentinel.crawler_learned' => array(
				'title'   => __( 'A search crawler network was recognised', 'loyal-security' ),
				'icon'    => '🤖',
				'meaning' => __( 'Sentinel added a network to the crawlers it recognises and leaves alone.', 'loyal-security' ),
				'legit'   => '',
				'fix'     => array( __( 'Remove it on the Sentinel screen if you do not want it recognised.', 'loyal-security' ) ),
			),
			'sentinel.crawler_removed' => array(
				'title'   => __( 'A recognised crawler network was removed', 'loyal-security' ),
				'icon'    => '🤖',
				'meaning' => __( 'A network is no longer on the list of recognised crawlers.', 'loyal-security' ),
				'legit'   => __( 'Expected if you or a colleague removed it.', 'loyal-security' ),
				'fix'     => array(),
			),
			'notifications.recipient_unreachable' => array(
				'title'   => __( 'A last alert could not be delivered', 'loyal-security' ),
				'icon'    => '📭',
				'meaning' => __( 'An address that stopped receiving security alerts refused the message saying so for a week. It is not tried any more.', 'loyal-security' ),
				'legit'   => __( 'Expected if that mailbox no longer exists.', 'loyal-security' ),
				'fix'     => array( __( 'If the address should still work, tell its owner about the change yourself.', 'loyal-security' ) ),
			),
			'notifications.rules_changed' => array(
				'title'   => __( 'Notification rules were changed', 'loyal-security' ),
				'icon'    => '🔔',
				'meaning' => __( 'Somebody changed the rules that decide how security alerts are sent. Addresses that may now get less were told by email.', 'loyal-security' ),
				'legit'   => __( 'Expected if you or a colleague edited the rules.', 'loyal-security' ),
				'fix'     => array( __( 'If nobody on your team did this, check the rules under Notifications and who can sign in as an administrator.', 'loyal-security' ) ),
			),
			'notifications.digest' => array(
				'title'   => __( 'Alerts held during quiet hours', 'loyal-security' ),
				'icon'    => '🌙',
				'meaning' => __( 'These alerts were raised during your quiet hours and are sent together now that they are over.', 'loyal-security' ),
				'legit'   => '',
				'fix'     => array( __( 'Look through the list below. The Audit Log has the full details of each one.', 'loyal-security' ) ),
			),
			'hardening.exposure.finding' => array(
				'title'   => __( 'Something on your site is exposed to visitors', 'loyal-security' ),
				'icon'    => '🔓',
				'meaning' => __( 'The exposure check found a file or setting that anyone can reach from outside, such as a backup, a log or a configuration file.', 'loyal-security' ),
				'legit'   => __( 'Some files are meant to be public. Check the path below and decide whether visitors should be able to open it.', 'loyal-security' ),
				'fix'     => array(
					__( 'Open Hardening to see the finding and how to close it.', 'loyal-security' ),
					__( 'If a password or key was in the exposed file, change it.', 'loyal-security' ),
				),
			),
			EventCatalog::WAF_BRUTEFORCE => array(
				'title'   => __( 'A brute-force login attack was blocked', 'loyal-security' ),
				'icon'    => '🔨',
				'meaning' => __( 'Someone tried many wrong passwords in a row and was locked out. This is an attempt to guess a login.', 'loyal-security' ),
				'legit'   => __( 'It can be a real user who forgot their password. Check the targeted username below — if it is a common name like "admin", it is almost certainly an attacker.', 'loyal-security' ),
				'fix'     => array(
					__( 'No immediate action needed — the attacker was locked out.', 'loyal-security' ),
					__( 'Ensure all admin accounts use strong, unique passwords and enable two-factor authentication.', 'loyal-security' ),
					__( 'If attacks persist, enable a stricter lockout or CAPTCHA under Firewall / Login protection.', 'loyal-security' ),
				),
			),
			EventCatalog::WAF_DDOS => array(
				'title'   => __( 'A traffic flood was blocked', 'loyal-security' ),
				'icon'    => '🌊',
				'meaning' => __( 'An abnormal burst of requests from one source was throttled to keep your site responsive.', 'loyal-security' ),
				'legit'   => __( 'Aggressive but legitimate crawlers or a sudden traffic spike can look like this. Check the IP and user agent.', 'loyal-security' ),
				'fix'     => array(
					__( 'Usually no action needed — the flood was already throttled.', 'loyal-security' ),
					__( 'If it is a good bot (e.g. an uptime monitor), allow-list its IP under Firewall.', 'loyal-security' ),
				),
			),
			// Checkout protection (KAN-289): literals, new in 1.7.0, for the same reason as the 1.6.2 entries below (KAN-237).
			'woo.checkout.would_pause' => array(
				'title'   => __( 'Checkout would have been paused for one address', 'loyal-security' ),
				'icon'    => '💳',
				'meaning' => __( 'Payments from one internet address looked like card testing: many declined payments from several different billing emails, many declined payments in an hour, or many unpaid card payment attempts in half an hour. Checkout protection is only counting for now, so nothing was blocked. The address is shown only in a coded form.', 'loyal-security' ),
				'legit'   => __( 'A real customer who mistypes a card a few times stays well below these numbers, and addresses that real customers have bought from get twice the allowance. Many shoppers behind one office or mobile network can still add up.', 'loyal-security' ),
				'fix'     => array(
					__( 'No action needed. Look at your orders around this time: many failed orders with different names or emails mean someone was testing stolen cards.', 'loyal-security' ),
				),
			),
			'woo.checkout.paused'      => array(
				'title'   => __( 'Checkout paused for one address', 'loyal-security' ),
				'icon'    => '💳',
				'meaning' => __( 'Payments from one internet address looked like card testing, and checkout protection is switched on, so card payments from that address are refused for a short time (15 minutes by default). The shopper sees a polite message saying when to try again. Nothing else on the site is blocked, bank transfer, cheque and cash on delivery still work, and the pause ends by itself. The address is shown only in a coded form.', 'loyal-security' ),
				'legit'   => __( 'A real customer who mistypes a card a few times stays well below these numbers, and addresses that real customers have bought from get twice the allowance. Many shoppers behind one office or mobile network can still add up.', 'loyal-security' ),
				'fix'     => array(
					__( 'No action needed: the pause ends by itself. Look at your orders around this time: many failed orders with different names or emails mean someone was testing stolen cards.', 'loyal-security' ),
					__( 'If you test your own payment gateway, sign in as an administrator or shop manager, or add your address to the allowed IPs under Firewall: they are never paused.', 'loyal-security' ),
				),
			),
			'woo.checkout.pause_failed' => array(
				'title'   => __( 'A checkout pause could not be saved', 'loyal-security' ),
				'icon'    => '⚠️',
				'meaning' => __( 'Payments from one internet address looked like card testing, but checkout protection could not save the pause in its private folder on the server, so nothing was paused. Checkouts keep working.', 'loyal-security' ),
				'legit'   => __( 'This is about the server, not about a visitor: the folder is usually not writable after a move or a permissions change.', 'loyal-security' ),
				'fix'     => array(
					__( 'Make sure the web server can write to the plugin\'s private folder in wp-content/uploads/loyal-security, then check that the firewall shows no storage warning.', 'loyal-security' ),
				),
			),
			'woo.checkout.brake_on' => array(
				'title'   => __( 'The shop-wide checkout brake started', 'loyal-security' ),
				'icon'    => '🛑',
				'meaning' => __( 'In the last 30 minutes there were far more unpaid card payment attempts than usual for this hour, and most attempts were not paid: what a card-testing run can look like. For a while (60 minutes by default) guests and customers who have not paid before are asked, when they pay by card, to pass a short automatic browser check before they pay. Anyone who passes it pays as usual. Signed-in customers who have bought before, your own staff and addresses your customers use are not asked, and bank transfer, cheque and cash on delivery are not affected. The brake ends by itself.', 'loyal-security' ),
				'legit'   => __( 'A sale or a sudden rush brings many attempts, but they are usually paid, so they rarely start the brake. If a real rush started it, guests and customers who have not paid before only see a short check.', 'loyal-security' ),
				'fix'     => array(
					__( 'Look at your recent orders: many small failed or pending orders in a short time mean someone was testing stolen cards.', 'loyal-security' ),
					__( 'You can end the brake early under Firewall > Checkout protection.', 'loyal-security' ),
				),
			),
			'woo.checkout.brake_off' => array(
				'title'   => __( 'The shop-wide checkout brake ended', 'loyal-security' ),
				'icon'    => '✅',
				'meaning' => __( 'Guests and customers who have not paid before are no longer asked for a check when they pay by card. The brake either ran its time or was ended by an administrator.', 'loyal-security' ),
				'legit'   => __( 'This is the normal end of a brake.', 'loyal-security' ),
				'fix'     => array(
					__( 'No action needed. If the card testing goes on, the brake starts again by itself.', 'loyal-security' ),
				),
			),
			'woo.checkout.verify_skipped' => array(
				'title'   => __( 'A checkout check was skipped during the brake', 'loyal-security' ),
				'icon'    => '⚠️',
				'meaning' => __( 'While the shop-wide checkout brake was running, a guest or a customer who had not paid before was let through without the check: the visitor came through a proxy that is not in Trusted proxies, where asking would have asked everyone behind it.', 'loyal-security' ),
				'legit'   => __( 'A proxy that is not trusted is a setup matter.', 'loyal-security' ),
				'fix'     => array(
					__( 'Add the proxy under Firewall > Trusted proxies so that each visitor is seen on their own.', 'loyal-security' ),
				),
			),
			'woo.checkout.would_brake' => array(
				'title'   => __( 'The shop-wide checkout brake would have started', 'loyal-security' ),
				'icon'    => '🛑',
				'meaning' => __( 'In the last 30 minutes there were far more unpaid card payment attempts than usual for this hour, and most attempts were not paid: what a card-testing run can look like. Checkout protection is only counting for now, so nothing was changed for your customers.', 'loyal-security' ),
				'legit'   => __( 'A sale or a sudden rush can bring many attempts, but they are usually paid. Bank transfer, cheque and cash on delivery are not counted at all, and an order a card gateway puts on hold counts as paid.', 'loyal-security' ),
				'fix'     => array(
					__( 'Look at your recent orders: many small failed or pending orders in a short time mean someone was testing stolen cards.', 'loyal-security' ),
				),
			),
			'login.stuffing.would_verify' => array(
				'title'   => __( 'Sign-in verification would have started', 'loyal-security' ),
				'icon'    => '🔑',
				'meaning' => __( 'Failed sign-ins from several addresses reached the level where sign-ins would need verification: either many on one account, or many across the whole site. The watch is only counting for now, so nobody was asked anything.', 'loyal-security' ),
				'legit'   => __( 'People who mistype their password a few times stay far below these numbers.', 'loyal-security' ),
				'fix'     => array(
					__( 'No action needed. If you see this often, switch Password guessing across many addresses to On under Firewall, and ask your administrators to use two-factor sign-in.', 'loyal-security' ),
				),
			),
			'login.stuffing.verify_on'    => array(
				'title'   => __( 'Sign-ins need verification for a while', 'loyal-security' ),
				'icon'    => '🔑',
				'meaning' => __( 'Failed sign-ins from several addresses suggest that someone is guessing passwords. For a short time (30 minutes by default) sign-ins pass a quick check first, either for one targeted account or for the whole site. No account is locked and no address is banned. Browsers that signed in to an account before are not asked.', 'loyal-security' ),
				'legit'   => __( 'Anyone can pass the check and sign in as usual.', 'loyal-security' ),
				'fix'     => array(
					__( 'No action needed: it ends by itself. Ask your users to use strong, unique passwords and two-factor sign-in.', 'loyal-security' ),
				),
			),
			'auth.captcha.unreachable'    => array(
				'title'   => __( 'The CAPTCHA provider could not be reached', 'loyal-security' ),
				'icon'    => '⚠️',
				'meaning' => __( 'A WooCommerce account form was sent while the CAPTCHA provider could not check the answer, or rejected your keys. The form was let through so that customers are not locked out.', 'loyal-security' ),
				'legit'   => __( 'A short outage at the provider is normal.', 'loyal-security' ),
				'fix'     => array(
					__( 'If this repeats, check the CAPTCHA site and secret keys under Settings, and that your server can connect to the provider.', 'loyal-security' ),
				),
			),
			EventCatalog::WAF_VIRTUAL_PATCH => array(
				'title'   => __( 'A known vulnerability exploit was blocked', 'loyal-security' ),
				'icon'    => '🩹',
				'meaning' => __( 'A request tried to exploit a known vulnerability in a specific plugin or theme, and a virtual patch blocked it.', 'loyal-security' ),
				'legit'   => __( 'Almost never a false positive — these rules target very specific exploit payloads.', 'loyal-security' ),
				'fix'     => array(
					__( 'Update the affected plugin/theme to its latest version as soon as possible.', 'loyal-security' ),
					__( 'If no update exists, consider replacing or removing the vulnerable component.', 'loyal-security' ),
				),
			),
			EventCatalog::PATCH_GAP_PROTECTED => array(
				'title'   => __( 'Early virtual patch applied — update this plugin when you can', 'loyal-security' ),
				'icon'    => '🛡️',
				'meaning' => __( 'A plugin you have installed recently shipped a security fix, but this site is still on the older version. Loyal Security deployed an early virtual patch that shields the vulnerability now — you are protected — but the real fix is only applied once you update the plugin itself.', 'loyal-security' ),
				'legit'   => __( 'This is expected right after a plugin releases a security update. It is informational, not an attack: no one has necessarily attacked your site yet.', 'loyal-security' ),
				'fix'     => array(
					__( 'Update the named plugin to the fixed version at your convenience.', 'loyal-security' ),
					__( 'The virtual patch stays active until you do, so there is no emergency — but updating removes the vulnerable code entirely.', 'loyal-security' ),
				),
			),

			/* ---- Authentication -------------------------------------------- */
			EventCatalog::LOGIN_FAILED => array(
				'title'   => __( 'A sign-in attempt failed', 'loyal-security' ),
				'icon'    => '🔑',
				'meaning' => __( 'Someone entered the wrong username or password.', 'loyal-security' ),
				'legit'   => __( 'Very common and usually harmless — most often a real user mistyping. Repeated failures for the same account point to a guessing attack.', 'loyal-security' ),
				'fix'     => array(
					__( 'A single failure needs no action.', 'loyal-security' ),
					__( 'Many failures in a short time: verify the account owner, and ensure brute-force protection is on under Firewall.', 'loyal-security' ),
				),
			),
			EventCatalog::USER_ADMIN_CREATED => array(
				'title'   => __( 'A new administrator account was created', 'loyal-security' ),
				'icon'    => '👑',
				'meaning' => __( 'A new user with full administrator privileges was added. Creating a rogue admin is one of the most common things an attacker does after breaking in.', 'loyal-security' ),
				'legit'   => __( 'Legitimate when you deliberately add a colleague. It is a red flag if you did not create it or do not recognise the username.', 'loyal-security' ),
				'fix'     => array(
					__( 'Confirm you or a trusted teammate created this account (see the username below).', 'loyal-security' ),
					__( 'If unexpected: delete the account immediately, change all admin passwords, and run a full malware scan.', 'loyal-security' ),
					__( 'Review the Audit Log for how the account was created and from which IP.', 'loyal-security' ),
				),
			),
			EventCatalog::USER_ROLE_CHANGED => array(
				'title'   => __( 'A user role was changed', 'loyal-security' ),
				'icon'    => '👑',
				'meaning' => __( 'An existing account had its role changed. Escalating a low-privilege account to Administrator is a common attacker move.', 'loyal-security' ),
				'legit'   => __( 'Normal when you promote a team member. Suspicious if the change is to Administrator and you did not make it.', 'loyal-security' ),
				'fix'     => array(
					__( 'Verify the change was intentional (see user and new role below).', 'loyal-security' ),
					__( 'If not: revert the role, review the account, and change admin passwords.', 'loyal-security' ),
				),
			),

			/* ---- Scanner / integrity --------------------------------------- */
			EventCatalog::SCAN_FINDING => array(
				'title'   => __( 'Malware was detected', 'loyal-security' ),
				'icon'    => '🦠',
				'meaning' => __( 'The scanner found a file matching a known malware or web-shell signature.', 'loyal-security' ),
				'legit'   => __( 'Occasionally a security tool or a heavily-obfuscated-but-legitimate plugin trips a signature (a false positive). The file path below tells you what was flagged.', 'loyal-security' ),
				'fix'     => array(
					__( 'Open Scanner → review the finding and inspect the flagged file.', 'loyal-security' ),
					__( 'If it is malware, quarantine it from the Quarantine panel (reversible).', 'loyal-security' ),
					__( 'If it is a known-good file, mark it as ignored in the Scanner so it stops being reported.', 'loyal-security' ),
				),
			),
			self::type( 'SCAN_INCOMPLETE', 'scan.incomplete' ) => array(
				'title'   => __( 'A malware scan did not finish', 'loyal-security' ),
				'icon'    => '⏸',
				'meaning' => __( 'A malware scan stopped before it had looked at every file, so some files have not been checked. Anything it found before stopping was reported.', 'loyal-security' ),
				'legit'   => __( 'Can happen when the server ran out of time or memory, or when a temporary file was removed while the scan ran. Not a sign of a problem by itself.', 'loyal-security' ),
				'fix'     => array(
					__( 'Run the scan again from Scanner.', 'loyal-security' ),
					__( 'If it keeps stopping, ask your host about time limits for background tasks.', 'loyal-security' ),
				),
			),
			self::type( 'INTEGRITY_INCOMPLETE', 'integrity.incomplete' ) => array(
				'title'   => __( 'A file integrity check did not finish', 'loyal-security' ),
				'icon'    => '⏸',
				'meaning' => __( 'A file integrity check stopped before it had looked at everything, so some files have not been checked. Anything it found before stopping was reported.', 'loyal-security' ),
				'legit'   => __( 'Can happen when the server is very busy or an update was running. Not a sign of a problem by itself.', 'loyal-security' ),
				'fix'     => array(
					__( 'Run the integrity check again from Scanner → Integrity.', 'loyal-security' ),
					__( 'If it keeps stopping, ask your host about time limits for background tasks.', 'loyal-security' ),
				),
			),
			self::type( 'INTEGRITY_RESOLVED', 'integrity.resolved' ) => array(
				'title'   => __( 'A flagged file is back to normal', 'loyal-security' ),
				'icon'    => '✅',
				'meaning' => __( 'A file that an earlier integrity check had flagged was checked again and now matches its official version or its recorded baseline, or it was removed, so its finding was closed.', 'loyal-security' ),
				'legit'   => __( 'Expected after you restore a file, reinstall a plugin or update WordPress.', 'loyal-security' ),
				'fix'     => array(
					__( 'Nothing to do. If you did not restore or update anything, check who changed the file back.', 'loyal-security' ),
				),
			),
			EventCatalog::INTEGRITY_CHANGED => array(
				'title'   => __( 'A core or plugin file was modified', 'loyal-security' ),
				'icon'    => '📝',
				'meaning' => __( 'A WordPress core, plugin, or theme file no longer matches its official version. Unexpected changes to trusted files are a classic sign of a backdoor.', 'loyal-security' ),
				'legit'   => __( 'Expected right after you update or edit a plugin/theme. Suspicious if no update happened recently.', 'loyal-security' ),
				'fix'     => array(
					__( 'If you just updated something, this is expected — no action needed.', 'loyal-security' ),
					__( 'Otherwise, review the changed files under Scanner → Integrity.', 'loyal-security' ),
					__( 'Restore core files from Incident → Recovery, or reinstall the affected plugin.', 'loyal-security' ),
				),
			),

			/* ---- Sentinel AI (Loyal Security Pro) --------------------------- */
			EventCatalog::SENTINEL_CASE_OPENED => array(
				'title'   => __( 'Sentinel AI opened a case', 'loyal-security' ),
				'icon'    => '🧠',
				'meaning' => __( 'Sentinel AI noticed a pattern in your traffic that deserves a closer look and opened a case to review it.', 'loyal-security' ),
				'legit'   => __( 'Normal. Opening a case is not a sign of an attack: most cases are closed without any action.', 'loyal-security' ),
				'fix'     => array(
					__( 'Open Firewall and then Sentinel to read the case when you have a moment.', 'loyal-security' ),
				),
			),
			EventCatalog::SENTINEL_VERDICT => array(
				'title'   => __( 'Sentinel AI reached a verdict', 'loyal-security' ),
				'icon'    => '🧠',
				'meaning' => __( 'Sentinel AI finished reviewing a case and recorded what it believes happened (an attack, a probe or harmless traffic) and how sure it is.', 'loyal-security' ),
				'legit'   => __( 'A verdict is advice, not proof. A low confidence means Sentinel AI was unsure, and it will not act on its own in that case.', 'loyal-security' ),
				'fix'     => array(
					__( 'Read the reasoning shown with the case under Firewall and then Sentinel.', 'loyal-security' ),
					__( 'If it looks wrong, mark the action as a false positive so your answer is kept for similar cases.', 'loyal-security' ),
				),
			),
			EventCatalog::SENTINEL_ACTION_TAKEN => array(
				'title'   => __( 'Sentinel AI took an action', 'loyal-security' ),
				'icon'    => '🧠',
				'meaning' => __( 'Sentinel AI acted on a verdict by itself, for example by blocking an address or switching on a protective rule, within the limits you set.', 'loyal-security' ),
				'legit'   => __( 'Expected when automatic response is switched on. Check that the address or rule it acted on does not belong to your own team or a real customer.', 'loyal-security' ),
				'fix'     => array(
					__( 'Review the action under Firewall and then Sentinel.', 'loyal-security' ),
					__( 'Undo it from there if it affected someone it should not have.', 'loyal-security' ),
				),
			),
			EventCatalog::SENTINEL_ACTION_QUEUED => array(
				'title'   => __( 'Sentinel AI is waiting for your approval', 'loyal-security' ),
				'icon'    => '🧠',
				'meaning' => __( 'Sentinel AI wants to take an action but needs your approval first, because of the response mode you chose, the hourly limit, or because the action could affect real visitors.', 'loyal-security' ),
				'legit'   => __( 'Normal. Held actions are never carried out until you decide.', 'loyal-security' ),
				'fix'     => array(
					__( 'Open Firewall and then Sentinel and approve or decline the waiting action.', 'loyal-security' ),
				),
			),
			EventCatalog::SENTINEL_ACTION_REVERSED => array(
				'title'   => __( 'An action by Sentinel AI was undone', 'loyal-security' ),
				'icon'    => '↩️',
				'meaning' => __( 'An action that Sentinel AI took was reversed, either by you or by its own safety brake when it could affect real visitors.', 'loyal-security' ),
				'legit'   => __( 'Expected after you undo an action yourself. If you did not, the case shows why it was reversed.', 'loyal-security' ),
				'fix'     => array(
					__( 'Open the case under Firewall and then Sentinel to see who reversed it and why.', 'loyal-security' ),
				),
			),
			EventCatalog::SENTINEL_FALSE_POSITIVE => array(
				'title'   => __( 'An action was marked as a false positive', 'loyal-security' ),
				'icon'    => '🧠',
				'meaning' => __( 'An action was marked as a mistake. It was undone, and the answer is kept as feedback for similar cases.', 'loyal-security' ),
				'legit'   => __( 'Normal. Marking mistakes is how you tune what Sentinel AI does on your site.', 'loyal-security' ),
				'fix'     => array(
					__( 'Nothing to do. If the same kind of mistake keeps coming back, lower the response mode under Firewall and then Sentinel.', 'loyal-security' ),
				),
			),
			EventCatalog::SENTINEL_RATE_LIMITED => array(
				'title'   => __( 'Sentinel AI reached its hourly action limit', 'loyal-security' ),
				'icon'    => '🧠',
				'meaning' => __( 'Sentinel AI took as many automatic actions in the past hour as its limit allows, so further actions wait for your approval.', 'loyal-security' ),
				'legit'   => __( 'The limit is a safety stop. It is normal during a large attack and a reason to look closer if nothing seemed to be happening.', 'loyal-security' ),
				'fix'     => array(
					__( 'Review the waiting actions under Firewall and then Sentinel.', 'loyal-security' ),
					__( 'Raise the hourly limit there only if you expect this much activity.', 'loyal-security' ),
				),
			),
			// The literal of EventCatalog::SENTINEL_CLEANUP (new in 1.6.0): when 1.5.6 or older is replaced in place, this file
			// loads next to the previous EventCatalog, which lacks the constant (KAN-237).
			'sentinel.cleanup' => array(
				'title'   => __( 'Sentinel AI cases were cleaned up', 'loyal-security' ),
				'icon'    => '🧹',
				'meaning' => __( 'Someone with access used the clean-up tool to remove or dismiss old Sentinel AI cases in bulk.', 'loyal-security' ),
				'legit'   => __( 'Expected when you or another administrator tidy the case list. The audit row names who did it and how many cases were affected.', 'loyal-security' ),
				'fix'     => array(
					__( 'If you did not do this, check which administrator accounts have access to the dashboard.', 'loyal-security' ),
				),
			),
			// The literal of EventCatalog::SENTINEL_ANALYSIS_FAILED (new in 1.6.0): when 1.5.6 or older is replaced in place, this file
			// loads next to the previous EventCatalog, which lacks the constant (KAN-237).
			'sentinel.analysis_failed' => array(
				'title'   => __( 'Sentinel AI could not analyse a case', 'loyal-security' ),
				'icon'    => '🧠',
				'meaning' => __( 'Sentinel AI tried several times to analyse a case and did not get an answer, so the case stays open without a verdict.', 'loyal-security' ),
				'legit'   => __( 'Can happen when the cloud service was unreachable for a while or the account ran out of credits. Not a sign of an attack by itself.', 'loyal-security' ),
				'fix'     => array(
					__( 'Check the credit balance and connection status under Firewall and then Sentinel.', 'loyal-security' ),
					__( 'The case is tried again later, or you can review it yourself.', 'loyal-security' ),
				),
			),

			/* ---- Incident -------------------------------------------------- */
			EventCatalog::QUARANTINE_ADD => array(
				'title'   => __( 'A suspicious file was quarantined', 'loyal-security' ),
				'icon'    => '🧪',
				'meaning' => __( 'A flagged file was moved to secure, non-executable storage so it can no longer run.', 'loyal-security' ),
				'legit'   => __( 'This is a protective action taken by the plugin. It is reversible.', 'loyal-security' ),
				'fix'     => array(
					__( 'Review the quarantined file under Quarantine.', 'loyal-security' ),
					__( 'If it was a false positive, restore it from there; otherwise leave it quarantined or delete it.', 'loyal-security' ),
				),
			),

			/* ---- Hardening ------------------------------------------------- */
			EventCatalog::SSRF_BLOCKED => array(
				'title'   => __( 'A server-side request forgery attempt was blocked', 'loyal-security' ),
				'icon'    => '🚫',
				'meaning' => __( 'Code tried to make your server fetch an internal or private address (a technique used to reach cloud metadata or internal services). It was blocked.', 'loyal-security' ),
				'legit'   => __( 'Rare false positives occur if a plugin legitimately fetches an internal URL. Check the URL/host below.', 'loyal-security' ),
				'fix'     => array(
					__( 'Usually no action — the request was blocked.', 'loyal-security' ),
					__( 'If a trusted plugin needs the blocked host, allow it under Hardening settings.', 'loyal-security' ),
				),
			),
			EventCatalog::HOST_INJECTION => array(
				'title'   => __( 'A forged Host header was detected', 'loyal-security' ),
				'icon'    => '🎭',
				'meaning' => __( 'A request arrived with a Host header that does not match your site. This is used for cache poisoning and password-reset poisoning.', 'loyal-security' ),
				'legit'   => __( 'Can be triggered by a misconfigured proxy or CDN, or by another domain of yours that points at this site. Verify the host below.', 'loyal-security' ),
				'fix'     => array(
					__( 'If the host is another domain of yours (an old domain, another ending such as .com or .eu, a hosting preview address), add it under Settings → Hardening → Domain aliases. Visitors are still sent to your main domain, without this warning.', 'loyal-security' ),
					__( 'Otherwise no action — the visitor was sent to your main domain.', 'loyal-security' ),
				),
			),
			// The literal of EventCatalog::HOST_CANONICAL_REDIRECT (new in 1.6.2): during an update from 1.6.1 this file can load
			// next to the previous EventCatalog, which lacks the constant (KAN-237).
			'hardening.host_redirect' => array(
				'title'   => __( 'A visitor was sent to your main domain', 'loyal-security' ),
				'icon'    => '↪️',
				'meaning' => __( 'Someone opened your site under another of its addresses (with or without "www", or one of your domain aliases) and was sent to your main address. This is normal and not an attack. It is noted at most once an hour per address.', 'loyal-security' ),
				'legit'   => __( 'Always legitimate: the address belongs to your site.', 'loyal-security' ),
				'fix'     => array(
					__( 'No action needed.', 'loyal-security' ),
					__( 'For faster pages, set this redirect on your server so these visits never reach WordPress: in Plesk, Hosting settings → Preferred domain; in cPanel, Domains → Redirects; or ask your host to redirect the address to your main domain.', 'loyal-security' ),
				),
			),
			// The literal of EventCatalog::PRIVACY_ERASED (new in 1.6.2), for the same reason as the entry above (KAN-237).
			'privacy.erased' => array(
				'title'   => __( 'Personal data was erased on request', 'loyal-security' ),
				'icon'    => '🔏',
				'meaning' => __( 'An administrator used Tools > Erase Personal Data for one person. The security log entries that identified them were anonymised, their sign-in attempts, passkeys and trusted devices were deleted, and this entry was added as the record. It shows how many items were changed and a short code for the request, never the email address.', 'loyal-security' ),
				'legit'   => __( 'Always an administrator action on a privacy request.', 'loyal-security' ),
				'fix'     => array( __( 'No action needed. If you did not process a privacy request, review administrator accounts.', 'loyal-security' ) ),
			),
			EventCatalog::HONEYPOT_HIT => array(
				'title'   => __( 'A hidden trap (honeypot) was triggered', 'loyal-security' ),
				'icon'    => '🍯',
				'meaning' => __( 'Something interacted with a hidden trap that only automated bots find — a strong signal of malicious scanning.', 'loyal-security' ),
				'legit'   => __( 'Real users never see honeypot fields, so this is very rarely a false positive.', 'loyal-security' ),
				'fix'     => array( __( 'No action needed. Consider banning the IP if it keeps probing.', 'loyal-security' ) ),
			),

			/* ---- WordPress lifecycle --------------------------------------- */
			EventCatalog::PLUGIN_ACTIVATED => array(
				'title'   => __( 'A plugin was activated', 'loyal-security' ),
				'icon'    => '🔌',
				'meaning' => __( 'A plugin was turned on. Attackers sometimes add a plugin of their own after getting in.', 'loyal-security' ),
				'legit'   => __( 'Normal when you manage plugins yourself.', 'loyal-security' ),
				'fix'     => array( __( 'If you did not activate it, deactivate and delete it, and review admin accounts.', 'loyal-security' ) ),
			),
			EventCatalog::PLUGIN_DEACTIVATED => array(
				'title'   => __( 'A plugin was deactivated', 'loyal-security' ),
				'icon'    => '🔌',
				'meaning' => __( 'A plugin was turned off. Attackers sometimes disable security plugins after getting in.', 'loyal-security' ),
				'legit'   => __( 'Normal when you manage plugins yourself.', 'loyal-security' ),
				'fix'     => array( __( 'If you did not deactivate it, re-activate it and review admin accounts.', 'loyal-security' ) ),
			),

			/* ---- Monitoring ------------------------------------------------ */
			EventCatalog::SITE_DOWN => array(
				'title'   => __( 'Your site appears to be down', 'loyal-security' ),
				'icon'    => '📉',
				'meaning' => __( 'The uptime monitor could not reach your site.', 'loyal-security' ),
				'legit'   => __( 'Can be a brief hosting hiccup or maintenance rather than an attack.', 'loyal-security' ),
				'fix'     => array(
					__( 'Open your site in a browser to confirm.', 'loyal-security' ),
					__( 'If it is down, check with your host; if it is up, this may have been a transient network blip.', 'loyal-security' ),
				),
			),
			EventCatalog::SITE_RECOVERED => array(
				'title'   => __( 'Your site is back online', 'loyal-security' ),
				'icon'    => '📈',
				'meaning' => __( 'The uptime monitor can reach your site again after a previous outage.', 'loyal-security' ),
				'legit'   => __( 'Informational — the outage is over.', 'loyal-security' ),
				'fix'     => array( __( 'No action needed.', 'loyal-security' ) ),
			),

			/* ---- Threat intelligence --------------------------------------- */
			EventCatalog::THREATINTEL_VULN_FOUND => array(
				'title'   => __( 'A vulnerable component was found on your site', 'loyal-security' ),
				'icon'    => '🧬',
				'meaning' => __( 'Threat intelligence matched an installed plugin/theme against a known vulnerability (CVE).', 'loyal-security' ),
				'legit'   => __( 'This is a real advisory, not a false positive — though the vulnerability may not be actively exploited yet.', 'loyal-security' ),
				'fix'     => array(
					__( 'Update the named component to a patched version.', 'loyal-security' ),
					__( 'If no fix exists, consider removing it until one is released; a virtual patch from the threat-intelligence feed blocks known exploit requests meanwhile.', 'loyal-security' ),
				),
			),

			/* ---- HTTP / suspicious ----------------------------------------- */
			EventCatalog::NOPRIV_AJAX_CALL => array(
				'title'   => __( 'An unregistered AJAX endpoint was probed', 'loyal-security' ),
				'icon'    => '📡',
				'meaning' => __( 'A logged-out visitor called an admin-ajax.php endpoint that no plugin on your site has registered. Normal plugin features (WooCommerce cart, contact forms, etc.) are always registered — so calling an unregistered action is a strong signal of a scanner or attacker probing for unprotected backdoors.', 'loyal-security' ),
				'legit'   => __( 'Rarely a false positive. Registered plugin endpoints are filtered out automatically, so if you see this alert it means nothing on your site should be responding to this action name. The most common source is automated scanners testing known action names.', 'loyal-security' ),
				'fix'     => array(
					__( 'Check the "AJAX action" in Details — does the name match a plugin you recently removed? If so, no action needed (stale request).', 'loyal-security' ),
					__( 'If the same IP appears repeatedly or probes many different actions, ban it under Firewall → Bans.', 'loyal-security' ),
					__( 'If a legitimate plugin uses an unusual action that is triggering this alert, click "Whitelist this AJAX action" below or check whether the plugin is still active.', 'loyal-security' ),
				),
			),
			EventCatalog::CSRF_ATTEMPT => array(
				'title'   => __( 'A possible cross-site request forgery was blocked', 'loyal-security' ),
				'icon'    => '🎯',
				'meaning' => __( 'A request failed its security token check, which can indicate a forged action submitted on a user\'s behalf.', 'loyal-security' ),
				'legit'   => __( 'Often a stale browser tab or an expired form rather than an attack.', 'loyal-security' ),
				'fix'     => array( __( 'If a user reports it, ask them to reload the page and try again. No action otherwise.', 'loyal-security' ) ),
			),

			/* ---- Intelligence ----------------------------------------------- */
			EventCatalog::IMPOSSIBLE_TRAVEL_DETECTED => array(
				'title'   => __( 'Impossible travel: sign-in from two distant places', 'loyal-security' ),
				'icon'    => '🧭',
				'meaning' => __( 'An account signed in from a country it could not have reached since its previous sign-in, which usually means someone else is using the password. Its sessions were signed out.', 'loyal-security' ),
				'legit'   => __( 'A VPN switching countries, a mobile network routing through another country, or travel with a long gap between sign-ins.', 'loyal-security' ),
				'fix'     => array( __( 'Ask the user whether both sign-ins were theirs.', 'loyal-security' ), __( 'If not, reset their password and turn on two-factor authentication for the account.', 'loyal-security' ) ),
			),
			EventCatalog::IP_REPUTATION_REFRESHED => array(
				'title'   => __( 'IP reputation list refreshed', 'loyal-security' ),
				'icon'    => '🧭',
				'meaning' => __( 'The list of addresses known for attacks was updated and its bans were applied.', 'loyal-security' ),
				'legit'   => __( 'Routine: it runs on a schedule.', 'loyal-security' ),
				'fix'     => array( __( 'No action needed.', 'loyal-security' ) ),
			),
			EventCatalog::VIRTUAL_PATCH_AUTO_APPLIED => array(
				'title'   => __( 'A virtual patch was applied automatically', 'loyal-security' ),
				'icon'    => '🩹',
				'meaning' => __( 'A firewall rule that blocks attacks on a known vulnerability in one of your plugins was switched on automatically.', 'loyal-security' ),
				'legit'   => __( 'Expected when a vulnerability is published for something you run.', 'loyal-security' ),
				'fix'     => array( __( 'Update the affected plugin when a fixed version is available; the patch can then be removed.', 'loyal-security' ) ),
			),

			/* ---- Notifications self-test ----------------------------------- */
			EventCatalog::NOTIFICATION_TEST => array(
				'title'   => __( 'Test notification', 'loyal-security' ),
				'icon'    => '🔔',
				'meaning' => __( 'This is a test message you triggered from the notification settings.', 'loyal-security' ),
				'legit'   => __( 'Expected — it confirms your notification channel works.', 'loyal-security' ),
				'fix'     => array( __( 'No action needed. If you received this, your alerts are configured correctly.', 'loyal-security' ) ),
			),
		);
	}

	/**
	 * Category-level fallback keyed on the leading segment of the dotted type. Used when a
	 * specific type has no bespoke entry, so unknown/new events still read sensibly.
	 *
	 * @param string $type Event type.
	 * @return array{title:string,icon:string,meaning:string,legit:string,fix:string[]}
	 */
	private static function category_fallback( string $type ): array {
		$prefix = explode( '.', $type )[0];

		$fallbacks = array(
			'waf'         => array( '🛡️', __( 'The firewall flagged a request', 'loyal-security' ), __( 'A request matched a firewall rule. If the request was blocked, your site was protected.', 'loyal-security' ), __( 'False positives are possible for unusual but legitimate traffic.', 'loyal-security' ), array( __( 'Review the details below; no action is needed if the request was blocked.', 'loyal-security' ) ) ),
			'auth'        => array( '🔑', __( 'An authentication event occurred', 'loyal-security' ), __( 'Something happened around signing in or account security.', 'loyal-security' ), __( 'Most auth events are routine.', 'loyal-security' ), array( __( 'Review the user and IP; investigate only if it looks unfamiliar.', 'loyal-security' ) ) ),
			'scan'        => array( '🔬', __( 'A scanner event occurred', 'loyal-security' ), __( 'The malware/integrity scanner reported activity.', 'loyal-security' ), __( 'Findings can occasionally be false positives.', 'loyal-security' ), array( __( 'Open the Scanner panel for details.', 'loyal-security' ) ) ),
			'integrity'   => array( '📝', __( 'A monitored file changed', 'loyal-security' ), __( 'A tracked file differs from its known-good baseline.', 'loyal-security' ), __( 'Expected after updates.', 'loyal-security' ), array( __( 'Review changed files under Scanner → Integrity.', 'loyal-security' ) ) ),
			'incident'    => array( '🚑', __( 'An incident-response action ran', 'loyal-security' ), __( 'The plugin took (or reversed) a protective action.', 'loyal-security' ), __( 'These are actions taken on your behalf and are reversible.', 'loyal-security' ), array( __( 'Review the Incident/Quarantine panel.', 'loyal-security' ) ) ),
			'hardening'   => array( '🛠️', __( 'A hardening rule fired', 'loyal-security' ), __( 'A defensive hardening rule blocked or flagged a request.', 'loyal-security' ), __( 'Occasional false positives from misconfigured proxies/plugins.', 'loyal-security' ), array( __( 'Review the details; allow-list a trusted source if needed.', 'loyal-security' ) ) ),
			'settings'    => array( '⚙️', __( 'A setting changed', 'loyal-security' ), __( 'A configuration value was modified.', 'loyal-security' ), __( 'Normal when you change settings yourself.', 'loyal-security' ), array( __( 'Confirm you made the change.', 'loyal-security' ) ) ),
			'wp'          => array( '🔧', __( 'A WordPress change occurred', 'loyal-security' ), __( 'A plugin, theme, user, or core change was recorded.', 'loyal-security' ), __( 'Normal during routine site management.', 'loyal-security' ), array( __( 'Confirm the change was expected.', 'loyal-security' ) ) ),
			'audit'       => array( '📋', __( 'A noteworthy change was audited', 'loyal-security' ), __( 'A security-relevant change was recorded in the audit trail.', 'loyal-security' ), __( 'Often routine administration.', 'loyal-security' ), array( __( 'Review the Audit Log for who and when.', 'loyal-security' ) ) ),
			'threatintel' => array( '🧬', __( 'A threat-intelligence event occurred', 'loyal-security' ), __( 'The threat-intel feed reported something relevant to your site.', 'loyal-security' ), __( 'Advisories are real but may not be actively exploited.', 'loyal-security' ), array( __( 'Update or mitigate the named component.', 'loyal-security' ) ) ),
			'intel'       => array( '🧭', __( 'A threat-intelligence event occurred', 'loyal-security' ), __( 'A reputation or intelligence signal was recorded.', 'loyal-security' ), __( 'Informational in most cases.', 'loyal-security' ), array( __( 'Review the details below.', 'loyal-security' ) ) ),
			'monitoring'  => array( '📡', __( 'A monitoring event occurred', 'loyal-security' ), __( 'Site monitoring reported a status change.', 'loyal-security' ), __( 'Can be transient network conditions.', 'loyal-security' ), array( __( 'Confirm the site status in a browser.', 'loyal-security' ) ) ),
			'http'        => array( '🌐', __( 'A suspicious HTTP request was flagged', 'loyal-security' ), __( 'A request looked abnormal and was recorded.', 'loyal-security' ), __( 'Some plugins generate unusual-looking traffic legitimately.', 'loyal-security' ), array( __( 'Review the request details below.', 'loyal-security' ) ) ),
			'under_attack' => array( '🚨', __( 'Under-Attack Mode changed', 'loyal-security' ), __( 'Emergency Under-Attack Mode was toggled.', 'loyal-security' ), __( 'Expected when you enable/disable it.', 'loyal-security' ), array( __( 'Confirm the change was intentional.', 'loyal-security' ) ) ),
			'telemetry'   => array( 'ℹ️', __( 'A telemetry event occurred', 'loyal-security' ), __( 'Anonymous, opt-in telemetry activity was recorded.', 'loyal-security' ), __( 'Informational only.', 'loyal-security' ), array( __( 'No action needed.', 'loyal-security' ) ) ),
			'reporting'   => array( '📊', __( 'A report was generated', 'loyal-security' ), __( 'A scheduled report or digest was produced.', 'loyal-security' ), __( 'Routine.', 'loyal-security' ), array( __( 'No action needed.', 'loyal-security' ) ) ),
		);

		if ( isset( $fallbacks[ $prefix ] ) ) {
			[ $icon, $title, $meaning, $legit, $fix ] = $fallbacks[ $prefix ];
			return array( 'title' => $title, 'icon' => $icon, 'meaning' => $meaning, 'legit' => $legit, 'fix' => $fix );
		}

		return array(
			'title'   => __( 'A security event was recorded', 'loyal-security' ),
			'icon'    => '🔔',
			'meaning' => __( 'Loyal Security recorded an event on your site.', 'loyal-security' ),
			'legit'   => __( 'Review the details below to judge whether it is expected.', 'loyal-security' ),
			'fix'     => array( __( 'Open the Audit Log for full context.', 'loyal-security' ) ),
		);
	}
}
