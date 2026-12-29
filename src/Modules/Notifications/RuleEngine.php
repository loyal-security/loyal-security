<?php
/**
 * Applies the owner's notification rules to an event.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Notifications;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Support\Ip;

/**
 * Rules are read top to bottom and the first match decides; a rule marked "also continue" adds its own message and lets
 * the next ones (and then the normal settings) decide as before.
 *
 * Two things no rule can do: take an urgent safety alert away from anybody ({@see protected_alert()}), and match the
 * plugin's own messages about notifications.
 *
 * Nothing here runs text the owner typed as a pattern: file and name patterns know one wildcard, the star.
 */
class RuleEngine {

	/** Different addresses or accounts one counting rule follows within its window. */
	public const MAX_KEYS = 2000;

	/** Events a preview reads at most. */
	public const PREVIEW_ROWS = 5000;

	/** Seconds after the first urgent alert at which repeats are followed up (as {@see Center} does). */
	private const STEPS = array( 900, 3600, 21600 );

	/** @var array<string, string> Country by address, for one request. */
	private static array $countries = array();

	/**
	 * What the rules look at.
	 *
	 * @param string               $type     Event type.
	 * @param array<string, mixed> $data     Event row.
	 * @param int                  $severity Severity.
	 * @param array<string, mixed> $context  Decoded context.
	 * @param array<string, mixed> $def      From {@see Registry::classify()}.
	 * @return array<string, mixed>
	 */
	public static function event( string $type, array $data, int $severity, array $context, array $def ): array {
		$time = strtotime( (string) ( $data['created_at'] ?? '' ) . ' UTC' );
		return array(
			'type'     => $type,
			'severity' => $severity,
			'category' => (string) ( $def['category'] ?? 'health' ),
			'group'    => (string) ( $def['group'] ?? 'other' ),
			'def'      => $def,
			'user_id'  => (int) ( $data['user_id'] ?? 0 ),
			'ip'       => (string) ( $data['ip'] ?? ( $context['ip'] ?? '' ) ),
			'context'  => $context,
			'time'     => false === $time ? time() : $time,
			// One row that stands for many counts as many.
			'hits'     => ! empty( $context['throttle_summary'] ) ? max( 1, min( 10000, (int) ( $context['suppressed'] ?? 1 ) ) ) : 1,
		);
	}

	/**
	 * An urgent safety alert: rules can add people to it and nothing else. `protected` marks alerts that are as important
	 * for rules but otherwise follow the owner's settings as before.
	 *
	 * @param array<string, mixed> $def From classify().
	 */
	public static function protected_alert( array $def ): bool {
		return ! empty( $def['protected'] ) || ( ! empty( $def['safety'] ) && Registry::URGENT === ( $def['level'] ?? '' ) );
	}

	/** Types no rule applies to. */
	public static function excluded( string $type ): bool {
		return 'waf.ban.refused' === $type || 0 === strpos( $type, 'notifications.' );
	}

	/**
	 * Which rules apply to an event, in order.
	 *
	 * @param array<int, array<string, mixed>> $rules   Rules that are on.
	 * @param array<string, mixed>             $event   From {@see event()}.
	 * @param callable                         $counter fn( array $rule, string $key, int $hits ): int, the count in the window.
	 * @return array{matches:array<int, array{rule:array<string, mixed>, count:int, key:string}>, final:bool} `final`: the
	 *                                              last match decided, so the normal settings are not asked.
	 */
	public static function decide( array $rules, array $event, callable $counter ): array {
		$out = array(
			'matches' => array(),
			'final'   => false,
		);
		if ( self::excluded( (string) $event['type'] ) ) {
			return $out;
		}
		$protected = self::protected_alert( (array) $event['def'] );
		foreach ( $rules as $rule ) {
			// Only a rule that sends at once can add to a safety alert; the others do not apply to it, so they do not
			// keep a later rule from adding somebody either.
			if ( $protected && 'urgent' !== $rule['then']['level'] ) {
				continue;
			}
			$match = self::match( $rule, $event, $counter );
			if ( null === $match ) {
				continue;
			}
			$out['matches'][] = array( 'rule' => $rule ) + $match;
			if ( empty( $rule['then']['also'] ) ) {
				$out['final'] = true;
				break;
			}
		}
		return $out;
	}

	/**
	 * @param array<string, mixed> $rule    A checked rule.
	 * @param array<string, mixed> $event   From event().
	 * @param callable             $counter See decide().
	 * @return array{count:int, key:string}|null Null when it does not match.
	 */
	public static function match( array $rule, array $event, callable $counter ): ?array {
		if ( ! self::about( (array) $rule['when'], (string) $event['type'], (string) $event['category'], (string) $event['group'] ) ) {
			return null;
		}
		$if      = (array) $rule['if'];
		$context = (array) $event['context'];
		if ( (int) $if['severity'] > 0 && (int) $event['severity'] < (int) $if['severity'] ) {
			return null;
		}
		if ( $if['address'] ) {
			$ip = (string) $event['ip'];
			// No address: neither "is" nor "is not" can be said.
			if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) || self::in_list( $ip, $if['address']['list'] ) !== ( 'is' === $if['address']['op'] ) ) {
				return null;
			}
		}
		if ( $if['country'] ) {
			$country = self::country( (string) $event['ip'] );
			if ( '' === $country || in_array( $country, $if['country']['list'], true ) !== ( 'is' === $if['country']['op'] ) ) {
				return null;
			}
		}
		if ( $if['account'] ) {
			$account = self::account( $event );
			$found   = ( '' !== $account['login'] && in_array( strtolower( $account['login'] ), array_map( 'strtolower', $if['account']['users'] ), true ) )
				|| (bool) array_intersect( $account['roles'], $if['account']['roles'] );
			if ( ( 'is' === $if['account']['op'] ) !== $found ) {
				return null;
			}
		}
		if ( $if['match'] ) {
			$subjects = self::subjects( (string) $event['type'], $context );
			if ( ! $subjects ) {
				return null;
			}
			$found = false;
			foreach ( $if['match']['list'] as $pattern ) {
				foreach ( $subjects as $subject ) {
					$found = $found || self::like( (string) $pattern, $subject );
				}
			}
			if ( ( 'is' === $if['match']['op'] ) !== $found ) {
				return null;
			}
		}
		if ( '' !== $if['blocked'] && self::was_blocked( (string) $event['type'], $context ) !== ( 'yes' === $if['blocked'] ) ) {
			return null;
		}
		if ( $if['time'] && self::within( $if['time'], (int) $event['time'] ) !== ( 'in' === $if['time']['op'] ) ) {
			return null;
		}

		// Counted last: only what passes everything else counts towards the number.
		$count = (int) $event['hits'];
		$key   = '';
		if ( $if['count'] ) {
			$per = (string) $if['count']['per'];
			if ( 'ip' === $per ) {
				if ( '' === (string) $event['ip'] ) {
					return null;
				}
				$key = 'ip=' . $event['ip'];
			} elseif ( 'user' === $per ) {
				$login = self::account( $event )['login'];
				if ( '' === $login ) {
					return null;
				}
				$key = 'user=' . strtolower( $login );
			} else {
				$key = 'total';
			}
			$count = (int) $counter( $rule, $key, (int) $event['hits'] );
			if ( $count <= (int) $if['count']['n'] ) {
				return null;
			}
		}
		return array(
			'count' => $count,
			'key'   => $key,
		);
	}

	/**
	 * Count towards a rule's "more than N times in M minutes". The number of addresses or accounts followed at once is
	 * limited, so an attack from very many addresses cannot fill the options table; the surge alert covers that case.
	 *
	 * @param array<string, mixed> $rule Rule.
	 * @param string               $key  What is counted apart.
	 * @param int                  $hits How many.
	 */
	public static function count( array $rule, string $key, int $hits ): int {
		global $wpdb;
		$outbox = new Outbox();
		$window = (int) $rule['if']['count']['minutes'] * 60;
		$name   = 'rule_' . $rule['id'] . '_' . substr( md5( $key ), 0, 16 );
		$known  = $wpdb->get_var( $wpdb->prepare( 'SELECT option_id FROM %i WHERE option_name = %s', $wpdb->options, 'loyalsec_count_' . $name ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own counter.
		if ( null === $known && $outbox->bump( 'rulekeys_' . $rule['id'], 1, $window ) > self::MAX_KEYS ) {
			return 0;
		}
		return $outbox->bump( $name, $hits, $window );
	}

	/**
	 * What makes two urgent alerts of a rule the same thing, so repeats are counted instead of sent again.
	 *
	 * @param array<string, mixed> $rule  Rule.
	 * @param array<string, mixed> $event From event().
	 * @param string               $key   From the match.
	 */
	public static function thread( array $rule, array $event, string $key ): string {
		$group   = (string) $rule['then']['group'];
		$account = 'user' === $group || 'auto' === $group ? self::account( $event )['login'] : '';
		if ( 'ip' === $group ) {
			$same = 'ip=' . $event['ip'];
		} elseif ( 'user' === $group ) {
			$same = 'user=' . strtolower( $account );
		} elseif ( 'rule' === $group ) {
			$same = '';
		} elseif ( '' !== $key ) {
			$same = $key;
		} elseif ( Registry::URGENT === ( $event['def']['level'] ?? '' ) ) {
			$same = $event['type'] . '|' . Registry::subject_of( (array) $event['def'], (array) $event['context'] );
		} else {
			// Not an urgent kind by itself: everything recorded would tell every occurrence apart, and each would be sent.
			$same = $event['type'] . '|' . ( '' !== $account ? strtolower( $account ) : $event['ip'] );
		}
		return sha1( 'rule|' . $rule['id'] . '|' . $same );
	}

	/**
	 * The addresses a rule names; the normal ones when it names none that still exist.
	 *
	 * @param array<string, mixed>             $rule     Rule.
	 * @param array<int, array<string, mixed>> $entries  From {@see Recipients::from()}.
	 * @param string[]                         $levels   Levels of the message.
	 * @param string                           $category Category.
	 * @return string[] Never empty.
	 */
	public static function addresses( array $rule, array $entries, array $levels, string $category ): array {
		$out = array();
		foreach ( $entries as $entry ) {
			if ( in_array( $entry['id'], (array) $rule['then']['to'], true ) ) {
				$out[ strtolower( $entry['email'] ) ] = $entry['email'];
			}
		}
		if ( ! $out ) {
			foreach ( $levels as $level ) {
				foreach ( Recipients::targets( $entries, $level, $category ) as $address ) {
					$out[ strtolower( $address ) ] = $address;
				}
			}
		}
		return Recipients::once( array_values( $out ), $entries[0]['email'] );
	}

	/**
	 * @param string[] $when Selectors of a rule.
	 */
	public static function about( array $when, string $type, string $category, string $group ): bool {
		return (bool) array_intersect( $when, array( 'type:' . $type, 'cat:' . $category, 'grp:' . $category . '/' . $group ) );
	}

	/**
	 * The known types a selector list names.
	 *
	 * @param string[] $when Selectors.
	 * @return array<string, array<string, mixed>> Type => definition.
	 */
	public static function types_of( array $when ): array {
		$out = array();
		foreach ( Registry::types() as $type => $def ) {
			if ( ! self::excluded( (string) $type ) && self::about( $when, (string) $type, (string) $def['category'], (string) $def['group'] ) ) {
				$out[ $type ] = $def;
			}
		}
		return $out;
	}

	/* ------------------------------------------------------------------ *
	 * Conditions
	 * ------------------------------------------------------------------ */

	/**
	 * @param string[] $list Addresses and ranges.
	 */
	private static function in_list( string $ip, array $list ): bool {
		$canonical = static function ( string $entry ): string {
			if ( false !== strpos( $entry, '/' ) ) {
				return $entry;
			}
			$packed = @inet_pton( $entry ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- an invalid address matches nothing.
			return false === $packed ? $entry : (string) inet_ntop( $packed );
		};
		return Ip::in_ranges( $canonical( $ip ), array_map( $canonical, $list ) );
	}

	/** Two letters, '' when the country cannot be told. */
	public static function country( string $ip ): string {
		if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return '';
		}
		if ( ! isset( self::$countries[ $ip ] ) ) {
			if ( count( self::$countries ) >= 500 ) {
				self::$countries = array();
			}
			$geo                    = new \LoyalSecurity\Modules\Firewall\GeoBlocker( \LoyalSecurity\Plugin::instance()->container()->make( 'settings' ) );
			self::$countries[ $ip ] = strtoupper( $geo->country( $ip, array() ) );
		}
		return self::$countries[ $ip ];
	}

	/**
	 * Who did it; where nobody was signed in, the account it was about (a failed sign-in).
	 *
	 * @param array<string, mixed> $event From event().
	 * @return array{login:string, roles:string[]}
	 */
	public static function account( array $event ): array {
		$context = (array) $event['context'];
		$id      = (int) $event['user_id'];
		if ( $id <= 0 && is_scalar( $context['user_id'] ?? null ) ) {
			$id = (int) $context['user_id'];
		}
		$user = $id > 0 ? get_userdata( $id ) : false;
		$name = '';
		if ( ! $user ) {
			foreach ( array( 'username', 'login' ) as $key ) {
				if ( '' === $name && is_string( $context[ $key ] ?? null ) ) {
					$name = $context[ $key ];
				}
			}
			if ( '' !== $name ) {
				$user = get_user_by( 'login', $name );
				if ( ! $user && is_email( $name ) ) {
					$user = get_user_by( 'email', $name );
				}
			}
		}
		return array(
			'login' => $user ? (string) $user->user_login : $name,
			'roles' => $user ? array_values( (array) $user->roles ) : array(),
		);
	}

	/**
	 * The files, plugins and themes an event names.
	 *
	 * @param string               $type    Event type.
	 * @param array<string, mixed> $context Context.
	 * @return string[]
	 */
	private static function subjects( string $type, array $context ): array {
		$out = array();
		foreach ( array( 'path', 'file', 'plugin', 'theme', 'slug', 'target', 'name', 'stylesheet', 'template', 'files', 'paths', 'added_plugins', 'removed_plugins' ) as $key ) {
			foreach ( (array) ( $context[ $key ] ?? array() ) as $value ) {
				if ( is_string( $value ) && '' !== $value && count( $out ) < 200 ) {
					$out[] = $value;
				}
			}
		}
		if ( 'integrity.changed' === $type && is_string( $context['scan_id'] ?? null ) && method_exists( EventDetails::class, 'changed_files' ) ) {
			$out = array_merge( $out, array_slice( EventDetails::changed_files( $context['scan_id'] ), 0, 200 ) );
		}
		if ( is_string( $context['plugin'] ?? null ) && '' !== $context['plugin'] && method_exists( EventDetails::class, 'plugin' ) ) {
			$out[] = EventDetails::plugin( $context['plugin'] ); // Its name, as the alert shows it.
		}
		return $out;
	}

	/** Text contains the pattern; with stars, the whole text fits it. No regular expression is built. */
	private static function like( string $pattern, string $subject ): bool {
		$clean   = static function ( string $text ): string {
			$text = str_replace( '\\', '/', $text );
			return function_exists( 'mb_strtolower' ) ? mb_strtolower( $text ) : strtolower( $text );
		};
		$pattern = $clean( $pattern );
		$subject = $clean( substr( $subject, 0, 1000 ) );
		if ( false === strpos( $pattern, '*' ) ) {
			return '' !== $pattern && false !== strpos( $subject, $pattern );
		}
		$parts = explode( '*', $pattern );
		$first = (string) array_shift( $parts );
		$last  = (string) array_pop( $parts );
		if ( 0 !== strncmp( $subject, $first, strlen( $first ) ) ) {
			return false;
		}
		$at = strlen( $first );
		foreach ( $parts as $part ) {
			if ( '' === $part ) {
				continue;
			}
			$found = strpos( $subject, $part, $at );
			if ( false === $found ) {
				return false;
			}
			$at = $found + strlen( $part );
		}
		return strlen( $subject ) - $at >= strlen( $last ) && ( '' === $last || substr( $subject, -strlen( $last ) ) === $last );
	}

	/**
	 * Whether the plugin stopped it. What the firewall only watched was not stopped.
	 *
	 * @param string               $type    Event type.
	 * @param array<string, mixed> $context Context.
	 */
	private static function was_blocked( string $type, array $context ): bool {
		if ( ! empty( $context['audit_only'] ) || ! empty( $context['detection_only'] ) ) {
			return false;
		}
		$actions = GuideTexts::actions();
		return GuideTexts::BLOCKED === ( $actions[ $type ][0] ?? '' );
	}

	/**
	 * Whether a time falls on one of the days and between the hours, in the site's time zone.
	 *
	 * @param array<string, mixed> $window days, from, to.
	 * @param int                  $time   Unix time.
	 */
	private static function within( array $window, int $time ): bool {
		$local   = ( new \DateTimeImmutable( '@' . $time ) )->setTimezone( wp_timezone() );
		$minutes = static function ( string $hhmm ): int {
			return (int) substr( $hhmm, 0, 2 ) * 60 + (int) substr( $hhmm, 3, 2 );
		};
		$now  = (int) $local->format( 'G' ) * 60 + (int) $local->format( 'i' );
		$from = $minutes( (string) $window['from'] );
		$to   = $minutes( (string) $window['to'] );
		if ( $from === $to ) {
			$hours = true; // The whole day.
		} elseif ( $from < $to ) {
			$hours = $now >= $from && $now < $to;
		} else {
			$hours = $now >= $from || $now < $to;
		}
		return $hours && in_array( (int) $local->format( 'N' ), (array) $window['days'], true );
	}

	/* ------------------------------------------------------------------ *
	 * What a change of rules takes away
	 * ------------------------------------------------------------------ */

	/**
	 * Who may get less after the rules change. Erring on the side of telling: a changed condition counts, because what it
	 * lets through cannot be known in advance.
	 *
	 * @param array<int, array<string, mixed>> $before  Rules before.
	 * @param array<int, array<string, mixed>> $after   Rules after.
	 * @param array<int, array<string, mixed>> $entries From {@see Recipients::from()}.
	 * @return array<string, array{email:string, rules:string[], categories:string[]}> Lower-case address => what.
	 */
	public static function reductions( array $before, array $after, array $entries ): array {
		$old  = self::effects( $before, $entries );
		$new  = self::effects( $after, $entries );
		$lost = array_merge( array_values( array_diff_key( $new['takes'], $old['takes'] ) ), array_values( array_diff_key( $old['gives'], $new['gives'] ) ) );
		$out  = array();
		foreach ( $lost as $entry ) {
			$key                       = strtolower( $entry['email'] );
			$out[ $key ]['email']      = $entry['email'];
			$out[ $key ]['rules']      = array_values( array_unique( array_merge( $out[ $key ]['rules'] ?? array(), array( $entry['rule'] ) ) ) );
			$out[ $key ]['categories'] = array_values( array_unique( array_merge( $out[ $key ]['categories'] ?? array(), $entry['categories'] ) ) );
		}
		return $out;
	}

	/**
	 * What the rules give each address beyond the normal settings, and what they take from it.
	 *
	 * @param array<int, array<string, mixed>> $rules   Rules, in order.
	 * @param array<int, array<string, mixed>> $entries Recipients.
	 * @return array{gives:array<string, array<string, mixed>>, takes:array<string, array<string, mixed>>}
	 */
	private static function effects( array $rules, array $entries ): array {
		$gives   = array();
		$takes   = array();
		$earlier = array();
		$normal  = static function ( int $rank, string $category ) use ( $entries ): array {
			if ( $rank <= 0 ) {
				return array();
			}
			$out = Recipients::targets( $entries, 1 === $rank ? 'summary' : 'critical', $category );
			if ( 2 === $rank ) {
				$out = array_merge( $out, Recipients::targets( $entries, 'warning', $category ) );
			}
			$map = array();
			foreach ( $out as $address ) {
				$map[ strtolower( $address ) ] = $address;
			}
			return $map;
		};
		$ranks   = array(
			Registry::URGENT  => 2,
			Registry::SUMMARY => 1,
			'none'            => 0,
		);
		$note    = static function ( array &$list, string $key, string $email, string $rule, string $category ): void {
			$list[ $key . '|' . strtolower( $email ) ]['email']                     = $email;
			$list[ $key . '|' . strtolower( $email ) ]['rule']                      = $rule;
			$list[ $key . '|' . strtolower( $email ) ]['categories'][ $category ] = $category;
		};
		foreach ( $rules as $rule ) {
			if ( empty( $rule['on'] ) ) {
				continue;
			}
			$then = (array) $rule['then'];
			// A name, subject or note changes the wording, not who gets what.
			$sig   = md5( (string) wp_json_encode( array( $rule['when'], $rule['if'], array_diff_key( $then, array( 'subject' => 0, 'note' => 0 ) ) ) ) );
			$types = self::types_of( (array) $rule['when'] );
			$above = '';
			foreach ( $earlier as $other ) {
				if ( array_intersect_key( $types, $other[1] ) ) {
					$above .= $other[0];
				}
			}
			$in_place = md5( $sig . $above );
			$rank     = $ranks[ $then['level'] ] ?? 0;
			$named    = array();
			foreach ( $entries as $entry ) {
				if ( in_array( $entry['id'], (array) $then['to'], true ) ) {
					$named[ strtolower( $entry['email'] ) ] = $entry['email'];
				}
			}
			$protected_types = array();
			foreach ( $types as $type => $def ) {
				$category = (string) $def['category'];
				// Repeated wrong second-factor codes are urgent, whatever one of them is.
				$usual    = 'auth.2fa.failed' === $type ? 2 : ( $ranks[ $def['level'] ] ?? 0 );
				$by_rule  = $named ? $named : $normal( $rank, $category );
				$by_usual = $normal( $usual, $category );
				// An administrator's own changes go to those who take summaries, ten minutes after the last one.
				$activity = ! empty( $def['activity'] );
				if ( $activity ) {
					$by_usual += $normal( 1, $category );
					$usual     = max( 1, $usual );
				}
				if ( $rank > 0 ) {
					foreach ( $by_rule as $key => $address ) {
						if ( ! isset( $by_usual[ $key ] ) || $rank > $usual ) {
							$note( $gives, $in_place, $address, (string) $rule['name'], $category );
						}
					}
				}
				if ( self::protected_alert( $def ) ) {
					$protected_types[] = $type;
					continue; // Nothing can be taken from these.
				}
				if ( ! empty( $then['also'] ) ) {
					continue;
				}
				foreach ( $by_usual as $key => $address ) {
					$mine = $rank > 0 && isset( $by_rule[ $key ] ) ? $rank : 0;
					// Waiting for a summary instead is slower than those ten minutes, too.
					if ( $mine < $usual || ( $activity && 1 === $mine ) || ( (int) $then['max_per_day'] > 0 && 2 === $mine ) ) {
						$note( $takes, $in_place, $address, (string) $rule['name'], $category );
					}
				}
			}
			if ( empty( $then['also'] ) ) {
				$earlier[] = array( $sig, array_diff_key( $types, array_flip( $protected_types ) ) );
			}
		}
		$flatten = static function ( array $list ): array {
			foreach ( $list as $key => $entry ) {
				$list[ $key ]['categories'] = array_values( $entry['categories'] );
			}
			return $list;
		};
		return array(
			'gives' => $flatten( $gives ),
			'takes' => $flatten( $takes ),
		);
	}

	/* ------------------------------------------------------------------ *
	 * Try it
	 * ------------------------------------------------------------------ */

	/**
	 * What one rule would have done with the recorded events of the last days. Nothing is sent or counted for real.
	 *
	 * @param array<int, array<string, mixed>> $rules   The whole list, checked.
	 * @param int                              $index   Which rule is tried.
	 * @param int                              $days    1 to 30.
	 * @param array<int, array<string, mixed>> $entries Recipients.
	 * @return array<string, mixed> events, matched, protected, emails (address, about), sample, truncated, days.
	 */
	public static function preview( array $rules, int $index, int $days, array $entries ): array {
		global $wpdb;
		$days = max( 1, min( 30, $days ) );
		$out  = array(
			'days'      => $days,
			'events'    => 0,
			'matched'   => 0,
			'protected' => 0,
			'emails'    => array(),
			'sample'    => array(),
			'truncated' => false,
		);
		if ( ! isset( $rules[ $index ] ) ) {
			return $out;
		}
		$target       = $rules[ $index ];
		$target['on'] = true;
		$list         = array();
		foreach ( array_slice( $rules, 0, $index ) as $rule ) {
			if ( $rule['on'] ) {
				$list[] = $rule;
			}
		}
		$list[] = $target;
		$types  = array_keys( self::types_of( (array) $target['when'] ) );
		foreach ( (array) $target['when'] as $selector ) {
			if ( 0 === strpos( $selector, 'type:' ) && ! self::excluded( substr( $selector, 5 ) ) ) {
				$types[] = substr( $selector, 5 );
			}
		}
		$types = array_values( array_unique( $types ) );
		if ( ! $types ) {
			return $out;
		}

		$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own audit log.
			$wpdb->prepare(
				'SELECT event_type, severity, user_id, ip, context, created_at FROM %i WHERE created_at >= %s AND event_type IN ( ' . implode( ', ', array_fill( 0, count( $types ), '%s' ) ) . ' ) ORDER BY id DESC LIMIT %d', // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- placeholders only.
				array_merge( array( \LoyalSecurity\Modules\Audit\Logger::table(), gmdate( 'Y-m-d H:i:s', time() - $days * DAY_IN_SECONDS ) ), $types, array( self::PREVIEW_ROWS + 1 ) )
			),
			ARRAY_A
		);
		$rows = (array) $rows;
		if ( count( $rows ) > self::PREVIEW_ROWS ) {
			$rows             = array_slice( $rows, 0, self::PREVIEW_ROWS );
			$out['truncated'] = true;
		}

		$windows = array();
		$now     = 0;
		$counter = static function ( array $rule, string $key, int $hits ) use ( &$windows, &$now ): int {
			$name   = $rule['id'] . '|' . $key;
			$window = (int) $rule['if']['count']['minutes'] * 60;
			if ( ! isset( $windows[ $name ] ) || $windows[ $name ][0] < $now - $window ) {
				$windows[ $name ] = array( $now, 0 );
			}
			$windows[ $name ][1] += $hits;
			return $windows[ $name ][1];
		};

		$sent    = array(); // address => number of emails.
		$threads = array();
		$periods = array();
		$daily   = array();
		for ( $i = count( $rows ) - 1; $i >= 0; $i-- ) {
			$row     = $rows[ $i ];
			$context = json_decode( (string) $row['context'], true );
			$context = is_array( $context ) ? $context : array();
			$type    = (string) $row['event_type'];
			$def     = Registry::classify( $type, $context, (int) $row['severity'] );
			$event   = self::event( $type, $row, (int) $row['severity'], $context, $def );
			$now     = (int) $event['time'];
			++$out['events'];
			$level = (string) $target['then']['level'];
			if ( self::protected_alert( $def ) && 'urgent' !== $level ) {
				// It goes out as it always does: only said, so that the owner is not left thinking otherwise.
				if ( null !== self::match( $target, $event, $counter ) ) {
					$out['matched']   += (int) $event['hits'];
					$out['protected'] += (int) $event['hits'];
				}
				continue;
			}
			$decision = self::decide( $list, $event, $counter );
			$match    = null;
			foreach ( $decision['matches'] as $found ) {
				if ( $found['rule']['id'] === $target['id'] ) {
					$match = $found;
				}
			}
			if ( null === $match ) {
				continue;
			}
			$out['matched'] += (int) $event['hits'];
			if ( self::protected_alert( $def ) ) {
				$out['protected'] += (int) $event['hits'];
			}
			$out['sample'][] = array(
				'when'  => Center::when( (string) $row['created_at'] ),
				'title' => (string) EventGuide::for_event( $type, $context, (int) $row['severity'] )['title'],
				'ip'    => (string) $row['ip'],
				'user'  => self::account( $event )['login'],
			);
			if ( count( $out['sample'] ) > 10 ) {
				array_shift( $out['sample'] ); // The newest ten.
			}
			if ( 'urgent' !== $level && 'summary' !== $level ) {
				continue;
			}
			$levels = 'urgent' === $level ? array( Recipients::level_of( (int) $row['severity'] ) ) : array( 'summary' );
			foreach ( self::addresses( $target, $entries, $levels, (string) $def['category'] ) as $to ) {
				$sent[ $to ] = $sent[ $to ] ?? 0;
				$summary     = 'summary' === $level;
				if ( ! $summary ) {
					$thread = $to . '|' . self::thread( $target, $event, $match['key'] );
					$state  = $threads[ $thread ] ?? null;
					if ( $state && $now - $state['told'] < self::STEPS[2] ) {
						// A repeat: one follow-up at the next step, however many there are until then.
						$step = self::next_step( $state['first'], $now );
						if ( $step !== $state['step'] ) {
							++$sent[ $to ];
							$threads[ $thread ]['step'] = $step;
						}
						$threads[ $thread ]['told'] = max( $state['told'], $now );
						continue;
					}
					$day = $to . '|' . intdiv( $now, DAY_IN_SECONDS );
					$max = (int) $target['then']['max_per_day'];
					if ( $max > 0 && ( $daily[ $day ] ?? 0 ) >= $max && ! self::protected_alert( $def ) ) {
						$summary = true; // Over the daily limit it waits for the summary.
					} else {
						$daily[ $day ]      = ( $daily[ $day ] ?? 0 ) + 1;
						$threads[ $thread ] = array(
							'first' => $now,
							'told'  => $now,
							'step'  => 0,
						);
						++$sent[ $to ];
					}
				}
				if ( $summary ) {
					$schedule = $target['then']['schedule'] ?? null;
					$module   = \LoyalSecurity\Plugin::instance()->module( 'notifications' );
					$due      = $schedule
						? Center::next_digest( $schedule['every'], $schedule['time'], (int) $schedule['day'], $now )
						: Center::next_digest( (string) $module->get_setting( 'digest_frequency', 'daily' ), (string) $module->get_setting( 'digest_time', '08:00' ), (int) $module->get_setting( 'digest_day', 1 ), $now );
					if ( ! isset( $periods[ $to . '|' . $due ] ) ) {
						$periods[ $to . '|' . $due ] = true;
						++$sent[ $to ];
					}
				}
			}
		}
		foreach ( $sent as $address => $n ) {
			$out['emails'][] = array(
				'to'    => (string) $address,
				'about' => $n,
			);
		}
		$out['sample'] = array_reverse( $out['sample'] );
		return $out;
	}

	private static function next_step( int $first, int $now ): int {
		$elapsed = max( 0, $now - $first );
		foreach ( self::STEPS as $step ) {
			if ( $elapsed < $step ) {
				return $first + $step;
			}
		}
		return $first + ( intdiv( $elapsed, self::STEPS[2] ) + 1 ) * self::STEPS[2];
	}
}
