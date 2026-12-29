<?php
/**
 * The owner's own notification rules: what a rule is, how it is checked, and where the list is kept.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Notifications;

defined( 'ABSPATH' ) || exit;

/**
 * The list is one option of its own, `{ rev, rules }`, and not a notification setting: a settings screen that was loaded
 * earlier cannot put an old list back. A save names the revision it was made from and is refused when another came first.
 *
 * A rule reads "when this happens (`when`), if these conditions match (`if`), send it this way (`then`)". What is stored
 * has always been through {@see clean()}, and is read through it again, so a damaged entry is left out instead of acting.
 *
 * No rules means the plugin behaves as it did without this class.
 */
class RuleStore {

	public const OPTION = 'loyalsec_notification_rules';

	/** Rules in total. */
	public const MAX_RULES = 20;

	/** Categories, groups and single types one rule can name. */
	public const MAX_WHEN = 40;

	/** What a rule can do with a match. */
	public const ACTIONS = array( 'urgent', 'summary', 'dashboard', 'none' );

	public const GROUPINGS = array( 'auto', 'ip', 'user', 'rule' );

	public const SCHEDULES = array( 'hourly', '6hours', 'daily', 'weekly' );

	/**
	 * The stored list.
	 *
	 * @return array{rev:int, rules:array<int, array<string, mixed>>}
	 */
	public static function read(): array {
		$stored = get_option( self::OPTION, array() );
		$rules  = array();
		if ( is_array( $stored ) && is_array( $stored['rules'] ?? null ) ) {
			foreach ( array_slice( $stored['rules'], 0, self::MAX_RULES ) as $rule ) {
				$clean = self::clean( $rule, null );
				if ( '' === $clean['error'] ) {
					$rules[] = $clean['rule'];
				}
			}
		}
		return array(
			'rev'   => is_array( $stored ) ? (int) ( $stored['rev'] ?? 0 ) : 0,
			'rules' => $rules,
		);
	}

	/**
	 * The rules that are switched on, in order.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public static function active(): array {
		return array_values(
			array_filter(
				self::read()['rules'],
				static function ( array $rule ): bool {
					return $rule['on'];
				}
			)
		);
	}

	/**
	 * Store a checked list, unless another save came after the one it was made from.
	 *
	 * @param array<int, array<string, mixed>> $rules From {@see clean_list()}.
	 * @param int                              $base  Revision the list was made from.
	 * @return int The new revision; 0 when refused or not stored.
	 */
	public static function write( array $rules, int $base ): int {
		global $wpdb;
		wp_cache_delete( 'alloptions', 'options' );
		wp_cache_delete( self::OPTION, 'options' );
		wp_cache_delete( 'notoptions', 'options' );
		$current = get_option( self::OPTION, false );
		$next    = array(
			'rev'   => $base + 1,
			'rules' => array_values( $rules ),
		);
		if ( false === $current ) {
			return 0 === $base && add_option( self::OPTION, $next, '', true ) ? 1 : 0;
		}
		if ( ( is_array( $current ) ? (int) ( $current['rev'] ?? 0 ) : 0 ) !== $base ) {
			return 0;
		}
		// Written only over exactly what was read, so two saves at once cannot both win.
		$done = $wpdb->update( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- compare-and-swap of the plugin's own option.
			$wpdb->options,
			array( 'option_value' => maybe_serialize( $next ) ),
			array(
				'option_name'  => self::OPTION,
				'option_value' => maybe_serialize( $current ),
			)
		);
		wp_cache_delete( 'alloptions', 'options' );
		wp_cache_delete( self::OPTION, 'options' );
		return 1 === $done ? $base + 1 : 0;
	}

	/**
	 * Store a checked list and tell whoever may get less for it. The one way rules are changed.
	 *
	 * @param array<int, array<string, mixed>> $rules From {@see clean_list()}.
	 * @param int                              $base   Revision the list was made from.
	 * @param bool                             $erased Changed by a privacy erasure: what is told and logged names no rule.
	 * @return array{rev:int, told:string[]} `rev` 0 when another save came first, or it could not be stored.
	 */
	public static function save( array $rules, int $base, bool $erased = false ): array {
		$before = self::read();
		$rev    = self::write( $rules, $base );
		$told   = array();
		$module = \LoyalSecurity\Plugin::instance()->module( 'notifications' );
		if ( $rev && $module && $before['rules'] !== $rules ) {
			try {
				$told = ( new Dispatcher( $module ) )->center()->rules_changed( $before['rules'], $rules, $erased );
			} catch ( \Throwable $e ) {
				\LoyalSecurity\Support\Debug::log( 'rule change not reported: ' . $e->getMessage() );
			}
		}
		return array(
			'rev'  => $rev,
			'told' => $told,
		);
	}

	/**
	 * Check a whole list as a client sent it.
	 *
	 * @param mixed    $input      Submitted list.
	 * @param string[] $recipients Ids of the current recipients; others are left out of a rule.
	 * @return array{list:array<int, array<string, mixed>>, error:string} `error` is '' when the whole list is accepted.
	 */
	public static function clean_list( $input, array $recipients ): array {
		$fail = static function ( string $message ): array {
			return array(
				'list'  => array(),
				'error' => $message,
			);
		};
		if ( ! is_array( $input ) ) {
			return $fail( __( 'The rules must be a list.', 'loyal-security' ) );
		}
		if ( count( $input ) > self::MAX_RULES ) {
			/* translators: %d: the most rules. */
			return $fail( sprintf( __( 'At most %d rules can be set.', 'loyal-security' ), self::MAX_RULES ) );
		}
		$list = array();
		$ids  = array();
		foreach ( array_values( $input ) as $i => $rule ) {
			$clean = self::clean( $rule, $recipients );
			if ( '' !== $clean['error'] ) {
				$name = is_array( $rule ) && is_string( $rule['name'] ?? null ) && '' !== trim( $rule['name'] ) ? sanitize_text_field( $rule['name'] ) : (string) ( $i + 1 );
				/* translators: 1: rule name or number, 2: what is wrong. */
				return $fail( sprintf( __( 'Rule "%1$s": %2$s', 'loyal-security' ), self::cut( $name, 60 ), $clean['error'] ) );
			}
			$rule = $clean['rule'];
			while ( '' === $rule['id'] || isset( $ids[ $rule['id'] ] ) ) {
				$rule['id'] = 'u' . strtolower( wp_generate_password( 10, false, false ) );
			}
			$ids[ $rule['id'] ] = true;
			$list[]             = $rule;
		}
		return array(
			'list'  => $list,
			'error' => '',
		);
	}

	/**
	 * Check one rule.
	 *
	 * @param mixed         $input      A rule.
	 * @param string[]|null $recipients Ids of the current recipients, or null to keep the ids as they are.
	 * @return array{rule:array<string, mixed>, error:string}
	 */
	public static function clean( $input, ?array $recipients ): array {
		$fail = static function ( string $message ): array {
			return array(
				'rule'  => array(),
				'error' => $message,
			);
		};
		if ( ! is_array( $input ) ) {
			return $fail( __( 'This is not a rule.', 'loyal-security' ) );
		}
		$name = self::cut( sanitize_text_field( self::str( $input['name'] ?? '' ) ), 60 );
		if ( '' === $name ) {
			return $fail( __( 'Give the rule a name.', 'loyal-security' ) );
		}
		$id = self::str( $input['id'] ?? '' );
		$id = preg_match( '/^u[a-z0-9]{1,12}$/', $id ) ? $id : '';

		$when = self::selectors( $input['when'] ?? null );
		if ( ! $when ) {
			return $fail( __( 'Choose what the rule is about.', 'loyal-security' ) );
		}
		if ( count( $when ) > self::MAX_WHEN ) {
			/* translators: %d: the most entries. */
			return $fail( sprintf( __( 'Choose at most %d things, or a whole category.', 'loyal-security' ), self::MAX_WHEN ) );
		}

		$if = self::conditions( is_array( $input['if'] ?? null ) ? $input['if'] : array() );
		if ( is_string( $if ) ) {
			return $fail( $if );
		}

		$then  = is_array( $input['then'] ?? null ) ? $input['then'] : array();
		$level = self::str( $then['level'] ?? '' );
		if ( ! in_array( $level, self::ACTIONS, true ) ) {
			return $fail( __( 'Choose how it is sent.', 'loyal-security' ) );
		}
		$sends = 'urgent' === $level || 'summary' === $level;
		$also  = ! empty( $then['also'] );
		if ( $also && ! $sends ) {
			return $fail( __( '"Also continue" adds people, so the rule has to send something.', 'loyal-security' ) );
		}

		$to = array();
		foreach ( is_array( $then['to'] ?? null ) ? $then['to'] : array() as $entry ) {
			$entry = sanitize_key( self::str( $entry ) );
			if ( '' !== $entry && strlen( $entry ) <= 20 && ( null === $recipients || in_array( $entry, $recipients, true ) ) ) {
				$to[] = $entry;
			}
		}

		$schedule = null;
		$given    = is_array( $then['schedule'] ?? null ) ? $then['schedule'] : array();
		if ( 'summary' === $level && '' !== self::str( $given['every'] ?? '' ) ) {
			if ( ! in_array( $given['every'], self::SCHEDULES, true ) ) {
				return $fail( __( 'Choose when its summary is sent.', 'loyal-security' ) );
			}
			$time     = self::str( $given['time'] ?? '' );
			$schedule = array(
				'every' => $given['every'],
				'time'  => self::is_time( $time ) ? $time : '08:00',
				'day'   => max( 1, min( 7, (int) self::str( $given['day'] ?? 1 ) ) ),
			);
		}

		$group = self::str( $then['group'] ?? 'auto' );

		return array(
			'rule'  => array(
				'id'   => $id,
				'name' => $name,
				'on'   => ! array_key_exists( 'on', $input ) || ! empty( $input['on'] ),
				'when' => $when,
				'if'   => $if,
				'then' => array(
					'level'       => $level,
					'to'          => array_slice( array_values( array_unique( $to ) ), 0, Recipients::MAX ),
					'also'        => $also,
					'schedule'    => $schedule,
					'group'       => in_array( $group, self::GROUPINGS, true ) ? $group : 'auto',
					'max_per_day' => max( 0, min( 100, (int) self::str( $then['max_per_day'] ?? 0 ) ) ),
					// One line: a line break in a subject would start a new mail header.
					'subject'     => self::cut( trim( (string) preg_replace( '/[\x00-\x1F\x7F]+/', ' ', sanitize_text_field( self::str( $then['subject'] ?? '' ) ) ) ), 150 ),
					'note'        => self::cut( sanitize_textarea_field( self::str( $then['note'] ?? '' ) ), 500 ),
				),
			),
			'error' => '',
		);
	}

	/**
	 * What a rule is about: `cat:<category>`, `grp:<category>/<group>` or `type:<event type>`.
	 *
	 * @param mixed $input Submitted list.
	 * @return string[]
	 */
	private static function selectors( $input ): array {
		$tree = Registry::categories();
		$out  = array();
		foreach ( is_array( $input ) ? $input : array() as $entry ) {
			$entry = self::str( $entry );
			if ( 0 === strpos( $entry, 'cat:' ) ) {
				if ( isset( $tree[ substr( $entry, 4 ) ] ) ) {
					$out[] = $entry;
				}
			} elseif ( preg_match( '#^grp:([a-z]+)/([a-z]+)$#', $entry, $m ) ) {
				if ( isset( $tree[ $m[1] ]['groups'][ $m[2] ] ) ) {
					$out[] = $entry;
				}
			} elseif ( preg_match( '/^type:[a-z0-9_.]{3,64}$/', $entry ) ) {
				$out[] = $entry;
			}
		}
		return array_values( array_unique( $out ) );
	}

	/**
	 * The conditions, all optional. A condition that was given but cannot be read refuses the rule: left out, the rule
	 * would match far more than was meant.
	 *
	 * @param array<string, mixed> $input Submitted conditions.
	 * @return array<string, mixed>|string The conditions, or what is wrong.
	 */
	private static function conditions( array $input ) {
		$out = array(
			'severity' => 0,
			'count'    => null,
			'address'  => null,
			'country'  => null,
			'account'  => null,
			'match'    => null,
			'blocked'  => '',
			'time'     => null,
		);

		$severity        = (int) self::str( $input['severity'] ?? 0 );
		$out['severity'] = in_array( $severity, array( 20, 30, 40 ), true ) ? $severity : 0;

		$op = static function ( $condition ): string {
			return 'not' === ( $condition['op'] ?? 'is' ) ? 'not' : 'is';
		};

		if ( ! empty( $input['count'] ) ) {
			$count   = is_array( $input['count'] ) ? $input['count'] : array();
			$n       = (int) self::str( $count['n'] ?? 0 );
			$minutes = (int) self::str( $count['minutes'] ?? 0 );
			$per     = self::str( $count['per'] ?? '' );
			if ( $n < 1 || $n > 10000 || $minutes < 1 || $minutes > 1440 || ! in_array( $per, array( 'ip', 'user', 'total' ), true ) ) {
				return __( 'For "more than N times in M minutes" give a number from 1 to 10000 and 1 to 1440 minutes.', 'loyal-security' );
			}
			$out['count'] = array(
				'n'       => $n,
				'minutes' => $minutes,
				'per'     => $per,
			);
		}

		if ( ! empty( $input['address'] ) ) {
			$given = is_array( $input['address'] ) ? $input['address'] : array();
			$list  = self::strings( $given['list'] ?? null );
			if ( ! $list || count( $list ) > 20 ) {
				return __( 'Give 1 to 20 IP addresses or ranges.', 'loyal-security' );
			}
			foreach ( $list as $i => $entry ) {
				$parts = explode( '/', $entry );
				$ip    = $parts[0];
				$max   = false !== strpos( $ip, ':' ) ? 128 : 32;
				if ( count( $parts ) > 2 || ! filter_var( $ip, FILTER_VALIDATE_IP )
					|| ( isset( $parts[1] ) && ( ! ctype_digit( $parts[1] ) || (int) $parts[1] < 1 || (int) $parts[1] > $max ) ) ) {
					/* translators: %s: what was typed. */
					return sprintf( __( '"%s" is not an IP address or range.', 'loyal-security' ), self::cut( $entry, 60 ) );
				}
				$list[ $i ] = $entry;
			}
			$out['address'] = array(
				'op'   => $op( $given ),
				'list' => $list,
			);
		}

		if ( ! empty( $input['country'] ) ) {
			$given = is_array( $input['country'] ) ? $input['country'] : array();
			$list  = array_values( array_unique( array_map( 'strtoupper', self::strings( $given['list'] ?? null ) ) ) );
			foreach ( $list as $code ) {
				if ( ! preg_match( '/^[A-Z]{2}$/', $code ) ) {
					/* translators: %s: what was typed. */
					return sprintf( __( '"%s" is not a two-letter country code.', 'loyal-security' ), self::cut( $code, 20 ) );
				}
			}
			if ( ! $list || count( $list ) > 30 ) {
				return __( 'Give 1 to 30 country codes.', 'loyal-security' );
			}
			$out['country'] = array(
				'op'   => $op( $given ),
				'list' => $list,
			);
		}

		if ( ! empty( $input['account'] ) ) {
			$given = is_array( $input['account'] ) ? $input['account'] : array();
			$users = self::strings( $given['users'] ?? null );
			$roles = array_values( array_filter( array_map( 'sanitize_key', self::strings( $given['roles'] ?? null ) ) ) );
			if ( ( ! $users && ! $roles ) || count( $users ) > 20 || count( $roles ) > 20 ) {
				return __( 'Give a user name or choose a role (at most 20 of each).', 'loyal-security' );
			}
			$out['account'] = array(
				'op'    => $op( $given ),
				'users' => array_map(
					static function ( string $user ): string {
						return self::cut( $user, 100 );
					},
					$users
				),
				'roles' => $roles,
			);
		}

		if ( ! empty( $input['match'] ) ) {
			$given = is_array( $input['match'] ) ? $input['match'] : array();
			$list  = self::strings( $given['list'] ?? null );
			if ( ! $list || count( $list ) > 10 ) {
				return __( 'Give 1 to 10 file paths, plugin or theme names.', 'loyal-security' );
			}
			foreach ( $list as $i => $entry ) {
				// Stars are the only wildcard; several in a row mean the same as one.
				$list[ $i ] = self::cut( (string) preg_replace( '/\*+/', '*', $entry ), 200 );
				if ( '*' === $list[ $i ] ) {
					return __( 'A star alone matches everything. Leave the condition out instead.', 'loyal-security' );
				}
			}
			$out['match'] = array(
				'op'   => $op( $given ),
				'list' => $list,
			);
		}

		$blocked        = self::str( $input['blocked'] ?? '' );
		$out['blocked'] = in_array( $blocked, array( 'yes', 'no' ), true ) ? $blocked : '';

		if ( ! empty( $input['time'] ) ) {
			$given = is_array( $input['time'] ) ? $input['time'] : array();
			$days  = array();
			foreach ( is_array( $given['days'] ?? null ) ? $given['days'] : array() as $day ) {
				if ( is_numeric( $day ) && (int) $day >= 1 && (int) $day <= 7 ) {
					$days[] = (int) $day;
				}
			}
			$days = array_values( array_unique( $days ) );
			sort( $days );
			$from = self::str( $given['from'] ?? '' );
			$to   = self::str( $given['to'] ?? '' );
			if ( ! $days || ! self::is_time( $from ) || ! self::is_time( $to ) ) {
				return __( 'For days and hours choose at least one day and two times (HH:MM).', 'loyal-security' );
			}
			$out['time'] = array(
				'op'   => 'out' === ( $given['op'] ?? 'in' ) ? 'out' : 'in',
				'days' => $days,
				'from' => $from,
				'to'   => $to,
			);
		}

		return $out;
	}

	private static function is_time( string $time ): bool {
		return 1 === preg_match( '/^([01]\d|2[0-3]):[0-5]\d$/', $time );
	}

	/** @param mixed $value Anything. */
	private static function str( $value ): string {
		return is_scalar( $value ) ? trim( (string) $value ) : '';
	}

	/**
	 * @param mixed $value Submitted list.
	 * @return string[] The text entries, each once, without the empty ones.
	 */
	private static function strings( $value ): array {
		$out = array();
		foreach ( is_array( $value ) ? $value : array() as $entry ) {
			$entry = sanitize_text_field( self::str( $entry ) );
			if ( '' !== $entry ) {
				$out[] = $entry;
			}
		}
		return array_values( array_unique( $out ) );
	}

	private static function cut( string $text, int $length ): string {
		return function_exists( 'mb_substr' ) ? mb_substr( $text, 0, $length ) : substr( $text, 0, $length );
	}
}
