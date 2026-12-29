<?php
/**
 * Who alerts are sent to.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Notifications;

defined( 'ABSPATH' ) || exit;

/**
 * The main recipient (the `email_to` setting, else the site's admin address) and up to nine more, each with the levels
 * and categories it takes. One entry is `{ id, email, levels, categories }`; `categories` empty means all. The id stays
 * the same when the entry is edited, so rules can name a recipient. `language` is there when one was chosen for the
 * entry's emails (the main recipient's is the `main_language` setting); without it the language is automatic.
 *
 * Nothing can be left without a recipient: what no entry takes goes to the main address ({@see targets()}).
 */
class Recipients {

	/** Critical alerts, warnings, and summaries with the activity summary. */
	public const LEVELS = array( 'critical', 'warning', 'summary' );

	/** Recipients in total, the main one included. */
	public const MAX = 10;

	/** The longest address the queue and the history can hold. */
	private const MAX_ADDRESS = 191;

	/**
	 * The level of an alert that is sent on its own.
	 */
	public static function level_of( int $severity ): string {
		return $severity >= 40 ? 'critical' : 'warning';
	}

	/**
	 * Every entry, the main one first.
	 *
	 * @param array<string, mixed> $settings Notification settings (defaults applied).
	 * @param string               $admin    The site's admin address.
	 * @return array<int, array{id:string, email:string, levels:string[], categories:string[]}>
	 */
	public static function from( array $settings, string $admin ): array {
		$to     = (string) ( $settings['email_to'] ?? '' );
		$levels = $settings['main_levels'] ?? self::LEVELS;
		$out    = array(
			array(
				'id'         => 'main',
				'email'      => $to ? $to : $admin,
				'levels'     => array_values( array_intersect( self::LEVELS, (array) $levels ) ),
				'categories' => array_values( array_filter( (array) ( $settings['main_categories'] ?? array() ), 'is_string' ) ),
			),
		);
		if ( ! empty( $settings['main_language'] ) && is_string( $settings['main_language'] ) ) {
			$out[0]['language'] = $settings['main_language'];
		}
		foreach ( (array) ( $settings['recipients'] ?? array() ) as $entry ) {
			if ( count( $out ) >= self::MAX ) {
				break;
			}
			if ( ! is_array( $entry ) || ! is_string( $entry['email'] ?? null ) || ! is_email( $entry['email'] ) ) {
				continue;
			}
			$out[] = array(
				'id'         => (string) ( $entry['id'] ?? '' ),
				'email'      => $entry['email'],
				'levels'     => array_values( array_intersect( self::LEVELS, (array) ( $entry['levels'] ?? array() ) ) ),
				'categories' => array_values( array_filter( (array) ( $entry['categories'] ?? array() ), 'is_string' ) ),
			) + ( ! empty( $entry['language'] ) && is_string( $entry['language'] ) ? array( 'language' => $entry['language'] ) : array() );
		}
		return $out;
	}

	/** @return string[] The locales an email can be written in here. */
	public static function languages(): array {
		return array_values( array_unique( array_merge( array( 'en_US' ), get_available_languages() ) ) );
	}

	/**
	 * A chosen language as it can be used: an installed one, else '' (automatic).
	 *
	 * @param mixed $value Stored or submitted.
	 */
	public static function language( $value ): string {
		return is_string( $value ) && '' !== $value && in_array( $value, self::languages(), true ) ? $value : '';
	}

	/**
	 * The language chosen for an address.
	 *
	 * @param array<int, array<string, mixed>> $entries From {@see from()}.
	 * @return string|null '' for automatic; null when the address is not among the entries.
	 */
	public static function language_of( array $entries, string $to ): ?string {
		foreach ( $entries as $entry ) {
			if ( 0 === strcasecmp( (string) $entry['email'], $to ) ) {
				return self::language( $entry['language'] ?? '' );
			}
		}
		return null;
	}

	/**
	 * Submitted additional recipients with the language each is to keep: '' clears it, an installed one sets it, and
	 * anything else, or nothing (a screen that does not know languages), leaves what is stored for that entry.
	 *
	 * @param mixed $input  Submitted list.
	 * @param mixed $stored Stored list.
	 * @return mixed The list; what is not one is returned as it came.
	 */
	public static function keep_languages( $input, $stored ) {
		if ( ! is_array( $input ) ) {
			return $input;
		}
		$by_id    = array();
		$by_email = array();
		foreach ( (array) $stored as $entry ) {
			if ( is_array( $entry ) && ! empty( $entry['language'] ) && is_string( $entry['language'] ) ) {
				if ( is_string( $entry['id'] ?? null ) ) {
					$by_id[ $entry['id'] ] = $entry['language'];
				}
				if ( is_string( $entry['email'] ?? null ) ) {
					$by_email[ strtolower( $entry['email'] ) ] = $entry['language'];
				}
			}
		}
		foreach ( $input as $i => $entry ) {
			if ( ! is_array( $entry ) ) {
				continue;
			}
			$sent = $entry['language'] ?? null;
			if ( '' !== $sent && '' === self::language( $sent ) ) {
				$id   = is_string( $entry['id'] ?? null ) ? $entry['id'] : '';
				$sent = $by_id[ $id ] ?? ( is_string( $entry['email'] ?? null ) ? $by_email[ strtolower( trim( $entry['email'] ) ) ] ?? '' : '' );
			}
			if ( '' === $sent ) {
				unset( $input[ $i ]['language'] );
			} else {
				$input[ $i ]['language'] = $sent;
			}
		}
		return $input;
	}

	/**
	 * A mark of who gets what as it is stored. A save that names the mark it was made from is refused when it has moved.
	 *
	 * @param array<string, mixed> $settings Notification settings (defaults applied).
	 */
	public static function revision( array $settings ): string {
		$held = array();
		foreach ( array( 'email_to', 'main_levels', 'main_categories', 'recipients', 'main_language' ) as $key ) {
			$held[] = $settings[ $key ] ?? null;
		}
		return substr( sha1( (string) wp_json_encode( $held ) ), 0, 16 );
	}

	/**
	 * Every address once, the main one first.
	 *
	 * @param array<int, array<string, mixed>> $entries From {@see from()}.
	 * @return string[]
	 */
	public static function addresses( array $entries ): array {
		return self::unique( array_column( $entries, 'email' ) );
	}

	/**
	 * Who gets an alert of one level and category: every entry that takes it, else the main address.
	 *
	 * @param array<int, array<string, mixed>> $entries From {@see from()}.
	 * @return string[]
	 */
	public static function targets( array $entries, string $level, string $category ): array {
		$out = array();
		foreach ( $entries as $entry ) {
			if ( in_array( $level, $entry['levels'], true ) && ( ! $entry['categories'] || in_array( $category, $entry['categories'], true ) ) ) {
				$out[] = $entry['email'];
			}
		}
		return $out ? self::unique( $out ) : array( $entries[0]['email'] );
	}

	/**
	 * For sending: an address that is part of the main setting (a comma-separated list) gets no second copy when the
	 * main one is among them.
	 *
	 * @param string[] $addresses Targets.
	 * @param string   $main      The main address setting.
	 * @return string[]
	 */
	public static function once( array $addresses, string $main ): array {
		if ( false === strpos( $main, ',' ) || ! in_array( $main, $addresses, true ) ) {
			return $addresses;
		}
		$listed = array_map( 'trim', explode( ',', strtolower( $main ) ) );
		return array_values(
			array_filter(
				$addresses,
				static function ( $address ) use ( $listed ) {
					return ! in_array( strtolower( $address ), $listed, true );
				}
			)
		);
	}

	/**
	 * What each address no longer receives after a change.
	 *
	 * @param array<int, array<string, mixed>> $before     Entries before.
	 * @param array<int, array<string, mixed>> $after      Entries after.
	 * @param string[]                         $categories Every category.
	 * @return array<string, array<string, string[]>> Lower-case address => level => categories.
	 */
	public static function lost( array $before, array $after, array $categories ): array {
		$out = array();
		foreach ( self::LEVELS as $level ) {
			foreach ( $categories as $category ) {
				$now = array_map( 'strtolower', self::targets( $after, $level, $category ) );
				foreach ( self::targets( $before, $level, $category ) as $address ) {
					if ( ! in_array( strtolower( $address ), $now, true ) ) {
						$out[ strtolower( $address ) ][ $level ][] = $category;
					}
				}
			}
		}
		return $out;
	}

	/**
	 * The additional recipients as they are stored, from what a client sent.
	 *
	 * @param mixed    $input      Submitted list.
	 * @param string   $main       The main address after this save.
	 * @param string[] $categories Every category.
	 * @return array{list:array<int, array<string, mixed>>, error:string} `error` is '' when the whole list is accepted.
	 */
	public static function clean( $input, string $main, array $categories ): array {
		$fail = static function ( string $message ): array {
			return array( 'list' => array(), 'error' => $message );
		};
		if ( ! is_array( $input ) ) {
			return $fail( __( 'The recipients must be a list.', 'loyal-security' ) );
		}
		if ( count( $input ) > self::MAX - 1 ) {
			/* translators: %d: the most recipients in total. */
			return $fail( sprintf( __( 'At most %d recipients can be set.', 'loyal-security' ), self::MAX ) );
		}
		$list = array();
		$seen = array( strtolower( $main ) => true );
		$ids  = array( 'main' => true );
		foreach ( $input as $entry ) {
			$given = is_array( $entry ) && is_string( $entry['email'] ?? null ) ? trim( $entry['email'] ) : '';
			if ( '' === $given || strlen( $given ) > self::MAX_ADDRESS || sanitize_email( $given ) !== $given || ! is_email( $given ) ) {
				/* translators: %s: what was typed. */
				return $fail( sprintf( __( '"%s" is not an email address.', 'loyal-security' ), sanitize_text_field( $given ) ) );
			}
			if ( isset( $seen[ strtolower( $given ) ] ) ) {
				/* translators: %s: email address. */
				return $fail( sprintf( __( '%s is already a recipient.', 'loyal-security' ), $given ) );
			}
			$levels = array_values( array_intersect( self::LEVELS, (array) ( $entry['levels'] ?? array() ) ) );
			if ( ! $levels ) {
				/* translators: %s: email address. */
				return $fail( sprintf( __( 'Choose at least one kind of alert for %s.', 'loyal-security' ), $given ) );
			}
			$id = sanitize_key( is_string( $entry['id'] ?? null ) ? $entry['id'] : '' );
			if ( '' === $id || strlen( $id ) > 20 || isset( $ids[ $id ] ) ) {
				$id = 'r' . strtolower( wp_generate_password( 10, false, false ) );
			}
			$ids[ $id ]                  = true;
			$seen[ strtolower( $given ) ] = true;
			// Only unknown names left means all of them: more mail, never less.
			$clean = array(
				'id'         => $id,
				'email'      => $given,
				'levels'     => $levels,
				'categories' => array_values( array_intersect( $categories, array_filter( (array) ( $entry['categories'] ?? array() ), 'is_string' ) ) ),
			);
			// Checked by keep_languages(); one that has been uninstalled since stays stored and reads as automatic.
			if ( is_string( $entry['language'] ?? null ) && preg_match( '/^[A-Za-z0-9_]{2,35}\z/', $entry['language'] ) ) {
				$clean['language'] = $entry['language'];
			}
			$list[] = $clean;
		}
		return array( 'list' => $list, 'error' => '' );
	}

	/**
	 * Whether the main address setting is usable: empty, or addresses separated by commas.
	 */
	public static function valid_main( string $value ): bool {
		if ( '' === trim( $value ) ) {
			return true;
		}
		foreach ( explode( ',', $value ) as $part ) {
			if ( ! is_email( trim( $part ) ) ) {
				return false;
			}
		}
		return true;
	}

	/* ------------------------------------------------------------------ *
	 * For add-ons that send mail of their own
	 * ------------------------------------------------------------------ */

	/**
	 * Who gets a report that holds several levels: everyone who takes at least one of them.
	 *
	 * @param string[] $levels   Levels in the report.
	 * @param string   $category Category.
	 * @return string[] Only the main address while alerts are switched off.
	 */
	public static function for_levels( array $levels, string $category ): array {
		$entries = self::current();
		if ( ! self::is_on() ) {
			return array( $entries[0]['email'] );
		}
		$out = array();
		foreach ( $levels as $level ) {
			$out = array_merge( $out, self::targets( $entries, $level, $category ) );
		}
		return self::once( self::unique( $out ), $entries[0]['email'] );
	}

	/**
	 * The additional recipients who take a level and category, the site's admin address left out: for mail that goes to
	 * the admin address anyway.
	 *
	 * @return string[]
	 */
	public static function extra( string $level, string $category ): array {
		if ( ! self::is_on() ) {
			return array();
		}
		$admin = strtolower( (string) get_option( 'admin_email' ) );
		$out   = array();
		foreach ( array_slice( self::current(), 1 ) as $entry ) {
			if ( strtolower( $entry['email'] ) !== $admin && in_array( $level, $entry['levels'], true )
				&& ( ! $entry['categories'] || in_array( $category, $entry['categories'], true ) ) ) {
				$out[] = $entry['email'];
			}
		}
		return self::unique( $out );
	}

	/**
	 * The entries of the current settings.
	 *
	 * @return array<int, array{id:string, email:string, levels:string[], categories:string[]}>
	 */
	public static function current(): array {
		$module   = \LoyalSecurity\Plugin::instance()->module( 'notifications' );
		$settings = array();
		foreach ( array( 'email_to', 'main_levels', 'main_categories', 'recipients', 'main_language' ) as $key ) {
			$value = $module ? $module->get_setting( $key ) : null;
			if ( null !== $value ) {
				$settings[ $key ] = $value;
			}
		}
		return self::from( $settings, (string) get_option( 'admin_email' ) );
	}

	private static function is_on(): bool {
		$module = \LoyalSecurity\Plugin::instance()->module( 'notifications' );
		return $module && $module->get_setting( 'enabled', true ) && $module->get_setting( 'email_enabled', true );
	}

	/**
	 * @param string[] $addresses Addresses.
	 * @return string[] Each once, whatever its letter case.
	 */
	private static function unique( array $addresses ): array {
		$out = array();
		foreach ( $addresses as $address ) {
			$out[ strtolower( (string) $address ) ] = $out[ strtolower( (string) $address ) ] ?? (string) $address;
		}
		return array_values( $out );
	}
}
