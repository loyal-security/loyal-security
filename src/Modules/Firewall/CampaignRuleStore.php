<?php
/**
 * The site's campaign rules (KAN-206).
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Firewall;

defined( 'ABSPATH' ) || exit;

/**
 * Stored in one option. A rule: id, family, fp ('' = every client, 'inconsistent', or a
 * fingerprint), budget (page views per minute shared by every unproven visitor), until (Unix
 * time), mode, source ('owner' or 'sentinel'), created, note.
 *
 * Modes: 'proposed' (suggested, not enforced, not in the firewall config), 'shadow' (only counts
 * what it would limit), 'enforce', 'paused'. Only shadow and enforce reach the firewall
 * ({@see active()}). Every rule ends: at most MAX_HOURS after it was made or renewed.
 *
 * Changing the list rewrites the firewall config so Optimized Mode picks it up at once.
 */
class CampaignRuleStore {

	/** Option name. */
	public const OPTION = 'loyalsec_campaign_rules';

	/** Rules kept. */
	public const MAX_RULES = 20;

	/** Longest a rule runs before it must be renewed. */
	public const MAX_HOURS = 24;

	/** Modes a rule can be in. */
	public const MODES = array( 'proposed', 'shadow', 'enforce', 'paused' );

	/** Ended rules are kept this long for the record, then dropped. */
	private const KEEP_ENDED = 7 * DAY_IN_SECONDS;

	/**
	 * All rules, ended ones older than a week dropped.
	 *
	 * @return array<int,array<string,mixed>>
	 */
	public function all(): array {
		$rules = get_option( self::OPTION, array() );
		$rules = is_array( $rules ) ? array_values( array_filter( $rules, 'is_array' ) ) : array();
		$now   = time();
		return array_values( array_filter( $rules, static fn( $r ) => (int) ( $r['until'] ?? 0 ) > $now - self::KEEP_ENDED ) );
	}

	/**
	 * Rules the firewall enforces or watches now (shadow and enforce, not ended), in the shape the
	 * firewall config carries.
	 *
	 * @return array<int,array<string,mixed>>
	 */
	public function active(): array {
		$now = time();
		$out = array();
		foreach ( $this->all() as $r ) {
			if ( in_array( (string) $r['mode'], array( 'shadow', 'enforce' ), true ) && (int) $r['until'] > $now ) {
				$out[] = array(
					'id'     => (string) $r['id'],
					'family' => (string) $r['family'],
					'fp'     => (string) $r['fp'],
					'budget' => (int) $r['budget'],
					'until'  => (int) $r['until'],
					'mode'   => (string) $r['mode'],
				);
			}
		}
		return $out;
	}

	/**
	 * Check and normalise a rule as submitted. Returns [rule, ''] or [null, error message].
	 *
	 * @param array<string,mixed> $in Submitted fields: family, fp, budget, hours, mode, note, source.
	 * @return array{0:array<string,mixed>|null,1:string}
	 */
	public static function validate( array $in ): array {
		// Same spelling as the firewall's page families: lower case, one leading and one trailing slash.
		$family = strtolower( trim( (string) ( $in['family'] ?? '' ) ) );
		if ( '' !== $family && '/' === $family[0] && '/' !== substr( $family, -1 ) ) {
			$family .= '/';
		}
		if ( '' === $family || '/' !== $family[0] || strlen( $family ) > 160 || preg_match( '/[\x00-\x20\x7f"<>\\\\]/', $family ) ) {
			return array( null, __( 'The page family is not valid.', 'loyal-security' ) );
		}
		$fp = (string) ( $in['fp'] ?? '' );
		if ( '' !== $fp && 'inconsistent' !== $fp && ! preg_match( '/^[0-9a-f]{12}$/', $fp ) ) {
			return array( null, __( 'The client fingerprint is not valid.', 'loyal-security' ) );
		}
		$mode = (string) ( $in['mode'] ?? 'shadow' );
		if ( ! in_array( $mode, self::MODES, true ) ) {
			return array( null, __( 'The rule mode is not valid.', 'loyal-security' ) );
		}
		$hours = (int) ( $in['hours'] ?? 6 );
		return array(
			array(
				'family' => $family,
				'fp'     => $fp,
				'budget' => max( 5, min( 10000, (int) ( empty( $in['budget'] ) ? 60 : $in['budget'] ) ) ),
				'until'  => time() + max( 1, min( self::MAX_HOURS, $hours ) ) * HOUR_IN_SECONDS,
				'mode'   => $mode,
				'source' => 'sentinel' === ( $in['source'] ?? '' ) ? 'sentinel' : 'owner',
				'note'   => substr( sanitize_text_field( (string) ( $in['note'] ?? '' ) ), 0, 300 ),
			),
			'',
		);
	}

	/**
	 * Add a rule (or replace the live one with the same family and fingerprint). Returns the id,
	 * or '' when the input is not valid or the list is full.
	 *
	 * @param array<string,mixed> $in Submitted fields (see validate()).
	 */
	public function add( array $in ): string {
		list( $rule ) = self::validate( $in );
		if ( null === $rule ) {
			return '';
		}
		$rules = $this->all();
		foreach ( $rules as $i => $r ) {
			if ( $r['family'] === $rule['family'] && $r['fp'] === $rule['fp'] && (int) $r['until'] > time() ) {
				unset( $rules[ $i ] );
			}
		}
		$rules = array_values( $rules );
		if ( count( $rules ) >= self::MAX_RULES ) {
			// Make room by dropping the oldest ended rule; refuse when every rule is still live.
			usort( $rules, static fn( $a, $b ) => (int) $a['until'] <=> (int) $b['until'] );
			if ( (int) $rules[0]['until'] > time() ) {
				return '';
			}
			array_shift( $rules );
		}
		$rule['id']      = substr( md5( uniqid( '', true ) . wp_rand() ), 0, 10 );
		$rule['created'] = time();
		$rules[]         = $rule;
		$this->save( $rules );
		return $rule['id'];
	}

	/**
	 * Change a rule's mode and/or renew it. Returns false when there is no such rule.
	 *
	 * @param string   $id    Rule id.
	 * @param string   $mode  New mode ('' = keep).
	 * @param int|null $hours Renew to run this many hours from now (null = keep the end).
	 */
	public function update( string $id, string $mode = '', ?int $hours = null ): bool {
		$rules = $this->all();
		foreach ( $rules as $i => $r ) {
			if ( (string) $r['id'] !== $id ) {
				continue;
			}
			if ( '' !== $mode && in_array( $mode, self::MODES, true ) ) {
				$rules[ $i ]['mode'] = $mode;
			}
			if ( null !== $hours ) {
				$rules[ $i ]['until'] = time() + max( 1, min( self::MAX_HOURS, $hours ) ) * HOUR_IN_SECONDS;
			}
			$this->save( $rules );
			return true;
		}
		return false;
	}

	/**
	 * Remove a rule. Returns false when there is no such rule.
	 *
	 * @param string $id Rule id.
	 */
	public function delete( string $id ): bool {
		$rules = $this->all();
		$left  = array_values( array_filter( $rules, static fn( $r ) => (string) $r['id'] !== $id ) );
		if ( count( $left ) === count( $rules ) ) {
			return false;
		}
		$this->save( $left );
		return true;
	}

	/**
	 * Store the list and refresh the firewall config.
	 *
	 * @param array<int,array<string,mixed>> $rules Rules.
	 */
	private function save( array $rules ): void {
		update_option( self::OPTION, array_values( $rules ), true );
		/**
		 * Fires after the campaign rules changed (the firewall config is rewritten on it).
		 *
		 * @since 1.6.1
		 */
		do_action( 'loyalsec_campaign_rules_changed' );
	}
}
