<?php
/**
 * Site-local, admin-managed bot rules.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Firewall;

defined( 'ABSPATH' ) || exit;

/**
 * Stores bot rules an admin added by hand (a specific scraper noticed in the logs, a crawler
 * they want fully trusted) or accepted from a Sentinel AI suggestion. Distinct from the
 * plugin-bundled baseline in {@see \LoyalSecurity\Waf\BotSignatures} — this is the local,
 * site-specific layer on top of it, following the exact same "local overrides/extends bundled"
 * pattern {@see CustomVirtualPatches} already uses for virtual patches. Merged into both
 * Standard Mode (BotBlocker/BotVerifier) and the Optimized-Mode prepend (baked into
 * `waf-config.php`).
 *
 * Rule shape: `{id, signature, type: 'verified'|'blocked', trusted_suffixes, trusted_ranges,
 * trusted_suffix, note, enabled, source: 'custom'|'sentinel'}`. `signature` is matched the same way as
 * the builtin list — a lowercase UA substring. The trust fields are optional and only meaningful for
 * `type: verified`: `trusted_suffixes` (list of DNS suffixes, checked by forward-confirmed reverse DNS in
 * the background) and `trusted_ranges` (list of CIDR text, checked instantly, KAN-153). Without either, a
 * custom "verified" entry is UA-substring-match-only (never gets the generous rate tier, since nothing
 * confirms the claim) — see BotBlocker's merged-rules consumer for exactly how that distinction is
 * enforced. `trusted_suffix` is the older single text field: still written (the suffixes joined by ", ") and
 * still read when a stored rule has no `trusted_suffixes`, so rules saved by earlier versions keep working.
 */
class CustomBotRules {

	private const OPTION = 'loyalsec_custom_bot_rules';

	/**
	 * Every rule, enabled or not — for the management UI, which needs to show (and let an admin
	 * re-enable) disabled rules too. Enforcement call sites should use {@see active()} instead.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public function all(): array {
		$rules = get_option( self::OPTION, array() );
		if ( ! is_array( $rules ) ) {
			return array();
		}
		return array_values( array_map(
			static function ( $r ) {
				$r['enabled'] = ! isset( $r['enabled'] ) || (bool) $r['enabled'];
				return $r;
			},
			$rules
		) );
	}

	/**
	 * Enabled rules only — what BotBlocker/BotVerifier's merged-rules helper and the
	 * Optimized-Mode config export should actually enforce.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public function active(): array {
		return array_values( array_filter( $this->all(), static fn( $r ) => ! empty( $r['enabled'] ) ) );
	}

	/**
	 * The key a custom rule's reverse-DNS verdict is stored and read under: always `custom:<signature>`, even when the
	 * signature equals a built-in bot's token (KAN-145). Optimized Mode's firewall copy reads exactly this key for an
	 * owner's own rule, so both modes agree; a built-in bot keeps {@see BotSignatures::verdict_group()}. A verdict
	 * made for a rule's own suffixes therefore never doubles as the built-in bot's proof, nor the other way round.
	 *
	 * @param string $signature The rule's signature.
	 */
	public static function verdict_group( string $signature ): string {
		return 'custom:' . strtolower( $signature );
	}

	/**
	 * The DNS suffixes a rule trusts: its `trusted_suffixes` list, or — for a rule stored before the list
	 * existed — the single `trusted_suffix` text (split on commas and white space, lower-cased). Not validated
	 * here: validation happens when a rule is saved ({@see BotTrust}); this only reads what is stored.
	 *
	 * @param array<string, mixed> $rule A stored rule.
	 * @return array<int, string>
	 */
	public static function suffixes_of( array $rule ): array {
		$raw = isset( $rule['trusted_suffixes'] ) && is_array( $rule['trusted_suffixes'] )
			? $rule['trusted_suffixes']
			: preg_split( '/[\s,;]+/', (string) ( $rule['trusted_suffix'] ?? '' ), -1, PREG_SPLIT_NO_EMPTY );
		$out = array();
		foreach ( (array) $raw as $suffix ) {
			if ( ! is_scalar( $suffix ) ) {
				continue;
			}
			$suffix = strtolower( trim( (string) $suffix ) );
			if ( '' !== $suffix ) {
				$out[ $suffix ] = true;
			}
		}
		return array_keys( $out );
	}

	/**
	 * The IP ranges (CIDR text) a rule trusts, as stored. Never read from the legacy suffix text.
	 *
	 * @param array<string, mixed> $rule A stored rule.
	 * @return array<int, string>
	 */
	public static function ranges_of( array $rule ): array {
		$out = array();
		foreach ( isset( $rule['trusted_ranges'] ) && is_array( $rule['trusted_ranges'] ) ? $rule['trusted_ranges'] : array() as $range ) {
			if ( is_string( $range ) && '' !== trim( $range ) ) {
				$out[ trim( $range ) ] = true;
			}
		}
		return array_keys( $out );
	}

	/**
	 * Whether a rule with this id has a local record at all (enabled or disabled) — used to
	 * decide whether a toggle should go through set_enabled() here or, for a builtin-only id
	 * with no local record, through the `disabled_builtin_bots` settings override instead.
	 */
	public function exists( string $id ): bool {
		foreach ( $this->all() as $r ) {
			if ( ( $r['id'] ?? '' ) === $id ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Add (or replace, by id) a rule. New rules default to enabled.
	 *
	 * @param array<string, mixed> $rule Bot rule (see class docblock for shape).
	 */
	public function add( array $rule ): bool {
		if ( empty( $rule['id'] ) ) {
			return false;
		}
		if ( ! isset( $rule['enabled'] ) ) {
			$rule['enabled'] = true;
		}
		$rules   = $this->all();
		$rules   = array_filter( $rules, static fn( $r ) => ( $r['id'] ?? '' ) !== $rule['id'] );
		$rules[] = $rule;
		return update_option( self::OPTION, array_values( $rules ), false );
	}

	/**
	 * Flip a rule's enabled state without touching anything else about it.
	 */
	public function set_enabled( string $id, bool $enabled ): bool {
		$found = false;
		$rules = array_map(
			static function ( $r ) use ( $id, $enabled, &$found ) {
				if ( ( $r['id'] ?? '' ) === $id ) {
					$r['enabled'] = $enabled;
					$found        = true;
				}
				return $r;
			},
			$this->all()
		);
		if ( ! $found ) {
			return false;
		}
		return update_option( self::OPTION, $rules, false );
	}

	public function remove( string $id ): bool {
		$rules = array_filter( $this->all(), static fn( $r ) => ( $r['id'] ?? '' ) !== $id );
		return update_option( self::OPTION, array_values( $rules ), false );
	}
}
