<?php
/**
 * Whether the separate Loyal Security Pro plugin is active.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Reports whether the separate Loyal Security Pro plugin is active. The free plugin performs no
 * license verification and unlocks nothing with this answer: every feature in this plugin works
 * the same either way. It only selects the threat-intelligence feed channel (a subscription to
 * the external feed service, described in the readme's "External services" section) and the
 * wording of the dashboard's pointers to Pro.
 */
class ProStatus {

	/**
	 * The Pro version this release is built to work with. Pro 1.11.5 is the first that keeps the audit log's integrity
	 * check quiet after a personal-data erasure ({@see ProStatus::CAP_ERASURE_TOMBSTONES}); everything else works with
	 * older Pro versions too.
	 */
	public const MIN_PRO_VERSION = '1.11.5';

	/** Capability: Pro recognises the audit-log entries the personal-data eraser anonymised (they are not tampering). */
	public const CAP_ERASURE_TOMBSTONES = 'audit-erasure-tombstones';

	/**
	 * True when the Pro plugin reports itself active.
	 */
	public function active(): bool {
		/**
		 * Filters whether the Loyal Security Pro plugin is active. Pro hooks this; nothing in the
		 * free plugin sets it.
		 *
		 * @param bool $active Default false.
		 */
		return (bool) apply_filters( 'loyalsec_pro_active', false );
	}

	/**
	 * What the active Pro plugin says about itself: its version and what it can do. Pro 1.11.5 and later answer the
	 * `loyalsec_pro_info` filter; an active Pro that does not answer is an older one (version unknown, no capabilities).
	 *
	 * @return array{version:string, capabilities:string[]} Empty version and no capabilities when Pro is not active or is older than the handshake.
	 */
	public function info(): array {
		$none = array( 'version' => '', 'capabilities' => array() );
		if ( ! $this->active() ) {
			return $none;
		}
		/**
		 * Filters what Loyal Security Pro reports about itself. Pro hooks this (1.11.5 and later); nothing in the free
		 * plugin sets it.
		 *
		 * @since 1.6.2
		 *
		 * @param array $info Default empty. Pro answers array( 'version' => string, 'capabilities' => string[] ).
		 */
		$info = apply_filters( 'loyalsec_pro_info', array() );
		if ( ! is_array( $info ) || ! isset( $info['version'] ) || ! is_string( $info['version'] ) ) {
			return $none;
		}
		$caps = isset( $info['capabilities'] ) && is_array( $info['capabilities'] ) ? array_values( array_filter( $info['capabilities'], 'is_string' ) ) : array();
		return array( 'version' => $info['version'], 'capabilities' => $caps );
	}

	/**
	 * The version of the active Pro plugin, or '' when Pro is not active or is too old to say.
	 */
	public function version(): string {
		return $this->info()['version'];
	}

	/**
	 * Whether the active Pro plugin says it has a capability. False for an older Pro, which says nothing.
	 *
	 * @param string $capability One of the CAP_* constants.
	 */
	public function has_capability( string $capability ): bool {
		return in_array( $capability, $this->info()['capabilities'], true );
	}

	/**
	 * Whether Pro is active but older than the version this release is built for ({@see ProStatus::MIN_PRO_VERSION}):
	 * it does not announce the erasure capability and either does not answer the handshake or answers with a lower
	 * version. A Pro that announces the capability supports what this release needs, whatever its version says; the
	 * comparison ignores a pre-release suffix (1.11.5-beta counts as 1.11.5).
	 */
	public function older_than_supported(): bool {
		if ( ! $this->active() || $this->has_capability( self::CAP_ERASURE_TOMBSTONES ) ) {
			return false;
		}
		$version = $this->version();
		if ( '' === $version ) {
			return true;
		}
		return version_compare( (string) preg_replace( '/[-+].*$/', '', $version ), self::MIN_PRO_VERSION, '<' );
	}

	/**
	 * Whether an active Pro that cannot vouch for an erased audit entry has an audit chain to protect: its state option
	 * (`loyalsec_pro_audit_chain`, written by Pro's AuditChain since before 1.11.5) holds a non-empty `chain_id`. The chain
	 * is off by default, and without one Pro anchors nothing, so nothing needs to wait for it.
	 *
	 * This reads another plugin's option, a coupling kept in this one place. It fails safe: a missing option or an empty
	 * `chain_id` means "no chain", anything else, including a shape that cannot be read, means "a chain may exist".
	 */
	public function audit_chain_exists(): bool {
		$state = get_option( 'loyalsec_pro_audit_chain', null );
		if ( empty( $state ) ) {
			return false;
		}
		if ( ! is_array( $state ) ) {
			return true; // Not the shape Pro writes: assume the worst.
		}
		$id = $state['chain_id'] ?? '';
		return '' !== $id && null !== $id;
	}

	/**
	 * Whether the personal-data eraser has to leave the audit-log entries alone for now: Pro is active, does not announce
	 * that it recognises an erased entry, and has an audit chain ({@see ProStatus::audit_chain_exists()}).
	 */
	public function holds_back_erasure(): bool {
		return $this->active() && ! $this->has_capability( self::CAP_ERASURE_TOMBSTONES ) && $this->audit_chain_exists();
	}

	/**
	 * 'pro' or 'free'.
	 */
	public function tier(): string {
		return $this->active() ? 'pro' : 'free';
	}
}
