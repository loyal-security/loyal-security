<?php
/**
 * Pending-domain store for the CSP learning system.
 *
 * Accumulates external domains seen in CSP violation reports (both report-only and enforce
 * modes). Admins review the list, approve domains (which writes them into the active policy)
 * or dismiss them (hide forever). After enforcement is on, newly blocked domains feed the
 * same queue so admins can whitelist without toggling modes.
 *
 * Storage: a single non-autoloaded WP option so it never bloats every page load.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Csp;

defined( 'ABSPATH' ) || exit;

class CspPendingStore {

	/** Option key for the pending domain store. */
	public const OPTION_KEY = 'loyalsec_csp_pending';

	/** Default of the hard cap on stored entries (the owner's value is the `limit_pending_max` setting, see {@see CspLimits}). */
	public const MAX_ENTRIES = 500;

	/**
	 * An already-known domain/directive pair refreshes its `last_seen`/`count` at most this often
	 * (seconds). Every other repeat returns without reading or writing anything beyond the one
	 * option read: the option is a single serialized blob, so each write rewrites all of it, and
	 * a busy site's repeats would otherwise do that on every report. Neither field drives the
	 * notification logic (that uses `last_new_ts` and `new_flag`, written only for new
	 * domains/directives); `count` is therefore approximate.
	 */
	private const REFRESH_SECONDS = 3600;

	/* ------------------------------------------------------------------ */
	/* Public API                                                           */
	/* ------------------------------------------------------------------ */

	/**
	 * Record a domain/directive observation from a CSP violation report.
	 *
	 * Returns true if this is a genuinely new domain or a new directive on a
	 * previously seen domain (i.e. something the admin hasn't reviewed yet).
	 *
	 * @param string $domain    Hostname (e.g. 'secure.gravatar.com').
	 * @param string $directive CSP directive name (e.g. 'img-src').
	 * @param int    $weight    Reports this call stands for (1 + repeats the endpoint throttle suppressed).
	 */
	public function record( string $domain, string $directive, int $weight = 1 ): bool {
		$data    = $this->load();
		$domains = $data['domains'] ?? array();

		$is_new = false;

		if ( ! isset( $domains[ $domain ] ) ) {
			if ( count( $domains ) >= CspLimits::get( 'limit_pending_max' ) && ! self::make_room( $domains ) ) {
				return false; // cap reached, and nothing in the list may be given up
			}
			$domains[ $domain ] = array(
				'directives' => array( $directive ),
				'first_seen' => time(),
				'last_seen'  => time(),
				'count'      => max( 1, $weight ),
				'preset'     => $this->find_preset( $domain ),
				'status'     => 'pending',
			);
			$is_new = true;
		} else {
			$entry = $domains[ $domain ];
			// Don't re-add dismissed entries; approved ones can accumulate counts.
			if ( 'dismissed' === ( $entry['status'] ?? 'pending' ) ) {
				return false;
			}
			$directives = (array) ( $entry['directives'] ?? array() );
			if ( ! in_array( $directive, $directives, true ) ) {
				$directives[]         = $directive;
				$entry['directives']  = $directives;
				$is_new               = true; // new directive = actionable new info
			} elseif ( ( time() - (int) ( $entry['last_seen'] ?? 0 ) ) < self::REFRESH_SECONDS ) {
				return false; // known pair, refreshed recently: nothing to write.
			}
			$entry['last_seen']   = time();
			$entry['count']       = (int) ( $entry['count'] ?? 0 ) + max( 1, $weight );
			$domains[ $domain ]   = $entry;
		}

		$data['domains'] = $domains;
		if ( $is_new ) {
			$data['last_new_ts'] = time();
			$data['new_flag']    = true;
		}

		$this->save( $data );
		return $is_new;
	}

	/**
	 * Whether the store already holds an entry for a domain (any status), without writing anything.
	 *
	 * @param string $domain Hostname or synthetic key.
	 */
	public function knows( string $domain ): bool {
		$data = $this->load();
		return isset( $data['domains'][ $domain ] );
	}

	/**
	 * Free one slot when the list is full, so that a NEW domain is never turned away because of the ones already held
	 * (KAN-120): the endpoint is public, so invented domains can fill the list, and refusing newcomers would then hide
	 * every real one. What is given up, in this order:
	 *  1. the oldest APPROVED entry: the policy holds that domain already, and if it is ever reported again it is
	 *     simply approved again (see CspController::process_report());
	 *  2. the PENDING entry with the least evidence: the lowest count, then the one seen longest ago.
	 * A DISMISSED entry is never given up: it is what keeps a domain the owner refused from coming back.
	 *
	 * @param array<string, array<string, mixed>> $domains Entries (modified).
	 * @return bool Whether a slot was freed.
	 */
	private static function make_room( array &$domains ): bool {
		$victim = null;
		$rank   = null;
		foreach ( $domains as $name => $entry ) {
			$status = (string) ( $entry['status'] ?? 'pending' );
			if ( 'dismissed' === $status ) {
				continue;
			}
			// Approved first (tier 0), pending after (tier 1); within a tier the least evidence, then the oldest.
			$candidate = array(
				'approved' === $status ? 0 : 1,
				'approved' === $status ? 0 : (int) ( $entry['count'] ?? 0 ),
				(int) ( $entry['last_seen'] ?? 0 ),
			);
			if ( null === $rank || $candidate < $rank ) {
				$rank   = $candidate;
				$victim = $name;
			}
		}
		if ( null === $victim ) {
			return false;
		}
		unset( $domains[ $victim ] );
		return true;
	}

	/**
	 * Override the preset hint for an entry (used for scheme-based synthetic keys like "blob: (worker-src)").
	 *
	 * @param string $domain Hostname or synthetic key.
	 * @param string $preset Preset slug to suggest.
	 */
	public function set_preset_hint( string $domain, string $preset ): void {
		$data = $this->load();
		if ( isset( $data['domains'][ $domain ] ) ) {
			$data['domains'][ $domain ]['preset'] = $preset;
			$this->save( $data );
		}
	}

	/**
	 * Mark a domain as approved (admin reviewed and accepted it).
	 * The caller is responsible for writing the domain into the actual policy.
	 *
	 * @param string $domain Hostname to approve.
	 */
	public function approve( string $domain ): void {
		$data = $this->load();
		if ( isset( $data['domains'][ $domain ] ) ) {
			$data['domains'][ $domain ]['status'] = 'approved';
			$this->save( $data );
		}
	}

	/**
	 * Mark several domains approved with one save.
	 *
	 * @param string[] $domains Hostnames.
	 */
	public function approve_many( array $domains ): void {
		if ( ! $domains ) {
			return;
		}
		$data    = $this->load();
		$changed = false;
		foreach ( $domains as $domain ) {
			if ( isset( $data['domains'][ $domain ] ) && 'approved' !== ( $data['domains'][ $domain ]['status'] ?? '' ) ) {
				$data['domains'][ $domain ]['status'] = 'approved';
				$changed                              = true;
			}
		}
		if ( $changed ) {
			$this->save( $data );
		}
	}

	/**
	 * Put approved domains back on the review list (the policy no longer allows them: KAN-184). Dismissed and pending
	 * entries are left as they are. Counts as new information, so the next hourly check mentions them. One save.
	 *
	 * @param string[] $domains Hostnames.
	 * @return int Entries reopened.
	 */
	public function reopen( array $domains ): int {
		if ( ! $domains ) {
			return 0;
		}
		$data   = $this->load();
		$opened = 0;
		foreach ( array_unique( $domains ) as $domain ) {
			if ( isset( $data['domains'][ $domain ] ) && 'approved' === ( $data['domains'][ $domain ]['status'] ?? '' ) ) {
				$data['domains'][ $domain ]['status'] = 'pending';
				++$opened;
			}
		}
		if ( $opened ) {
			$data['last_new_ts'] = time();
			$data['new_flag']    = true;
			$this->save( $data );
		}
		return $opened;
	}

	/**
	 * Mark a domain as dismissed (admin decided not to allow it).
	 *
	 * @param string $domain Hostname to dismiss.
	 */
	public function dismiss( string $domain ): void {
		$data = $this->load();
		if ( isset( $data['domains'][ $domain ] ) ) {
			$data['domains'][ $domain ]['status'] = 'dismissed';
			$this->save( $data );
		}
	}

	/**
	 * Retrieve a single domain entry, or null if not found.
	 *
	 * @param string $domain Hostname.
	 * @return array<string, mixed>|null
	 */
	public function get_entry( string $domain ): ?array {
		$data = $this->load();
		if ( ! isset( $data['domains'][ $domain ] ) ) {
			return null;
		}
		return array_merge( array( 'domain' => $domain ), (array) $data['domains'][ $domain ] );
	}

	/**
	 * Return all pending (not dismissed, not approved) domain entries, newest first.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public function get_pending(): array {
		$data    = $this->load();
		$domains = $data['domains'] ?? array();
		$out     = array();

		foreach ( $domains as $domain => $entry ) {
			if ( 'pending' === ( $entry['status'] ?? 'pending' ) ) {
				$out[] = array_merge( array( 'domain' => $domain ), (array) $entry );
			}
		}

		usort( $out, static fn( $a, $b ) => (int) $b['last_seen'] - (int) $a['last_seen'] );
		return $out;
	}

	/**
	 * Count of pending (unreviewed) domains.
	 */
	public function count_pending(): int {
		$data    = $this->load();
		$domains = $data['domains'] ?? array();
		$count   = 0;
		foreach ( $domains as $entry ) {
			if ( 'pending' === ( $entry['status'] ?? 'pending' ) ) {
				$count++;
			}
		}
		return $count;
	}

	/**
	 * Whether there are newly added domains since the last notification.
	 */
	public function has_new_flag(): bool {
		$data = $this->load();
		return ! empty( $data['new_flag'] );
	}

	/**
	 * Clear the new-domains flag and record the notification timestamp.
	 */
	public function clear_new_flag(): void {
		$data                = $this->load();
		$data['new_flag']    = false;
		$data['notified_ts'] = time();
		$this->save( $data );
	}

	/**
	 * Timestamp of the last new domain/directive added.
	 */
	public function last_new_ts(): int {
		$data = $this->load();
		return (int) ( $data['last_new_ts'] ?? 0 );
	}

	/**
	 * Timestamp of the last notification email sent.
	 */
	public function last_notified_ts(): int {
		$data = $this->load();
		return (int) ( $data['notified_ts'] ?? 0 );
	}

	/**
	 * Delete the entire pending store (reset).
	 */
	public function clear(): void {
		delete_option( self::OPTION_KEY );
	}

	/* ------------------------------------------------------------------ */
	/* Preset lookup                                                        */
	/* ------------------------------------------------------------------ */

	/**
	 * Find the CspPolicy preset slug that covers a given domain, or null.
	 *
	 * @param string $domain Hostname to look up.
	 */
	public function find_preset( string $domain ): ?string {
		foreach ( CspScanner::domain_map() as $pattern => $slug ) {
			if ( $domain === $pattern || str_ends_with( $domain, '.' . $pattern ) ) {
				return $slug;
			}
		}
		return null;
	}

	/* ------------------------------------------------------------------ */
	/* Storage helpers                                                      */
	/* ------------------------------------------------------------------ */

	/**
	 * @return array<string, mixed>
	 */
	private function load(): array {
		$data = get_option( self::OPTION_KEY, array() );
		return is_array( $data ) ? $data : array();
	}

	/**
	 * @param array<string, mixed> $data
	 */
	private function save( array $data ): void {
		update_option( self::OPTION_KEY, $data, false ); // non-autoloaded
	}
}
