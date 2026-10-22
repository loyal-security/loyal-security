<?php
/**
 * Security response headers guard.
 *
 * Emits a set of defensive HTTP response headers (CSP, X-Frame-Options,
 * X-Content-Type-Options, Referrer-Policy, Permissions-Policy) on send_headers.
 * Each header is gated by its own setting so administrators can opt out of any
 * one that conflicts with their stack. CSP can be sent in report-only mode for
 * staged rollout.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Hardening;

defined( 'ABSPATH' ) || exit;

class SecurityHeaders {

	/** @var array<string, bool> Header toggles keyed by setting name. */
	private array $opts;

	/**
	 * @param array<string, bool> $opts Header toggles: add_xfo, add_xcto,
	 *                                   add_referrer_policy, add_permissions_policy.
	 *                                   CSP is owned by CspModule.
	 */
	public function __construct( array $opts ) {
		$this->opts = $opts;
	}

	public function register(): void {
		add_action( 'send_headers', array( $this, 'emit' ) );
	}

	public function emit(): void {
		if ( headers_sent() ) {
			return;
		}

		if ( $this->on( 'add_xfo' ) ) {
			$this->send( 'X-Frame-Options', 'SAMEORIGIN' );
		}

		if ( $this->on( 'add_xcto' ) ) {
			$this->send( 'X-Content-Type-Options', 'nosniff' );
		}

		if ( $this->on( 'add_referrer_policy' ) ) {
			$this->send( 'Referrer-Policy', 'strict-origin-when-cross-origin' );
		}

		if ( $this->on( 'add_permissions_policy' ) ) {
			// `(self)`, not `()`: embedded third-party frames lose these features, but the site's
			// own pages keep them (store locators, "use my location" at checkout, QR scanners).
			$this->send( 'Permissions-Policy', 'geolocation=(self), microphone=(self), camera=(self)' );
		}

		// The three below default to OFF, unlike the four above, because each one can break a
		// working site in a way the owner has to opt into knowingly. See the note on each.
		if ( $this->on( 'add_hsts' ) && is_ssl() ) {
			// Only ever over HTTPS, and without includeSubDomains or preload: a browser that has
			// seen this header refuses plain HTTP to the host for a year, which cannot be undone
			// from the server if the certificate later lapses. One year is the usual minimum for
			// the header to be worth sending at all; subdomains are left out because the owner
			// may not control every one of them.
			$this->send( 'Strict-Transport-Security', 'max-age=31536000' );
		}

		if ( $this->on( 'add_coop' ) ) {
			// Severs window.opener for cross-origin popups, which breaks popup-based payment and
			// OAuth flows (PayPal, Stripe and "sign in with…" buttons all use one).
			$this->send( 'Cross-Origin-Opener-Policy', 'same-origin' );
		}

		if ( $this->on( 'add_corp' ) ) {
			// same-site, not same-origin: stops other sites embedding this site's images, media
			// and scripts, while a CDN or subdomain of the same site still works.
			$this->send( 'Cross-Origin-Resource-Policy', 'same-site' );
		}
	}

	/**
	 * Send a header unless WordPress or another plugin already set it in this response.
	 *
	 * Protected rather than private only so the header set can be asserted in tests: under the
	 * CLI SAPI header() is a no-op and headers_list() is always empty, so there is no other way
	 * to observe which headers a given set of toggles produces.
	 *
	 * Two different X-Frame-Options values make browsers refuse every frame, including the
	 * site's own (the Customizer preview), so an existing value is left alone. Headers the web
	 * server adds afterwards (nginx `add_header`) are not visible here.
	 *
	 * @param string $name  Header name.
	 * @param string $value Header value.
	 */
	protected function send( string $name, string $value ): void {
		$prefix = strtolower( $name ) . ':';
		foreach ( headers_list() as $line ) {
			if ( 0 === strpos( strtolower( $line ), $prefix ) ) {
				return;
			}
		}
		header( $name . ': ' . $value );
	}

	/**
	 * Is a given toggle enabled?
	 *
	 * @param string $key Setting key.
	 */
	private function on( string $key ): bool {
		return ! empty( $this->opts[ $key ] );
	}
}
