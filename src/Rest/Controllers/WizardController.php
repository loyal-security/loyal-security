<?php
/**
 * Setup wizard REST controller.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Rest\Controllers;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Plugin;
use LoyalSecurity\Rest\AbstractController;
use LoyalSecurity\Setup\SetupWizard;
use LoyalSecurity\Modules\Firewall\IpResolver;
use LoyalSecurity\Modules\Firewall\BanStore;
use LoyalSecurity\Modules\Firewall\WhitelistRanges;
use LoyalSecurity\Modules\Audit\EventCatalog;
use LoyalSecurity\Support\Ip;
use WP_REST_Request;

/**
 * Drives the onboarding/WAF-deployment flow from the dashboard.
 */
class WizardController extends AbstractController {

	public function register_routes(): void {
		$ns = $this->namespace();

		$routes = array(
			'/wizard/status'       => array( 'GET',  'status' ),
			'/wizard/deploy'       => array( 'POST', 'deploy' ),
			'/wizard/verify'       => array( 'POST', 'verify' ),
			'/wizard/rollback'     => array( 'POST', 'rollback' ),
			'/wizard/complete'     => array( 'POST', 'complete' ),
			'/wizard/whitelist-ip' => array( 'POST', 'whitelist_ip' ),
			'/wizard/whitelist-ip/remove' => array( 'POST', 'remove_whitelist_ip' ),
			'/wizard/auto-whitelist' => array( 'GET', 'auto_whitelist' ),
		);

		foreach ( $routes as $path => [ $method, $callback ] ) {
			register_rest_route(
				$ns,
				$path,
				array(
					'methods'             => $method,
					'callback'            => array( $this, $callback ),
					'permission_callback' => array( $this, 'permission_check' ),
				)
			);
		}
	}

	public function status( WP_REST_Request $request ) {
		$data           = ( new SetupWizard() )->status();
		$own            = $this->own_address();
		$data['my_ip_is_proxy'] = $own['hidden'];
		$data['my_ip']          = $own['ip'];
		$firewall       = Plugin::instance()->module( 'firewall' );
		$data['ip_whitelist'] = $firewall ? (array) $this->container->make( 'settings' )->get( 'firewall', 'ip_whitelist', array() ) : array();
		// The same list, ready to show and manage: one line per address or range, the one that is
		// this visitor's address marked.
		$data['ip_whitelist_entries'] = self::whitelist_entries( $data['ip_whitelist'], $data['my_ip'] );
		$data['auto_whitelist_admins'] = $firewall ? (bool) $this->container->make( 'settings' )->get( 'firewall', 'auto_whitelist_admins', true ) : false;
		// The addresses allowed automatically because an administrator logged in from them (KAN-160): additive key.
		$data['auto_whitelist_entries'] = $firewall ? $this->auto_entries( $data['my_ip'] ) : array();
		return $this->ok( $data );
	}

	/**
	 * Just the automatically allowed addresses, for the Settings screen (which does not load the whole wizard
	 * status): `auto_whitelist_entries` as in the status, and whether the switch that fills them is on.
	 */
	public function auto_whitelist( WP_REST_Request $request ) {
		$firewall = Plugin::instance()->module( 'firewall' );
		$own      = $this->own_address();
		return $this->ok(
			array(
				'auto_whitelist_entries' => $firewall ? $this->auto_entries( $own['ip'] ) : array(),
				'auto_whitelist_admins'  => $firewall ? (bool) $this->container->make( 'settings' )->get( 'firewall', 'auto_whitelist_admins', true ) : false,
			)
		);
	}

	/**
	 * @param string $my_ip The admin's current address ('' when unknown).
	 * @return array<int, array{value:string,kind:string,last_seen:int,age_seconds:int,is_current:bool}>
	 */
	private function auto_entries( string $my_ip ): array {
		return self::auto_whitelist_entries( (array) $this->container->make( 'settings' )->get( 'firewall', 'auto_whitelist_ips', array() ), $my_ip, time() );
	}

	/**
	 * The addresses the firewall allows automatically because an administrator logged in from them
	 * (`auto_whitelist_ips`, address => last-seen time), as display rows, newest first. Only the ones the firewall
	 * still honours are listed: past the same lifetime it applies when it builds the list it matches
	 * (FirewallModule::effective_ip_whitelist) an entry is not shown, and neither is a proxy or CDN address (the
	 * firewall leaves those out too). `kind` is always `auto`; `is_current` marks the address the admin is using now.
	 *
	 * @param array<int|string,mixed> $auto   The stored `auto_whitelist_ips` setting.
	 * @param string                  $my_ip  The admin's current address ('' when unknown).
	 * @param int                     $now    The current time.
	 * @return array<int, array{value:string,kind:string,last_seen:int,age_seconds:int,is_current:bool}>
	 */
	public static function auto_whitelist_entries( array $auto, string $my_ip, int $now ): array {
		$ttl    = (int) apply_filters( 'loyalsec_auto_whitelist_ttl', 30 * DAY_IN_SECONDS );
		$cutoff = $now - $ttl;
		$mine   = '' === $my_ip ? '' : Ip::canonical( $my_ip );
		$seen   = array();
		$rows   = array();
		foreach ( $auto as $ip => $ts ) {
			$value = trim( (string) $ip );
			if ( '' === $value || ! Ip::is_valid( $value ) || (int) $ts < $cutoff || BanStore::is_proxy_address( $value ) ) {
				continue;
			}
			$key = Ip::canonical( $value );
			if ( isset( $seen[ $key ] ) ) {
				continue;
			}
			$seen[ $key ] = true;
			$rows[]       = array(
				'value'       => $value,
				'kind'        => 'auto',
				'last_seen'   => (int) $ts,
				'age_seconds' => max( 0, $now - (int) $ts ),
				'is_current'  => '' !== $mine && $key === $mine,
			);
		}
		usort( $rows, static fn( $a, $b ) => $b['last_seen'] <=> $a['last_seen'] );
		return $rows;
	}

	/**
	 * The firewall's allowed-IP list as display rows, one per distinct entry (spelling of an IPv6
	 * address does not make two entries), in the order stored.
	 *
	 * `kind` is `ip` (an address), `range` (a CIDR block) or `other` (stored text that is neither:
	 * it is shown so it can be removed). `is_current` is true for the address the admin is using
	 * now; it is never set for a range or when the address could not be told (behind a proxy).
	 * `covers_current` is true for a range that holds the admin's address (it exempts the admin just like an
	 * entry equal to it, KAN-159), `too_wide` for a stored range wider than the floor, which the firewall ignores
	 * (shown with a note so it is not silently dropped). `ignored_proxy` (KAN-172) is true for an address or range that
	 * overlaps a proxy or CDN in front of the site (Cloudflare, a trusted proxy): the firewall leaves it out of the list
	 * it matches ({@see \LoyalSecurity\Modules\Firewall\FirewallModule}), so it is shown with a note as well.
	 *
	 * @param array<int|string,mixed> $list  The stored `ip_whitelist` setting.
	 * @param string                  $my_ip The admin's current address ('' when unknown).
	 * @return array<int, array{value:string,kind:string,is_current:bool,covers_current:bool,too_wide:bool,ignored_proxy:bool}>
	 */
	public static function whitelist_entries( array $list, string $my_ip ): array {
		$mine = '' === $my_ip ? '' : Ip::canonical( $my_ip );
		$seen = array();
		$out  = array();
		foreach ( $list as $entry ) {
			if ( ! is_scalar( $entry ) ) {
				continue;
			}
			$value = trim( (string) $entry );
			if ( '' === $value ) {
				continue;
			}
			$key = Ip::canonical_cidr( $value );
			if ( isset( $seen[ $key ] ) ) {
				continue;
			}
			$seen[ $key ] = true;
			if ( Ip::is_valid( $value ) ) {
				$kind = 'ip';
			} elseif ( 1 === preg_match( '#^([^/]+)/(\d{1,3})$#', $value, $m ) && Ip::is_valid( $m[1] ) && (int) $m[2] <= ( false !== strpos( $m[1], ':' ) ? 128 : 32 ) ) {
				$kind = 'range';
			} else {
				$kind = 'other';
			}
			$too_wide = 'range' === $kind && Ip::whitelist_range_too_wide( $value );
			// Same test the firewall applies when it builds the list it matches (a too-wide range is dropped for its own reason).
			$ignored_proxy = ! $too_wide && ( 'ip' === $kind || 'range' === $kind ) && (
				'ip' === $kind ? \LoyalSecurity\Modules\Firewall\BanStore::is_proxy_address( $value ) : (
					\LoyalSecurity\Modules\Firewall\BanStore::is_proxy_address( substr( Ip::canonical_cidr( $value ), 0, (int) strpos( Ip::canonical_cidr( $value ) . '/', '/' ) ), Ip::canonical_cidr( $value ) )
				)
			);
			$out[]    = array(
				'value'          => $value,
				'kind'           => $kind,
				'is_current'     => 'ip' === $kind && '' !== $mine && Ip::canonical( $value ) === $mine,
				'covers_current' => 'range' === $kind && '' !== $mine && ! $too_wide && ! $ignored_proxy && Ip::in_whitelist( $mine, array( $value ) ),
				'too_wide'       => $too_wide,
				'ignored_proxy'  => $ignored_proxy,
			);
		}
		return $out;
	}

	public function whitelist_ip( WP_REST_Request $request ) {
		$ip = sanitize_text_field( (string) $request->get_param( 'ip' ) );

		// A CIDR range (203.0.113.0/24, 2001:db8::/48) is allowed too (KAN-159): checked against the same floor the
		// firewall enforces, stored with its host bits cleared, a one-address range as the plain address.
		if ( false !== strpos( $ip, '/' ) ) {
			$checked = WhitelistRanges::check_entry( $ip );
			if ( null !== $checked['error'] ) {
				return $this->fail( 'loyalsec_bad_range', $checked['message'], 400 );
			}
			$ip = $checked['value'];
		}

		if ( ! filter_var( strtok( $ip, '/' ), FILTER_VALIDATE_IP ) ) {
			return $this->fail( 'loyalsec_bad_ip', __( 'Invalid IP address.', 'loyal-security' ), 422 );
		}
		if ( BanStore::is_proxy_address( strtok( $ip, '/' ) ) ) {
			return $this->fail( 'loyalsec_proxy_ip', __( 'That address belongs to a proxy or CDN in front of your site (such as Cloudflare), so allowing it would let every visitor through. Turn on "Trust Cloudflare" or add the proxy under Trusted proxies so your own address is seen.', 'loyal-security' ), 422 );
		}

		$firewall = Plugin::instance()->module( 'firewall' );
		if ( ! $firewall ) {
			return $this->fail( 'module_unavailable', __( 'Firewall module unavailable.', 'loyal-security' ), 503 );
		}

		$list = (array) $this->container->make( 'settings' )->get( 'firewall', 'ip_whitelist', array() );
		// The same address in another spelling (IPv6 in capitals, say) is the same entry.
		$known = array_map( static fn( $e ) => Ip::canonical_cidr( (string) ( is_scalar( $e ) ? $e : '' ) ), $list );
		if ( ! in_array( Ip::canonical_cidr( $ip ), $known, true ) ) {
			if ( count( array_filter( $list, static fn( $e ) => is_string( $e ) && false !== strpos( $e, '/' ) ) ) >= WhitelistRanges::MAX_RANGES && false !== strpos( $ip, '/' ) ) {
				/* translators: %d: the most IP ranges the allowed list can hold. */
				return $this->fail( 'loyalsec_too_many_ranges', sprintf( __( 'Too many IP ranges. The allowed list can hold at most %d ranges; use fewer, narrower ones.', 'loyal-security' ), WhitelistRanges::MAX_RANGES ), 400 );
			}
			$list[] = $ip;
			$this->container->make( 'settings' )->set( 'firewall', 'ip_whitelist', $list );
		}

		return $this->ok( array( 'ip_whitelist' => $list ) );
	}

	/**
	 * Take one entry off the firewall's allowed-IP list: the same `ip_whitelist` setting the
	 * Settings screen edits (there is no second store), so both screens always agree.
	 *
	 * Removing the address the admin is using right now needs `confirm_self`: the dashboard asks
	 * first, and the server does not rely on that alone.
	 */
	public function remove_whitelist_ip( WP_REST_Request $request ) {
		$entry = sanitize_text_field( (string) $request->get_param( 'ip' ) );
		if ( '' === $entry ) {
			return $this->fail( 'loyalsec_bad_ip', __( 'Choose the entry to remove.', 'loyal-security' ), 422 );
		}

		$firewall = Plugin::instance()->module( 'firewall' );
		if ( ! $firewall ) {
			return $this->fail( 'module_unavailable', __( 'Firewall module unavailable.', 'loyal-security' ), 503 );
		}

		// `auto` (KAN-160, additive): the entry is one of the addresses allowed automatically at login.
		if ( filter_var( $request->get_param( 'auto' ), FILTER_VALIDATE_BOOLEAN ) ) {
			return $this->remove_auto_whitelist_ip( $request, $entry );
		}

		$settings = $this->container->make( 'settings' );
		$list     = (array) $settings->get( 'firewall', 'ip_whitelist', array() );
		$target   = Ip::canonical_cidr( $entry );
		$kept     = array();
		$removed  = 0;
		foreach ( $list as $stored ) {
			if ( is_scalar( $stored ) && Ip::canonical_cidr( (string) $stored ) === $target ) {
				++$removed;
				continue;
			}
			$kept[] = $stored;
		}

		if ( 0 === $removed ) {
			// Already gone (another tab, or the Settings screen): nothing to do.
			return $this->ok( array( 'ip_whitelist' => array_values( $list ), 'removed' => 0 ) );
		}

		$own  = $this->own_address();
		$mine = '' === $own['ip'] ? '' : Ip::canonical( $own['ip'] );
		// An entry equal to the admin's address, or a range that holds it (and so exempts it just the same), needs the
		// confirmation. A range wider than the floor exempts nobody (the firewall ignores it), so it does not.
		$covers = '' !== $mine && Ip::in_whitelist( $mine, array( $entry ) );
		if ( $covers && ! filter_var( $request->get_param( 'confirm_self' ), FILTER_VALIDATE_BOOLEAN ) ) {
			return $this->fail(
				'loyalsec_confirm_self_removal',
				false !== strpos( $entry, '/' )
					? __( 'This range includes the address you are using now. Removing it can lock you out if the firewall flags your address. Confirm to remove it anyway.', 'loyal-security' )
					: __( 'This is the address you are using now. Removing it can lock you out if the firewall flags it. Confirm to remove it anyway.', 'loyal-security' ),
				409
			);
		}

		$settings->set( 'firewall', 'ip_whitelist', array_values( $kept ) );
		// The entries taken off are written as they were stored (the log keeps addresses as they are
		// everywhere else), so the history says which one was removed.
		$gone = array();
		foreach ( $list as $stored ) {
			if ( is_scalar( $stored ) && Ip::canonical_cidr( (string) $stored ) === $target ) {
				$gone[ (string) $stored ] = true;
			}
		}
		$this->container->make( 'logger' )->log(
			EventCatalog::SETTING_CHANGED,
			array(
				'module'  => 'firewall',
				'keys'    => array( 'ip_whitelist' ),
				'removed' => implode( ', ', array_keys( $gone ) ),
			)
		);

		return $this->ok( array( 'ip_whitelist' => array_values( $kept ), 'removed' => $removed ) );
	}

	/**
	 * Take one address off the automatically allowed ones (`auto_whitelist_ips`), the list the Setup Wizard and the
	 * Settings screen show as "Added automatically". Same rules as a manual entry: removing the address the admin is
	 * using now needs `confirm_self`. It is added again at the next administrator login while "Auto-whitelist admin
	 * IPs on login" is on; the response says so (`readded_on_login`).
	 *
	 * @param WP_REST_Request $request The request (`confirm_self`).
	 * @param string          $entry   The address to remove.
	 */
	private function remove_auto_whitelist_ip( WP_REST_Request $request, string $entry ) {
		$settings = $this->container->make( 'settings' );
		$auto     = (array) $settings->get( 'firewall', 'auto_whitelist_ips', array() );
		$target   = Ip::canonical_cidr( $entry );
		$kept     = array();
		$gone     = array();
		foreach ( $auto as $ip => $ts ) {
			if ( Ip::canonical_cidr( (string) $ip ) === $target ) {
				$gone[] = (string) $ip;
				continue;
			}
			$kept[ $ip ] = $ts;
		}
		$readded = (bool) $settings->get( 'firewall', 'auto_whitelist_admins', true );
		$manual  = array_values( (array) $settings->get( 'firewall', 'ip_whitelist', array() ) );

		if ( array() === $gone ) {
			return $this->ok( array( 'ip_whitelist' => $manual, 'removed' => 0, 'auto' => true, 'readded_on_login' => $readded ) );
		}

		$own  = $this->own_address();
		$mine = '' === $own['ip'] ? '' : Ip::canonical( $own['ip'] );
		if ( '' !== $mine && Ip::canonical( $entry ) === $mine && ! filter_var( $request->get_param( 'confirm_self' ), FILTER_VALIDATE_BOOLEAN ) ) {
			return $this->fail(
				'loyalsec_confirm_self_removal',
				__( 'This is the address you are using now. Removing it can lock you out if the firewall flags it. Confirm to remove it anyway.', 'loyal-security' ),
				409
			);
		}

		// One write; the settings hook rewrites the Optimized Mode config, as for every other change here.
		$settings->update_module( 'firewall', array( 'auto_whitelist_ips' => $kept ) );
		$this->container->make( 'logger' )->log(
			EventCatalog::SETTING_CHANGED,
			array(
				'module'  => 'firewall',
				'keys'    => array( 'auto_whitelist_ips' ),
				'removed' => implode( ', ', $gone ),
			)
		);

		return $this->ok( array( 'ip_whitelist' => $manual, 'removed' => count( $gone ), 'auto' => true, 'readded_on_login' => $readded ) );
	}

	/**
	 * The visitor's own address, by the one rule the wizard uses everywhere (the status route that
	 * marks "Your current IP", and the removal that asks before taking it off the list).
	 *
	 * Behind a proxy whose visitor address is not trusted yet, the address seen is the proxy's:
	 * offering it as "your IP" would allowlist every visitor routed through that proxy, so it is
	 * hidden (`ip` is '') and nothing counts as the visitor's own address.
	 *
	 * @return array{ip:string,hidden:bool}
	 */
	private function own_address(): array {
		$ip     = $this->resolve_ip();
		$hidden = BanStore::is_proxy_address( $ip )
			|| Ip::behind_unknown_proxy( $ip, \LoyalSecurity\Support\RequestVars::ip_headers() );
		return array(
			'ip'     => $hidden ? '' : $ip,
			'hidden' => $hidden,
		);
	}

	private function resolve_ip(): string {
		return ( new IpResolver( $this->container->make( 'settings' ) ) )->current();
	}

	public function deploy( WP_REST_Request $request ) {
		return $this->ok( ( new SetupWizard() )->deploy_optimized() );
	}

	public function verify( WP_REST_Request $request ) {
		return $this->ok( ( new SetupWizard() )->verify() );
	}

	public function rollback( WP_REST_Request $request ) {
		return $this->ok( ( new SetupWizard() )->rollback() );
	}

	public function complete( WP_REST_Request $request ) {
		( new SetupWizard() )->complete();
		return $this->ok( array( 'setup_complete' => true ) );
	}
}
