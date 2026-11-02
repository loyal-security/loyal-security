<?php
/**
 * Setup wizard — safely deploys the standalone WAF and finalises onboarding.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Setup;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Plugin;
use LoyalSecurity\Modules\Firewall\FirewallModule;

/**
 * Orchestrates the onboarding flow: server detection, WAF config generation, prepend
 * deployment with self-test verification and rollback, and completion bookkeeping.
 */
class SetupWizard {

	private ServerProbe $probe;
	private PrependInstaller $installer;

	public function __construct() {
		$this->probe     = new ServerProbe();
		$this->installer = new PrependInstaller( $this->probe );
	}

	/**
	 * Current onboarding status for the wizard UI.
	 *
	 * @return array<string, mixed>
	 */
	public function status(): array {
		$info       = $this->probe->detect();
		$kernel_dir = trailingslashit( ( new WafKernelBundler() )->deploy_dir() );
		PrependInstaller::confirm_from_request();
		return array(
			'server'          => $info,
			'mode'            => get_option( 'loyalsec_waf_mode', 'standard' ),
			// Whether the prepend ran on this very request (the admin's browser, not a loopback),
			// and the state of an activation still waiting for, or that failed, its self-test.
			'live'            => defined( 'LOYALSEC_WAF_PREPEND' ),
			'activation'      => PrependInstaller::activation_status(),
			'prepend_exists'  => is_file( $kernel_dir . 'loyalsec-waf.php' ),
			'config_exists'   => is_file( $kernel_dir . 'waf-config.php' ),
			'setup_complete'  => (bool) get_option( 'loyalsec_setup_complete', false ),
		);
	}

	/**
	 * Deploy the standalone WAF bundle (relocated kernel + rendered bootstrapper), generate the
	 * config, then deploy the prepend directive (Optimized Mode). Order matters: the bundle sync
	 * must happen first since write_config() checks the deployed directory's writability, and
	 * the installer needs the bootstrapper file to already exist.
	 *
	 * @return array<string, mixed>
	 */
	public function deploy_optimized(): array {
		// The bundle is now this version's: record it before the deploy, as the resync on `init`
		// does, so neither the deploy's own self-test nor the next visitor redeploys it.
		if ( ( new WafKernelBundler() )->sync() ) {
			update_option( FirewallModule::WAF_KERNEL_VERSION_OPTION, LOYALSEC_VERSION, false );
		}
		$this->write_config();
		return $this->installer->deploy();
	}

	/**
	 * Verify Optimized Mode is live (and settle a pending activation — see run_check()).
	 *
	 * @return array<string, mixed>
	 */
	public function verify(): array {
		return $this->installer->run_check();
	}

	/**
	 * Revert to Standard Mode.
	 *
	 * @return array<string, mixed>
	 */
	public function rollback(): array {
		return $this->installer->rollback();
	}

	/**
	 * Ensure the prepend config file exists/up-to-date (also used in Standard Mode so the
	 * config is ready if the user later enables Optimized Mode).
	 */
	public function write_config(): void {
		$firewall = Plugin::instance()->module( 'firewall' );
		if ( $firewall instanceof FirewallModule ) {
			$firewall->write_waf_config();
		}
	}

	/**
	 * Mark onboarding complete.
	 */
	public function complete(): void {
		update_option( 'loyalsec_setup_complete', true );
	}
}
