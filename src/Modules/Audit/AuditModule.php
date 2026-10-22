<?php
/**
 * Audit logging module.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Audit;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Core\AbstractModule;

/**
 * Wires the audit subscribers to WordPress events. The actual write path ({@see Logger})
 * is a shared container service so every other module can log without depending on this
 * module being enabled.
 */
class AuditModule extends AbstractModule {

	public function id(): string {
		return 'audit';
	}

	public function title(): string {
		return __( 'Audit Logging', 'loyal-security' );
	}

	public function default_settings(): array {
		return array(
			'enabled'            => true,
			'retention_days'     => 90,
			// Days of audit events to keep (older rows are pruned daily).
			'log_retention_days' => 90,
			// Most audit events to keep; the oldest are deleted first by the daily prune. 0 = no cap.
			'log_max_rows'       => LogRepository::DEFAULT_MAX_ROWS,
			// Log nopriv AJAX calls to *registered* plugin endpoints?
			// Default false: registered public endpoints are normal plugin behaviour.
			// Only unregistered action probes are genuinely suspicious.
			'monitor_registered_nopriv_ajax' => false,
		);
	}

	/**
	 * Public reader for a scoped setting (used by LogRepository::prune_to_limit()).
	 *
	 * @param string $key     Setting key.
	 * @param mixed  $default Fallback.
	 * @return mixed
	 */
	public function setting_public( string $key, $default = null ) {
		return $this->setting( $key, $default );
	}

	public function register_hooks(): void {
		// Retention window for the shared prune path (Cron::prune_logs reads this): exactly the
		// retention the site owner configured.
		add_filter(
			'loyalsec_log_retention_days',
			function () {
				return max( 1, (int) $this->setting( 'log_retention_days', (int) $this->setting( 'retention_days', 90 ) ) );
			}
		);

		add_filter(
			'loyalsec_log_max_rows',
			function () {
				return max( 0, (int) $this->setting( 'log_max_rows', LogRepository::DEFAULT_MAX_ROWS ) );
			}
		);

		// The prune itself runs once, from Cron::prune_logs() (it used to run twice: there and
		// from a second callback here, deleting the same rows).

		add_filter( 'debug_information', array( $this, 'site_health_info' ) );
	}

	/**
	 * Site Health > Info: the audit log's size and limits. Computed only when that screen loads.
	 *
	 * @param array<string, mixed> $info Sections.
	 * @return array<string, mixed>
	 */
	public function site_health_info( $info ) {
		if ( ! is_array( $info ) ) {
			return $info;
		}
		$stats = ( new LogRepository() )->stats();

		$info['loyal-security-audit-log'] = array(
			'label'  => __( 'Loyal Security audit log', 'loyal-security' ),
			'fields' => array(
				'rows'           => array(
					'label' => __( 'Events stored', 'loyal-security' ),
					'value' => number_format_i18n( $stats['rows'] ),
					'debug' => $stats['rows'],
				),
				'size'           => array(
					'label' => __( 'Table size (approximate)', 'loyal-security' ),
					'value' => null === $stats['bytes'] ? __( 'Unknown', 'loyal-security' ) : size_format( $stats['bytes'], 1 ),
					'debug' => null === $stats['bytes'] ? 'unknown' : $stats['bytes'],
				),
				'oldest'         => array(
					'label' => __( 'Oldest event (UTC)', 'loyal-security' ),
					'value' => null === $stats['oldest'] ? __( 'None', 'loyal-security' ) : $stats['oldest'],
				),
				'retention_days' => array(
					'label' => __( 'Kept for (days)', 'loyal-security' ),
					'value' => $stats['retention_days'],
				),
				'max_rows'       => array(
					'label' => __( 'Most events kept', 'loyal-security' ),
					'value' => 0 === $stats['max_rows'] ? __( 'No limit', 'loyal-security' ) : number_format_i18n( $stats['max_rows'] ),
					'debug' => $stats['max_rows'],
				),
			),
		);
		return $info;
	}

	public function boot(): void {
		( new Subscribers( $this->logger() ) )->register();
	}
}
