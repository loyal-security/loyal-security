<?php
/**
 * REST endpoints of the owner's notification rules.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Rest\Controllers;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Rest\AbstractController;
use LoyalSecurity\Modules\Audit\EventCatalog;
use LoyalSecurity\Modules\Firewall\IpResolver;
use LoyalSecurity\Modules\Notifications\Dispatcher;
use LoyalSecurity\Modules\Notifications\EventGuide;
use LoyalSecurity\Modules\Notifications\Registry;
use LoyalSecurity\Modules\Notifications\RuleEngine;
use LoyalSecurity\Modules\Notifications\RuleStore;
use LoyalSecurity\Plugin;
use WP_REST_Request;

/**
 * Routes:
 *   GET  /notifications/rules         — the rules, their revision and what the builder offers
 *   POST /notifications/rules         — { rev, rules }: replace the list made from revision `rev`
 *   POST /notifications/rules/preview — { rules, index, days }: what rule `index` would have done
 */
class NotificationRulesController extends AbstractController {

	public function register_routes(): void {
		$ns = $this->namespace();

		register_rest_route(
			$ns,
			'/notifications/rules',
			array(
				array(
					'methods'             => 'GET',
					'callback'            => array( $this, 'get_rules' ),
					'permission_callback' => array( $this, 'permission_check' ),
				),
				array(
					'methods'             => 'POST',
					'callback'            => array( $this, 'save_rules' ),
					'permission_callback' => array( $this, 'permission_check' ),
				),
			)
		);

		register_rest_route(
			$ns,
			'/notifications/rules/preview',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'preview' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);
	}

	public function get_rules( WP_REST_Request $request ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter
		$entries = $this->entries();
		if ( null === $entries ) {
			return $this->off();
		}
		$stored     = RuleStore::read();
		$recipients = array();
		foreach ( $entries as $entry ) {
			$recipients[] = array(
				'id'    => $entry['id'],
				'email' => $entry['email'],
			);
		}
		$roles = array();
		foreach ( wp_roles()->get_names() as $id => $name ) {
			$roles[] = array(
				'id'    => (string) $id,
				'label' => translate_user_role( $name ),
			);
		}
		return $this->ok(
			array(
				'rev'        => $stored['rev'],
				'rules'      => $stored['rules'],
				'max'        => RuleStore::MAX_RULES,
				'tree'       => $this->tree(),
				'recipients' => $recipients,
				'roles'      => $roles,
				// For the examples: how far a count of failed sign-ins can go, and the reader's own country.
				'lockout'    => $this->lockout(),
				'country'    => $this->own_country(),
			)
		);
	}

	/** Failed sign-ins before an address is locked out; 0 when unknown. */
	private function lockout(): int {
		return Plugin::instance()->module( 'firewall' ) ? (int) Plugin::instance()->container()->make( 'settings' )->get( 'firewall', 'bruteforce_max', 5 ) : 0;
	}

	/** The country of whoever is looking, told the way a rule's country condition tells it; '' when it cannot. */
	private function own_country(): string {
		try {
			return RuleEngine::country( ( new IpResolver( Plugin::instance()->container()->make( 'settings' ) ) )->current() );
		} catch ( \Throwable $e ) {
			return '';
		}
	}

	public function save_rules( WP_REST_Request $request ) {
		$entries = $this->entries();
		if ( null === $entries ) {
			return $this->off();
		}
		$params = (array) $request->get_json_params();
		if ( ! isset( $params['rev'] ) || ! is_int( $params['rev'] ) || $params['rev'] < 0 || ! array_key_exists( 'rules', $params ) ) {
			return $this->fail( 'loyalsec_bad_rules', __( 'The rules and the version they were loaded as are both needed.', 'loyal-security' ), 400 );
		}
		$checked = RuleStore::clean_list( $params['rules'], array_column( $entries, 'id' ) );
		if ( '' !== $checked['error'] ) {
			return $this->fail( 'loyalsec_bad_rules', $checked['error'], 400 );
		}
		$saved = RuleStore::save( $checked['list'], $params['rev'] );
		if ( ! $saved['rev'] ) {
			return $this->fail( 'loyalsec_rules_conflict', __( 'The rules were changed elsewhere in the meantime, so nothing was saved. Load them again and repeat your change.', 'loyal-security' ), 409 );
		}
		return $this->ok(
			array(
				'rev'   => $saved['rev'],
				'rules' => $checked['list'],
				'told'  => $saved['told'],
			)
		);
	}

	public function preview( WP_REST_Request $request ) {
		$entries = $this->entries();
		if ( null === $entries ) {
			return $this->off();
		}
		$params  = (array) $request->get_json_params();
		$checked = RuleStore::clean_list( $params['rules'] ?? null, array_column( $entries, 'id' ) );
		if ( '' !== $checked['error'] ) {
			return $this->fail( 'loyalsec_bad_rules', $checked['error'], 400 );
		}
		$index = isset( $params['index'] ) && is_int( $params['index'] ) ? $params['index'] : -1;
		if ( ! isset( $checked['list'][ $index ] ) ) {
			return $this->fail( 'loyalsec_bad_rules', __( 'Choose the rule to try.', 'loyal-security' ), 400 );
		}
		$days   = isset( $params['days'] ) && is_int( $params['days'] ) ? $params['days'] : 30;
		$result = RuleEngine::preview( $checked['list'], $index, $days, $entries );

		// What saving this list would take away, against what is stored now.
		$categories = Registry::categories();
		$warnings   = array();
		foreach ( RuleEngine::reductions( RuleStore::read()['rules'], $checked['list'], $entries ) as $entry ) {
			$areas = array();
			foreach ( $entry['categories'] as $category ) {
				$areas[] = $categories[ $category ]['label'] ?? $category;
			}
			$warnings[] = array(
				'email'      => $entry['email'],
				'categories' => $areas,
			);
		}
		$result['warnings'] = $warnings;
		return $this->ok( $result );
	}

	/** @return array<int, array<string, mixed>>|null The recipients; null while the module is off. */
	private function entries(): ?array {
		$module = Plugin::instance()->module( 'notifications' );
		return $module ? ( new Dispatcher( $module ) )->center()->entries() : null;
	}

	private function off() {
		return $this->fail( 'module_disabled', __( 'Notifications module is not active.', 'loyal-security' ), 503 );
	}

	/**
	 * Categories, their groups and the single alert types, with their names.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	private function tree(): array {
		$hidden = array();
		if ( ! class_exists( 'WooCommerce', false ) ) {
			$hidden[] = 'shop';
		}
		if ( ! class_exists( 'LoyalSecurityPro\\Plugin', false ) ) {
			$hidden[] = 'sentinel';
		}
		$types = array();
		foreach ( Registry::types() as $type => $def ) {
			if ( ! RuleEngine::excluded( (string) $type ) ) {
				$types[ $def['category'] ][ $def['group'] ][] = array(
					'id'        => (string) $type,
					'label'     => (string) EventGuide::for_event( (string) $type, array(), EventCatalog::default_severity( (string) $type ) )['title'],
					'protected' => RuleEngine::protected_alert( $def ),
					// Emailed right away unless a rule says otherwise: the screen warns before a rule stops that.
					'urgent'    => Registry::URGENT === ( $def['level'] ?? '' ),
				);
			}
		}
		$out = array();
		foreach ( Registry::categories() as $id => $category ) {
			if ( in_array( $id, $hidden, true ) ) {
				continue;
			}
			$groups = array();
			foreach ( $category['groups'] as $group => $label ) {
				if ( ! empty( $types[ $id ][ $group ] ) ) {
					$groups[] = array(
						'id'    => $group,
						'label' => $label,
						'types' => $types[ $id ][ $group ],
					);
				}
			}
			$out[] = array(
				'id'     => $id,
				'label'  => $category['label'],
				'groups' => $groups,
			);
		}
		return $out;
	}
}
