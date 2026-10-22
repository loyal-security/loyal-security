/**
 * Root application component: hash router + layout shell.
 *
 * Panels are registered in `PANELS`. As each build phase lands its panel, it is imported
 * and added here; unregistered routes fall back to a friendly placeholder so the app keeps
 * working throughout the phased build.
 */
import { h, useState, useEffect } from '../el.js';
import { StoreProvider } from '../store.js';
import { Sidebar, ROUTES } from './Sidebar.js';
import { Toasts, EmptyState, Card } from './ui.js';
import { Dashboard } from './Dashboard.js';
import { FirewallPanel } from './FirewallPanel.js';
import { Wizard } from './Wizard.js';
import { LogTable } from './LogTable.js';
import { ScanPanel } from './ScanPanel.js';
import { QuarantineList } from './QuarantineList.js';
import { RepairCenter } from './RepairCenter.js';
import { HardeningChecklist } from './HardeningChecklist.js';
import { TwoFactorSetup } from './TwoFactorSetup.js';
import { SettingsForm } from './SettingsForm.js';
import { NotificationsPanel } from './NotificationsPanel.js';
import { IntegrationsPanel } from './IntegrationsPanel.js';
import { BackupPanel } from './BackupPanel.js';
import { ThreatIntelPanel } from './ThreatIntelPanel.js';
import { LiveTraffic } from './LiveTraffic.js';
import { CspPanel } from './CspPanel.js';
import { OnboardingBanner } from './OnboardingBanner.js';
import { OnboardingWizard } from './OnboardingWizard.js';
import { UpgradePanel } from './UpgradePanel.js';
import { TelemetryPanel } from './TelemetryPanel.js';
import { ConsentModal } from './ConsentModal.js';
import { fetchTier, ProPanel } from './ProGate.js';
import { api } from '../api.js';
import { __, interpolate } from '../i18n.js';

/**
 * Screens provided by the separate Loyal Security Pro plugin. The free plugin ships no Pro
 * interface code: each route shows the screen Pro registers (window.LoyalSecurity.proPanels),
 * or a short description of the feature when Pro isn't installed.
 */
const PRO_SCREENS = {
	emergency: {
		title: __( 'Under Attack Mode', 'loyal-security' ),
		description: __( 'A one-click emergency shield for a site under active attack.', 'loyal-security' ),
		bullets: [ __( 'Aggressive rate limits and a bot challenge wall', 'loyal-security' ), __( 'Locks down login, the REST API and XML-RPC', 'loyal-security' ), __( 'Switches itself off after the duration you choose', 'loyal-security' ) ],
	},
	agency: {
		title: __( 'Agency & Hub', 'loyal-security' ),
		description: __( 'Tools for agencies that run security across many sites.', 'loyal-security' ),
		bullets: [ __( 'White-label dashboard under your own brand', 'loyal-security' ), __( 'Security Manager roles with scoped access', 'loyal-security' ), __( 'Hub & satellite view of a whole fleet of sites', 'loyal-security' ), __( 'Multisite network support', 'loyal-security' ) ],
	},
	reporting: {
		title: __( 'Reporting', 'loyal-security' ),
		description: __( 'Scheduled and client-ready security reports.', 'loyal-security' ),
		bullets: [ __( 'Weekly security digest by email', 'loyal-security' ), __( 'Printable, client-ready security report', 'loyal-security' ) ],
	},
	'threat-hunting': {
		title: __( 'Threat Hunting', 'loyal-security' ),
		description: __( 'Find attackers who spread their activity across many requests and IP addresses.', 'loyal-security' ),
		bullets: [ __( 'Correlated incident chains from the audit log', 'loyal-security' ), __( 'IP flows that group addresses used by the same actor', 'loyal-security' ), __( 'One timeline per actor across every IP', 'loyal-security' ) ],
	},
	uptime: {
		title: __( 'Uptime Monitor', 'loyal-security' ),
		description: __( 'External uptime checks with downtime alerts.', 'loyal-security' ),
		bullets: [ __( 'Checks the site from outside every few minutes', 'loyal-security' ), __( '30-day uptime history', 'loyal-security' ), __( 'Alerts when the site goes down and when it comes back', 'loyal-security' ) ],
	},
	compliance: {
		title: __( 'Compliance', 'loyal-security' ),
		description: __( 'Maps the protections you have switched on to common compliance frameworks.', 'loyal-security' ),
		bullets: [ __( 'PCI-DSS, GDPR and SOC 2 control checklists', 'loyal-security' ), __( 'Pass/fail per control with guidance', 'loyal-security' ), __( 'Printable report', 'loyal-security' ) ],
	},
	'rest-inventory': {
		title: __( 'REST Inventory', 'loyal-security' ),
		description: __( 'Every REST API route on the site, grouped by the plugin or theme that registered it.', 'loyal-security' ),
		bullets: [ __( 'Spot routes you did not expect', 'loyal-security' ), __( 'Per-route rate limits', 'loyal-security' ) ],
	},
	sentinel: {
		title: __( 'Sentinel AI', 'loyal-security' ),
		description: __( 'An AI security analyst that reviews suspicious activity and recommends — or takes — a response.', 'loyal-security' ),
		bullets: [ __( 'Plain-language verdicts on suspicious actors', 'loyal-security' ), __( 'Review, autonomous or shadow response modes', 'loyal-security' ), __( 'Every action reversible from the incident feed', 'loyal-security' ) ],
	},
};

const proScreen = ( route ) => ( props ) => h( ProPanel, { route, ...PRO_SCREENS[ route ], ...props } );

/** Screens that display a country (the audit log column, live traffic, Pro's threat hunting). */
const COUNTRY_ROUTES = [ 'logs', 'live-traffic', 'threat-hunting' ];

/** Route key -> component. Extend as panels are built. */
const PANELS = {
	dashboard: Dashboard,
	firewall: FirewallPanel,
	wizard: Wizard,
	logs: LogTable,
	scanner: ScanPanel,
	integrity: ( props ) => h( ScanPanel, { ...props, defaultTab: 'integrity' } ),
	quarantine: QuarantineList,
	repair: RepairCenter,
	backup: BackupPanel,
	hardening: HardeningChecklist,
	'2fa': TwoFactorSetup,
	settings: SettingsForm,
	notifications: NotificationsPanel,
	integrations: IntegrationsPanel,
	threatintel: ThreatIntelPanel,
	'live-traffic': LiveTraffic,
	csp: CspPanel,
	onboarding: OnboardingWizard,
	upgrade: UpgradePanel,
	telemetry: TelemetryPanel,
	...Object.fromEntries( Object.keys( PRO_SCREENS ).map( ( route ) => [ route, proScreen( route ) ] ) ),
};

function Placeholder( { route } ) {
	const meta = ROUTES.find( ( r ) => r.key === route );
	return h(
		Card,
		{ title: meta ? meta.label : __( 'Coming soon', 'loyal-security' ) },
		h( EmptyState, {
			icon: meta ? meta.icon : '🚧',
			title: __( 'Panel under construction', 'loyal-security' ),
			hint: __( 'This module ships in a later build phase.', 'loyal-security' ),
		} )
	);
}

function currentRoute() {
	const hash = window.location.hash.replace( /^#\/?/, '' ).split( '?' )[ 0 ];
	return hash || 'dashboard';
}

export function App() {
	const [ route, setRoute ] = useState( currentRoute() );
	const [ score, setScore ] = useState( null );

	// First-load GDPR consent for anonymous bypass telemetry. Only admins are asked, and only
	// when consent has not yet been recorded against the current policy version.
	const tcfg = ( window.LoyalSecurity && window.LoyalSecurity.telemetry ) || {};
	const canManage = !! ( window.LoyalSecurity && window.LoyalSecurity.caps && window.LoyalSecurity.caps.manage );
	const [ showConsent, setShowConsent ] = useState( !! tcfg.needs_consent && canManage );

	useEffect( () => {
		const onHash = () => setRoute( currentRoute() );
		window.addEventListener( 'hashchange', onHash );
		return () => window.removeEventListener( 'hashchange', onHash );
	}, [] );

	// Refresh the Pro-plugin status now and then (it only changes the wording of Pro teasers).
	useEffect( () => {
		const id = setInterval( () => {
			fetchTier();
		}, 5 * 60 * 1000 );
		return () => clearInterval( id );
	}, [] );

	// Keep the sidebar score chip fresh.
	useEffect( () => {
		let alive = true;
		api.get( '/status' ).then( ( d ) => alive && setScore( d.score ) ).catch( () => {} );
		return () => {
			alive = false;
		};
	}, [ route ] );

	const Panel = PANELS[ route ] || ( () => h( Placeholder, { route } ) );
	const meta = ROUTES.find( ( r ) => r.key === route );

	return h(
		StoreProvider,
		null,
		h(
			'div',
			{ className: 'ts-app' },
			h( Sidebar, { active: route, score } ),
			h(
				'main',
				{ className: 'ts-main' },
				h(
					'header',
					{ className: 'ts-topbar' },
					h( 'h1', null, meta ? meta.label : ( ( window.LoyalSecurity && window.LoyalSecurity.brand_name ) || __( 'Loyal Security', 'loyal-security' ) ) )
				),
				h(
					'div',
					{ className: 'ts-content' },
					h( OnboardingBanner, null ),
					h( Panel, null )
				),
				// Countries shown on these screens come from Cloudflare when the site is behind it,
				// otherwise from the bundled DB-IP Lite table. Its licence (CC BY 4.0, see
				// data/geo/NOTICE.txt) asks for this link on pages that display its results, so it
				// appears only on the screens that show a country.
				COUNTRY_ROUTES.includes( route ) &&
					h(
						'footer',
						{ className: 'ts-footer-credit' },
						// The link text is DB-IP's required attribution wording, so it stays as is.
						interpolate(
							/* translators: <link /> is the "IP Geolocation by DB-IP" attribution link. */
							__( 'Country data: <link />', 'loyal-security' ),
							{ link: h( 'a', { href: 'https://db-ip.com', target: '_blank', rel: 'noopener noreferrer' }, 'IP Geolocation by DB-IP' ) }
						)
					)
			),
			h( Toasts, null ),
			showConsent &&
				h( ConsentModal, {
					onResolved: () => setShowConsent( false ),
				} )
		)
	);
}
