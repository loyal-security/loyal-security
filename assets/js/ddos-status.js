/**
 * Words and checks for the Firewall > DDoS / Burst Protection card and its Settings popup (KAN-150).
 * Pure functions (no React, no DOM), so docs/tests/kan150-ddos-view.test.cjs runs them under Node.
 * The shield itself is unchanged: these only describe and validate the same settings it always read.
 */
import { __, _n, sprintf } from './i18n.js';

/** Defaults the shield uses when a setting was never saved (FirewallModule::defaults). */
export const DDOS_DEFAULTS = {
	ddos_enabled: true,
	ddos_burst: 60,
	ddos_window: 10,
	ddos_ban: 900,
	ddos_escalation_enabled: true,
	ddos_escalation_multiplier: 2,
	ddos_escalation_cap: 86400,
	ddos_escalation_window: 604800,
	webserver_ban: false,
};

/** The numeric settings of the popup, in the order shown; every one is a whole number of at least 1. */
export const DDOS_NUMBER_KEYS = [ 'ddos_burst', 'ddos_window', 'ddos_ban', 'ddos_escalation_multiplier', 'ddos_escalation_cap', 'ddos_escalation_window' ];

/** Every setting the popup can change (the "Apply recommended" button changes the first eight). */
export const DDOS_KEYS = [ 'ddos_burst', 'ddos_window', 'ddos_ban', 'ddos_escalation_enabled', 'ddos_escalation_multiplier', 'ddos_escalation_cap', 'ddos_escalation_window', 'webserver_ban' ];

/** The saved value of a setting, or the shield's default. */
export function valueOf( settings, key ) {
	const v = settings ? settings[ key ] : undefined;
	return undefined === v || null === v ? DDOS_DEFAULTS[ key ] : v;
}

/** "45 seconds", "15 minutes", "1 hour", "2 days": the longest whole unit that divides the time evenly, else seconds/minutes. */
export function durationText( secs ) {
	const n = Math.max( 0, Math.round( Number( secs ) || 0 ) );
	if ( n >= 86400 && 0 === n % 86400 ) return sprintf( /* translators: %s: number of days. */ _n( '%s day', '%s days', n / 86400, 'loyal-security' ), n / 86400 );
	if ( n >= 3600 && 0 === n % 3600 ) return sprintf( /* translators: %s: number of hours. */ _n( '%s hour', '%s hours', n / 3600, 'loyal-security' ), n / 3600 );
	if ( n >= 60 && 0 === n % 60 ) return sprintf( /* translators: %s: number of minutes. */ _n( '%s minute', '%s minutes', n / 60, 'loyal-security' ), n / 60 );
	return sprintf( /* translators: %s: number of seconds. */ _n( '%s second', '%s seconds', n, 'loyal-security' ), n );
}

/**
 * The card's one-line status: what the shield is doing right now, in the live numbers.
 *
 * In detection-only mode the shield only records bursts and bans nothing, and the line says so (KAN-167).
 *
 * @param {Object} settings The firewall settings as saved.
 */
export function statusLine( settings ) {
	if ( false !== valueOf( settings, 'ddos_enabled' ) && settings && true === settings.detection_only ) {
		const burst = Number( valueOf( settings, 'ddos_burst' ) );
		const window = Number( valueOf( settings, 'ddos_window' ) );
		const webserver = true === valueOf( settings, 'webserver_ban' )
			? __( 'Web server bans: on.', 'loyal-security' )
			: __( 'Web server bans: off.', 'loyal-security' );
		return sprintf(
			/* translators: 1: number of requests, 2: number of seconds. */
			_n( 'On, detection only: records an address that sends more than %1$s request in %2$s seconds, but does not ban it. Turn off detection-only mode to ban.', 'On, detection only: records an address that sends more than %1$s requests in %2$s seconds, but does not ban it. Turn off detection-only mode to ban.', burst, 'loyal-security' ),
			burst, window
		) + ' ' + webserver;
	}
	return enforcedStatusLine( settings );
}

/** The status line when the shield bans (the normal mode). */
function enforcedStatusLine( settings ) {
	// Whether bans are also refused by the web server, before WordPress loads (a separate switch from the shield).
	const webserver = true === valueOf( settings, 'webserver_ban' )
		? __( 'Web server bans: on.', 'loyal-security' )
		: __( 'Web server bans: off.', 'loyal-security' );
	if ( false === valueOf( settings, 'ddos_enabled' ) ) {
		return __( 'Off: an address that floods the site with requests is not banned. Turn it on to stop floods before they pile up.', 'loyal-security' ) + ' ' + webserver;
	}
	const burst = Number( valueOf( settings, 'ddos_burst' ) );
	const window = Number( valueOf( settings, 'ddos_window' ) );
	const ban = Number( valueOf( settings, 'ddos_ban' ) );
	const cap = Number( valueOf( settings, 'ddos_escalation_cap' ) );
	const escalating = false !== valueOf( settings, 'ddos_escalation_enabled' ) && Number( valueOf( settings, 'ddos_escalation_multiplier' ) ) > 1;
	// The shield never bans for less than the base length: it uses the larger of the base ban and the maximum ban,
	// so a maximum that is not longer than the base ban leaves every ban the same length (DdosShield.php).
	if ( escalating && cap > ban ) {
		return sprintf(
			/* translators: 1: number of requests, 2: number of seconds, 3: ban length such as "15 minutes". */
			_n( 'On: bans an address that sends more than %1$s request in %2$s seconds, for %3$s, longer each time it repeats.', 'On: bans an address that sends more than %1$s requests in %2$s seconds, for %3$s, longer each time it repeats.', burst, 'loyal-security' ),
			burst, window, durationText( ban )
		) + ' ' + webserver;
	}
	if ( escalating ) {
		return sprintf(
			/* translators: 1: number of requests, 2: number of seconds, 3: ban length such as "15 minutes". */
			_n( 'On: bans an address that sends more than %1$s request in %2$s seconds, for %3$s, the same length each time it repeats.', 'On: bans an address that sends more than %1$s requests in %2$s seconds, for %3$s, the same length each time it repeats.', burst, 'loyal-security' ),
			burst, window, durationText( ban )
		) + ' ' + webserver;
	}
	return sprintf(
		/* translators: 1: number of requests, 2: number of seconds, 3: ban length such as "15 minutes". */
		_n( 'On: bans an address that sends more than %1$s request in %2$s seconds, for %3$s.', 'On: bans an address that sends more than %1$s requests in %2$s seconds, for %3$s.', burst, 'loyal-security' ),
		burst, window, durationText( ban )
	) + ' ' + webserver;
}

/** An error for a number field, or '' when it is fine: a whole number of 1 or more (as the fields always required). */
export function numberError( text ) {
	const t = String( text ).trim();
	if ( '' === t || ! /^\d+$/.test( t ) || parseInt( t, 10 ) < 1 ) {
		return __( 'Enter a whole number of 1 or more.', 'loyal-security' );
	}
	return '';
}

/** The popup's starting values: every setting it edits, numbers as text (what an input holds). */
export function draftFrom( settings ) {
	const draft = {};
	DDOS_KEYS.forEach( ( key ) => {
		const v = valueOf( settings, key );
		draft[ key ] = DDOS_NUMBER_KEYS.includes( key ) ? String( v ) : !! v;
	} );
	return draft;
}

/** Whether the popup holds changes that were not saved. */
export function isDirty( draft, settings ) {
	const base = draftFrom( settings );
	return DDOS_KEYS.some( ( key ) => String( draft[ key ] ).trim() !== String( base[ key ] ) );
}

/**
 * Errors per number field. The escalation numbers only matter while escalation is on: a field that is hidden
 * is not checked (and keeps its saved value, see patchFromDraft).
 */
export function draftErrors( draft ) {
	const errors = {};
	DDOS_NUMBER_KEYS.forEach( ( key ) => {
		if ( key.startsWith( 'ddos_escalation_' ) && ! draft.ddos_escalation_enabled ) return;
		const err = numberError( draft[ key ] );
		if ( err ) errors[ key ] = err;
	} );
	return errors;
}

/** The settings to save from a valid popup: numbers as integers; a hidden field that holds nonsense keeps what was saved. */
export function patchFromDraft( draft, settings ) {
	const patch = {};
	DDOS_KEYS.forEach( ( key ) => {
		if ( DDOS_NUMBER_KEYS.includes( key ) ) {
			patch[ key ] = numberError( draft[ key ] ) ? Number( valueOf( settings, key ) ) : parseInt( String( draft[ key ] ).trim(), 10 );
		} else {
			patch[ key ] = !! draft[ key ];
		}
	} );
	return patch;
}

/** The settings "Apply recommended" saves (the server's recommendation, GET /firewall/ddos-advice), shield switched on. */
export function recommendedPatch( rec ) {
	return {
		ddos_enabled: true,
		ddos_burst: rec.burst,
		ddos_window: rec.window,
		ddos_ban: rec.ban,
		ddos_escalation_enabled: rec.escalation_enabled,
		ddos_escalation_multiplier: rec.escalation_multiplier,
		ddos_escalation_cap: rec.escalation_cap,
		ddos_escalation_window: rec.escalation_window,
	};
}

/** Names of the settings, for the "what changed" message. */
export function settingLabels() {
	return {
		ddos_enabled: __( 'DDoS protection', 'loyal-security' ),
		ddos_burst: __( 'Requests before ban', 'loyal-security' ),
		ddos_window: __( 'Burst window', 'loyal-security' ),
		ddos_ban: __( 'Base ban length', 'loyal-security' ),
		ddos_escalation_enabled: __( 'Escalating bans for repeat offenders', 'loyal-security' ),
		ddos_escalation_multiplier: __( 'Escalation multiplier', 'loyal-security' ),
		ddos_escalation_cap: __( 'Maximum ban', 'loyal-security' ),
		ddos_escalation_window: __( 'Escalation memory', 'loyal-security' ),
	};
}

function shown( key, value ) {
	if ( 'boolean' === typeof value ) return value ? __( 'on', 'loyal-security' ) : __( 'off', 'loyal-security' );
	if ( 'ddos_window' === key || 'ddos_ban' === key || 'ddos_escalation_cap' === key || 'ddos_escalation_window' === key ) return durationText( value );
	return String( value );
}

/**
 * What a patch changes against the saved settings, as short phrases ("Requests before ban: 60 to 120"). Empty when
 * nothing differs, so the toast can say the site already had the recommended settings.
 */
export function changeList( settings, patch ) {
	const labels = settingLabels();
	const out = [];
	Object.keys( patch ).forEach( ( key ) => {
		const before = valueOf( settings, key );
		const after = patch[ key ];
		if ( String( before ) === String( after ) ) return;
		out.push( sprintf( /* translators: 1: name of a setting, 2: its old value, 3: its new value. */ __( '%1$s: %2$s to %3$s', 'loyal-security' ), labels[ key ] || key, shown( key, before ), shown( key, after ) ) );
	} );
	return out;
}

/** The toast after "Apply recommended settings". */
export function appliedMessage( changes ) {
	if ( ! changes.length ) return __( 'Your DDoS protection already uses the recommended settings.', 'loyal-security' );
	return sprintf( /* translators: %s: a list of changes such as "Requests before ban: 60 to 120; Burst window: 10 seconds to 5 seconds". */ __( 'Recommended settings applied. %s.', 'loyal-security' ), changes.join( '; ' ) );
}
