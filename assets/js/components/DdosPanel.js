/**
 * Firewall > DDoS / Burst Protection (KAN-150): a simple card, like Bot Management. It holds the on/off switch, one
 * line saying what the shield is doing right now (with the live numbers) and an "Apply recommended settings"
 * button. Every other setting (the burst numbers, the repeat-offender escalation, the web-server ban layer, the
 * recommendation for this server and the warnings about the saved values) is in a popup opened by "Settings", with
 * Save and Cancel, a guard against closing it with unsaved changes, and an (i) help tip on every field.
 *
 * The shield itself, its setting names, defaults and the server's recommendation (GET /firewall/ddos-advice,
 * POST /firewall/ddos-apply-recommended's values) are unchanged.
 */
import { h, useState, useEffect, Fragment } from '../el.js';
import { Card, Button, Badge, Spinner, Toggle, Modal, InfoTip, confirmAction } from './ui.js';
import { useStore } from '../store.js';
import { SETTINGS_HELP } from '../settings-help.js';
import {
	valueOf, statusLine, durationText, draftFrom, isDirty, draftErrors, patchFromDraft, recommendedPatch, changeList, appliedMessage,
} from '../ddos-status.js';
import { __, sprintf, _n } from '../i18n.js';

/** Help for each field: the shared settings help plus an example. Built lazily so translations are loaded. */
function fieldHelp() {
	const help = ( key, extra ) => ( { ...( SETTINGS_HELP[ key ] || {} ), ...extra } );
	return {
		ddos_burst: help( 'firewall.ddos_burst', { examples: __( '60 requests in 10 seconds: a visitor loading a page does not reach this; a flood does.', 'loyal-security' ) } ),
		ddos_window: help( 'firewall.ddos_window', { examples: __( '10 seconds', 'loyal-security' ) } ),
		ddos_ban: help( 'firewall.ddos_ban', { examples: __( '900 seconds is 15 minutes.\n3600 seconds is 1 hour.', 'loyal-security' ) } ),
		ddos_escalation_enabled: {
			what: __( 'Makes the ban longer each time the same address floods the site again.', 'loyal-security' ),
			on: __( 'A source that comes back after its ban ran out is banned for longer each time, up to the maximum below.', 'loyal-security' ),
			off: __( 'Every flood ban lasts the same base length, however often the same address returns.', 'loyal-security' ),
		},
		ddos_escalation_multiplier: help( 'firewall.ddos_escalation_multiplier', { examples: __( '2: a 15 minute ban becomes 30 minutes, then 1 hour, then 2 hours.', 'loyal-security' ) } ),
		ddos_escalation_cap: help( 'firewall.ddos_escalation_cap', { examples: __( '86400 seconds is 1 day.', 'loyal-security' ) } ),
		ddos_escalation_window: help( 'firewall.ddos_escalation_window', { examples: __( '604800 seconds is 7 days.', 'loyal-security' ) } ),
		webserver_ban: help( 'firewall.webserver_ban', {} ),
	};
}

/** One setting of the popup: its name with an (i) tip, a sentence under it, and its control. */
function row( { id, label, hint, help, control, error } ) {
	return h( 'div', { className: 'ts-row ts-ddos__row' },
		h( 'div', { className: 'ts-row__label' },
			h( 'span', { className: 'ts-row__name' },
				id ? h( 'label', { htmlFor: id }, h( 'strong', null, label ) ) : h( 'strong', null, label ),
				help && h( InfoTip, { help, label } )
			),
			h( 'span', { className: 'ts-hint' }, hint ),
			error && h( 'span', { className: 'ts-field__error', id: id + '-error', role: 'alert' }, error )
		),
		h( 'div', { className: 'ts-row__control' }, control )
	);
}

export function DdosSettingsModal( { settings, advice, saveSettings, reloadAdvice, onClose } ) {
	const store = useStore();
	const [ draft, setDraft ] = useState( () => draftFrom( settings ) );
	const [ touched, setTouched ] = useState( {} );
	const [ busy, setBusy ] = useState( false );
	const help = fieldHelp();
	const errors = draftErrors( draft );
	const dirty = isDirty( draft, settings );
	const set = ( key, value ) => setDraft( ( d ) => ( { ...d, [ key ]: value } ) );
	const showError = ( key ) => ( touched[ key ] ? errors[ key ] : undefined );

	// Leaving the page with unsaved changes asks first (the browser words the question).
	useEffect( () => {
		if ( ! dirty ) return undefined;
		const warn = ( e ) => { e.preventDefault(); e.returnValue = ''; };
		window.addEventListener( 'beforeunload', warn );
		return () => window.removeEventListener( 'beforeunload', warn );
	}, [ dirty ] );

	// Escape, the backdrop and the close button all come here: unsaved changes are never thrown away silently.
	const requestClose = async () => {
		if ( busy ) return;
		if ( dirty && ! await confirmAction( __( 'You have unsaved changes to the DDoS protection settings. Close without saving them?', 'loyal-security' ), { title: __( 'Unsaved changes', 'loyal-security' ), confirmLabel: __( 'Discard changes', 'loyal-security' ) } ) ) {
			return;
		}
		onClose();
	};

	const save = async () => {
		if ( Object.keys( errors ).length ) {
			setTouched( { ddos_burst: true, ddos_window: true, ddos_ban: true, ddos_escalation_multiplier: true, ddos_escalation_cap: true, ddos_escalation_window: true } );
			return;
		}
		setBusy( true );
		const ok = await saveSettings( patchFromDraft( draft, settings ) );
		setBusy( false );
		if ( ok ) {
			store.toast( __( 'DDoS protection settings saved.', 'loyal-security' ), 'success' );
			reloadAdvice();
			onClose();
		}
	};

	const numberRow = ( key, label, hint, unit ) => row( {
		id: 'ts-ddos-' + key,
		label, hint, help: help[ key ], error: showError( key ),
		control: h( 'div', { className: 'ts-ddos__num' },
			h( 'input', {
				id: 'ts-ddos-' + key, name: key, className: 'ts-ddos__input', type: 'number', min: '1', step: '1', inputMode: 'numeric', value: draft[ key ],
				'aria-invalid': showError( key ) ? 'true' : undefined, 'aria-describedby': showError( key ) ? 'ts-ddos-' + key + '-error' : undefined,
				onChange: ( e ) => set( key, e.target.value ),
				onBlur: () => setTouched( ( t ) => ( { ...t, [ key ]: true } ) ),
				onKeyDown: ( e ) => { if ( 'Enter' === e.key ) save(); },
			} ),
			unit && h( 'span', { className: 'ts-muted' }, unit ),
			! errors[ key ] && unit === __( 'seconds', 'loyal-security' ) && Number( draft[ key ] ) >= 60 && h( 'span', { className: 'ts-muted ts-ddos__human' }, '(' + durationText( draft[ key ] ) + ')' )
		),
	} );

	const rec = advice && advice.recommended;
	const webserver = advice && advice.webserver;

	const webserverNote = () => {
		if ( ! webserver || true !== settings.webserver_ban ) return null;
		if ( webserver.behind_proxy ) {
			return h( 'p', { className: 'ts-notice ts-notice--warning' },
				'⚠️ ' + __( 'This site is reached through a proxy or CDN, so the web server sees the CDN\'s address instead of the visitor\'s and cannot match banned visitors here. Block them at the CDN instead (Loyal Security Pro pushes bans to Cloudflare automatically).', 'loyal-security' ) );
		}
		if ( 'nginx' === webserver.mode ) {
			return h( 'p', { className: 'ts-notice ts-notice--info' }, sprintf(
				/* translators: %s: nginx include directive with the snippet path. */
				__( 'Nginx can\'t be reconfigured from WordPress. Add %s inside your server { } block and reload nginx once; the file is kept up to date automatically as bans change.', 'loyal-security' ),
				'include ' + webserver.snippet + ';'
			) );
		}
		return h( 'p', { className: 'ts-notice ts-notice--success' }, sprintf(
			/* translators: %d: number of banned addresses written to .htaccess. */
			_n( '%d banned address is refused by the web server before WordPress loads.', '%d banned addresses are refused by the web server before WordPress loads.', webserver.count, 'loyal-security' ),
			webserver.count
		) );
	};

	return h( Modal, { open: true, onClose: requestClose, title: __( 'DDoS / Burst Protection settings', 'loyal-security' ), icon: '🚦', size: 'lg' },
		h( 'p', { className: 'ts-hint', style: { marginTop: 0 } },
			__( 'Bans an IP that floods the site with far more requests in a few seconds than any real visitor makes. In Optimized Mode this is enforced before WordPress loads, so a banned flood is rejected on the cheap fast-path. Static files (images, CSS, JS) are served by the web server and never count toward the limit.', 'loyal-security' ) ),
		false === valueOf( settings, 'ddos_enabled' ) && h( 'p', { className: 'ts-notice ts-notice--warning' }, __( 'DDoS protection is switched off, so these numbers are not used. Turn it on with the switch on the card.', 'loyal-security' ) ),

		rec && h( 'div', { className: 'ts-notice ts-notice--info ts-ddos__rec' },
			h( 'div', null,
				h( 'strong', null, __( 'Recommended for your server', 'loyal-security' ) ),
				h( 'p', { className: 'ts-hint', style: { margin: '4px 0 0' } }, sprintf(
					/* translators: 1: request count, 2: window seconds, 3: ban seconds, 4: basis sentence. */
					__( 'Burst %1$d requests / %2$d s, ban %3$d s. %4$s', 'loyal-security' ),
					rec.burst, rec.window, rec.ban, rec.basis
				) )
			),
			// Fills the fields below; nothing is saved until Save.
			h( Button, { variant: 'secondary', onClick: () => setDraft( ( d ) => ( { ...d, ...draftFrom( { ...recommendedPatch( rec ) } ), webserver_ban: d.webserver_ban } ) ) }, __( 'Use these values', 'loyal-security' ) )
		),
		( ( advice && advice.warnings ) || [] ).map( ( w, i ) => h( 'p', { key: 'w' + i, className: 'ts-notice ts-notice--warning' }, '⚠️ ' + w ) ),

		numberRow( 'ddos_burst', __( 'Requests before ban', 'loyal-security' ), __( 'Requests from one IP within the window below that trip a ban. Set it above what a real visitor does, but low enough that a flood is caught before it piles up.', 'loyal-security' ), __( 'requests', 'loyal-security' ) ),
		numberRow( 'ddos_window', __( 'Burst window', 'loyal-security' ), __( 'The short window those requests are counted over. Around 10 seconds catches a flood while it is still building.', 'loyal-security' ), __( 'seconds', 'loyal-security' ) ),
		numberRow( 'ddos_ban', __( 'Base ban length', 'loyal-security' ), __( 'How long a first-time flood ban lasts. Repeat offenders get progressively longer bans below.', 'loyal-security' ), __( 'seconds', 'loyal-security' ) ),

		row( {
			label: __( 'Escalating bans for repeat offenders', 'loyal-security' ),
			hint: __( 'Each time the same IP floods again within the memory window, its ban multiplies instead of staying flat.', 'loyal-security' ),
			help: help.ddos_escalation_enabled,
			control: h( Toggle, { checked: draft.ddos_escalation_enabled, onChange: ( v ) => set( 'ddos_escalation_enabled', v ), label: __( 'Escalating bans', 'loyal-security' ) } ),
		} ),
		draft.ddos_escalation_enabled && h( Fragment, null,
			numberRow( 'ddos_escalation_multiplier', __( 'Escalation multiplier', 'loyal-security' ), __( 'Each repeat ban is this many times longer than the last, up to the cap below.', 'loyal-security' ), '×' ),
			numberRow( 'ddos_escalation_cap', __( 'Maximum ban', 'loyal-security' ), __( 'Escalation never pushes a temporary ban past this length.', 'loyal-security' ), __( 'seconds', 'loyal-security' ) ),
			numberRow( 'ddos_escalation_window', __( 'Escalation memory', 'loyal-security' ), __( 'How far back past floods still count as repeat offenses before they age out.', 'loyal-security' ), __( 'seconds', 'loyal-security' ) )
		),

		row( {
			label: __( 'Also refuse banned addresses at the web server', 'loyal-security' ),
			hint: __( 'Writes every active ban into your site\'s .htaccess (Apache/LiteSpeed), so a banned address is turned away before WordPress or the firewall even runs and costs no PHP worker. Applies to all bans, not only floods. Each change is self-tested and undone automatically if the site stops answering.', 'loyal-security' ),
			help: help.webserver_ban,
			control: h( Toggle, { checked: draft.webserver_ban, onChange: ( v ) => set( 'webserver_ban', v ), label: __( 'Web server bans', 'loyal-security' ) } ),
		} ),
		webserverNote(),

		h( 'div', { className: 'ts-ddos__actions' },
			dirty && h( 'span', { className: 'ts-muted', role: 'status' }, __( 'You have unsaved changes.', 'loyal-security' ) ),
			h( Button, { variant: 'ghost', disabled: busy, onClick: onClose }, __( 'Cancel', 'loyal-security' ) ),
			h( Button, { variant: 'primary', disabled: busy || ! dirty || Object.keys( errors ).length > 0, onClick: save }, busy ? __( 'Saving…', 'loyal-security' ) : __( 'Save', 'loyal-security' ) )
		)
	);
}

/**
 * @param {Object}   props
 * @param {Object|null} props.settings     The firewall settings as saved (null while loading).
 * @param {Object|null} props.advice       GET /firewall/ddos-advice (recommendation, warnings, web-server layer).
 * @param {Function} props.saveSettings    ( patch ) => Promise<boolean>: saves the merged firewall settings, toasting its own error.
 * @param {Function} props.reloadAdvice    Reload the advice after a change.
 */
export function DdosPanel( { settings, advice, saveSettings, reloadAdvice } ) {
	const store = useStore();
	const [ open, setOpen ] = useState( false );
	const [ busy, setBusy ] = useState( false );
	const enabled = settings ? false !== valueOf( settings, 'ddos_enabled' ) : false;
	const warnings = advice && advice.warnings ? advice.warnings.length : 0;
	const rec = advice && advice.recommended;

	const toggle = async ( on ) => {
		setBusy( true );
		const ok = await saveSettings( { ddos_enabled: on } );
		setBusy( false );
		if ( ok ) {
			store.toast( on ? __( 'DDoS protection is on.', 'loyal-security' ) : __( 'DDoS protection is off.', 'loyal-security' ), 'success' );
			reloadAdvice();
		}
	};

	// Saves the server's recommendation in one go, without opening the popup, and says what it changed.
	const applyRecommended = async () => {
		if ( ! rec ) return;
		const patch = recommendedPatch( rec );
		const changes = changeList( settings, patch );
		setBusy( true );
		const ok = await saveSettings( patch );
		setBusy( false );
		if ( ok ) {
			store.toast( appliedMessage( changes ), 'success' );
			reloadAdvice();
		}
	};

	return h( Fragment, null,
		h( Card, {
			title: __( '🚦 DDoS / Burst Protection', 'loyal-security' ),
			actions: settings && h( 'div', { className: 'ts-ddos__head' },
				h( Toggle, { checked: enabled, disabled: busy, onChange: toggle, label: enabled ? __( 'On', 'loyal-security' ) : __( 'Off', 'loyal-security' ), ariaLabel: enabled ? __( 'DDoS / Burst Protection: On', 'loyal-security' ) : __( 'DDoS / Burst Protection: Off', 'loyal-security' ), id: 'ts-ddos-enabled', name: 'ddos_enabled' } ),
				h( Button, { variant: 'primary', onClick: () => setOpen( true ) }, __( 'Settings', 'loyal-security' ) )
			),
		},
		! settings ? h( Spinner, null ) : h( Fragment, null,
			h( 'p', { className: 'ts-ddos__status', role: 'status' }, statusLine( settings ) ),
			h( 'div', { className: 'ts-ddos__buttons' },
				h( Button, { variant: 'secondary', disabled: busy || ! rec, onClick: applyRecommended, title: __( 'Set the burst numbers and the repeat-offender escalation to what is recommended for this server', 'loyal-security' ) }, __( 'Apply recommended settings', 'loyal-security' ) ),
				warnings > 0 && h( 'button', { type: 'button', className: 'ts-ddos__warn', onClick: () => setOpen( true ) },
					h( Badge, { tone: 'warning' }, sprintf( /* translators: %s: number of warnings. */ _n( '%s warning about the current settings', '%s warnings about the current settings', warnings, 'loyal-security' ), warnings ) ) )
			)
		) ),
		open && settings && h( DdosSettingsModal, { settings, advice, saveSettings, reloadAdvice, onClose: () => setOpen( false ) } )
	);
}
