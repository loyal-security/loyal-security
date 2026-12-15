/**
 * Bot Rules: the add-a-rule form and the list of every rule (KAN-151, KAN-152, KAN-153), shown inside the
 * Firewall screen's Bot Management popup.
 *
 * A custom "verified" rule can trust two things, each its own list: DNS suffixes (reverse DNS, checked in the
 * background) and IP addresses / ranges (checked at once). Both are checked here as the owner types, with the
 * same rules as the server (assets/js/bot-trust.js, PHP BotTrust), and every field of the form and the two inline
 * controls of the list (rate limit, enabled) has an (i) help tip with examples.
 */
import { h, useState, useEffect, useRef, Fragment } from '../el.js';
import { api } from '../api.js';
import { Card, Button, Badge, Spinner, EmptyState, LoadError, Toggle, InfoTip, confirmAction } from './ui.js';
import { useStore } from '../store.js';
import { parseBotTrust, parseRange, MAX_SUFFIXES, MAX_RANGES, MIN_BITS_V4, MIN_BITS_V6, WIDE_BITS_V4, WIDE_BITS_V6 } from '../bot-trust.js';
import { BotRangesModal } from './BotRangesModal.js';
import { __, _x, sprintf } from '../i18n.js';

const EMPTY_FORM = { signature: '', type: 'verified', suffixes: '', ranges: '', note: '' };

/** Plain-language help for each field: what it accepts, with examples. Built lazily so translations are loaded. */
function fieldHelp() {
	return {
		signature: {
			what: __( 'Text that must appear somewhere in the bot\'s User-Agent header. Capital and small letters are treated alike. Use something distinctive: a short word such as "bot" would match far more than you mean.', 'loyal-security' ),
			examples: 'mycustombot\nacme-crawler/2\nPartnerFeedFetcher',
		},
		type: {
			what: __( 'Verified / trusted: this bot is never blocked by the bot rules and, once it has proven where it comes from, gets the higher verified-bot rate limit. Blocked: every request whose User-Agent contains the signature is refused.', 'loyal-security' ),
		},
		suffixes: {
			what: __( 'Domain endings that the bot\'s server name must have. The visitor\'s address is looked up in the background; its name has to end in one of these and has to lead back to the same address. Until that check has finished, a first request counts as an ordinary visitor. Write the domain only: a leading "*." or "." is ignored, and a bare ending such as "com" or "co.uk" is refused.', 'loyal-security' ),
			examples: 'googlebot.com\nsearch.msn.com\ncrawl.example.com',
		},
		ranges: {
			what: sprintf(
				/* translators: 1: most entries allowed, 2: IPv4 prefix length below which you are asked to confirm, 3: the same for IPv6, 4: IPv4 prefix length below which a range is refused, 5: the same for IPv6. */
				__( 'IP addresses or ranges (CIDR) the bot always connects from. A request with this signature from one of them is trusted at once, with no lookup. IPv4 and IPv6 both work, one per line or separated by commas. Up to %1$d entries. Bits after the prefix are cleared (203.0.113.77/24 is stored as 203.0.113.0/24). Ranges wider than /%2$d (IPv4) or /%3$d (IPv6) ask you to confirm; wider than /%4$d (IPv4) or /%5$d (IPv6) are refused.', 'loyal-security' ),
				MAX_RANGES, WIDE_BITS_V4, WIDE_BITS_V6, MIN_BITS_V4, MIN_BITS_V6
			),
			examples: '203.0.113.7\n203.0.113.0/24\n2001:db8::/32\n2a03:2880::/32',
		},
		note: {
			what: __( 'Your own reminder of why the rule exists. It is shown in the list and is never used to match anything.', 'loyal-security' ),
			examples: __( 'Partner feed fetcher, runs hourly', 'loyal-security' ),
		},
		rate: {
			what: __( 'How many requests this bot may make within the time window once it is verified, written as requests / seconds. Until you change it, the shared default applies; the ↺ button next to a value you changed brings the default back.', 'loyal-security' ),
			examples: '600 / 60 s',
		},
		enabled: {
			what: __( 'Switch a rule off to stop applying it without deleting it. Built-in rules can be switched off but never removed; rules you added can also be removed.', 'loyal-security' ),
		},
	};
}

/** A label with its (i) help tip beside it (not inside the label, so the tip is not part of the field's name). */
function labelWithHelp( text, htmlFor, help ) {
	return h( 'div', { className: 'ts-field__labelrow' },
		h( 'label', { htmlFor }, text ),
		h( InfoTip, { help, label: text } )
	);
}

/** Error list under a field. Always rendered so a screen reader hears it change. */
function fieldErrors( id, errors ) {
	return h( 'div', { id, className: 'ts-field__errors', 'aria-live': 'polite' },
		errors.length > 0 && h( 'ul', null, errors.map( ( e, i ) => h( 'li', { key: i }, e.message ) ) )
	);
}

export function BotRulesPanel( { rules, setRules, error, reload } ) {
	const store = useStore();
	const help = fieldHelp();
	const [ form, setForm ] = useState( EMPTY_FORM );
	const [ touched, setTouched ] = useState( { suffixes: false, ranges: false } );
	const [ serverErrors, setServerErrors ] = useState( { suffixes: [], ranges: [] } );
	const [ busy, setBusy ] = useState( false );
	const [ toggling, setToggling ] = useState( '' );
	const [ viewing, setViewing ] = useState( null );
	const suffixRef = useRef( null );
	const rangeRef = useRef( null );

	const verified = 'verified' === form.type;
	const parsed = verified ? parseBotTrust( form.suffixes, form.ranges, false ) : null;
	const shown = ( field ) => {
		if ( ! verified ) return [];
		const local = touched[ field ] ? parsed.errors.filter( ( e ) => e.field === field && 'wide_range' !== e.code ) : [];
		return local.length ? local : serverErrors[ field ];
	};
	const wideWarnings = verified ? parsed.errors.filter( ( e ) => 'wide_range' === e.code ) : [];
	const update = ( patch ) => {
		setForm( { ...form, ...patch } );
		setServerErrors( { suffixes: [], ranges: [] } );
	};

	const send = async ( signature, trust, confirmWide ) => {
		await api.post( '/firewall/bot-rules', {
			signature,
			type: form.type,
			trusted_suffixes: trust ? trust.suffixes : [],
			trusted_ranges: trust ? trust.ranges : [],
			confirm_wide: confirmWide || undefined,
			note: form.note.trim(),
		} );
	};

	const addBotRule = async () => {
		const signature = form.signature.trim();
		setTouched( { suffixes: true, ranges: true } );
		if ( ! signature ) {
			store.toast( __( 'Enter a user-agent signature to match.', 'loyal-security' ), 'warning' );
			return;
		}
		let trust = null;
		let confirmWide = false;
		if ( verified ) {
			if ( ! parsed.ok && ! parsed.confirmable ) {
				const first = parsed.errors[ 0 ];
				store.toast( first.message, 'error' );
				const target = 'ranges' === first.field ? rangeRef.current : suffixRef.current;
				if ( target ) target.focus();
				return;
			}
			if ( parsed.confirmable ) {
				const ok = await confirmAction(
					sprintf(
						/* translators: %s: the very wide IP ranges, as they will be stored, separated by commas. */
						__( 'Anyone inside these ranges who sends this bot name would be trusted: %s', 'loyal-security' ),
						wideWarnings.map( ( w ) => parseRange( w.input ).cidr ).join( ', ' )
					),
					{
						title: __( 'Trust a very wide range?', 'loyal-security' ),
						confirmLabel: __( 'Trust it anyway', 'loyal-security' ),
					}
				);
				if ( ! ok ) return;
				confirmWide = true;
			}
			trust = parseBotTrust( form.suffixes, form.ranges, confirmWide );
		}
		setBusy( true );
		try {
			await send( signature, trust, confirmWide );
			store.toast( __( 'Bot rule added.', 'loyal-security' ), 'success' );
			setForm( EMPTY_FORM );
			setTouched( { suffixes: false, ranges: false } );
			setServerErrors( { suffixes: [], ranges: [] } );
			reload();
		} catch ( e ) {
			const errs = e.data && Array.isArray( e.data.errors ) ? e.data.errors : [];
			setServerErrors( {
				suffixes: errs.filter( ( x ) => 'suffixes' === x.field ),
				ranges: errs.filter( ( x ) => 'ranges' === x.field ),
			} );
			store.toast( e.message, 'error' );
		} finally {
			setBusy( false );
		}
	};

	const toggleBotRule = async ( rule, enabled ) => {
		setToggling( rule.id );
		const prev = rules;
		setRules( rules.map( ( r ) => ( r.id === rule.id ? { ...r, enabled } : r ) ) );
		try {
			await api.post( '/firewall/bot-rules/toggle', { id: rule.id, enabled } );
		} catch ( e ) {
			setRules( prev );
			store.toast( e.message, 'error' );
		} finally {
			setToggling( '' );
		}
	};

	const removeBotRule = async ( rule ) => {
		if ( ! await confirmAction( sprintf( /* translators: %s: bot signature (user-agent text). */ __( 'Remove the bot rule for "%s"?', 'loyal-security' ), rule.signature ) ) ) return;
		try {
			await api.post( '/firewall/bot-rules/delete', { id: rule.id } );
			store.toast( __( 'Bot rule removed.', 'loyal-security' ), 'success' );
			reload();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		}
	};

	const stored = ( list, count ) => ( list.length
		? sprintf( /* translators: 1: number of entries, 2: the entries as they will be stored. */ __( 'Will be stored as (%1$s): %2$s', 'loyal-security' ), count, list.slice( 0, 6 ).join( ', ' ) + ( list.length > 6 ? ', …' : '' ) )
		: '' );

	return h( Fragment, null,
		h(
			Card,
			{ title: __( '📋 Bot Rules', 'loyal-security' ), actions: rules ? h( Badge, { tone: 'neutral' }, rules.length ) : null },
			h( 'p', { className: 'ts-hint', style: { marginTop: 0 } },
				__( 'Every trusted crawler and every bot you have blocked or added by hand, in one list. Built-in entries can be disabled but not removed; anything you add here can be fully removed.', 'loyal-security' )
			),
			h( 'div', { className: 'ts-banform ts-botform' },
				h( 'div', { className: 'ts-field' },
					labelWithHelp( __( 'Signature (UA substring)', 'loyal-security' ), 'ts-bot-signature', help.signature ),
					h( 'input', {
						id: 'ts-bot-signature', name: 'bot_signature', type: 'text', autoComplete: 'off',
						value: form.signature, placeholder: __( 'e.g. mycustombot', 'loyal-security' ),
						onChange: ( e ) => update( { signature: e.target.value } ),
					} )
				),
				h( 'div', { className: 'ts-field' },
					labelWithHelp( __( 'Type', 'loyal-security' ), 'ts-bot-type', help.type ),
					h( 'select', { id: 'ts-bot-type', name: 'bot_type', value: form.type, onChange: ( e ) => update( { type: e.target.value } ) },
						h( 'option', { value: 'verified' }, __( 'Verified / trusted', 'loyal-security' ) ),
						h( 'option', { value: 'blocked' }, __( 'Blocked', 'loyal-security' ) )
					)
				),
				verified && h( 'div', { className: 'ts-field' },
					labelWithHelp( __( 'Trusted DNS suffixes (optional)', 'loyal-security' ), 'ts-bot-suffixes', help.suffixes ),
					h( 'textarea', {
						id: 'ts-bot-suffixes', name: 'bot_trusted_suffixes', rows: 3, ref: suffixRef, spellCheck: false, autoComplete: 'off',
						value: form.suffixes, placeholder: 'googlebot.com\nsearch.msn.com',
						'aria-invalid': shown( 'suffixes' ).length ? 'true' : undefined,
						'aria-describedby': 'ts-bot-suffixes-msg',
						onChange: ( e ) => update( { suffixes: e.target.value } ),
						onBlur: () => setTouched( ( t ) => ( { ...t, suffixes: true } ) ),
					} ),
					fieldErrors( 'ts-bot-suffixes-msg', shown( 'suffixes' ) ),
					parsed && parsed.suffixes.length > 0 && 0 === shown( 'suffixes' ).length && h( 'p', { className: 'ts-hint' }, stored( parsed.suffixes, parsed.suffixes.length + '/' + MAX_SUFFIXES ) )
				),
				verified && h( 'div', { className: 'ts-field' },
					labelWithHelp( __( 'Trusted IP ranges (optional)', 'loyal-security' ), 'ts-bot-ranges', help.ranges ),
					h( 'textarea', {
						id: 'ts-bot-ranges', name: 'bot_trusted_ranges', rows: 3, ref: rangeRef, spellCheck: false, autoComplete: 'off',
						value: form.ranges, placeholder: '203.0.113.0/24\n2001:db8::/32',
						'aria-invalid': shown( 'ranges' ).length ? 'true' : undefined,
						'aria-describedby': 'ts-bot-ranges-msg',
						onChange: ( e ) => update( { ranges: e.target.value } ),
						onBlur: () => setTouched( ( t ) => ( { ...t, ranges: true } ) ),
					} ),
					fieldErrors( 'ts-bot-ranges-msg', shown( 'ranges' ) ),
					wideWarnings.length > 0 && 0 === shown( 'ranges' ).length && h( 'p', { className: 'ts-notice ts-notice--warning' }, wideWarnings.map( ( w ) => w.message ).join( ' ' ) ),
					parsed && parsed.ranges.length > 0 && 0 === shown( 'ranges' ).length && h( 'p', { className: 'ts-hint' }, stored( parsed.ranges, parsed.ranges.length + '/' + MAX_RANGES ) )
				),
				verified && h( 'p', { className: 'ts-hint ts-botform__span' },
					__( 'With neither a suffix nor an IP range this bot is still never blocked by the bot rules, but it does not earn the verified-bot rate tier, because nothing confirms the claim. With a suffix, a visitor is confirmed by reverse DNS in the background; with an IP range, at once. A rule that has a suffix or a range counts only for visitors who pass it: anyone else using the bot name is an ordinary visitor, also for the HTTP-client and SEO-crawler blocks.', 'loyal-security' )
				),
				h( 'div', { className: 'ts-field ts-botform__span' },
					labelWithHelp( __( 'Note (optional)', 'loyal-security' ), 'ts-bot-note', help.note ),
					h( 'input', {
						id: 'ts-bot-note', name: 'bot_note', type: 'text', value: form.note, autoComplete: 'off',
						placeholder: __( 'Why you added this', 'loyal-security' ),
						onChange: ( e ) => update( { note: e.target.value } ),
					} )
				),
				h( Button, { variant: 'primary', disabled: busy, onClick: addBotRule }, busy ? __( 'Adding…', 'loyal-security' ) : __( 'Add bot rule', 'loyal-security' ) )
			)
		),

		h(
			Card,
			{ id: 'ts-bot-sec-rules', title: __( 'All Bot Rules', 'loyal-security' ) },
			! rules
				? ( error ? h( LoadError, { message: error, onRetry: reload } ) : h( Spinner, null ) )
				: ( rules.length
					? h( 'div', { className: 'ts-table-wrap ts-botrules-wrap' }, h( 'table', { className: 'ts-table ts-botrules' },
						h( 'thead', null, h( 'tr', null,
							h( 'th', null, __( 'Signature', 'loyal-security' ) ),
							h( 'th', null, __( 'Type', 'loyal-security' ) ),
							h( 'th', null, __( 'Origin', 'loyal-security' ) ),
							h( 'th', null, __( 'Trusted suffix / ranges', 'loyal-security' ) ),
							h( 'th', null, __( 'Verified by', 'loyal-security' ) ),
							h( 'th', null, h( 'span', { className: 'ts-botrules__th' }, __( 'Rate limit', 'loyal-security' ), h( InfoTip, { help: help.rate, label: __( 'Rate limit', 'loyal-security' ) } ) ) ),
							h( 'th', null, __( 'Note', 'loyal-security' ) ),
							h( 'th', null, h( 'span', { className: 'ts-botrules__th' }, __( 'Enabled', 'loyal-security' ), h( InfoTip, { help: help.enabled, label: __( 'Enabled', 'loyal-security' ) } ) ) )
						) ),
						h( 'tbody', null, rules.map( ( r ) =>
							h( 'tr', { key: r.id },
								h( 'td', { 'data-label': __( 'Signature', 'loyal-security' ) }, h( 'code', null, r.signature ) ),
								h( 'td', { 'data-label': __( 'Type', 'loyal-security' ) }, h( Badge, { tone: 'verified' === r.type ? 'success' : 'danger' }, 'verified' === r.type ? __( 'Verified', 'loyal-security' ) : __( 'Blocked', 'loyal-security' ) ) ),
								h( 'td', { 'data-label': __( 'Origin', 'loyal-security' ) }, h( Badge, { tone: 'builtin' === r.origin ? 'neutral' : 'info' }, 'builtin' === r.origin ? __( 'Built-in', 'loyal-security' ) : __( 'Custom', 'loyal-security' ) ) ),
								h( 'td', { 'data-label': __( 'Trusted suffix / ranges', 'loyal-security' ), className: 'ts-botrules__trusted' }, h( BotTrustedCell, { rule: r, onView: setViewing } ) ),
								h( 'td', { 'data-label': __( 'Verified by', 'loyal-security' ) }, 'verified' === r.type ? h( BotVerifiedBy, { kind: r.verification } ) : '—' ),
								h( 'td', { 'data-label': __( 'Rate limit', 'loyal-security' ) }, 'verified' === r.type ? h( BotRateCell, { rule: r, onSaved: reload } ) : '—' ),
								h( 'td', { 'data-label': __( 'Note', 'loyal-security' ), className: 'ts-muted ts-botrules__note' }, r.note || '—' ),
								h( 'td', { 'data-label': __( 'Enabled', 'loyal-security' ) }, h( 'div', { className: 'ts-botrules__enabled' },
									h( Toggle, {
										checked: !! r.enabled,
										disabled: toggling === r.id,
										onChange: ( v ) => toggleBotRule( r, v ),
									} ),
									// Only a rule you added can be removed; a built-in one can only be switched off.
									'custom' === r.origin && h( Button, { variant: 'ghost', onClick: () => removeBotRule( r ) }, __( 'Remove', 'loyal-security' ) )
								) )
							)
						) )
					) )
					: h( EmptyState, { icon: '🤖', title: __( 'No bot rules', 'loyal-security' ), hint: __( 'Add one above.', 'loyal-security' ) } ) )
		),
		viewing && h( BotRangesModal, { rule: viewing, onClose: () => setViewing( null ) } )
	);
}

/**
 * The "Trusted suffix / ranges" cell: the DNS suffixes the bot is confirmed against (as text) and, when it has
 * IP ranges, a button that opens the list: the operator's published ranges for a built-in bot, the owner's own
 * for a custom rule.
 */
function BotTrustedCell( { rule, onView } ) {
	if ( 'verified' !== rule.type ) {
		return '—';
	}
	const suffixes = Array.isArray( rule.trusted_suffixes )
		? rule.trusted_suffixes
		: ( rule.trusted_suffix ? String( rule.trusted_suffix ).split( /\s*,\s*/ ).filter( Boolean ) : [] );
	const rangeCount = 'builtin' === rule.origin ? ( rule.range_count || 0 ) : ( rule.trusted_ranges || [] ).length;
	if ( ! suffixes.length && ! rangeCount ) {
		return h( 'span', { className: 'ts-muted' }, '—' );
	}
	return h( 'div', { className: 'ts-bottrust' },
		suffixes.length > 0 && h( 'span', { className: 'ts-bottrust__suffixes ts-muted' }, suffixes.join( ', ' ) ),
		rangeCount > 0 && h( 'button', {
			type: 'button',
			className: 'ts-bottrust__ranges',
			onClick: () => onView( rule ),
			'aria-haspopup': 'dialog',
			'aria-label': sprintf( /* translators: 1: number of IP ranges, 2: bot signature. */ __( 'View the %1$s IP ranges of %2$s', 'loyal-security' ), rangeCount, rule.signature ),
		}, sprintf( /* translators: %s: number of IP ranges. */ __( 'View ranges (%s)', 'loyal-security' ), rangeCount ) )
	);
}

/**
 * How a bot rule can be verified (REST `verification`): by the operator's published IP ranges
 * (instant), by forward-confirmed reverse DNS (background), both, or not at all.
 */
function BotVerifiedBy( { kind } ) {
	if ( 'range_dns' === kind ) {
		return h( Badge, { tone: 'success' }, __( 'IP ranges + DNS', 'loyal-security' ) );
	}
	if ( 'range' === kind ) {
		return h( Badge, { tone: 'success' }, __( 'IP ranges', 'loyal-security' ) );
	}
	if ( 'dns' === kind ) {
		return h( Badge, { tone: 'info' }, __( 'Reverse DNS', 'loyal-security' ) );
	}
	return h( Badge, { tone: 'neutral' }, __( 'Not verifiable', 'loyal-security' ) );
}

/**
 * Compact, inline requests/window editor for one bot rule's row in the Bot Rules table — saves
 * on blur, same as NumberRow, but two fields side by side since table cells are tight on space.
 * Shows a reset-to-default (↺) button only when this signature currently has a real override
 * (rule.rate_limit_custom), so the common case (everyone shares the default tier) stays clean.
 */
function BotRateCell( { rule, onSaved } ) {
	const store = useStore();
	const [ requests, setRequests ] = useState( String( rule.rate_limit_requests ) );
	const [ windowSec, setWindowSec ] = useState( String( rule.rate_limit_window ) );
	const [ busy, setBusy ] = useState( false );

	// Follow the stored numbers when they change from outside (a reload, a reset).
	useEffect( () => {
		setRequests( String( rule.rate_limit_requests ) );
		setWindowSec( String( rule.rate_limit_window ) );
	}, [ rule.rate_limit_requests, rule.rate_limit_window ] );

	const save = async () => {
		const req = Math.max( 1, parseInt( requests, 10 ) || 0 );
		const win = Math.max( 1, parseInt( windowSec, 10 ) || 0 );
		setRequests( String( req ) );
		setWindowSec( String( win ) );
		if ( req === rule.rate_limit_requests && win === rule.rate_limit_window ) {
			return; // No actual change — skip the round trip.
		}
		setBusy( true );
		try {
			await api.post( '/firewall/bot-rules/rate-limit', { signature: rule.signature, requests: req, window: win } );
			store.toast( sprintf( /* translators: %s: bot signature (user-agent text). */ __( 'Rate limit updated for %s.', 'loyal-security' ), rule.signature ), 'success' );
			onSaved();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( false );
		}
	};

	const resetToDefault = async () => {
		setBusy( true );
		try {
			await api.post( '/firewall/bot-rules/rate-limit', { signature: rule.signature, clear: true } );
			store.toast( sprintf( /* translators: %s: bot signature (user-agent text). */ __( 'Rate limit for %s reset to the shared default.', 'loyal-security' ), rule.signature ), 'success' );
			onSaved();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( false );
		}
	};

	return h( 'div', { className: 'ts-botrate' },
		h( 'input', {
			id: 'ts-bot-rate-req-' + rule.id, name: 'bot_rate_requests_' + rule.id, className: 'ts-botrate__req',
			type: 'number', min: '1', value: requests, disabled: busy,
			'aria-label': sprintf( /* translators: %s: bot signature (user-agent text). */ __( 'Requests allowed for %s', 'loyal-security' ), rule.signature ),
			onChange: ( e ) => setRequests( e.target.value ), onBlur: save,
			onKeyDown: ( e ) => { if ( 'Enter' === e.key ) e.target.blur(); },
		} ),
		h( 'span', { className: 'ts-muted ts-botrate__sep', 'aria-hidden': 'true' }, '/' ),
		h( 'input', {
			id: 'ts-bot-rate-win-' + rule.id, name: 'bot_rate_window_' + rule.id, className: 'ts-botrate__win',
			type: 'number', min: '1', value: windowSec, disabled: busy,
			'aria-label': sprintf( /* translators: %s: bot signature (user-agent text). */ __( 'Window in seconds for %s', 'loyal-security' ), rule.signature ),
			onChange: ( e ) => setWindowSec( e.target.value ), onBlur: save,
			onKeyDown: ( e ) => { if ( 'Enter' === e.key ) e.target.blur(); },
		} ),
		h( 'span', { className: 'ts-muted ts-botrate__unit' }, _x( 's', 'abbreviation for seconds', 'loyal-security' ) ),
		rule.rate_limit_custom && h( Button, {
			variant: 'ghost', disabled: busy, onClick: resetToDefault,
			title: __( 'Reset to the shared default tier', 'loyal-security' ),
		}, '↺' )
	);
}
