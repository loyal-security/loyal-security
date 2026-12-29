/**
 * Small layout helpers shared by the Notifications tab files.
 */
import { h } from '../el.js';
import { Badge } from './ui.js';
import { __, sprintf } from '../i18n.js';

/** A stored number as it counts: the default when it is not one inside the bounds (Center::in_bounds()). */
const counts = ( value, fallback, min, max ) => {
	const n = null === value || '' === value ? NaN : Number( value );
	return n >= min && n <= max ? Math.trunc( n ) : fallback;
};
/** A submitted number as the server stores it: brought inside the bounds. */
const kept = ( value, min, max ) => Math.max( min, Math.min( max, Math.trunc( Number( value ) ) ) );

/**
 * What new numbers take from the two-factor alert and the attack surge alert, so that the save can ask first. Turning
 * the surge alert off is not in it: each screen asks about that in its own words.
 *
 * @param {Object} before The stored notification settings.
 * @param {Object} after  Those about to be stored.
 * @return {{factor:string[], surge:string[]}} One sentence each. The server emails the main recipient about all of them.
 */
export function weakened( before, after ) {
	const out = { factor: [], surge: [] };

	const tries = counts( before.factor_tries, 5, 3, 50 );
	const nextTries = kept( after.factor_tries, 3, 50 );
	if ( nextTries > tries ) {
		out.factor.push( sprintf( /* translators: 1: new number of wrong codes, 2: number before. */ __( 'The two-factor alert will need %1$s wrong codes instead of %2$s.', 'loyal-security' ), nextTries, tries ) );
	}
	const minutes = counts( before.factor_minutes, 15, 5, 60 );
	const nextMinutes = kept( after.factor_minutes, 5, 60 );
	if ( nextMinutes < minutes ) {
		out.factor.push( sprintf( /* translators: 1: new number of minutes, 2: number before. */ __( 'The wrong two-factor codes will have to come within %1$s minutes instead of %2$s.', 'loyal-security' ), nextMinutes, minutes ) );
	}

	const surge = counts( before.surge_threshold, 100, 0, 100000 );
	const nextSurge = kept( after.surge_threshold, 0, 100000 );
	// An alert that is off, or is being switched off, has nothing to weaken.
	if ( surge > 0 && nextSurge > 0 ) {
		if ( nextSurge > surge ) {
			out.surge.push( sprintf( /* translators: 1: new number of blocked attacks, 2: number before. */ __( 'The attack surge alert will need %1$s blocked attacks instead of %2$s.', 'loyal-security' ), nextSurge, surge ) );
		}
		const span = counts( before.surge_minutes, 60, 5, 1440 );
		const nextSpan = kept( after.surge_minutes, 5, 1440 );
		if ( nextSpan < span ) {
			out.surge.push( sprintf( /* translators: 1: new number of minutes, 2: number before. */ __( 'The attack surge alert will count attacks over %1$s minutes instead of %2$s.', 'loyal-security' ), nextSpan, span ) );
		}
	}
	return out;
}

export function SectionHeader( { title, badge } ) {
	return h(
		'div',
		{ className: 'ts-notif-section-head' },
		h( 'h3', { className: 'ts-notif-section-title' }, title ),
		badge && h( Badge, { tone: badge.tone }, badge.label )
	);
}

export function FieldRow( { label, hint, children, id } ) {
	return h(
		'div',
		{ className: 'ts-notif-field' },
		h(
			'label',
			{ className: 'ts-notif-field__label', htmlFor: id },
			label,
			hint && h( 'span', { className: 'ts-notif-field__hint' }, hint )
		),
		h( 'div', { className: 'ts-notif-field__control' }, children )
	);
}
