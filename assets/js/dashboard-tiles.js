/**
 * Dashboard counter tiles as links (Free 1.6.2): where each tile goes, and what a screen reader hears.
 *
 * Every destination is an existing screen reached by a hash route, so a tile is a real link (it can be opened in a new
 * tab, keyboard focus and Enter work, nothing needs a new endpoint). The pieces that need no DOM live here so they can
 * be tested.
 */
import { __, sprintf } from './i18n.js';

/**
 * The audit-log event types the "WAF blocks" counter adds up (every `waf.*` type the plugin writes). The Audit Log filters
 * by an exact comma-separated list of types, not by prefix, so the tile passes the list.
 */
export const WAF_EVENT_TYPES = [
	'waf.block', 'waf.vpatch', 'waf.bruteforce', 'waf.ddos', 'waf.ratelimit', 'waf.query_cardinality', 'waf.filter_cap',
	'waf.campaign_limit', 'waf.geo.block', 'waf.geo.escalation', 'waf.bot.block', 'waf.ban.added', 'waf.ban.refused', 'waf.ban.removed',
	'waf.patchgap.protected',
];

/** The audit event a failed sign-in is written as. */
export const FAILED_LOGIN_TYPE = 'auth.login.failed';

/** Tile key (as used by the Dashboard) -> the hash route it opens. */
export const TILE_ROUTES = {
	waf_blocks_24h: '#/logs?type=' + WAF_EVENT_TYPES.join( ',' ) + '&since_hours=24',
	active_bans: '#/firewall?view=bans',
	open_findings: '#/scanner',
	quarantined: '#/quarantine',
	failed_logins_24h: '#/logs?type=' + FAILED_LOGIN_TYPE + '&since_hours=24',
};

/** The hash a tile opens ('' for a tile that has no destination). A bare route name ("threatintel") is turned into "#/threatintel". */
export function tileHref( key ) {
	if ( Object.prototype.hasOwnProperty.call( TILE_ROUTES, key ) ) {
		return TILE_ROUTES[ key ];
	}
	return key ? '#/' + String( key ).replace( /^#?\/?/, '' ) : '';
}

/** "1755 Active bans, view them": the name a link tile has for a screen reader (the number and the label are read together). */
export function tileAriaLabel( value, label ) {
	return sprintf(
		/* translators: 1: the number on a dashboard tile, 2: the tile's name, e.g. "1755 Active bans, view them". */
		__( '%1$s %2$s, view them', 'loyal-security' ),
		value,
		label
	);
}

/** Does this hash ask the Firewall screen to bring the Active bans card into view? */
export function wantsBansCard( hash ) {
	const query = String( hash || '' ).split( '?' )[ 1 ] || '';
	return 'bans' === new URLSearchParams( query ).get( 'view' );
}
