/**
 * The Bot Management card as clickable tiles (Free 1.6.2): what each tile shows and what its popup says. Pure functions over data the
 * Firewall screen already has (the bot rules, the firewall settings and /firewall/stats), so nothing new is requested; the popups are
 * read-only summaries and the changes still happen on the existing cards, one click away ("Open full settings").
 */
import { __, _n, sprintf } from './i18n.js';

/** Names listed in a popup before "and N more". */
export const TOP_NAMES = 5;

/** Where each tile's "Open full settings" goes: the id of an existing card, and whether it sits inside the Bot Management popup. */
export const SECTIONS = {
	trusted:   { id: 'ts-bot-sec-rules',     inModal: true },
	blocked:   { id: 'ts-bot-sec-rules',     inModal: true },
	verified:  { id: 'ts-bot-sec-verified',  inModal: true },
	faceted:   { id: 'ts-bot-sec-faceted',   inModal: true },
	campaigns: { id: 'ts-bot-sec-campaigns', inModal: true },
	ranges:    { id: 'ts-range-suggestions', inModal: false },
};

const num = ( v, fallback ) => {
	const n = Number( v );
	return Number.isFinite( n ) ? n : fallback;
};

/** The enabled rules of one type ('verified' = trusted crawler, 'blocked'). */
export function enabledRules( rules, type ) {
	return ( Array.isArray( rules ) ? rules : [] ).filter( ( r ) => r && type === r.type && r.enabled );
}

/** The first few signatures of a rule list, as text, plus how many more there are. */
export function topNames( list, limit = TOP_NAMES ) {
	const names = list.map( ( r ) => String( r.signature || '' ) ).filter( ( s ) => '' !== s );
	return { names: names.slice( 0, limit ), more: Math.max( 0, names.length - limit ) };
}

/** Events of the given types in the last 7 days (/firewall/stats by_type), or null when the stats are not loaded. */
export function eventCount( stats, types ) {
	if ( ! stats || ! Array.isArray( stats.by_type ) ) return null;
	return stats.by_type.filter( ( r ) => r && types.includes( r.event_type ) ).reduce( ( sum, r ) => sum + num( r.c, 0 ), 0 );
}

/** How many ranges the firewall suggests banning now (the Suggested range bans card), or null when unknown. */
export function rangeCount( stats ) {
	const s = stats && stats.range_suggestions;
	return s && Array.isArray( s.items ) ? s.items.length : null;
}

const onOff = ( on ) => ( on ? __( 'On', 'loyal-security' ) : __( 'Off', 'loyal-security' ) );

/**
 * The tiles, in order. `value` is the big figure; `state` drives the colour only ('ok', 'off', 'warn', 'neutral'); it is never the only
 * cue (the text says the same).
 *
 * @param {{rules:?Array, settings:?Object, stats:?Object}} ctx What the Firewall screen has loaded (any part may be null).
 * @return {Array<{key:string,icon:string,label:string,value:string,state:string,hint:string}>}
 */
export function shapeTiles( ctx ) {
	const { rules, settings, stats } = ctx || {};
	const tiles = [];
	const loadedRules = Array.isArray( rules );

	const trusted = enabledRules( rules, 'verified' ).length;
	tiles.push( { key: 'trusted', icon: '✅', label: __( 'Trusted crawlers', 'loyal-security' ), value: loadedRules ? String( trusted ) : '…', state: 'ok', hint: __( 'Allowed bots', 'loyal-security' ) } );

	const blocked = enabledRules( rules, 'blocked' ).length;
	tiles.push( { key: 'blocked', icon: '🚫', label: __( 'Blocked signatures', 'loyal-security' ), value: loadedRules ? String( blocked ) : '…', state: 'neutral', hint: __( 'Rules you block', 'loyal-security' ) } );

	const verifiedOn = settings ? false !== settings.bot_verify_enabled : null;
	tiles.push( { key: 'verified', icon: '🔎', label: __( 'Verified bots', 'loyal-security' ), value: null === verifiedOn ? '…' : onOff( verifiedOn ), state: null === verifiedOn ? 'neutral' : ( verifiedOn ? 'ok' : 'off' ), hint: __( 'Higher rate tier', 'loyal-security' ) } );

	const facetedOn = settings ? false !== settings.query_cardinality_enabled : null;
	tiles.push( { key: 'faceted', icon: '🧩', label: __( 'Faceted-search protection', 'loyal-security' ), value: null === facetedOn ? '…' : onOff( facetedOn ), state: null === facetedOn ? 'neutral' : ( facetedOn ? 'ok' : 'off' ), hint: __( 'Filter abuse', 'loyal-security' ) } );

	const watchOn = settings ? false !== settings.campaign_watch_enabled : null;
	tiles.push( { key: 'campaigns', icon: '🕸️', label: __( 'Filter campaigns', 'loyal-security' ), value: null === watchOn ? '…' : onOff( watchOn ), state: null === watchOn ? 'neutral' : ( watchOn ? 'ok' : 'off' ), hint: __( 'Watching', 'loyal-security' ) } );

	// Only when the firewall has something to suggest: a quiet tile for "0" would be noise.
	const ranges = rangeCount( stats );
	if ( ranges && ranges > 0 ) {
		tiles.push( { key: 'ranges', icon: '🌐', label: __( 'Suggested range bans', 'loyal-security' ), value: String( ranges ), state: 'warn', hint: __( 'To review', 'loyal-security' ) } );
	}
	return tiles;
}

/** The accessible name of a tile button: "Trusted crawlers: 62. Open details." */
export function tileAriaLabel( tile ) {
	return sprintf(
		/* translators: 1: the name of a Bot Management tile, 2: its figure or state, e.g. "Trusted crawlers: 62. Open details." */
		__( '%1$s: %2$s. Open details.', 'loyal-security' ),
		tile.label,
		tile.value
	);
}

const fewMore = ( more ) => ( more > 0 ? sprintf( /* translators: %s: number of further entries not listed. */ __( 'and %s more', 'loyal-security' ), more ) : '' );

/** "Last 7 days: 12" or an honest "no data yet" line. */
const sevenDays = ( count ) => ( null === count ? __( 'not available yet', 'loyal-security' ) : String( count ) );

/**
 * What a popup shows: a title, rows of label and value, an optional list of names, a note and the destination of "Open full settings".
 *
 * @param {string} key  Tile key.
 * @param {{rules:?Array, settings:?Object, stats:?Object}} ctx What the Firewall screen has loaded.
 * @return {{title:string, rows:Array<[string,string]>, names:string[], more:string, note:string, link:string}}
 */
export function shapePopup( key, ctx ) {
	const { rules, settings, stats } = ctx || {};
	const s = settings || {};
	const out = { title: '', rows: [], names: [], more: '', note: '', link: __( 'Open full settings', 'loyal-security' ) };

	switch ( key ) {
		case 'trusted': {
			const list = enabledRules( rules, 'verified' );
			const top = topNames( list );
			out.title = __( 'Trusted crawlers', 'loyal-security' );
			out.rows = [ [ __( 'Trusted crawlers on', 'loyal-security' ), String( list.length ) ] ];
			out.names = top.names;
			out.more = fewMore( top.more );
			out.note = __( 'A crawler is trusted when its address is confirmed as the one its operator publishes. Trusted crawlers are never blocked as bots.', 'loyal-security' );
			out.link = __( 'Open the bot rules', 'loyal-security' );
			break;
		}
		case 'blocked': {
			const list = enabledRules( rules, 'blocked' );
			const top = topNames( list );
			out.title = __( 'Blocked signatures', 'loyal-security' );
			out.rows = [
				[ __( 'Blocked signatures on', 'loyal-security' ), String( list.length ) ],
				[ __( 'Block generic HTTP clients', 'loyal-security' ), onOff( !! s.block_http_clients ) ],
				[ __( 'Block SEO crawlers', 'loyal-security' ), onOff( !! s.block_seo_crawlers ) ],
				[ __( 'Bot requests blocked, last 7 days', 'loyal-security' ), sevenDays( eventCount( stats, [ 'waf.bot.block' ] ) ) ],
			];
			out.names = top.names;
			out.more = fewMore( top.more );
			out.note = __( 'Vulnerability scanners and attack tools are always blocked; the signatures here are the ones added on top.', 'loyal-security' );
			out.link = __( 'Open the bot rules', 'loyal-security' );
			break;
		}
		case 'verified': {
			const on = false !== s.bot_verify_enabled;
			out.title = __( 'Verified bots', 'loyal-security' );
			out.rows = [ [ __( 'Verified-bot rate tier', 'loyal-security' ), onOff( on ) ] ];
			if ( on ) {
				out.rows.push(
					[ __( 'Request limit', 'loyal-security' ), sprintf( /* translators: 1: number of requests, 2: number of seconds. */ __( '%1$s requests per %2$s seconds', 'loyal-security' ), num( s.bot_verify_requests, 600 ), num( s.bot_verify_window, 60 ) ) ],
					[ __( 'Re-verified after', 'loyal-security' ), sprintf( /* translators: %s: number of days. */ _n( '%s day', '%s days', num( s.bot_verify_ttl_days, 30 ), 'loyal-security' ), num( s.bot_verify_ttl_days, 30 ) ) ]
				);
			}
			out.rows.push( [ __( 'Crawlers that can be verified', 'loyal-security' ), String( enabledRules( rules, 'verified' ).length ) ] );
			out.note = on
				? __( 'A request that claims to be a known crawler gets this higher limit only when its address proves it. The number of verified visits is not counted separately.', 'loyal-security' )
				: __( 'Known crawlers are still never blocked as bots; they just get no extra rate allowance.', 'loyal-security' );
			break;
		}
		case 'faceted': {
			const on = false !== s.query_cardinality_enabled;
			const capOn = false !== s.filter_cap_enabled;
			out.title = __( 'Faceted-search abuse protection', 'loyal-security' );
			out.rows = [ [ __( 'Protection', 'loyal-security' ), onOff( on ) ] ];
			if ( on ) {
				out.rows.push( [ __( 'Blocks after', 'loyal-security' ), sprintf( /* translators: 1: number of filter combinations, 2: number of seconds. */ __( '%1$s different filter combinations in %2$s seconds', 'loyal-security' ), num( s.query_cardinality_max, 120 ), num( s.query_cardinality_window, 600 ) ) ] );
			}
			out.rows.push( [ __( 'Filter cap', 'loyal-security' ), capOn ? sprintf( /* translators: %s: number of filters. */ __( 'On, %s filters per page view', 'loyal-security' ), num( s.filter_cap_max, 24 ) ) : onOff( false ) ] );
			out.rows.push( [ __( 'Blocked, last 7 days', 'loyal-security' ), sevenDays( eventCount( stats, [ 'waf.query_cardinality', 'waf.filter_cap' ] ) ) ] );
			out.note = __( 'Catches a bot that walks every filter combination of a shop or archive page. Normal browsing stays well below the limits.', 'loyal-security' );
			break;
		}
		case 'campaigns': {
			const on = false !== s.campaign_watch_enabled;
			out.title = __( 'Filter campaigns', 'loyal-security' );
			out.rows = [
				[ __( 'Watching filtered pages', 'loyal-security' ), onOff( on ) ],
				[ __( 'Page views limited, last 7 days', 'loyal-security' ), sevenDays( eventCount( stats, [ 'waf.campaign_limit' ] ) ) ],
			];
			out.note = __( 'A campaign is many addresses asking for the same filtered page. The rules here give the visitors who are not signed in one shared budget for that page.', 'loyal-security' );
			break;
		}
		case 'ranges': {
			const items = stats && stats.range_suggestions && Array.isArray( stats.range_suggestions.items ) ? stats.range_suggestions.items : [];
			const names = items.map( ( it ) => String( it && it.range ? it.range : '' ) ).filter( ( r ) => '' !== r );
			out.title = __( 'Suggested range bans', 'loyal-security' );
			out.rows = [ [ __( 'Ranges to review', 'loyal-security' ), String( items.length ) ] ];
			out.names = names.slice( 0, TOP_NAMES );
			out.more = fewMore( Math.max( 0, names.length - TOP_NAMES ) );
			out.note = __( 'A range is suggested when many of its addresses were refused. Nothing is banned until you choose to.', 'loyal-security' );
			out.link = __( 'Show the suggestions', 'loyal-security' );
			break;
		}
		default:
			break;
	}
	return out;
}

/**
 * The live campaign figures for the Filter campaigns popup, from GET /firewall/campaigns (an existing, read-only request).
 * Only a rule that is switched on (mode "enforce") and has not ended counts as in force; the others are counted apart.
 *
 * @param {*} data The response.
 * @return {{inForce:number, shadow:number, proposed:number, paused:number, pages:number}}
 */
export function campaignSummary( data ) {
	const rules = data && Array.isArray( data.rules ) ? data.rules.filter( ( r ) => r && ! r.ended ) : [];
	const count = ( mode ) => rules.filter( ( r ) => mode === r.mode ).length;
	return {
		inForce: count( 'enforce' ),
		shadow: count( 'shadow' ),
		proposed: count( 'proposed' ),
		paused: count( 'paused' ),
		pages: data && Array.isArray( data.families ) ? data.families.length : 0,
	};
}
