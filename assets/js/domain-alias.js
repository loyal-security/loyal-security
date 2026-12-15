/**
 * Pure helpers of the "add this as a domain alias" suggestion (no DOM, no WordPress globals, so they can be
 * tested on their own).
 */

/**
 * The suggestion still worth showing: the hosts PHP named, minus the ones already handled in this page load.
 *
 * @param {?{hosts: Array<{host: string}>}} data    `window.LoyalSecurity.domain_alias_suggestion`.
 * @param {Set<string>}                     handled Hosts added or dismissed.
 */
export function visibleSuggestion( data, handled ) {
	if ( ! data || ! Array.isArray( data.hosts ) ) return null;
	const hosts = data.hosts.filter( ( x ) => x && 'string' === typeof x.host && ! ( handled && handled.has( x.host ) ) );
	if ( ! hosts.length ) return null;
	return { ...data, hosts };
}

/** The domain aliases after adding hosts: the saved list plus the new ones, each once, in the order saved. */
export function mergeAliases( current, hosts ) {
	const list = Array.isArray( current ) ? current.slice() : [];
	hosts.forEach( ( x ) => { if ( ! list.includes( x ) ) list.push( x ); } );
	return list;
}

/** Whether a saved settings object holds the host as an alias (the list is cut at 50, so a save can drop the new one). */
export function wasAdded( saved, host ) {
	return !! saved && Array.isArray( saved.domain_aliases ) && saved.domain_aliases.includes( host );
}
