/**
 * Plain-language help for every setting, so a non-expert can *decide*.
 *
 * Each entry answers three questions in lay terms:
 *   what — what the setting actually controls.
 *   on   — what happens when it's enabled / set (the protective effect).
 *   off  — how leaving it off or misconfigured can be abused by an attacker (the risk).
 *
 * Keys are `<moduleId>.<settingKey>` (e.g. `firewall.threshold`). The Hardening panel also
 * looks up its wp-config constants here by `hardening.<CONSTANT>`. Unknown keys simply get
 * no icon — add an entry to document a new setting.
 */

import { __ } from './i18n.js';
export const SETTINGS_HELP = {
	/* ----------------------------------------------------------------- Firewall (WAF). */
	'firewall.enabled': {
		what: __( 'The Web Application Firewall — inspects every incoming request for attack patterns before WordPress handles it.', 'loyal-security' ),
		on: __( 'Malicious requests (SQL injection, cross-site scripting, file inclusion, etc.) are detected and blocked.', 'loyal-security' ),
		off: __( 'Your site has no request filtering. Known exploit attempts reach WordPress and your plugins directly.', 'loyal-security' ),
	},
	'firewall.detection_only': {
		what: __( 'A “monitor but don’t block” mode for the firewall.', 'loyal-security' ),
		scope: __( 'The firewall’s request inspection, rate limits and DDoS burst shield record what they detect instead of blocking. This includes the bot signatures you block yourself, in Standard and Optimized Mode alike. Addresses that are already on the ban list stay blocked. With Loyal Security Pro, Sentinel queues what it would block for your approval instead of blocking it, and a country blocked after repeated failed sign-ins is only recorded. A bot rule or ban you have pushed to Cloudflare is enforced by Cloudflare and still blocks. Sign-in lockouts and honeypot bans are separate protections and still apply.', 'loyal-security' ),
		on: __( 'Attacks are logged but allowed through — useful for a few days to confirm the firewall isn’t blocking real visitors before you trust it.', 'loyal-security' ),
		off: __( 'Normal protection: detected attacks are actually blocked. This is the recommended setting for a live site.', 'loyal-security' ),
	},
	'firewall.threshold': {
		what: __( 'The anomaly-score limit. Each suspicious pattern in a request adds points; the request is blocked once the total reaches this number.', 'loyal-security' ),
		on: __( 'A lower number is stricter (blocks sooner); a higher number is more lenient. 12 is a balanced default.', 'loyal-security' ),
		off: __( 'Set too high and real attacks slip under the bar; set too low and legitimate requests may be blocked (false positives).', 'loyal-security' ),
	},
	'firewall.block_status': {
		what: __( 'The HTTP status code returned to a blocked request (e.g. 403 Forbidden).', 'loyal-security' ),
		on: __( '403 is standard for “blocked”. Some operators use 406 or 444 to give scanners less information.', 'loyal-security' ),
		off: __( 'A misleading code can confuse legitimate tools or, conversely, tell an attacker exactly what stopped them.', 'loyal-security' ),
	},
	'firewall.whitelist_admins': {
		what: __( 'Skips the heuristic firewall checks for logged-in administrators.', 'loyal-security' ),
		on: __( 'Prevents the firewall from ever blocking a trusted admin doing legitimate work (active IP bans still apply to everyone).', 'loyal-security' ),
		off: __( 'Admins are subject to the same rules — safer, but a power user pasting code/SQL into a legitimate field could trip a block.', 'loyal-security' ),
	},
	'firewall.trust_proxy': {
		what: __( 'Whether to read the visitor’s real IP from proxy headers (X-Forwarded-For) instead of the direct connection.', 'loyal-security' ),
		on: __( 'Required when you sit behind Cloudflare, a load balancer, or a reverse proxy — otherwise every visitor looks like the proxy’s IP.', 'loyal-security' ),
		off: __( 'If you ARE behind a proxy and leave this off, bans and rate-limits apply to the wrong IP. If you are NOT behind a trusted proxy, turning this on lets attackers spoof their IP via a forged header.', 'loyal-security' ),
	},
	'firewall.trusted_proxies': {
		what: __( 'The list of proxy/CDN IP addresses (or CIDR ranges) you actually trust to set the X-Forwarded-For header.', 'loyal-security' ),
		on: __( 'Only these sources are believed when resolving the real client IP, so the header can’t be spoofed by random visitors.', 'loyal-security' ),
		off: __( 'Empty + “trust proxy” on means any client can forge their IP and evade bans. Fill in your CDN/load-balancer ranges.', 'loyal-security' ),
	},
	'firewall.trust_cloudflare': {
		what: __( 'Reads the visitor’s real IP from Cloudflare’s CF-Connecting-IP header, but only when the request comes from one of Cloudflare’s published addresses (bundled with the plugin).', 'loyal-security' ),
		on: __( 'Sites behind Cloudflare see real visitor addresses with no setup. Sites not behind Cloudflare are unaffected: their visitors never connect from Cloudflare’s addresses. Cloudflare addresses are also never banned or allowlisted.', 'loyal-security' ),
		off: __( 'Behind Cloudflare, every visitor looks like a Cloudflare address, so bans, rate limits and logs use the wrong IP unless you add Cloudflare’s ranges under Trusted proxies yourself.', 'loyal-security' ),
	},
	'firewall.disabled_rules': {
		what: __( 'Firewall signature IDs you have explicitly switched off.', 'loyal-security' ),
		on: __( 'Use this to silence a specific rule that causes a false positive on your site.', 'loyal-security' ),
		off: __( 'Every disabled rule is a gap. Remove an ID here once the underlying false positive is fixed to restore full coverage.', 'loyal-security' ),
	},
	'firewall.allow_params': {
		what: __( 'Request parameter names that are exempt from inspection (allow-listed).', 'loyal-security' ),
		on: __( 'Handy when a legitimate field (e.g. a code editor or rich-text body) naturally contains characters the firewall flags.', 'loyal-security' ),
		off: __( 'Anything listed here is a blind spot — an attacker who knows the parameter name can smuggle a payload through it. Keep this list short.', 'loyal-security' ),
	},
	'firewall.rate_limit_enabled': {
		what: __( 'Caps how many requests a single IP can make in a time window.', 'loyal-security' ),
		on: __( 'Throttles scrapers, scanners, and credential-stuffing tools that hammer the site rapidly.', 'loyal-security' ),
		off: __( 'A single IP can send unlimited requests, enabling aggressive scanning, content scraping, and login brute-forcing.', 'loyal-security' ),
	},
	'firewall.filter_cap_enabled': {
		what: __( 'Refuses a page view that asks for more filters at once than the number below, such as ?filter_color=red,blue&filter_size=m (3 filters).', 'loyal-security' ),
		scope: __( 'Only page views with a query string count. Form posts, checkout, cart actions, AJAX, the REST API, this server’s own requests and signed-in users are never capped. It does not care how many addresses a bot uses, so it still works against a bot that rotates through thousands of them.', 'loyal-security' ),
		on: __( 'A bot asking for long filter lists gets a short “Too many filters” page that links back to the page without filters. A real shopper only sees it after ticking more boxes than the cap allows.', 'loyal-security' ),
		off: __( 'Page views can ask for any number of filters. A bot walking every filter combination from many addresses can keep your server busy building filtered product lists.', 'loyal-security' ),
	},
	'firewall.filter_cap_max': {
		what: __( 'The most filters one page view may ask for. Each value counts: ?filter_color=red,blue counts as 2.', 'loyal-security' ),
		on: __( 'The card shows what your visitors really used over the last 14 days and suggests a value once there is enough history. Between 4 and 500.', 'loyal-security' ),
		off: __( 'Too low and shoppers who tick many boxes see the “Too many filters” page; too high and a bot can still ask for long lists.', 'loyal-security' ),
	},
	'firewall.response_scaling_enabled': {
		what: __( 'When the burst shield trips for an address and real customers are probably behind it (a signed-in visit, an order, or a verified crawler was seen from it), the address is slowed down for a while instead of banned.', 'loyal-security' ),
		on: __( 'A shop’s customers behind an office or a mobile network are not locked out by one busy visitor. A burst far beyond the limit is still banned.', 'loyal-security' ),
		off: __( 'Every burst is banned, whoever else is behind the address.', 'loyal-security' ),
	},
	'firewall.throttle_requests': {
		what: __( 'How many requests a minute an address may make while it is slowed down.', 'loyal-security' ),
		on: __( 'Lower is stricter. Past this the address gets a “too many requests” answer until the minute ends.', 'loyal-security' ),
		off: __( 'Too low and a real customer is slowed down more than needed; too high and a flood is let through.', 'loyal-security' ),
	},
	'firewall.throttle_minutes': {
		what: __( 'How long an address stays slowed down.', 'loyal-security' ),
		on: __( 'Between 1 and 240 minutes.', 'loyal-security' ),
		off: __( 'Too long keeps a customer slowed down after the burst is over.', 'loyal-security' ),
	},
	'firewall.ddos_hard_multiplier': {
		what: __( 'A flood this many times the burst limit is banned whoever is behind the address, because it threatens the site itself.', 'loyal-security' ),
		on: __( 'Between 2 and 10 times.', 'loyal-security' ),
		off: __( 'Too high lets a large flood be only slowed down.', 'loyal-security' ),
	},
	'firewall.challenge_mode': {
		what: __( 'For a burst from an address real visitors may be behind (but not clearly enough to slow it down), the next page view can ask the browser to prove itself for a second instead of banning the address.', 'loyal-security' ),
		on: __( 'Off keeps the ban as before. Count only changes nothing and records what the check would have done. On asks the check; a script that never runs it is banned when the burst grows to the “ban anyway” multiple.', 'loyal-security' ),
		off: __( 'Page views only: API calls, feeds, sitemaps and sign-in are never asked, they are slowed down instead.', 'loyal-security' ),
	},
	'firewall.impact_medium': {
		what: __( 'The score (0 to 100) from which an address is asked the browser check instead of being banned.', 'loyal-security' ),
		on: __( 'Between 10 and 90 (35 by default). The score adds up what the firewall has seen behind the address: a signed-in visitor, several signed-in users, an order, a verified crawler. A signed-in visitor on their own does not reach it; an order from the address or several signed-in users do.', 'loyal-security' ),
		off: __( 'Too low and an address with almost nothing known about it is asked; too high and the check is rarely asked.', 'loyal-security' ),
	},
	'firewall.checkout_guard_mode': {
		what: __( 'Checkout protection for WooCommerce, against card testing. Watch only records what would have been paused and affects no shopper.', 'loyal-security' ),
		on: __( 'On pauses card checkout for an address that looks like it is testing cards, and can ask guests and customers who have not paid before to pass a browser check during a shop-wide run. Look at the counts on the Firewall screen first, and add your proxies under Trusted proxies.', 'loyal-security' ),
		off: __( 'Off counts nothing and refuses nothing.', 'loyal-security' ),
	},
	'firewall.login_stuffing_mode': {
		what: __( 'Watches for password guessing spread over many addresses, on the WordPress sign-in screen and the WooCommerce My Account sign-in. Watch only records it and asks nobody anything.', 'loyal-security' ),
		on: __( 'On asks for verification for a while (the CAPTCHA, or a short automatic browser check) when one account or the whole site is being guessed at. No account is locked.', 'loyal-security' ),
		off: __( 'Off counts nothing and asks nothing.', 'loyal-security' ),
	},
	'firewall.rate_limit_requests': {
		what: __( 'The maximum number of requests allowed per IP within the rate-limit window.', 'loyal-security' ),
		on: __( 'Lower is stricter. 240 per window suits a normal browsing visitor.', 'loyal-security' ),
		off: __( 'Too high lets abuse through; too low can throttle legitimate users on shared/office IPs.', 'loyal-security' ),
	},
	'firewall.rate_limit_window': {
		what: __( 'The length of the rate-limit window, in seconds.', 'loyal-security' ),
		on: __( 'The request cap is counted over this many seconds (e.g. 240 requests per 60 seconds).', 'loyal-security' ),
		off: __( 'A very long window can lock out a busy legitimate user; a very short one weakens the limit.', 'loyal-security' ),
	},
	'firewall.bruteforce_max': {
		what: __( 'How many failed logins from one IP are allowed before it is locked out.', 'loyal-security' ),
		on: __( 'A low number (e.g. 5) stops password-guessing attacks quickly.', 'loyal-security' ),
		off: __( 'Set too high and attackers get many guesses; too low and a forgetful real user gets locked out.', 'loyal-security' ),
	},
	'firewall.bruteforce_window': {
		what: __( 'The time window (seconds) over which failed logins are counted.', 'loyal-security' ),
		on: __( 'Failures within this window add up toward the lockout threshold.', 'loyal-security' ),
		off: __( 'A long window is stricter (failures “remembered” longer); too short lets attackers reset their count by waiting.', 'loyal-security' ),
	},
	'firewall.bruteforce_lockout': {
		what: __( 'How long (seconds) an IP is locked out after too many failed logins.', 'loyal-security' ),
		on: __( 'A longer lockout (e.g. 1800 = 30 min) makes brute-forcing impractically slow.', 'loyal-security' ),
		off: __( 'A very short lockout barely slows an attacker; a very long one inconveniences a locked-out legitimate user.', 'loyal-security' ),
	},
	'firewall.ddos_enabled': {
		what: __( 'A burst shield that detects sudden floods of requests from one source.', 'loyal-security' ),
		on: __( 'Temporarily bans IPs that spike far above normal traffic, absorbing small denial-of-service bursts.', 'loyal-security' ),
		off: __( 'A single source can flood the site with a rapid burst and degrade performance for everyone.', 'loyal-security' ),
	},
	'firewall.ddos_burst': {
		what: __( 'The number of requests in the burst window that triggers the DDoS shield.', 'loyal-security' ),
		on: __( 'Crossing this many requests in the burst window flags the IP as a flood.', 'loyal-security' ),
		off: __( 'Too high misses real floods; too low may ban legitimate spikes (e.g. a page with many assets).', 'loyal-security' ),
	},
	'firewall.ddos_window': {
		what: __( 'The burst-detection window, in seconds.', 'loyal-security' ),
		on: __( 'Requests are counted over this short window to spot a flood.', 'loyal-security' ),
		off: __( 'Tune together with the burst count — a mismatched window makes the shield too twitchy or too slow.', 'loyal-security' ),
	},
	'firewall.ddos_ban': {
		what: __( 'How long (seconds) a flood source is banned.', 'loyal-security' ),
		on: __( 'A longer ban keeps an attacking IP out while the burst subsides.', 'loyal-security' ),
		off: __( 'Too short and the flood resumes immediately; too long risks holding a legitimate spike IP.', 'loyal-security' ),
	},
	'firewall.ddos_escalation_multiplier': {
		what: __( 'How much longer each repeat flood ban is than the one before it.', 'loyal-security' ),
		on: __( 'A source that floods again within the memory window is banned for this many times longer, up to the cap.', 'loyal-security' ),
		off: __( 'Set to 1 to keep every ban the same length instead of escalating.', 'loyal-security' ),
	},
	'firewall.ddos_escalation_cap': {
		what: __( 'The longest (seconds) an escalating flood ban can ever reach.', 'loyal-security' ),
		on: __( 'Escalation stops growing the ban once it hits this ceiling.', 'loyal-security' ),
		off: __( 'Keep it reasonable so a legitimate IP caught once is never banned for an excessive time.', 'loyal-security' ),
	},
	'firewall.webserver_ban': {
		what: __( 'Copies active bans into the web server configuration (.htaccess on Apache/LiteSpeed; an include-ready file on nginx).', 'loyal-security' ),
		on: __( 'Banned addresses are refused by the web server itself, before WordPress loads, so a flood from a banned address costs no PHP worker.', 'loyal-security' ),
		off: __( 'Bans are still enforced, but inside PHP, so each banned request still occupies a PHP worker briefly. Has no effect behind a CDN or proxy, where the web server only sees the CDN.', 'loyal-security' ),
	},
	'firewall.ddos_escalation_window': {
		what: __( 'How far back (seconds) past floods still count as repeat offenses.', 'loyal-security' ),
		on: __( 'Floods within this window compound the ban length; older ones age out and stop escalating the next.', 'loyal-security' ),
		off: __( 'A shorter memory forgives occasional spikes sooner; a longer one punishes persistent attackers harder.', 'loyal-security' ),
	},
	'firewall.block_empty_ua': {
		what: __( 'Blocks requests that send no User-Agent (browser identity) string.', 'loyal-security' ),
		on: __( 'Filters out lazy bots and scripts, most of which omit a User-Agent.', 'loyal-security' ),
		off: __( 'Leaving it off (default) avoids blocking rare legitimate tools/monitors that don’t set a User-Agent.', 'loyal-security' ),
	},
	'firewall.block_http_clients': {
		what: __( 'Also blocks generic HTTP libraries: curl, python-requests, Go-http-client and WinHTTP.', 'loyal-security' ),
		on: __( 'Turns away simple scripts that do not bother to disguise themselves.', 'loyal-security' ),
		off: __( 'Leaving it off (default) keeps payment webhooks, shipping/accounting integrations, uptime checks and server cron jobs working; many of them use these clients.', 'loyal-security' ),
	},
	'firewall.block_seo_crawlers': {
		what: __( 'Also blocks SEO and backlink crawlers: AhrefsBot, SemrushBot, MJ12bot, DotBot, PetalBot and MegaIndex.', 'loyal-security' ),
		on: __( 'Saves bandwidth on sites that do not use these tools.', 'loyal-security' ),
		off: __( 'Leaving it off (default) lets SEO tools you run on your own site crawl it, and keeps Petal Search indexing it.', 'loyal-security' ),
	},
	'firewall.custom_bad_agents': {
		what: __( 'Extra User-Agent substrings to block (one per line), on top of the built-in bad-bot list.', 'loyal-security' ),
		on: __( 'Add the signatures of bots/scrapers you specifically want to keep out.', 'loyal-security' ),
		off: __( 'Only the built-in list applies. A niche scraper hitting your site won’t be blocked until you add it here.', 'loyal-security' ),
	},
	'firewall.geo_mode': {
		what: __( 'Country-based access control: off, allow-list only, or block-list. Countries come from your CDN’s header when the request really came through it (Cloudflare, or a trusted proxy), otherwise from the IP-to-country table bundled with the plugin: IP Geolocation by DB-IP (db-ip.com, CC BY 4.0), updated with each release. No outside service is contacted.', 'loyal-security' ),
		on: __( '“allow” lets in only the countries you list; “block” keeps out the countries you list. Addresses with no known country (private networks, unallocated ranges) are never blocked.', 'loyal-security' ),
		off: __( '“off” means no geographic filtering. Misconfiguring “allow” with an empty list can lock out your whole audience — set the countries first.', 'loyal-security' ),
	},
	'firewall.geo_credit_on_block_page': {
		what: __( 'Adds a small “IP Geolocation by DB-IP” link to the page a visitor sees when a country rule blocks them.', 'loyal-security' ),
		on: __( 'Country rules use the free DB-IP Lite data bundled with the plugin (CC BY 4.0). DB-IP asks sites that use it for a link back on pages that use its results; turning this on gives that credit on your public block page.', 'loyal-security' ),
		off: __( 'Off by default, because plugins may not add credit links to your public site without your consent. The Loyal Security admin screens always show the credit.', 'loyal-security' ),
	},
	'firewall.geo_countries': {
		what: __( 'The list of two-letter country codes the geo rule applies to.', 'loyal-security' ),
		on: __( 'Works with the geo mode above to allow or block these countries.', 'loyal-security' ),
		off: __( 'An empty list with mode “allow” blocks everyone; with mode “block” it blocks no one. Always pair this with the mode.', 'loyal-security' ),
	},
	'firewall.virtual_patching': {
		what: __( 'Shields known-vulnerable third-party plugins/themes with targeted rules until you can update them.', 'loyal-security' ),
		on: __( 'Blocks requests matching published exploits even before the vendor’s patch is installed.', 'loyal-security' ),
		off: __( 'A site running an outdated, vulnerable plugin is exposed to its public exploit until the plugin itself is updated.', 'loyal-security' ),
	},

	/* --------------------------------------------------------------------- Hardening. */
	'hardening.enabled': {
		what: __( 'The hardening module — removes WordPress’s riskier default behaviours and information leaks.', 'loyal-security' ),
		on: __( 'Applies the runtime protections below (version hiding, XML-RPC, REST limits, etc.).', 'loyal-security' ),
		off: __( 'WordPress runs with its permissive defaults, exposing more surface for reconnaissance and attack.', 'loyal-security' ),
	},
	'hardening.obfuscate_version': {
		what: __( 'Hides the WordPress version from your public pages: removes the generator tag and replaces each asset’s ?ver= with a short hash unique to this site (wp-admin is left as it is).', 'loyal-security' ),
		on: __( 'Bots can’t read your versions from the page source. Updates still reach visitors and CDNs straight away, because a new version gives a new hash. A determined scanner can still identify a version by fingerprinting core files.', 'loyal-security' ),
		off: __( 'Your exact WP version is published in the page source, letting bots match it to known vulnerabilities.', 'loyal-security' ),
	},
	'hardening.disable_xmlrpc': {
		what: __( 'Disables xmlrpc.php, a legacy remote API.', 'loyal-security' ),
		on: __( 'Closes a classic brute-force amplification and DDoS-reflection endpoint that most modern sites never use.', 'loyal-security' ),
		off: __( 'xmlrpc.php stays open — attackers can test hundreds of passwords per request and abuse pingback for reflection attacks.', 'loyal-security' ),
	},
	'hardening.disable_pingback': {
		what: __( 'Removes pingback methods and the X-Pingback header.', 'loyal-security' ),
		on: __( 'Stops your site from being used as a reflector in distributed denial-of-service attacks against others.', 'loyal-security' ),
		off: __( 'Your site can be weaponised to flood third parties, and you may be blamed for the traffic.', 'loyal-security' ),
	},
	'hardening.restrict_rest_users': {
		what: __( 'Hides the /wp-json/wp/v2/users REST endpoint from anonymous callers.', 'loyal-security' ),
		on: __( 'Stops attackers from listing your usernames via the REST API to seed password-guessing.', 'loyal-security' ),
		off: __( 'Anyone can fetch your list of usernames, which is the first half of a login brute-force.', 'loyal-security' ),
	},
	'hardening.restrict_rest_cors': {
		what: __( 'WordPress core reflects any requesting website back in Access-Control-Allow-Origin (with credentials allowed) for every REST API call, unconditionally.', 'loyal-security' ),
		on: __( 'Only your own site — plus any origins you explicitly trust below — can read REST API responses using a logged-in visitor’s cookies. Everyone else’s browser is refused, even though core would normally let them in.', 'loyal-security' ),
		off: __( 'Any website on the internet can make cookie-authenticated requests to your REST API from a logged-in admin’s browser and read the response — a classic CORS misconfiguration.', 'loyal-security' ),
	},
	'hardening.restrict_rest_all': {
		what: __( 'Requires authentication for the *entire* REST API, not just the users endpoint.', 'loyal-security' ),
		on: __( 'Maximum lock-down of the API surface.', 'loyal-security' ),
		off: __( 'Leave off (default) unless you’re sure — turning it on can break the block editor, contact forms, and headless/integration features that rely on public REST calls.', 'loyal-security' ),
	},
	'hardening.add_hsts': {
		what: __( 'Tells browsers to reach this site only over HTTPS for the next year (max-age=31536000). Sent only on HTTPS responses, without includeSubDomains or preload.', 'loyal-security' ),
		on: __( 'Stops a visitor ever being downgraded to plain HTTP, which closes the window where a network attacker can intercept the first request.', 'loyal-security' ),
		off: __( 'A visitor arriving over plain HTTP can be intercepted before the redirect to HTTPS happens. Leave this off unless HTTPS is permanent: once a browser has seen the header it refuses plain HTTP to your domain for a year, and you cannot undo that from the server if the certificate lapses.', 'loyal-security' ),
	},
	'hardening.add_coop': {
		what: __( 'Sends Cross-Origin-Opener-Policy: same-origin, which cuts the link between your pages and any window they open on another site.', 'loyal-security' ),
		on: __( 'A page you open cannot reach back into yours, which blocks tab-napping and some side-channel attacks.', 'loyal-security' ),
		off: __( 'Default, and the safer choice for shops: popup-based payment and sign-in flows (PayPal, Stripe, "sign in with…") need that link, and switching this on can leave the popup hanging after payment.', 'loyal-security' ),
	},
	'hardening.add_corp': {
		what: __( 'Sends Cross-Origin-Resource-Policy: same-site, so other websites cannot embed your images, media and scripts directly.', 'loyal-security' ),
		on: __( 'Stops other sites hotlinking your files and using your bandwidth, and blocks some cross-origin leak techniques.', 'loyal-security' ),
		off: __( 'Default. Switch it on only if nothing legitimate embeds your files from another domain — a separate CDN hostname, a partner site or an email template pulling your images will stop working.', 'loyal-security' ),
	},
	'hardening.author_archives': {
		what: __( 'Decides what /author/<name>/ does. WordPress publishes a page per author, linked from every byline, which confirms a valid login name and gives attackers an account to aim at. This can send those URLs to your home page, to a page you choose, or make them answer "not found".', 'loyal-security' ),
		on: __( 'Anything other than "leave as they are" also removes the author sitemap, so search engines stop being handed the list of login names.', 'loyal-security' ),
		off: __( 'Default. Author archives stay public, which is what you want on a multi-author blog where the pages are real content and matter for SEO.', 'loyal-security' ),
	},
	'hardening.author_archive_target': {
		what: __( 'Where to send author archives when the setting above is "redirect to the page set below". Accepts a page ID, a page slug, or a path such as /about/.', 'loyal-security' ),
		on: __( 'If the page cannot be found, or points back at an author archive, visitors go to the home page instead, so the setting can never leave a broken link.', 'loyal-security' ),
		off: __( 'Left empty, author archives go to the home page.', 'loyal-security' ),
	},
	'hardening.hide_author_names': {
		what: __( 'Replaces the author name shown on posts, in RSS feeds and in the block editor’s author blocks with your site name, and points any byline link away from the author archive. WordPress uses the login name as the display name until someone changes it, so a byline usually hands out a valid username.', 'loyal-security' ),
		on: __( 'Visitors see your site name instead of a login name. Works whatever the theme does, because it filters the author functions, the feed and the author blocks rather than relying on theme markup. Names stay visible inside wp-admin.', 'loyal-security' ),
		off: __( 'Default. Leave it off on a multi-author site where the byline is part of the content — there, set each person’s display name and profile nickname to something other than their login name instead.', 'loyal-security' ),
	},
	'hardening.validate_host_header': {
		what: __( 'Checks the address (Host header) every request was sent to. A request for an address that is not your site is sent to your main address, so password-reset links and cached pages can never be built with a forged address.', 'loyal-security' ),
		on: __( 'Default. Visitors who type your address with or without "www", or use one of your domain aliases, are sent to your main address without a warning. Any other address is logged as a forged Host header.', 'loyal-security' ),
		off: __( 'WordPress answers on any address that reaches it. Turn off only if another plugin maps several domains to this site and has its own checks.', 'loyal-security' ),
	},
	'hardening.domain_aliases': {
		what: __( 'Other domains that belong to this site: an old domain you moved from, other endings (.com, .eu), a parked domain or your host’s preview address. One per line; *.example.com covers its subdomains. You do not need to add the "www" or non-"www" form of your own domain.', 'loyal-security' ),
		on: __( 'Visitors on these domains are sent to your main domain, same page, without the "forged Host header" warning. The site is never shown under an alias, so the protection stays the same.', 'loyal-security' ),
		off: __( 'Empty by default. Visits on any other domain are still sent to your main domain, but each one is logged as a forged Host header.', 'loyal-security' ),
	},
	'hardening.block_author_enum': {
		what: __( 'Blocks the ?author=N trick that maps user IDs to login names.', 'loyal-security' ),
		on: __( 'Prevents another common route for discovering valid usernames.', 'loyal-security' ),
		off: __( 'Visiting ?author=1 reveals the admin’s login name, handing attackers a target account.', 'loyal-security' ),
	},
	'hardening.DISALLOW_FILE_EDIT': {
		what: __( 'Removes the built-in Appearance → Theme/Plugin File Editor from wp-admin.', 'loyal-security' ),
		on: __( 'Even a logged-in admin can no longer edit live PHP from the dashboard. Strongly recommended.', 'loyal-security' ),
		off: __( 'Anyone who gains admin access (stolen password, hijacked session) can paste a web shell straight into a theme file and run code on your server — no FTP required. This is one of the most common post-compromise escalation paths.', 'loyal-security' ),
	},
	'hardening.DISALLOW_FILE_MODS': {
		what: __( 'Blocks all plugin/theme installs, updates, and deletions from the dashboard.', 'loyal-security' ),
		on: __( 'A full lock-down: nothing can be installed or changed through wp-admin, ideal for tightly managed sites.', 'loyal-security' ),
		off: __( 'Off by default so you can update normally. When off, an attacker with admin access can upload a malicious plugin. (Note: this also blocks your own updates while on.)', 'loyal-security' ),
	},
	'hardening.FORCE_SSL_ADMIN': {
		what: __( 'Forces the admin area and login over HTTPS.', 'loyal-security' ),
		on: __( 'Passwords and session cookies are always encrypted in transit.', 'loyal-security' ),
		off: __( 'If your site is reachable over plain HTTP, logins can be sniffed on the network and sessions hijacked. Only enable once a valid SSL certificate is installed.', 'loyal-security' ),
	},

	/* ----------------------------------------------------------------------- Scanner. */
	'scanner.enabled': {
		what: __( 'The malware/file scanner — checks your files against known malware and web-shell signatures.', 'loyal-security' ),
		on: __( 'Surfaces backdoors, injected code, and suspicious files so you can quarantine them.', 'loyal-security' ),
		off: __( 'Malware planted by an attacker can persist unnoticed, re-infecting the site after cleanup.', 'loyal-security' ),
	},
	'scanner.max_file_size': {
		what: __( 'The largest file (in bytes) the scanner will read.', 'loyal-security' ),
		on: __( 'Skipping very large files keeps scans fast and avoids memory issues. 3 MB covers virtually all code files.', 'loyal-security' ),
		off: __( 'Set too low and a large infected file is skipped; too high and scans get slow and memory-hungry.', 'loyal-security' ),
	},
	'scanner.extensions': {
		what: __( 'Which file types are scanned (one extension per line).', 'loyal-security' ),
		on: __( 'Focuses on executable/script types where malware actually hides (php, js, phar, etc.).', 'loyal-security' ),
		off: __( 'Remove a risky extension here and infected files of that type won’t be examined. Keep php/phtml/phar listed.', 'loyal-security' ),
	},
	'scanner.scan_database': {
		what: __( 'Also scans database content (posts, options) for injected scripts and spam.', 'loyal-security' ),
		on: __( 'Catches malware that lives in the database rather than in files (e.g. injected redirect scripts).', 'loyal-security' ),
		off: __( 'Database-resident infections — a very common attack — go undetected even if your files are clean.', 'loyal-security' ),
	},
	'scanner.scheduled_scan': {
		what: __( 'Runs a full malware scan automatically once a week.', 'loyal-security' ),
		on: __( 'You get ongoing detection without remembering to scan manually.', 'loyal-security' ),
		off: __( 'Scans only happen when you click manually, so a fresh infection can sit undetected for a long time.', 'loyal-security' ),
	},
	'scanner.batch_size': {
		what: __( 'How many files are processed per scan batch.', 'loyal-security' ),
		on: __( 'Smaller batches are gentler on slow/shared hosting; larger batches finish faster on capable servers.', 'loyal-security' ),
		off: __( 'Too large can hit timeouts or exhaust memory on weak hosts; too small makes full scans drag on.', 'loyal-security' ),
	},

	/* --------------------------------------------------------------------- Integrity. */
	'integrity.enabled': {
		what: __( 'File Integrity Monitoring — compares your files to the official originals to detect tampering.', 'loyal-security' ),
		on: __( 'Flags any core/plugin/theme file that differs from the verified version published online.', 'loyal-security' ),
		off: __( 'Silent modifications to core or plugin files (a classic backdoor technique) go unnoticed.', 'loyal-security' ),
	},
	'integrity.verify_core': {
		what: __( 'Checks WordPress core files against the official WordPress.org checksums.', 'loyal-security' ),
		on: __( 'Detects any altered or extra file in wp-admin / wp-includes — the heart of your site.', 'loyal-security' ),
		off: __( 'An attacker can patch a core file to add a backdoor and you won’t be alerted.', 'loyal-security' ),
	},
	'integrity.verify_plugins': {
		what: __( 'Checks installed plugins against the checksums published on WordPress.org.', 'loyal-security' ),
		on: __( 'Detects tampering in plugin code, a frequent place for injected malware.', 'loyal-security' ),
		off: __( 'Modified plugin files (injected redirects, shells) aren’t flagged.', 'loyal-security' ),
	},
	'integrity.verify_themes': {
		what: __( 'Snapshots your themes and reports later changes against that baseline.', 'loyal-security' ),
		on: __( 'Alerts you when theme files change unexpectedly between scans.', 'loyal-security' ),
		off: __( 'Theme files — a common injection target (e.g. functions.php) — change without warning.', 'loyal-security' ),
	},
	'integrity.scheduled': {
		what: __( 'Runs integrity checks automatically on a schedule.', 'loyal-security' ),
		on: __( 'Continuous tamper detection without manual effort.', 'loyal-security' ),
		off: __( 'Tampering is only caught when you run a check by hand.', 'loyal-security' ),
	},

	/* ---------------------------------------------------------------------- Incident. */
	'incident.enabled': {
		what: __( 'Incident-response tools: quarantine, clean-file recovery, and permission reset.', 'loyal-security' ),
		on: __( 'Lets you neutralise and recover from a detected compromise from inside the dashboard.', 'loyal-security' ),
		off: __( 'You lose the one-click cleanup/recovery actions and must remediate infections manually.', 'loyal-security' ),
	},
	'incident.perm_dir_mode': {
		what: __( 'The permission mode applied to directories by the “reset permissions” tool (octal, e.g. 755).', 'loyal-security' ),
		on: __( '755 is the safe standard: owner can write, others can only read/traverse.', 'loyal-security' ),
		off: __( 'Looser modes (777) let any process write to your folders — a route for planting malware. Don’t loosen without reason.', 'loyal-security' ),
	},
	'incident.perm_file_mode': {
		what: __( 'The permission mode applied to files by the “reset permissions” tool (octal, e.g. 644).', 'loyal-security' ),
		on: __( '644 is the safe standard: owner can write, others read-only.', 'loyal-security' ),
		off: __( 'World-writable files (666/777) can be overwritten by other accounts on shared hosting, enabling tampering.', 'loyal-security' ),
	},

	/* ------------------------------------------------------------- Identity & Access. */
	'auth.enabled': {
		what: __( 'The identity module — two-factor auth, password policy, CAPTCHA, and session controls.', 'loyal-security' ),
		on: __( 'Enables the account-protection features below.', 'loyal-security' ),
		off: __( 'Logins rely solely on WordPress defaults, with no 2FA or password strength enforcement.', 'loyal-security' ),
	},
	'auth.force_2fa': {
		what: __( 'Requires two-factor authentication (an app code) for the selected roles.', 'loyal-security' ),
		on: __( 'Even if a password is stolen or guessed, an attacker still can’t log in without the second factor. The single most effective login defence.', 'loyal-security' ),
		off: __( 'A leaked or guessed password is all an attacker needs to take over an account.', 'loyal-security' ),
	},
	'auth.force_2fa_roles': {
		what: __( 'Which user roles must use two-factor authentication.', 'loyal-security' ),
		on: __( 'Target the high-value roles first (administrator, editor).', 'loyal-security' ),
		off: __( 'Roles left off this list can log in with a password alone — make sure administrator is always included.', 'loyal-security' ),
	},
	'auth.breach_check': {
		what: __( 'After a successful login, checks the password against the Have I Been Pwned list of passwords exposed in data breaches.', 'loyal-security' ),
		on: __( 'Only the first 5 characters of the password’s SHA-1 hash are sent to api.pwnedpasswords.com (k-anonymity) — never the password, the username or your site address. At most one check per user per day. A breached password triggers a warning; the login is never blocked.', 'loyal-security' ),
		off: __( 'No request is made. Users who reuse a leaked password get no warning.', 'loyal-security' ),
	},
	'backup.max_backups': {
		what: __( 'How many backups are kept. When a new backup is made, the oldest ones beyond this number are deleted.', 'loyal-security' ),
		on: __( 'More backups let you go further back in time, at the cost of disk space.', 'loyal-security' ),
		off: __( 'Keeping only one backup means a problem you notice late may already be in every copy you have.', 'loyal-security' ),
	},
	'backup.max_storage_mb': {
		what: __( 'The most disk space, in MB, all backups together may use. Once a day, and after each new backup, the oldest backups are deleted until they fit. The newest backup is always kept. 0 means no size limit (only the number of backups counts). A backup also will not start when the server has too little free space for it.', 'loyal-security' ),
		on: __( 'Keeps backups from filling the server’s disk: five full-site backups of a large site can take many gigabytes.', 'loyal-security' ),
		off: __( 'With no size limit, large backups can use up the disk, which can take the whole site down.', 'loyal-security' ),
	},
	'traffic.capture_all': {
		what: __( 'Records every request to the site (not only security events) for the All Traffic view in Live Traffic.', 'loyal-security' ),
		on: __( 'You can watch every visit — human or bot, allowed or blocked — as it arrives. Requests are kept on this server only.', 'loyal-security' ),
		off: __( 'Nothing beyond security events is recorded; the All Traffic view stays empty.', 'loyal-security' ),
	},
	'traffic.buffer_size': {
		what: __( 'How many of the most recent requests Live Traffic keeps (50–5000). Older entries are overwritten.', 'loyal-security' ),
		on: __( 'A larger buffer keeps more history at the cost of a little disk space.', 'loyal-security' ),
		off: __( 'A small buffer only shows the last few minutes on a busy site.', 'loyal-security' ),
	},
	'traffic.skip_static': {
		what: __( 'Skips requests for static files (images, CSS, JavaScript) when recording all traffic.', 'loyal-security' ),
		on: __( 'The buffer holds page and API requests, which is what you usually want to see.', 'loyal-security' ),
		off: __( 'Every asset request is recorded too, so the buffer fills much faster.', 'loyal-security' ),
	},
	'threatintel.enabled': {
		what: __( 'Threat-intelligence updates: new firewall rules, malware signatures, virtual patches and the vulnerability (CVE) list for installed plugins and themes, downloaded from the Loyal Security feed service (licensekit.loyalsecuritywp.com).', 'loyal-security' ),
		on: __( 'Your protection keeps improving between plugin releases, and known-vulnerable plugins/themes are flagged. Requests send only the dataset name, the version you already have, and (for the vulnerability list) the folder names of installed plugins and themes — never your site address or any personal data.', 'loyal-security' ),
		off: __( 'No request is made to the feed service. The firewall and scanner keep working on the rules bundled with the plugin, but get no updates and vulnerability notices stop.', 'loyal-security' ),
	},
	'threatintel.auto_sync': {
		what: __( 'Whether feed updates are fetched automatically (twice a day, or hourly with a Loyal Security Pro subscription).', 'loyal-security' ),
		on: __( 'Updates arrive on their own. Each check sends only what is described under Threat Intelligence above.', 'loyal-security' ),
		off: __( 'Nothing is fetched automatically; use “Sync now” on the Threat Intel screen when you want an update.', 'loyal-security' ),
	},
	'threatintel.show_row_notices': {
		what: __( 'Choose whether a red warning is shown on the WordPress Plugins screen (and on the network Themes screen of a multisite) next to a plugin or theme that has a known vulnerability.', 'loyal-security' ),
		on: __( 'The warning appears right where you manage updates, until the plugin or theme is updated to a fixed version or removed.', 'loyal-security' ),
		off: __( 'Those screens show no warning. The Threat Intel screen and the scanner results still list known vulnerabilities, and they still count against the health score. This setting only applies while Threat Intelligence is on.', 'loyal-security' ),
	},
	'auth.pw_min_length': {
		what: __( 'The minimum number of characters a user password must have.', 'loyal-security' ),
		on: __( 'Longer minimums (12+) dramatically increase the time needed to crack a password.', 'loyal-security' ),
		off: __( 'A low minimum allows weak, quickly-guessable passwords.', 'loyal-security' ),
	},
	'auth.pw_mixed_case': {
		what: __( 'Requires both upper- and lower-case letters in passwords.', 'loyal-security' ),
		on: __( 'Increases password complexity and resistance to guessing.', 'loyal-security' ),
		off: __( 'Users can pick simpler all-lowercase passwords that are easier to brute-force.', 'loyal-security' ),
	},
	'auth.pw_number': {
		what: __( 'Requires at least one digit in passwords.', 'loyal-security' ),
		on: __( 'Adds to password entropy.', 'loyal-security' ),
		off: __( 'Permits dictionary-word passwords with no numbers.', 'loyal-security' ),
	},
	'auth.pw_special': {
		what: __( 'Requires at least one symbol (e.g. !@#$) in passwords.', 'loyal-security' ),
		on: __( 'Further strengthens passwords against guessing and cracking.', 'loyal-security' ),
		off: __( 'Allows simpler passwords that fall faster to automated attacks.', 'loyal-security' ),
	},
	'auth.captcha_provider': {
		what: __( 'Adds a CAPTCHA challenge to the sign-in, registration and lost-password forms of WordPress and of WooCommerce My Account, never to the checkout (Cloudflare Turnstile or Google reCAPTCHA v3).', 'loyal-security' ),
		on: __( 'Blocks automated login bots before they can even attempt a password.', 'loyal-security' ),
		off: __( '“none” leaves the login form open to scripted brute-force and credential-stuffing bots.', 'loyal-security' ),
	},
	'auth.captcha_site_key': {
		what: __( 'The public site key from your CAPTCHA provider.', 'loyal-security' ),
		on: __( 'Required for the CAPTCHA widget to load on your login form.', 'loyal-security' ),
		off: __( 'Without a valid key the CAPTCHA won’t appear, silently leaving logins unprotected.', 'loyal-security' ),
	},
	'auth.captcha_secret_key': {
		what: __( 'The private/secret key from your CAPTCHA provider (kept server-side).', 'loyal-security' ),
		on: __( 'Required to verify CAPTCHA responses. Stored as a secret and never shown back in full.', 'loyal-security' ),
		off: __( 'Without it, CAPTCHA responses can’t be validated and the check is ineffective.', 'loyal-security' ),
	},
	'auth.captcha_min_score': {
		what: __( 'For reCAPTCHA v3, the minimum “human” score (0–1) required to allow a login.', 'loyal-security' ),
		on: __( 'Higher is stricter. 0.5 is Google’s balanced default.', 'loyal-security' ),
		off: __( 'Set too high and real users get blocked; too low and bots scoring poorly still get through.', 'loyal-security' ),
	},
	'auth.captcha_protect_login': {
		what: __( 'Whether the CAPTCHA challenge applies to the sign-in forms (WordPress and WooCommerce My Account, not the checkout).', 'loyal-security' ),
		on: __( 'Stops scripted credential-stuffing and password-guessing against the login form — the highest-value target for this kind of attack.', 'loyal-security' ),
		off: __( 'The login form accepts submissions without a challenge, even though a provider is configured.', 'loyal-security' ),
	},
	'auth.captcha_protect_register': {
		what: __( 'Whether the CAPTCHA challenge applies to the registration forms (WordPress and WooCommerce My Account, not accounts created at checkout).', 'loyal-security' ),
		on: __( 'Stops automated fake-account creation and spam signups.', 'loyal-security' ),
		off: __( 'Anyone (or any bot) can submit the registration form without a challenge, even though a provider is configured.', 'loyal-security' ),
	},
	'auth.captcha_protect_lostpassword': {
		what: __( 'Whether the CAPTCHA challenge applies to the “lost your password” forms (WordPress and WooCommerce My Account).', 'loyal-security' ),
		on: __( 'Stops automated password-reset-request flooding, which can be used to spam a target inbox or probe which usernames/emails exist on the site.', 'loyal-security' ),
		off: __( 'The lost-password form accepts submissions without a challenge, even though a provider is configured.', 'loyal-security' ),
	},
	'auth.idle_timeout': {
		what: __( 'Automatically logs a user out after this many minutes of inactivity (0 = off).', 'loyal-security' ),
		on: __( 'Limits the window in which an unattended, logged-in session can be misused.', 'loyal-security' ),
		off: __( '0 means sessions never expire from inactivity — a walked-away-from or hijacked session stays valid indefinitely.', 'loyal-security' ),
	},
	'auth.block_concurrent': {
		what: __( 'Prevents the same account from being logged in from multiple places at once.', 'loyal-security' ),
		on: __( 'A new login ends older sessions, making a stolen session easier to detect and cut off.', 'loyal-security' ),
		off: __( 'An attacker using a stolen session can stay logged in alongside the real user, unnoticed.', 'loyal-security' ),
	},

	/* ----------------------------------------------------------------- Notifications. */
	'notifications.enabled': {
		what: __( 'The notifications module — sends alerts when security events occur.', 'loyal-security' ),
		on: __( 'You receive email alerts for attacks, blocked IPs, malware finds, and other events.', 'loyal-security' ),
		off: __( 'Security events happen silently. You only learn about issues by checking the dashboard manually.', 'loyal-security' ),
	},
	'notifications.email_enabled': {
		what: __( 'Sends alert emails to your chosen address when security events match the configured criteria.', 'loyal-security' ),
		on: __( 'You get an email at the address below whenever a qualifying event occurs.', 'loyal-security' ),
		off: __( 'No email alerts. Useful if you want to silence email noise and check the dashboard instead.', 'loyal-security' ),
	},
	'notifications.email_to': {
		what: __( 'The email address that receives security alert emails.', 'loyal-security' ),
		on: __( 'Alerts go here. Defaults to the site admin email if left blank.', 'loyal-security' ),
		off: __( 'Leave blank to use the WordPress admin email, or fill in a dedicated security inbox.', 'loyal-security' ),
	},
	'notifications.email_min_severity': {
		what: __( 'Only send email alerts for events at or above this severity level.', 'loyal-security' ),
		on: __( 'The levels are 10 (info), 20 (notice), 30 (warning, the default) and 40 (critical only). A higher number means fewer emails.', 'loyal-security' ),
		off: __( 'A low threshold can flood your inbox with low-priority events.', 'loyal-security' ),
	},
	'notifications.throttle_max': {
		what: __( 'Maximum number of alerts sent within the throttle window.', 'loyal-security' ),
		on: __( 'Prevents alert storms — if the site is under a prolonged attack, you get at most this many messages.', 'loyal-security' ),
		off: __( 'Without throttling, a coordinated attack can generate hundreds of alerts in minutes.', 'loyal-security' ),
	},
	'notifications.throttle_window': {
		what: __( 'The time window (seconds) over which the alert count is limited.', 'loyal-security' ),
		on: __( 'Alerts are capped at the “Alerts per window (maximum)” number per this window. 3600 = one hour.', 'loyal-security' ),
		off: __( 'A very short window means the cap resets quickly and alert storms can resume sooner.', 'loyal-security' ),
	},
	'notifications.digest_frequency': {
		what: __( 'How often the summary email is sent. It collects the things that need no action right now, such as blocked attacks.', 'loyal-security' ),
		on: __( 'Urgent alerts are still emailed at once. When there is nothing to report, no summary is sent.', 'loyal-security' ),
	},
	'notifications.digest_time': {
		what: __( 'When the summary email is sent, in site time, as a 24-hour time such as 08:00.', 'loyal-security' ),
		on: __( 'Used by the daily and weekly summary. With “Every 6 hours” the other sending times are counted from it. The hourly summary does not use it.', 'loyal-security' ),
	},
	'notifications.digest_day': {
		what: __( 'The day the weekly summary is sent, as a number from 1 (Monday) to 7 (Sunday).', 'loyal-security' ),
		on: __( 'Used only when the summary is sent once a week.', 'loyal-security' ),
	},
	'notifications.surge_threshold': {
		what: __( 'Sends one urgent alert when this many attacks are blocked within the surge period set below.', 'loyal-security' ),
		on: __( 'You hear at once about a wave of attacks, even though single blocked attacks are not urgent.', 'loyal-security' ),
		off: __( '0 switches this alert off. A very low number raises it on everyday bot traffic.', 'loyal-security' ),
	},
	'notifications.surge_minutes': {
		what: __( 'The period, in minutes, over which blocked attacks are counted for the surge alert. 60 is one hour.', 'loyal-security' ),
		on: __( 'At most one surge alert is sent in each period.', 'loyal-security' ),
	},
	'notifications.followup': {
		what: __( 'How often you hear that the same urgent problem is still happening. The first alert is always emailed at once.', 'loyal-security' ),
		on: __( 'Normal (the default): after 15 minutes, 1 hour and 6 hours, then every 6 hours. Less often: after 1 hour, 6 hours and 24 hours, then every 24 hours.', 'loyal-security' ),
		off: __( 'None: no follow-up emails. Repeats are counted in the summary email.', 'loyal-security' ),
	},
	'notifications.activity_wait': {
		what: __( 'How many minutes to wait after an administrator’s last change before the changes are emailed together. The default is 10, from 5 to 60.', 'loyal-security' ),
		on: __( 'The email never waits more than 60 minutes after the first change. Not used when these changes go into the summary email.', 'loyal-security' ),
	},
	'notifications.activity_mode': {
		what: __( 'Where changes that administrators make themselves, such as activating a plugin, are reported.', 'loyal-security' ),
		on: __( 'In their own email (the default), or as lines of the summary email.', 'loyal-security' ),
	},
	'notifications.factor_tries': {
		what: __( 'How many wrong two-factor codes for one account send an urgent alert. The default is 5, from 3 to 50.', 'loyal-security' ),
		on: __( 'If you raise this number, the main recipient is told by email.', 'loyal-security' ),
	},
	'notifications.factor_minutes': {
		what: __( 'The period, in minutes, over which wrong two-factor codes are counted. The default is 15, from 5 to 60.', 'loyal-security' ),
		on: __( 'If you shorten it, the main recipient is told by email.', 'loyal-security' ),
	},
	'notifications.scan_clear_email': {
		what: __( 'Emails you when a scheduled scan finds nothing new and nothing open. Needs Loyal Security Pro 1.12.0 or later.', 'loyal-security' ),
		on: __( 'You get an email after each clean scheduled scan.', 'loyal-security' ),
		off: __( 'A clean scan is one line in the summary email. If only critical alerts are emailed, it is only in the history.', 'loyal-security' ),
	},
	'notifications.history_enabled': {
		what: __( 'Keeps a list of the alerts that were sent, shown in the History tab of the Notifications screen.', 'loyal-security' ),
		on: __( 'You can look up what was sent, when, and what to do about it.', 'loyal-security' ),
		off: __( 'New alerts are not added to the list. The audit log still records security events.', 'loyal-security' ),
	},
	'notifications.history_retention_days': {
		what: __( 'How many days the history of sent alerts is kept. Older entries are deleted once a day.', 'loyal-security' ),
		on: __( 'A longer period lets you look further back and uses a little more database space. The default is 90, and 0 also means 90.', 'loyal-security' ),
	},
	'notifications.quiet_hours_enabled': {
		what: __( 'A daily period in which alerts that are not critical are held back.', 'loyal-security' ),
		on: __( 'Held alerts are sent together when the quiet hours end. Critical alerts are still sent at once.', 'loyal-security' ),
		off: __( 'Alerts are sent at any hour.', 'loyal-security' ),
	},
	'notifications.quiet_start': {
		what: __( 'When the quiet hours begin, in site time, as a 24-hour time such as 23:00.', 'loyal-security' ),
	},
	'notifications.quiet_end': {
		what: __( 'When the quiet hours end, in site time, as a 24-hour time such as 07:00. An end earlier than the start means the next morning.', 'loyal-security' ),
	},

	/* --------------------------------------------------------------------- Audit Log. */
	'audit.enabled': {
		what: __( 'The audit log — records security-relevant events (logins, blocks, changes).', 'loyal-security' ),
		on: __( 'Gives you the forensic trail needed to investigate incidents and prove the plugin is working.', 'loyal-security' ),
		off: __( 'No record of attacks, logins, or admin changes — you lose visibility and incident evidence.', 'loyal-security' ),
	},
	'audit.retention_days': {
		what: __( 'How many days of audit-log history to keep before old events are pruned.', 'loyal-security' ),
		on: __( 'Longer retention preserves more forensic history; shorter saves database space.', 'loyal-security' ),
		off: __( 'Too short and you lose the trail before you notice an incident; very long can grow the table large.', 'loyal-security' ),
	},

	'audit.log_retention_days': {
		what: __( 'How many days of audit-log history to keep. Older events are deleted once a day.', 'loyal-security' ),
		on: __( 'Longer retention preserves more forensic history; shorter saves database space.', 'loyal-security' ),
		off: __( 'Too short and you lose the trail before you notice an incident; very long can grow the table large.', 'loyal-security' ),
	},
	'audit.log_max_rows': {
		what: __( 'The most events the audit log keeps. Once a day the oldest events over this number are deleted, on top of the day limit. 0 means no limit.', 'loyal-security' ),
		on: __( 'Keeps the database table from growing without bound during an attack or a load test. 100,000 events is roughly 40 MB.', 'loyal-security' ),
		off: __( 'With no limit, a long flood of requests can fill the table until the day limit catches up.', 'loyal-security' ),
	},

	/* ----------------------------------------------------------------- Sentinel AI. */
};

/** Look up help for a `module.key`. Returns null when undocumented. */
export function settingHelp( moduleId, key ) {
	return SETTINGS_HELP[ moduleId + '.' + key ] || null;
}

/**
 * Displayed names of the settings, by setting key (the same key can appear in several modules,
 * e.g. `enabled`). A key missing here falls back to the key with underscores as spaces and each
 * word capitalised.
 */
export const SETTING_LABELS = {
	add_coop: __( 'Send a Cross-Origin-Opener-Policy header', 'loyal-security' ),
	add_corp: __( 'Send a Cross-Origin-Resource-Policy header', 'loyal-security' ),
	add_hsts: __( 'Send a Strict-Transport-Security header (HSTS)', 'loyal-security' ),
	add_permissions_policy: __( 'Send a Permissions-Policy header', 'loyal-security' ),
	add_referrer_policy: __( 'Send a Referrer-Policy header', 'loyal-security' ),
	add_xcto: __( 'Send an X-Content-Type-Options header', 'loyal-security' ),
	add_xfo: __( 'Send an X-Frame-Options header', 'loyal-security' ),
	ajax_action_whitelist: __( 'Allowed AJAX actions', 'loyal-security' ),
	allow_params: __( 'Allowed request parameters', 'loyal-security' ),
	author_archive_target: __( 'Redirect author archives to', 'loyal-security' ),
	hide_author_names: __( 'Hide author names', 'loyal-security' ),
	author_archives: __( 'Author archive pages', 'loyal-security' ),
	auto_remove_core_extras: __( 'Remove unknown files from core folders', 'loyal-security' ),
	auto_sync: __( 'Sync the threat feed automatically', 'loyal-security' ),
	auto_whitelist_admins: __( 'Allow administrator IPs on sign-in', 'loyal-security' ),
	backup_size_threshold: __( 'Repair backup size reminder', 'loyal-security' ),
	batch_size: __( 'Files per scan step', 'loyal-security' ),
	block_author_enum: __( 'Block author enumeration', 'loyal-security' ),
	block_concurrent: __( 'Block concurrent sessions', 'loyal-security' ),
	block_empty_ua: __( 'Block requests without a user agent', 'loyal-security' ),
	block_http_clients: __( 'Block generic HTTP clients', 'loyal-security' ),
	block_open_redirect: __( 'Block open redirects', 'loyal-security' ),
	block_seo_crawlers: __( 'Block SEO crawlers', 'loyal-security' ),
	block_ssrf: __( 'Block requests to internal addresses (SSRF)', 'loyal-security' ),
	block_status: __( 'HTTP status for blocked requests', 'loyal-security' ),
	bot_rate_overrides: __( 'Per-bot rate limits', 'loyal-security' ),
	bot_verify_enabled: __( 'Verified-bot rate tier', 'loyal-security' ),
	bot_verify_requests: __( 'Verified-bot requests per window', 'loyal-security' ),
	bot_verify_ttl_days: __( 'Keep bot verification for (days)', 'loyal-security' ),
	bot_verify_window: __( 'Verified-bot window (seconds)', 'loyal-security' ),
	breach_check: __( 'Check passwords against known breaches', 'loyal-security' ),
	bruteforce_escalation_cap: __( 'Longest escalated lockout (seconds)', 'loyal-security' ),
	bruteforce_escalation_enabled: __( 'Escalating login lockouts', 'loyal-security' ),
	bruteforce_escalation_multiplier: __( 'Lockout escalation multiplier', 'loyal-security' ),
	bruteforce_escalation_window: __( 'Escalation memory (seconds)', 'loyal-security' ),
	bruteforce_lockout: __( 'Login lockout (seconds)', 'loyal-security' ),
	bruteforce_max: __( 'Failed logins before lockout', 'loyal-security' ),
	bruteforce_window: __( 'Failed-login window (seconds)', 'loyal-security' ),
	buffer_size: __( 'Buffer size', 'loyal-security' ),
	captcha_min_score: __( 'Minimum CAPTCHA score', 'loyal-security' ),
	captcha_protect_login: __( 'CAPTCHA on the login form', 'loyal-security' ),
	captcha_protect_lostpassword: __( 'CAPTCHA on the lost-password form', 'loyal-security' ),
	captcha_protect_register: __( 'CAPTCHA on the registration form', 'loyal-security' ),
	captcha_provider: __( 'CAPTCHA provider', 'loyal-security' ),
	captcha_secret_key: __( 'CAPTCHA secret key', 'loyal-security' ),
	captcha_site_key: __( 'CAPTCHA site key', 'loyal-security' ),
	capture_all: __( 'Record all requests', 'loyal-security' ),
	channel: __( 'Update channel', 'loyal-security' ),
	cooldown_hours: __( 'Quiet period before suggesting Enforce (hours)', 'loyal-security' ),
	csrf_block: __( 'Block cross-site request forgery', 'loyal-security' ),
	csrf_referer_check: __( 'Check the referrer on form posts', 'loyal-security' ),
	custom_bad_agents: __( 'Custom blocked user agents', 'loyal-security' ),
	custom_directives: __( 'Custom CSP directives', 'loyal-security' ),
	ddos_ban: __( 'Flood ban length (seconds)', 'loyal-security' ),
	ddos_burst: __( 'Flood threshold (requests)', 'loyal-security' ),
	ddos_enabled: __( 'Traffic flood (DDoS) protection', 'loyal-security' ),
	ddos_window: __( 'Flood window (seconds)', 'loyal-security' ),
	detection_only: __( 'Detection only (log, don’t block)', 'loyal-security' ),
	disable_pingback: __( 'Disable pingbacks', 'loyal-security' ),
	disable_xmlrpc: __( 'Disable XML-RPC', 'loyal-security' ),
	disabled_builtin_bots: __( 'Disabled built-in bots', 'loyal-security' ),
	disabled_rules: __( 'Disabled firewall rules', 'loyal-security' ),
	disabled_virtual_patches: __( 'Disabled virtual patches', 'loyal-security' ),
	digest_frequency: __( 'Summary email', 'loyal-security' ),
	digest_time: __( 'Summary time', 'loyal-security' ),
	digest_day: __( 'Summary day', 'loyal-security' ),
	surge_threshold: __( 'Attack surge alert', 'loyal-security' ),
	surge_minutes: __( 'Attack surge period (minutes)', 'loyal-security' ),
	followup: __( 'Follow-ups for repeated alerts', 'loyal-security' ),
	activity_wait: __( 'Wait after your own changes (minutes)', 'loyal-security' ),
	activity_mode: __( 'Where your own changes are reported', 'loyal-security' ),
	factor_tries: __( 'Wrong two-factor codes before an alert', 'loyal-security' ),
	factor_minutes: __( 'Two-factor code counting period (minutes)', 'loyal-security' ),
	email_categories: __( 'Email alert categories', 'loyal-security' ),
	email_enabled: __( 'Email alerts', 'loyal-security' ),
	email_min_severity: __( 'Minimum severity for email', 'loyal-security' ),
	email_to: __( 'Send alerts to', 'loyal-security' ),
	main_levels: __( 'What the main recipient gets', 'loyal-security' ),
	main_categories: __( 'Categories of the main recipient', 'loyal-security' ),
	recipients: __( 'Additional recipients', 'loyal-security' ),
	enable_file_fix: __( 'Allow one-click file fixes', 'loyal-security' ),
	enabled: __( 'Enabled', 'loyal-security' ),
	enforce_ready_days: __( 'Minimum days in Report-Only before suggesting Enforce', 'loyal-security' ),
	extensions: __( 'File types to scan', 'loyal-security' ),
	force_2fa: __( 'Require two-factor authentication', 'loyal-security' ),
	force_2fa_grace_days: __( 'Two-factor grace period (days)', 'loyal-security' ),
	force_2fa_roles: __( 'Roles that must use two-factor', 'loyal-security' ),
	geo_countries: __( 'Countries', 'loyal-security' ),
	geo_credit_on_block_page: __( 'Show the DB-IP credit on the block page', 'loyal-security' ),
	geo_mode: __( 'Country blocking', 'loyal-security' ),
	history_enabled: __( 'Keep alert history', 'loyal-security' ),
	scan_clear_email: __( 'Email me when a scan finds nothing', 'loyal-security' ),
	history_retention_days: __( 'Keep alert history for (days)', 'loyal-security' ),
	honeypot_ban: __( 'Ban IPs that hit a honeypot', 'loyal-security' ),
	honeypot_enabled: __( 'Honeypot traps', 'loyal-security' ),
	honeypot_paths: __( 'Honeypot paths', 'loyal-security' ),
	idle_timeout: __( 'Sign out after inactivity (minutes)', 'loyal-security' ),
	include_db: __( 'Include the database', 'loyal-security' ),
	include_uploads: __( 'Include uploads', 'loyal-security' ),
	ip_whitelist: __( 'Allowed IP addresses', 'loyal-security' ),
	log_max_rows: __( 'Most audit-log events to keep', 'loyal-security' ),
	log_retention_days: __( 'Keep the audit log for (days)', 'loyal-security' ),
	login_url_enabled: __( 'Custom login URL', 'loyal-security' ),
	login_url_slug: __( 'Login URL slug', 'loyal-security' ),
	lookback_seconds: __( 'Look-back window (seconds)', 'loyal-security' ),
	max_backups: __( 'Backups to keep', 'loyal-security' ),
	max_storage_mb: __( 'Disk space for backups (MB)', 'loyal-security' ),
	max_file_size: __( 'Largest file to scan (bytes)', 'loyal-security' ),
	max_reports_per_day: __( 'Reports per day (maximum)', 'loyal-security' ),
	mode: __( 'Mode', 'loyal-security' ),
	monitor_registered_nopriv_ajax: __( 'Monitor all public AJAX calls', 'loyal-security' ),
	muted_events: __( 'Muted events', 'loyal-security' ),
	near_miss_capture: __( 'Record near misses', 'loyal-security' ),
	nonce_protect_inline: __( 'Nonce-tag inline scripts', 'loyal-security' ),
	normalize_login_errors: __( 'Generic login error messages', 'loyal-security' ),
	notify_new_domains: __( 'Email when new resources appear', 'loyal-security' ),
	obfuscate_version: __( 'Hide the WordPress version', 'loyal-security' ),
	perm_dir_mode: __( 'Folder permissions', 'loyal-security' ),
	perm_file_mode: __( 'File permissions', 'loyal-security' ),
	presets: __( 'Service presets', 'loyal-security' ),
	pw_min_length: __( 'Minimum password length', 'loyal-security' ),
	pw_mixed_case: __( 'Require upper and lower case', 'loyal-security' ),
	pw_number: __( 'Require a number', 'loyal-security' ),
	pw_special: __( 'Require a special character', 'loyal-security' ),
	query_cardinality_enabled: __( 'Faceted-search abuse protection', 'loyal-security' ),
	query_cardinality_max: __( 'Filter combinations per window', 'loyal-security' ),
	query_cardinality_window: __( 'Filter-combination window (seconds)', 'loyal-security' ),
	filter_cap_enabled: __( 'Filter cap', 'loyal-security' ),
	filter_cap_max: __( 'Most filters per page view', 'loyal-security' ),
	response_scaling_enabled: __( 'Slow down instead of banning when real customers are behind an address', 'loyal-security' ),
	throttle_requests: __( 'Requests a minute while slowed down', 'loyal-security' ),
	throttle_minutes: __( 'How long the slow-down lasts (minutes)', 'loyal-security' ),
	ddos_hard_multiplier: __( 'Ban anyway above this many times the burst limit', 'loyal-security' ),
	challenge_mode: __( 'Browser check for a busy address', 'loyal-security' ),
	checkout_guard_mode: __( 'Checkout protection', 'loyal-security' ),
	login_stuffing_mode: __( 'Password guessing across many addresses', 'loyal-security' ),
	login_stuffing_account_failures: __( 'Password guessing: failures on one account in an hour', 'loyal-security' ),
	login_stuffing_site_failures: __( 'Password guessing: failures across the site in 10 minutes', 'loyal-security' ),
	login_stuffing_minutes: __( 'Password guessing: how long verification lasts (minutes)', 'loyal-security' ),
	checkout_identity_failures: __( 'Checkout: failed payments with several emails', 'loyal-security' ),
	checkout_identities: __( 'Checkout: different billing emails', 'loyal-security' ),
	checkout_failures: __( 'Checkout: failed payments from one address', 'loyal-security' ),
	checkout_attempts: __( 'Checkout: unpaid attempts from one address', 'loyal-security' ),
	checkout_pause_minutes: __( 'Checkout: how long a pause lasts (minutes)', 'loyal-security' ),
	checkout_brake_floor: __( 'Checkout brake: fewest unpaid attempts', 'loyal-security' ),
	checkout_brake_multiplier: __( 'Checkout brake: times more than usual', 'loyal-security' ),
	checkout_brake_ratio: __( 'Checkout brake: share of unpaid attempts (percent)', 'loyal-security' ),
	checkout_brake_minutes: __( 'Checkout brake: how long it lasts (minutes)', 'loyal-security' ),
	impact_medium: __( 'Score from which an address is asked the browser check', 'loyal-security' ),
	campaign_watch_enabled: __( 'Watch filtered page views', 'loyal-security' ),
	quiet_end: __( 'Quiet hours end', 'loyal-security' ),
	quiet_hours_enabled: __( 'Quiet hours', 'loyal-security' ),
	quiet_start: __( 'Quiet hours start', 'loyal-security' ),
	rate_limit_enabled: __( 'Rate limiting', 'loyal-security' ),
	rate_limit_requests: __( 'Requests per window', 'loyal-security' ),
	rate_limit_window: __( 'Rate-limit window (seconds)', 'loyal-security' ),
	redirect_block: __( 'Block open redirects', 'loyal-security' ),
	rest_cors_allowlist: __( 'Allowed CORS origins', 'loyal-security' ),
	rest_learning_mode: __( 'REST API learning mode', 'loyal-security' ),
	rest_public_namespaces: __( 'Always-public REST namespaces', 'loyal-security' ),
	restrict_rest_all: __( 'Restrict the REST API to signed-in users', 'loyal-security' ),
	restrict_rest_cors: __( 'Restrict cross-origin REST requests', 'loyal-security' ),
	restrict_rest_users: __( 'Hide the REST users endpoint', 'loyal-security' ),
	retention_days: __( 'Keep for (days)', 'loyal-security' ),
	routing_rules: __( 'Routing rules', 'loyal-security' ),
	safe_browsing_api_key: __( 'Google Safe Browsing API key', 'loyal-security' ),
	scan_database: __( 'Scan the database', 'loyal-security' ),
	schedule: __( 'Schedule', 'loyal-security' ),
	scheduled: __( 'Scheduled', 'loyal-security' ),
	scheduled_scan: __( 'Scheduled scans', 'loyal-security' ),
	share_attacker_ip: __( 'Share the attacker’s IP', 'loyal-security' ),
	show_row_notices: __( 'Show vulnerability warnings on the Plugins screen', 'loyal-security' ),
	skip_static: __( 'Skip static files', 'loyal-security' ),
	ssrf_allowlist: __( 'Allowed internal hosts', 'loyal-security' ),
	strict_eval: __( 'Block eval()', 'loyal-security' ),
	threshold: __( 'Anomaly score threshold', 'loyal-security' ),
	throttle_max: __( 'Alerts per window (maximum)', 'loyal-security' ),
	throttle_window: __( 'Alert window (seconds)', 'loyal-security' ),
	trust_badge_enabled: __( 'Trust badge', 'loyal-security' ),
	trust_badge_floating: __( 'Floating trust badge', 'loyal-security' ),
	trust_badge_position: __( 'Trust badge position', 'loyal-security' ),
	trust_badge_style: __( 'Trust badge style', 'loyal-security' ),
	trust_cloudflare: __( 'Trust Cloudflare', 'loyal-security' ),
	trust_proxy: __( 'Trust proxy headers', 'loyal-security' ),
	trusted_proxies: __( 'Trusted proxies', 'loyal-security' ),
	validate_host_header: __( 'Validate the Host header', 'loyal-security' ),
	domain_aliases: __( 'Domain aliases', 'loyal-security' ),
	verify_core: __( 'Verify WordPress core', 'loyal-security' ),
	verify_mu: __( 'Verify must-use plugins', 'loyal-security' ),
	verify_plugins: __( 'Verify plugins', 'loyal-security' ),
	verify_themes: __( 'Verify themes', 'loyal-security' ),
	violations_log: __( 'Log CSP violations', 'loyal-security' ),
	violations_sample: __( 'CSP report sampling', 'loyal-security' ),
	virtual_patching: __( 'Virtual patching', 'loyal-security' ),
	whitelist_admins: __( 'Skip checks for administrators', 'loyal-security' ),
};

/** The displayed name of a setting. */
export function settingLabel( key ) {
	return SETTING_LABELS[ key ] || String( key ).replace( /_/g, ' ' ).replace( /\b\w/g, ( c ) => c.toUpperCase() );
}
