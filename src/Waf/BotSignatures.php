<?php
/**
 * Shared bot user-agent signatures.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Waf;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Support\Ip;

/**
 * Single source of truth for bot detection, used by BOTH Standard Mode (BotBlocker,
 * BotVerifier) and the Optimized-Mode prepend (which reads GOOD_AGENTS directly) — kept here,
 * in the WAF-kernel directory that {@see \LoyalSecurity\Setup\WafKernelBundler} mirrors
 * verbatim into the deployed prepend bundle, so the two never drift out of sync.
 *
 * Verifying a known good bot (KAN-139). A request is verified for a bot when its User-Agent names
 * the bot AND either its address is inside the bot's published IP ranges ({@see match_range()}, the
 * data file `data/bot-ranges.php`, instant, no DNS, works for IPv6) OR the forward-confirmed
 * reverse DNS of its address ends in one of the bot's trusted suffixes ({@see suffixes_for()}, done
 * off the request path by the verification cron). The User-Agent alone is never trusted. Callers
 * outside the firewall (the Pro Sentinel) use {@see identify()} here and
 * `LoyalSecurity\Modules\Firewall\BotVerifier::verify_now()`.
 */
class BotSignatures {

	/** Substrings that identify vulnerability scanners and attack tools. Always blocked. */
	public const BAD_AGENTS = array(
		'masscan', 'zgrab', 'nikto', 'sqlmap', 'nessus', 'acunetix', 'nmap', 'dirbuster',
		'gobuster', 'wpscan', 'fimap', 'havij', 'jorgee', 'morfeus', 'zmeu', 'libwww-perl',
		// 1.5.4: distinctive vulnerability-scanner / fuzzer / exploitation-tool user agents found
		// passing in the 2026-10 pen test. All are tool-specific tokens that do not occur in real
		// browser or integration traffic. 'fuzz faster u fool' is ffuf's default UA (the string
		// 'ffuf' itself never appears in it). OWASP ZAP is matched only as the two product tokens
		// it advertises itself with, '(zap)' and 'zap/<version>'; the bare token 'zap' is not
		// used because it collides with legitimate services such as Zapier, and neither token
		// matches 'Zapier' or 'Zapier/1.0'.
		'nuclei', 'feroxbuster', 'wfuzz', 'commix', 'xsstrike', 'dirsearch', 'fuzz faster u fool',
		'(zap)', 'zap/',
	);

	/**
	 * Generic HTTP libraries. Blocked only when the site owner opts in (`block_http_clients`):
	 * payment webhooks, shipping and accounting integrations, uptime checks and server cron jobs
	 * use these clients every day, and blocking them breaks orders silently.
	 */
	public const HTTP_CLIENTS = array( 'python-requests', 'go-http-client', 'curl/', 'winhttp' );

	/**
	 * SEO and backlink crawlers. Blocked only when the site owner opts in (`block_seo_crawlers`):
	 * many owners run these tools on their own site, and Petal is a search engine.
	 */
	public const SEO_CRAWLERS = array( 'semrushbot', 'ahrefsbot', 'dotbot', 'mj12bot', 'petalbot', 'megaindex' );

	/**
	 * The blocked user-agent substrings for a site's settings.
	 *
	 * @param bool $http_clients Whether generic HTTP libraries are blocked.
	 * @param bool $seo_crawlers Whether SEO crawlers are blocked.
	 * @return string[]
	 */
	public static function blocked_agents( bool $http_clients, bool $seo_crawlers ): array {
		return array_merge(
			self::BAD_AGENTS,
			$http_clients ? self::HTTP_CLIENTS : array(),
			$seo_crawlers ? self::SEO_CRAWLERS : array()
		);
	}

	/**
	 * Known good bots in groups: UA tokens, the hostname suffixes their reverse DNS ends in, and
	 * (where the operator publishes them) the IP ranges in `data/bot-ranges.php` under the same
	 * group id. A group with neither suffixes nor ranges is recognised but can never be verified.
	 *
	 * A group is one operator's agents of one `kind` that share a published source. Where an operator
	 * publishes separate lists for separate agents (Google, OpenAI, Perplexity, Amazon, DuckDuckGo),
	 * each list is its own group, and a token verifies only against ITS group's ranges: the address of
	 * a user-triggered fetcher never verifies a crawler token. Several groups may share one source
	 * (Meta, Anthropic, Pinterest) when the operator publishes one list for all its agents. Group ids:
	 * the operator id for its main crawler group, `<operator>-<suffix>` for the others; `label` is the
	 * operator's name in every group. `kind`: crawler (automatic crawling and indexing),
	 * user-triggered (a fetch someone asks for, so it can be pointed at a URL of their choosing),
	 * preview (link-preview fetchers of chat and social networks), monitor (uptime and performance
	 * monitors). Pro reads the kind from {@see identify()}.
	 *
	 * `tier` (optional): the rate-limit tier a VERIFIED agent of the group earns. Absent means the
	 * verified-bot tier (`bot_verify_requests` / `bot_verify_window`, 600 per 60 s by default). `normal`
	 * means the ordinary visitor tier (`rate_limit_requests` / `rate_limit_window`): the group is still
	 * recognised and verified (it excuses the owner's opt-in blocks and Sentinel treats it as a verified
	 * crawler), it simply earns no concession. It is set for the groups whose purpose is AI training or AI
	 * retrieval (OpenAI, Anthropic, Perplexity, Common Crawl, Amazon's Amazonbot family, Google-Agent,
	 * DuckAssist): their crawlers are heavy and an owner who wants them to have more can set a
	 * per-signature rate (`bot_rate_overrides`), which always wins. The tier is read through
	 * {@see tier_for()} by Standard Mode (BotBlocker::rate_for()) and baked per token into the
	 * Optimized-Mode config by FirewallModule::export_bot_rules(), so both modes always agree. A group
	 * that mixes AI agents with others (Google's `google` and `google-user`, Meta's groups) cannot be
	 * tiered per agent and keeps the verified-bot tier. `docs/tests/refresh-bot-ranges.py` writes the
	 * same field into the data file and `docs/tests/kan141-bot-follow-ups.php` fails if they disagree.
	 *
	 * Tokens are lowercase substrings of the User-Agent header. They are kept distinctive on
	 * purpose (a token that also occurs in browsers or HTTP libraries would exempt unrelated
	 * traffic from the bad-agent list), and none may collide with BAD_AGENTS, HTTP_CLIENTS or
	 * SEO_CRAWLERS: a VERIFIED good bot excuses the owner's opt-in groups in BotBlocker::evaluate()
	 * (never an attack tool, never the owner's own blocked-agent list), so the SEO crawlers an owner
	 * can opt to block (ahrefsbot, semrushbot ...) are deliberately not here.
	 * Suffixes and ranges come from each operator's own documentation; the sources are listed in
	 * `docs/tests/refresh-bot-ranges.py` and in the data file header, and
	 * `docs/tests/kan139-bot-ranges.php` checks this table against the data file.
	 *
	 * @var array<string, array{label: string, kind: string, tier?: string, tokens: string[], suffixes: string[]}>
	 */
	public const GROUPS = array(
		// Google (developers.google.com/search/docs/crawling-indexing/verifying-googlebot): one group per
		// range list Google publishes. A token verifies only against ITS list, so the address of a
		// user-triggered fetcher never proves Googlebot, and a crawler address never proves a fetcher.
		// Google's user-triggered-fetchers.json (customer-hosted *.gae.googleusercontent.com addresses) is
		// deliberately not used at all: anyone can run code on App Engine.
		'google'            => array(
			'label'    => 'Google',
			'kind'     => 'crawler',
			'tokens'   => array( 'googlebot', 'googleother', 'google-inspectiontool', 'storebot-google', 'google-cloudvertexbot' ),
			'suffixes' => array( 'googlebot.com', 'google.com' ),
		),
		'google-special'    => array(
			'label'    => 'Google',
			'kind'     => 'crawler',
			'tokens'   => array( 'adsbot-google', 'mediapartners-google', 'apis-google', 'duplexweb-google', 'google-safety' ),
			'suffixes' => array( 'google.com' ),
		),
		'google-user'       => array(
			'label'    => 'Google',
			'kind'     => 'user-triggered',
			'tokens'   => array(
				'feedfetcher-google', 'google-read-aloud', 'google-site-verification', 'googleproducer', 'google-cws',
				'google-notebooklm', 'google-gemininotebook', 'google-pinpoint', 'googlemessages',
			),
			'suffixes' => array( 'google.com' ),
		),
		'google-agent'      => array(
			'label'    => 'Google',
			'kind'     => 'user-triggered',
			'tier'     => 'normal',
			'tokens'   => array( 'google-agent' ),
			'suffixes' => array( 'google.com' ),
		),
		'bing'              => array(
			'label'    => 'Microsoft Bing',
			'kind'     => 'crawler',
			'tokens'   => array( 'bingbot' ),
			'suffixes' => array( 'search.msn.com' ),
		),
		'apple'             => array(
			'label'    => 'Apple',
			'kind'     => 'crawler',
			'tokens'   => array( 'applebot' ),
			'suffixes' => array( 'applebot.apple.com' ),
		),
		'duckduckgo'        => array(
			'label'    => 'DuckDuckGo',
			'kind'     => 'crawler',
			'tokens'   => array( 'duckduckbot' ),
			'suffixes' => array( 'duckduckgo.com' ),
		),
		'duckduckgo-assist' => array(
			'label'    => 'DuckDuckGo',
			'kind'     => 'user-triggered',
			'tier'     => 'normal',
			'tokens'   => array( 'duckassistbot' ),
			'suffixes' => array( 'duckduckgo.com' ),
		),
		// Meta publishes one list (the routes of AS32934) for all its agents: three groups, one source.
		'meta'              => array(
			'label'    => 'Meta',
			'kind'     => 'crawler',
			'tokens'   => array( 'facebot', 'meta-externalagent', 'meta-webindexer' ),
			'suffixes' => array( 'fbsv.net' ),
		),
		'meta-preview'      => array(
			'label'    => 'Meta',
			'kind'     => 'preview',
			'tokens'   => array( 'facebookexternalhit' ),
			'suffixes' => array( 'fbsv.net' ),
		),
		'meta-user'         => array(
			'label'    => 'Meta',
			'kind'     => 'user-triggered',
			'tokens'   => array( 'facebookcatalog', 'meta-externalfetcher', 'meta-externalads' ),
			'suffixes' => array( 'fbsv.net' ),
		),
		// OpenAI, Perplexity and Amazon publish one list per bot.
		'openai'            => array(
			'label'    => 'OpenAI',
			'kind'     => 'crawler',
			'tier'     => 'normal',
			'tokens'   => array( 'gptbot' ),
			'suffixes' => array(),
		),
		'openai-search'     => array(
			'label'    => 'OpenAI',
			'kind'     => 'crawler',
			'tier'     => 'normal',
			'tokens'   => array( 'oai-searchbot' ),
			'suffixes' => array(),
		),
		'openai-ads'        => array(
			'label'    => 'OpenAI',
			'kind'     => 'crawler',
			'tier'     => 'normal',
			'tokens'   => array( 'oai-adsbot' ),
			'suffixes' => array(),
		),
		'openai-user'       => array(
			'label'    => 'OpenAI',
			'kind'     => 'user-triggered',
			'tier'     => 'normal',
			'tokens'   => array( 'chatgpt-user' ),
			'suffixes' => array(),
		),
		'perplexity'        => array(
			'label'    => 'Perplexity',
			'kind'     => 'crawler',
			'tier'     => 'normal',
			'tokens'   => array( 'perplexitybot' ),
			'suffixes' => array(),
		),
		'perplexity-user'   => array(
			'label'    => 'Perplexity',
			'kind'     => 'user-triggered',
			'tier'     => 'normal',
			'tokens'   => array( 'perplexity-user' ),
			'suffixes' => array(),
		),
		// Anthropic publishes one list for all its agents.
		'anthropic'         => array(
			'label'    => 'Anthropic',
			'kind'     => 'crawler',
			'tier'     => 'normal',
			'tokens'   => array( 'claudebot', 'claude-searchbot' ),
			'suffixes' => array(),
		),
		'anthropic-user'    => array(
			'label'    => 'Anthropic',
			'kind'     => 'user-triggered',
			'tier'     => 'normal',
			'tokens'   => array( 'claude-user' ),
			'suffixes' => array(),
		),
		'commoncrawl'       => array(
			'label'    => 'Common Crawl',
			'kind'     => 'crawler',
			'tier'     => 'normal',
			'tokens'   => array( 'ccbot' ),
			'suffixes' => array(),
		),
		'amazon'            => array(
			'label'    => 'Amazon',
			'kind'     => 'crawler',
			'tier'     => 'normal',
			'tokens'   => array( 'amazonbot' ),
			'suffixes' => array(),
		),
		'amazon-search'     => array(
			'label'    => 'Amazon',
			'kind'     => 'crawler',
			'tier'     => 'normal',
			'tokens'   => array( 'amzn-searchbot' ),
			'suffixes' => array(),
		),
		'amazon-user'       => array(
			'label'    => 'Amazon',
			'kind'     => 'user-triggered',
			'tier'     => 'normal',
			'tokens'   => array( 'amzn-user' ),
			'suffixes' => array(),
		),
		'telegram'          => array(
			'label'    => 'Telegram',
			'kind'     => 'preview',
			'tokens'   => array( 'telegrambot' ),
			'suffixes' => array(),
		),
		'uptimerobot'       => array(
			'label'    => 'UptimeRobot',
			'kind'     => 'monitor',
			'tokens'   => array( 'uptimerobot' ),
			'suffixes' => array(),
		),
		'pingdom'           => array(
			'label'    => 'Pingdom',
			'kind'     => 'monitor',
			'tokens'   => array( 'pingdom.com_bot' ),
			'suffixes' => array(),
		),
		// Pinterest prints one range for all its agents.
		'pinterest'         => array(
			'label'    => 'Pinterest',
			'kind'     => 'crawler',
			'tokens'   => array( 'pinterestbot' ),
			'suffixes' => array(),
		),
		'pinterest-preview' => array(
			'label'    => 'Pinterest',
			'kind'     => 'preview',
			'tokens'   => array( 'pinterest/0.2' ),
			'suffixes' => array(),
		),
		'yandex'            => array(
			'label'    => 'Yandex',
			'kind'     => 'crawler',
			'tokens'   => array(
				'yandexbot', 'yandexmobilebot', 'yandeximages', 'yandexvideo', 'yandexmedia', 'yandexfavicons',
				'yandexwebmaster', 'yandexmetrika',
			),
			'suffixes' => array( 'yandex.ru', 'yandex.net', 'yandex.com' ),
		),
		'baidu'             => array(
			'label'    => 'Baidu',
			'kind'     => 'crawler',
			'tokens'   => array( 'baiduspider' ),
			'suffixes' => array( 'baidu.com', 'baidu.jp' ),
		),
		'naver'             => array(
			'label'    => 'Naver',
			'kind'     => 'crawler',
			'tokens'   => array( 'yeti/', 'ads-naver' ),
			'suffixes' => array( 'naver.com' ),
		),
		'seznam'            => array(
			'label'    => 'Seznam',
			'kind'     => 'crawler',
			'tokens'   => array( 'seznambot' ),
			'suffixes' => array( 'seznam.cz' ),
		),
		// Recognised (never blocked) but the operator publishes neither a range list nor a reverse-DNS
		// rule, so it can never be verified and never earns the verified-bot rate tier.
		'slack'             => array(
			'label'    => 'Slack',
			'kind'     => 'preview',
			'tokens'   => array( 'slackbot' ),
			'suffixes' => array(),
		),
	);

	/**
	 * Every token of GROUPS, in order. Kept as a literal because the Pro plugin reads this constant;
	 * `docs/tests/kan139-bot-ranges.php` fails if it ever differs from GROUPS.
	 *
	 * @var string[]
	 */
	public const GOOD_AGENTS = array(
		'googlebot', 'googleother', 'google-inspectiontool', 'storebot-google', 'google-cloudvertexbot',
		'adsbot-google', 'mediapartners-google', 'apis-google', 'duplexweb-google', 'google-safety',
		'feedfetcher-google', 'google-read-aloud', 'google-site-verification', 'googleproducer', 'google-cws',
		'google-notebooklm', 'google-gemininotebook', 'google-pinpoint', 'googlemessages',
		'google-agent',
		'bingbot',
		'applebot',
		'duckduckbot',
		'duckassistbot',
		'facebot', 'meta-externalagent', 'meta-webindexer',
		'facebookexternalhit',
		'facebookcatalog', 'meta-externalfetcher', 'meta-externalads',
		'gptbot',
		'oai-searchbot',
		'oai-adsbot',
		'chatgpt-user',
		'perplexitybot',
		'perplexity-user',
		'claudebot', 'claude-searchbot',
		'claude-user',
		'ccbot',
		'amazonbot',
		'amzn-searchbot',
		'amzn-user',
		'telegrambot',
		'uptimerobot',
		'pingdom.com_bot',
		'pinterestbot',
		'pinterest/0.2',
		'yandexbot', 'yandexmobilebot', 'yandeximages', 'yandexvideo', 'yandexmedia', 'yandexfavicons',
		'yandexwebmaster', 'yandexmetrika',
		'baiduspider',
		'yeti/', 'ads-naver',
		'seznambot',
		'slackbot',
	);

	/** Data file with the published ranges, relative to the plugin (and to the firewall bundle) root. */
	public const RANGES_FILE = 'data/bot-ranges.php';

	/**
	 * Ranges by group id, loaded once per request by {@see range_data()}.
	 *
	 * @var array<string, array{v4: string, v6: string}>|null
	 */
	private static ?array $ranges = null;

	/**
	 * First GOOD_AGENTS substring found in the (already-lowercased, trimmed) UA, or '' if none.
	 */
	public static function matches_good( string $ua ): string {
		foreach ( self::GOOD_AGENTS as $good ) {
			if ( false !== strpos( $ua, $good ) ) {
				return $good;
			}
		}
		return '';
	}

	/**
	 * Group id (key of GROUPS) a token belongs to, or '' for an unknown token.
	 *
	 * @param string $token Lowercase GOOD_AGENTS token.
	 */
	public static function group_for( string $token ): string {
		foreach ( self::GROUPS as $id => $group ) {
			if ( in_array( $token, $group['tokens'], true ) ) {
				return (string) $id;
			}
		}
		return '';
	}

	/** The tier of an agent that earns no concession: the ordinary visitor rate limit. */
	public const TIER_NORMAL = 'normal';

	/** The tier of a verified search engine, monitor or preview fetcher: the verified-bot rate limit. */
	public const TIER_VERIFIED = 'verified';

	/**
	 * The rate tier a VERIFIED token earns: {@see self::TIER_NORMAL} (the ordinary visitor limit) for the AI
	 * crawler groups, {@see self::TIER_VERIFIED} for everything else, including a token this table does not
	 * know (an owner's custom rule). Does no I/O.
	 *
	 * @param string $token Lowercase token.
	 */
	public static function tier_for( string $token ): string {
		$group = self::group_for( $token );
		return '' !== $group && self::TIER_NORMAL === ( self::GROUPS[ $group ]['tier'] ?? '' ) ? self::TIER_NORMAL : self::TIER_VERIFIED;
	}

	/**
	 * The key a reverse-DNS verdict is stored under for a token: its group id, or `custom:<token>` for a
	 * token that is in no group (an owner's own "verified" rule). A verdict is only ever valid for the group
	 * it was made for, so an address that proved to be Google's never proves Bing (KAN-141).
	 *
	 * @param string $token Lowercase token.
	 */
	public static function verdict_group( string $token ): string {
		$group = self::group_for( $token );
		return '' !== $group ? $group : 'custom:' . $token;
	}

	/**
	 * Frozen copy of the 1.5.x suffix table. NOTHING in this version reads it: {@see GROUPS} and
	 * {@see suffixes_for()} are the source of truth. It exists only because WordPress runs the plugin
	 * update inside the request that started it, with the OLD code still in memory and the NEW files
	 * already on disk. The old FirewallModule (1.5.x) reads `BotSignatures::TRUSTED_SUFFIXES` from the
	 * `upgrader_process_complete` hook, and a class loaded after the swap is the new one, so without this
	 * constant that request ends in a fatal error. Keep it until no supported upgrade path starts from 1.5.x.
	 *
	 * @deprecated 1.6.0 Use {@see suffixes_for()}.
	 * @var array<string, string[]>
	 */
	public const TRUSTED_SUFFIXES = array(
		'googlebot'           => array( 'googlebot.com', 'google.com' ),
		'bingbot'             => array( 'search.msn.com' ),
		'applebot'            => array( 'applebot.apple.com' ),
		'duckduckbot'         => array( 'duckduckgo.com' ),
		'facebookexternalhit' => array( 'fbsv.net' ),
	);

	/**
	 * Forward-confirmed reverse-DNS suffixes a token's PTR record must end in. This is the DNS
	 * half of the anti-spoofing check: anyone can set any User-Agent, but nobody else controls the
	 * reverse DNS of Google's or Meta's address space. Empty for a token that has none (it can still
	 * be verified by published range, see {@see match_range()}).
	 *
	 * @param string $token Lowercase GOOD_AGENTS token.
	 * @return string[]
	 */
	public static function suffixes_for( string $token ): array {
		$group = self::group_for( $token );
		return '' === $group ? array() : self::GROUPS[ $group ]['suffixes'];
	}

	/**
	 * Which known good bot a User-Agent claims to be. A claim only: nothing here looks at the
	 * address, so the result must never be trusted on its own. Does no I/O besides loading the
	 * range data file once (to say whether ranges exist).
	 *
	 * @param string $user_agent Raw User-Agent header.
	 * @return array{bot: string, group: string, label: string, kind: string, tier: string, suffixes: string[], ranges: bool}|null
	 *         `bot` is the matched lowercase token, `group` its group id (a key of GROUPS), `label` the
	 *         operator's name, `kind` crawler | user-triggered | preview | monitor (a fetch someone can
	 *         point at a URL of their choosing is user-triggered or preview), `tier` the rate tier a verified
	 *         request earns (see {@see tier_for()}), `suffixes` the PTR suffixes
	 *         that can verify it, `ranges` whether published IP ranges exist for it. Null when the
	 *         User-Agent claims no known good bot.
	 */
	public static function identify( string $user_agent ): ?array {
		$token = self::matches_good( strtolower( trim( $user_agent ) ) );
		if ( '' === $token ) {
			return null;
		}
		$group = self::group_for( $token );
		return array(
			'bot'      => $token,
			'group'    => $group,
			'label'    => '' === $group ? $token : self::GROUPS[ $group ]['label'],
			'kind'     => '' === $group ? 'crawler' : self::GROUPS[ $group ]['kind'],
			'tier'     => self::tier_for( $token ),
			'suffixes' => self::suffixes_for( $token ),
			'ranges'   => '' !== $group && self::has_ranges( $group ),
		);
	}

	/**
	 * Whether the data file holds published ranges for a group.
	 *
	 * @param string $group Group id.
	 */
	public static function has_ranges( string $group ): bool {
		$data = self::range_data();
		return isset( $data[ $group ] ) && ( '' !== $data[ $group ]['v4'] || '' !== $data[ $group ]['v6'] );
	}

	/**
	 * The published block of a group that contains an address: no DNS and no network, one binary
	 * search over the group's sorted blocks. IPv6 is compared in packed form (so every spelling of
	 * an address matches), an IPv4-mapped IPv6 address (`::ffff:1.2.3.4`) is looked up as the IPv4
	 * address it carries, and an invalid address never matches.
	 *
	 * A family's blocks are one string (see docs/tests/refresh-bot-ranges.py): a newline, then one
	 * fixed-width record "FIRST LAST BITS" per line, each ended by a newline.
	 *
	 * @param string                    $ip     Client address, any valid spelling.
	 * @param string                    $group  Group id (key of GROUPS).
	 * @param array<string, mixed>|null $groups Range data to search instead of the data file (tests).
	 * @return string|null The matching block as CIDR text (`2a03:2880::/31`), or null.
	 */
	public static function match_range( string $ip, string $group, ?array $groups = null ): ?string {
		$data = null === $groups ? self::range_data() : $groups;
		if ( ! isset( $data[ $group ] ) || false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return null;
		}
		$bin = inet_pton( $ip );
		if ( false === $bin ) {
			return null;
		}
		if ( 16 === strlen( $bin ) && 0 === strncmp( $bin, str_repeat( "\0", 10 ) . "\xff\xff", 12 ) ) {
			$bin = substr( $bin, 12 );
		}
		$hex_len = 2 * strlen( $bin );               // 8 for IPv4, 32 for IPv6.
		$text    = (string) ( $data[ $group ][ 8 === $hex_len ? 'v4' : 'v6' ] ?? '' );
		$width   = 2 * $hex_len + 2 + ( 8 === $hex_len ? 2 : 3 ); // "FIRST LAST BITS" without the newline.
		$step    = $width + 1;
		if ( strlen( $text ) < $step + 1 ) {
			return null;
		}
		$hex = bin2hex( $bin );
		$lo  = 0;
		$hi  = intdiv( strlen( $text ) - 1, $step ) - 1;
		while ( $lo <= $hi ) {
			$mid = ( $lo + $hi ) >> 1;
			$at  = 1 + $mid * $step;
			if ( strcmp( $hex, substr( $text, $at, $hex_len ) ) < 0 ) {
				$hi = $mid - 1;
			} elseif ( strcmp( $hex, substr( $text, $at + $hex_len + 1, $hex_len ) ) > 0 ) {
				$lo = $mid + 1;
			} else {
				$first = inet_ntop( (string) hex2bin( substr( $text, $at, $hex_len ) ) );
				return false === $first ? null : $first . '/' . (int) substr( $text, $at + 2 * $hex_len + 2, $width - 2 * $hex_len - 2 );
			}
		}
		return null;
	}

	/**
	 * Narrowest prefix an owner's own trusted range may have (KAN-153): IPv4 /8, IPv6 /16. The Bot Rules form
	 * refuses anything wider when the rule is saved (class BotTrust, outside the firewall copy); this is
	 * the same floor again at match time, so a rule stored some other way (a hand-edited option, an import)
	 * can never make "trusted" mean "everybody". A prefix of 0 (`0.0.0.0/0`, `::/0`) never matches.
	 */
	public const CUSTOM_MIN_BITS_V4 = 8;
	public const CUSTOM_MIN_BITS_V6 = 16;

	/**
	 * Whether an address is inside one of an owner's own trusted ranges (the `trusted_ranges` of a custom bot
	 * rule, as CIDR text: `203.0.113.0/24`, `2001:db8::/32`, `198.51.100.7/32`). No DNS, no network, no data
	 * file: the same answer in Standard Mode and in the Optimized-Mode copy. Any IPv6 spelling matches, an
	 * IPv4-mapped IPv6 address is looked up as the IPv4 address it carries, a prefix that is not on a byte
	 * boundary (`/29`) is compared bit by bit, and an entry that is malformed, has no prefix or is wider than
	 * the floor above is skipped (never matches). An invalid address matches nothing.
	 *
	 * @param string            $ip     Client address, any valid spelling.
	 * @param array<int,string> $ranges Trusted ranges (CIDR text).
	 */
	public static function in_custom_ranges( string $ip, array $ranges ): bool {
		return Ip::in_range_list( $ip, $ranges, self::CUSTOM_MIN_BITS_V4, self::CUSTOM_MIN_BITS_V6 );
	}

	/**
	 * The published ranges by group id, from the data file next to this plugin's `src/` (the same
	 * relative path inside the Optimized-Mode firewall bundle). Loaded once per request. A missing or
	 * malformed file gives an empty table: nothing is range-verified and reverse DNS decides alone.
	 *
	 * @return array<string, array{v4: string, v6: string}>
	 */
	public static function range_data(): array {
		if ( null === self::$ranges ) {
			self::$ranges = self::load_ranges( dirname( __DIR__, 2 ) . '/' . self::RANGES_FILE );
		}
		return self::$ranges;
	}

	/**
	 * Read and validate a ranges data file. Anything wrong with it can only LOSE range
	 * verification, never grant it: a missing, unreadable, truncated (a parse error), corrupt or
	 * wrongly shaped file gives an empty table, so nobody is range-verified and a request is
	 * judged as an ordinary visitor (reverse DNS may still verify a bot, and no WAF rule is ever
	 * skipped for a claimed bot name). Inside a family, a record that is not exactly "FIRST LAST
	 * BITS" (wrong width, a prefix length outside 1..32 / 1..128, which would make a hand-edited
	 * `/00` record match every address) is dropped and the rest is kept.
	 *
	 * @param string $file Absolute path.
	 * @return array<string, array{v4: string, v6: string}>
	 */
	public static function load_ranges( string $file ): array {
		if ( ! is_file( $file ) ) {
			return array();
		}
		try {
			$loaded = include $file;
		} catch ( \Throwable $e ) {
			// A ParseError from a half-written or damaged file, or anything the file throws: no table.
			return array();
		}
		if ( ! is_array( $loaded ) || ! isset( $loaded['groups'] ) || ! is_array( $loaded['groups'] ) ) {
			return array();
		}
		// Whole family in one match (the normal case, no per-record work); the prefix length is
		// bounded to the address size.
		$whole = array(
			'v4' => '/\A\n(?:[0-9a-f]{8} [0-9a-f]{8} (?:0[1-9]|[12][0-9]|3[0-2])\n)++\z/',
			'v6' => '/\A\n(?:[0-9a-f]{32} [0-9a-f]{32} (?:00[1-9]|0[1-9][0-9]|1[01][0-9]|12[0-8])\n)++\z/',
		);
		$one   = array(
			'v4' => '/^[0-9a-f]{8} [0-9a-f]{8} (?:0[1-9]|[12][0-9]|3[0-2])$/m',
			'v6' => '/^[0-9a-f]{32} [0-9a-f]{32} (?:00[1-9]|0[1-9][0-9]|1[01][0-9]|12[0-8])$/m',
		);
		$out   = array();
		foreach ( $loaded['groups'] as $id => $group ) {
			if ( ! is_array( $group ) ) {
				continue;
			}
			$entry = array();
			foreach ( array( 'v4', 'v6' ) as $family ) {
				$text = isset( $group[ $family ] ) && is_string( $group[ $family ] ) ? $group[ $family ] : '';
				if ( false !== strpos( $text, "\r" ) ) {
					$text = str_replace( "\r", '', $text ); // A CRLF checkout of the data file.
				}
				if ( '' !== $text && 1 !== preg_match( $whole[ $family ], $text ) ) {
					$kept = preg_match_all( $one[ $family ], $text, $found ) ? $found[0] : array();
					$text = $kept ? "\n" . implode( "\n", $kept ) . "\n" : '';
				}
				$entry[ $family ] = $text;
			}
			$out[ (string) $id ] = $entry;
		}
		return $out;
	}
}
