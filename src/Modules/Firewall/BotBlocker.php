<?php
/**
 * Malicious-bot blocking.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Firewall;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Core\Settings;
use LoyalSecurity\Waf\BotSignatures;
use LoyalSecurity\Waf\FileStore;

/**
 * Blocks requests from known bad user agents and (optionally) empty user agents, while
 * never blocking claimed-good bots outright. Signatures live in {@see BotSignatures}, shared
 * with the Optimized-Mode prepend so both modes agree on what a "good" or "bad" UA looks like.
 */
class BotBlocker {

	private Settings $settings;

	public function __construct( Settings $settings ) {
		$this->settings = $settings;
	}

	/**
	 * Decide whether the current request's user agent should be blocked.
	 *
	 * Order, which the Optimized-Mode prepend (step 1b-1d) follows exactly:
	 *  1. the owner's own blocks always win, over any good bot, verified or not: the custom
	 *     "blocked" rules, then the "Custom blocked user agents" list;
	 *  2. attack-tool signatures ({@see BotSignatures::BAD_AGENTS}) block whatever else the header says;
	 *  3. the groups the owner opted into (HTTP clients, SEO crawlers) block unless the request is
	 *     from a known good bot that is VERIFIED for this address (published range or a cached
	 *     reverse-DNS verdict, no lookup here), or matches one of the owner's custom "verified"
	 *     rules. A bot name alone, unproven, excuses nothing: anyone can send `curl/8 telegrambot`.
	 *
	 * @param string $user_agent Raw User-Agent header.
	 * @param string $ip         Client address, used only to verify a claimed good bot for step 3;
	 *                           empty means nothing can be verified, so no good bot excuses a block.
	 * @return string|null Reason if blocked, null if allowed.
	 */
	public function evaluate( string $user_agent, string $ip = '' ): ?string {
		$ua = strtolower( trim( $user_agent ) );

		if ( '' === $ua ) {
			return $this->settings->get( 'firewall', 'block_empty_ua', false ) ? 'empty_user_agent' : null;
		}

		// Admin-added blocks always win, even over a builtin-trusted signature — this is the
		// only way to fully block a bot that would otherwise get an automatic pass below (e.g.
		// an admin who's decided they don't want a particular crawler on their site at all).
		foreach ( $this->custom_blocked_signatures() as $blocked ) {
			if ( '' !== $blocked && false !== strpos( $ua, $blocked ) ) {
				return 'bad_user_agent:custom:' . $blocked;
			}
		}
		// The same for the "Custom blocked user agents" list: an owner who blocks gptbot means it,
		// verified or not (the list of good bots is long enough now to overlap what owners block).
		foreach ( $this->custom_bad_agents() as $bad ) {
			if ( false !== strpos( $ua, $bad ) ) {
				return 'bad_user_agent:' . $bad;
			}
		}

		// A bot name in the header excuses the opt-in groups below, never an attack tool: anyone
		// can add "Googlebot" to sqlmap's User-Agent (KAN-139). Real crawlers never carry these
		// tokens, and the Optimized-Mode prepend applies the same rule.
		foreach ( BotSignatures::BAD_AGENTS as $attack_tool ) {
			if ( false !== strpos( $ua, $attack_tool ) ) {
				return 'bad_user_agent:' . $attack_tool;
			}
		}

		$builtin = BotSignatures::blocked_agents(
			(bool) $this->settings->get( 'firewall', 'block_http_clients', false ),
			(bool) $this->settings->get( 'firewall', 'block_seo_crawlers', false )
		);
		foreach ( $builtin as $bad ) {
			if ( '' !== $bad && false !== strpos( $ua, $bad ) ) {
				if ( $this->excused_by_good_bot( $ua, $ip ) ) {
					return null;
				}
				return 'bad_user_agent:' . $bad;
			}
		}

		return null;
	}

	/**
	 * Whether a request that matched one of the opt-in groups is excused: its User-Agent names a
	 * built-in good bot that is verified for this address right now (range or cached DNS verdict;
	 * never a lookup, never queued here), or one of the owner's own custom "verified" rules. A custom rule
	 * with NOTHING to prove it with (no trusted IP range, no DNS suffix) is the owner's explicit decision and
	 * excuses on the User-Agent alone; one WITH a range or suffix excuses only a request that passes it
	 * (see {@see custom_rule_proves()}): from anywhere else the name is just a claim, as for a built-in bot.
	 * Verification switched off (`bot_verify_enabled`) verifies nothing.
	 *
	 * @param string $ua Lowercase, trimmed User-Agent.
	 * @param string $ip Client address.
	 */
	private function excused_by_good_bot( string $ua, string $ip ): bool {
		foreach ( ( new CustomBotRules() )->active() as $rule ) {
			if ( 'verified' !== ( $rule['type'] ?? '' ) ) {
				continue;
			}
			$sig = strtolower( (string) ( $rule['signature'] ?? '' ) );
			if ( '' === $sig || false === strpos( $ua, $sig ) ) {
				continue;
			}
			if ( ! CustomBotRules::suffixes_of( $rule ) && ! CustomBotRules::ranges_of( $rule ) ) {
				return true; // No proof configured: an explicit decision, not a claim to prove.
			}
			if ( $this->custom_rule_proves( $rule, $sig, $ip ) ) {
				return true;
			}
		}
		return '' !== $ip
			&& (bool) $this->settings->get( 'firewall', 'bot_verify_enabled', true )
			&& null !== $this->builtin_claim( $ua, $ip, false )[0];
	}

	/**
	 * Whether this request passes the proof a custom "verified" rule asks for: its address is inside one of the
	 * rule's trusted ranges (instant), or a cached reverse-DNS verdict for the rule's suffixes says so (no
	 * lookup, nothing queued). The same machinery as the verified rate tier. Verification switched off proves
	 * nothing.
	 *
	 * @param array<string, mixed> $rule Stored rule.
	 * @param string               $sig  Its lowercase signature.
	 * @param string               $ip   Client address.
	 */
	private function custom_rule_proves( array $rule, string $sig, string $ip ): bool {
		if ( '' === $ip || ! (bool) $this->settings->get( 'firewall', 'bot_verify_enabled', true ) ) {
			return false;
		}
		$ranges = CustomBotRules::ranges_of( $rule );
		if ( $ranges && BotSignatures::in_custom_ranges( $ip, $ranges ) ) {
			return true;
		}
		if ( CustomBotRules::suffixes_of( $rule ) ) {
			$ttl = DAY_IN_SECONDS * max( 1, (int) $this->settings->get( 'firewall', 'bot_verify_ttl_days', 30 ) );
			return true === ( new FileStore( BanStore::storage_dir() ) )->bot_verdict( $ip, $ttl, CustomBotRules::verdict_group( $sig ) );
		}
		return false;
	}

	/**
	 * If the UA matches a known-good crawler signature, report whether it's *verified* and so
	 * eligible for the more generous rate-limit tier. Two proofs count, neither needs a DNS
	 * lookup here: the address is inside the bot's published IP ranges
	 * ({@see BotSignatures::match_range()}, instant, IPv4 and IPv6), or a cached forward-confirmed
	 * reverse-DNS verdict says so. The lookup itself only ever happens in BotVerifier's
	 * background cron. An unverified or never-checked claim is queued for that cron and treated
	 * as an ordinary visitor this request (no special tier, but not blocked either). The
	 * User-Agent alone never verifies anything, and verification never skips a WAF rule: it
	 * only selects the rate tier.
	 *
	 * Only signatures with published ranges or a real trusted DNS suffix — builtin ones from
	 * {@see BotSignatures::GROUPS}, or a custom rule with admin-provided trusted DNS suffixes or IP ranges —
	 * ever reach the verify-and-queue flow. A custom "verified" rule added without a suffix is
	 * still excuses the opt-in groups in evaluate() (an owner decision), it just never earns the bonus tier,
	 * since nothing actually confirms the claim.
	 */
	public function verified_bot_signature( string $user_agent, string $ip ): ?string {
		if ( ! (bool) $this->settings->get( 'firewall', 'bot_verify_enabled', true ) ) {
			return null;
		}
		$ua = strtolower( trim( $user_agent ) );

		list( $signature, $decided ) = $this->builtin_claim( $ua, $ip, true );
		if ( $decided ) {
			return $signature; // A built-in bot with a way to verify it: range or DNS verdict decides, no fall-through.
		}

		foreach ( ( new CustomBotRules() )->active() as $rule ) {
			if ( 'verified' !== ( $rule['type'] ?? '' ) ) {
				continue;
			}
			$suffixes = CustomBotRules::suffixes_of( $rule );
			$ranges   = CustomBotRules::ranges_of( $rule );
			if ( ! $suffixes && ! $ranges ) {
				continue; // Nothing to prove it with = never eligible for the bonus tier.
			}
			$sig = strtolower( (string) ( $rule['signature'] ?? '' ) );
			if ( '' === $sig || false === strpos( $ua, $sig ) ) {
				continue;
			}
			// The owner's own trusted IP ranges (KAN-153): inside one the claim is verified at once, no DNS and
			// no cache, exactly like a built-in bot inside its operator's published ranges.
			if ( $ranges && '' !== $ip && BotSignatures::in_custom_ranges( $ip, $ranges ) ) {
				return $sig;
			}
			if ( ! $suffixes ) {
				continue; // Ranges only and this address is outside them: the next rule naming the bot gets its turn, as in the prepend.
			}
			return $this->check_verdict( $sig, $ip, $suffixes, true, CustomBotRules::verdict_group( $sig ) );
		}

		return null;
	}

	/**
	 * What the User-Agent's built-in good-bot names say about this address. Walks the enabled
	 * built-in tokens in {@see BotSignatures::GOOD_AGENTS} order and settles on the first named one
	 * that can be verified at all: inside the operator's published ranges, or with a trusted
	 * reverse-DNS suffix (then the cached verdict decides, see {@see check_verdict()}). A named
	 * token the owner disabled, or one with neither ranges nor suffixes (slackbot), is skipped
	 * and the next name in the header gets its turn. The Optimized-Mode prepend runs this same
	 * walk over the same list (its list is already missing the disabled tokens), so both modes
	 * pick the same bot.
	 *
	 * @param string $ua    Lowercase, trimmed User-Agent.
	 * @param string $ip    Client address.
	 * @param bool   $queue Whether a never-checked address is queued for the DNS cron.
	 * @return array{0: ?string, 1: bool} The verified token (null when not verified), and whether a
	 *                                    verifiable built-in bot was named at all.
	 */
	private function builtin_claim( string $ua, string $ip, bool $queue ): array {
		$disabled = array_map( 'strtolower', (array) $this->settings->get( 'firewall', 'disabled_builtin_bots', array() ) );
		foreach ( BotSignatures::GOOD_AGENTS as $good ) {
			if ( false === strpos( $ua, $good ) || in_array( $good, $disabled, true ) ) {
				continue;
			}
			$group = BotSignatures::group_for( $good );
			if ( '' !== $group && null !== BotSignatures::match_range( $ip, $group ) ) {
				return array( $good, true ); // Inside the operator's published ranges: verified, no DNS, no cache.
			}
			$suffixes = BotSignatures::suffixes_for( $good );
			if ( $suffixes ) {
				return array( $this->check_verdict( $good, $ip, $suffixes, $queue, BotSignatures::verdict_group( $good ) ), true );
			}
		}
		return array( null, false );
	}

	/**
	 * Cache-gated verdict lookup shared by both the builtin and custom verified-bot paths — see
	 * verified_bot_signature()'s docblock for why the DNS lookup itself never happens here.
	 *
	 * @param array<string> $suffixes Trusted hostname suffixes to verify against.
	 * @param bool          $queue    Whether a never-checked address is queued for the DNS cron.
	 * @param string        $group    The group the verdict is for ({@see BotSignatures::verdict_group()}): a
	 *                                verdict made for another bot (or an old one that names none) is no
	 *                                answer, the address is asked again.
	 */
	private function check_verdict( string $signature, string $ip, array $suffixes, bool $queue, string $group ): ?string {
		$store   = new FileStore( BanStore::storage_dir() );
		$ttl     = DAY_IN_SECONDS * max( 1, (int) $this->settings->get( 'firewall', 'bot_verify_ttl_days', 30 ) );
		$verdict = $store->bot_verdict( $ip, $ttl, $group );

		if ( null === $verdict ) {
			if ( $queue ) {
				$store->queue_bot_verification( $ip, $signature, $suffixes, $group );
			}
			return null;
		}
		return $verdict ? $signature : null;
	}

	/**
	 * The rate limit a VERIFIED bot gets, as array( requests, window, custom ): the same answer for
	 * Standard Mode (FirewallModule's steady-state step), the Optimized-Mode config (the per-token
	 * requests/window baked by FirewallModule::export_bot_rules()) and the Bot Rules list, so the modes can
	 * never disagree. In order: the owner's per-signature override (always wins); the ordinary visitor limit
	 * (`rate_limit_requests` / `rate_limit_window`) for a token of a group with `tier` normal, the AI
	 * crawlers ({@see BotSignatures::tier_for()}); otherwise the verified-bot limit (`bot_verify_requests` /
	 * `bot_verify_window`, 600 per 60 s).
	 *
	 * @param Settings $settings  Plugin settings.
	 * @param string   $signature Lowercase token (built-in) or custom rule signature.
	 * @return array{0: int, 1: int, 2: bool} Requests, window in seconds, and whether it is the owner's override.
	 */
	public static function rate_for( Settings $settings, string $signature ): array {
		$overrides = (array) $settings->get( 'firewall', 'bot_rate_overrides', array() );
		$o         = $overrides[ $signature ] ?? null;
		if ( is_array( $o ) && isset( $o['requests'], $o['window'] ) ) {
			return array( (int) $o['requests'], (int) $o['window'], true );
		}
		if ( BotSignatures::TIER_NORMAL === BotSignatures::tier_for( $signature ) ) {
			return array( (int) $settings->get( 'firewall', 'rate_limit_requests', 240 ), (int) $settings->get( 'firewall', 'rate_limit_window', 60 ), false );
		}
		return array( (int) $settings->get( 'firewall', 'bot_verify_requests', 600 ), (int) $settings->get( 'firewall', 'bot_verify_window', 60 ), false );
	}

	/**
	 * Every active custom 'blocked' rule's signature — checked first in evaluate(), so an admin
	 * can block a signature even if it is also a built-in good bot.
	 *
	 * @return array<int, string>
	 */
	private function custom_blocked_signatures(): array {
		return array_values( array_filter( array_map(
			static fn( $r ) => 'blocked' === ( $r['type'] ?? '' ) ? strtolower( (string) ( $r['signature'] ?? '' ) ) : '',
			( new CustomBotRules() )->active()
		) ) );
	}

	/**
	 * The "Custom blocked user agents" list (lowercase, empty entries dropped).
	 *
	 * @return array<int, string>
	 */
	private function custom_bad_agents(): array {
		return self::normalise_agents( (array) $this->settings->get( 'firewall', 'custom_bad_agents', array() ) );
	}

	/**
	 * The one reading of the "Custom blocked user agents" list, used by Standard Mode and by the
	 * config the Optimized-Mode prepend gets: each entry trimmed and lower-cased (the User-Agent is
	 * matched trimmed and lower-cased), empty entries dropped. Without it an entry saved through the
	 * REST API with spaces around it never matched in Optimized Mode, and an entry of only spaces
	 * blocked every visitor there (any User-Agent contains a space).
	 *
	 * @param array<int|string, mixed> $list Raw entries.
	 * @return array<int, string>
	 */
	public static function normalise_agents( array $list ): array {
		return array_values( array_filter( array_map(
			static fn( $v ) => is_scalar( $v ) ? strtolower( trim( (string) $v ) ) : '',
			$list
		) ) );
	}
}
