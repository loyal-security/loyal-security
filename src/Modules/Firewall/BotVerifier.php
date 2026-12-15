<?php
/**
 * Background reverse-DNS bot verification.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Firewall;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Core\Settings;
use LoyalSecurity\Support\Ip;
use LoyalSecurity\Waf\BotSignatures;
use LoyalSecurity\Waf\FileStore;

/**
 * Runs the actual reverse-DNS verification for bots that BotBlocker (or the Optimized-Mode
 * prepend) queued, entirely off the request path via WP-Cron.
 *
 * Registered UNCONDITIONALLY in FirewallModule::boot() — not gated by WAF mode — because a site
 * running Optimized Mode never executes Standard Mode's inspect_request() pipeline at all
 * (FirewallModule::boot() only hooks it to `init` `if ( ! $this->is_optimized_active() )`), so
 * verification has to live somewhere that runs regardless of which mode is doing the actual
 * request inspection. WP-Cron itself is unaffected by that branch — it's WordPress's normal
 * scheduler, not part of either mode's request-time code path.
 *
 * Reverse DNS (`gethostbyaddr()`/`gethostbynamel()`) is slow and has no PHP-level timeout, which
 * is exactly why this never runs synchronously on a real visitor's request in either mode —
 * both modes only ever READ a cached verdict (see FileStore::bot_verdict()). This class is the
 * only place the lookup itself happens, bounded to a small batch per run so a burst of spoofed
 * "good bot" traffic can't turn it into a slow cron job.
 */
class BotVerifier {

	private const HOOK     = 'loyalsec_verify_bots';
	private const SCHEDULE = 'loyalsec_bot_verify';

	/** Queued addresses one cron run takes. */
	public const BATCH_SIZE = 20;

	/**
	 * Seconds one cron run may spend on lookups. PHP has no timeout for `gethostbyaddr()` /
	 * `gethostbynamel()` / `dns_get_record()`: with an unresponsive resolver every lookup waits out the
	 * system's own timeout (several seconds, twice per address). The run checks the clock before each
	 * address, stops once the budget is used and puts the unvisited addresses back at the front of the
	 * queue, so a slow resolver costs one run at most this long plus the lookup in progress (never the 20
	 * lookups in a row), and the rest is simply done by the next run.
	 */
	public const TIME_BUDGET_SECONDS = 15.0;

	public function __construct( private Settings $settings ) {}

	public function register_hooks(): void {
		add_filter( 'cron_schedules', array( $this, 'add_schedule' ) ); // phpcs:ignore WordPress.WP.CronInterval
		add_action( self::HOOK, array( $this, 'run' ) );

		if ( ! wp_next_scheduled( self::HOOK ) ) {
			wp_schedule_event( time() + 120, self::SCHEDULE, self::HOOK );
		}
	}

	/**
	 * @param array<string, array> $schedules Existing schedules.
	 * @return array<string, array>
	 */
	public function add_schedule( array $schedules ): array {
		if ( ! isset( $schedules[ self::SCHEDULE ] ) ) {
			// Read before `init` when register_hooks() schedules the event; translations may
			// only load from `init` on (see Cron::add_schedules()).
			$schedules[ self::SCHEDULE ] = array(
				'interval' => 10 * MINUTE_IN_SECONDS,
				'display'  => did_action( 'init' ) ? __( 'Every 10 Minutes (Loyal Security bot verification)', 'loyal-security' ) : 'Every 10 Minutes (Loyal Security bot verification)',
			);
		}
		return $schedules;
	}

	/**
	 * Verify up to {@see BATCH_SIZE} queued IPs, for at most {@see TIME_BUDGET_SECONDS} seconds. Fail-open
	 * per entry: a lookup error just leaves that IP unverified (never cached as a false negative that
	 * would need to age out) — it stays in "never checked" state and gets re-queued the next time it makes
	 * a request.
	 */
	public function run(): void {
		if ( ! (bool) $this->settings->get( 'firewall', 'bot_verify_enabled', true ) ) {
			return;
		}
		// During an update the previous version's BotTrust may already be in memory while this file is new: skip
		// this tick instead of calling a method it does not have (KAN-237). The next run has the new class.
		if ( ! method_exists( BotTrust::class, 'is_public_suffix' ) ) {
			return;
		}
		$store = new FileStore( BanStore::storage_dir() );
		if ( ! get_option( self::PUBLIC_SUFFIX_CHECK_OPTION ) ) {
			self::forget_public_suffix_verdicts( $store, ( new CustomBotRules() )->all() ); // Once; the rules are read only then.
		}
		$this->run_batch( $store, array( self::class, 'forward_confirm' ), self::TIME_BUDGET_SECONDS );
	}

	/** Option: the one-time check below ran (KAN-162). */
	public const PUBLIC_SUFFIX_CHECK_OPTION = 'loyalsec_bot_psl_checked';

	/**
	 * Once, after the update that refuses public suffixes (KAN-162): when a stored custom rule still trusts one
	 * (`github.io`, `duckdns.org`), drop the cached verdicts, because some may have been earned under it. Every
	 * address is simply checked again; bots with published IP ranges are verified by range meanwhile.
	 *
	 * @param FileStore                         $store Verdict cache.
	 * @param array<int, array<string, mixed>> $rules Stored custom bot rules.
	 * @return bool Whether verdicts were dropped.
	 */
	public static function forget_public_suffix_verdicts( FileStore $store, array $rules ): bool {
		if ( get_option( self::PUBLIC_SUFFIX_CHECK_OPTION ) ) {
			return false;
		}
		if ( ! BotTrust::public_suffix_list_loaded() ) {
			return false; // The list file is missing or unreadable: not marked as done, a later run checks again.
		}
		update_option( self::PUBLIC_SUFFIX_CHECK_OPTION, '1', false );
		foreach ( $rules as $rule ) {
			if ( ! is_array( $rule ) || 'verified' !== ( $rule['type'] ?? '' ) ) {
				continue;
			}
			foreach ( CustomBotRules::suffixes_of( $rule ) as $suffix ) {
				if ( BotTrust::is_public_suffix( $suffix ) ) {
					$store->gc_bot_verdicts( -1 ); // Every verdict file (the queue is kept).
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * One bounded batch: pop up to {@see BATCH_SIZE} queued addresses and verify them one by one with
	 * `$confirm( $ip, $suffixes )`, storing each verdict for the bot group it was queued for. Before every
	 * address after the first the elapsed time is compared with `$budget`; when it is used up the rest of the
	 * batch goes back to the front of the queue untouched. At least one address is always handled, so a tiny
	 * budget cannot starve the queue. Public so a test can pass a fake (slow) resolver.
	 *
	 * @param FileStore                       $store   Queue and verdict cache.
	 * @param callable(string, array): bool   $confirm Forward-confirmed reverse DNS of an address against the suffixes.
	 * @param float                           $budget  Seconds the batch may take.
	 * @return array{checked: int, requeued: int} Addresses handled and addresses put back.
	 */
	public function run_batch( FileStore $store, callable $confirm, float $budget ): array {
		$started = microtime( true );
		$batch   = $store->pop_pending_bot_verifications( self::BATCH_SIZE );
		$checked = 0;
		$left    = array();
		foreach ( $batch as $ip => $meta ) {
			if ( $checked > 0 && ( microtime( true ) - $started ) >= $budget ) {
				$left[ $ip ] = $meta;
				continue;
			}
			$suffixes = array_values( array_filter( array_map( 'strval', (array) ( $meta['suffixes'] ?? array() ) ) ) );
			if ( ! $suffixes || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
				continue;
			}
			// The group the claim was queued for; an entry queued by an older version carries none, and its
			// signature names it.
			$group = (string) ( $meta['group'] ?? '' );
			if ( '' === $group ) {
				$signature = strtolower( (string) ( $meta['signature'] ?? '' ) );
				if ( '' === $signature ) {
					continue;
				}
				$group = BotSignatures::verdict_group( $signature );
			}
			++$checked;
			try {
				$store->store_bot_verdict( (string) $ip, (bool) $confirm( (string) $ip, $suffixes ), $group );
			} catch ( \Throwable $e ) {
				// A single bad lookup must never abort the rest of the batch.
				continue;
			}
		}
		if ( $left ) {
			$store->requeue_bot_verifications( $left );
		}
		return array( 'checked' => $checked, 'requeued' => count( $left ) );
	}

	/**
	 * Is this request a verified known good bot? For callers outside the firewall (the Pro
	 * Sentinel) that need the same answer the rate tier uses. Does NO DNS and no network: a bot is
	 * verified `range` when its User-Agent names it and the address is inside the operator's
	 * published IP ranges ({@see BotSignatures::match_range()}), or `dns` when a forward-confirmed
	 * reverse-DNS verdict for this address and this bot's group is already cached (a plain file read; see
	 * {@see queue_dns_check()} for getting one made). Otherwise `none`: a bot claimed but not
	 * proven (or no bot claimed) stays an unverified visitor, the User-Agent alone never counts.
	 *
	 * Reports facts, applies no policy: it ignores the site's disabled built-in bots and custom
	 * rules, and verification never exempts a request from any WAF rule.
	 *
	 * @param string         $ip         Client address, any valid spelling (IPv6, IPv4-mapped too).
	 * @param string         $user_agent Raw User-Agent header.
	 * @param FileStore|null $store      Verdict cache; the plugin's own when null.
	 * @param int            $ttl        Seconds a cached DNS verdict stays valid.
	 * @return array{bot: string, group: string, label: string, method: string, range: string}
	 *         `bot` the lowercase UA token claimed ('' if none), `group` the operator id, `label` its
	 *         name, `method` one of `range`, `dns`, `none`, `range` the matching published block as CIDR
	 *         (only for `range`, e.g. `2a03:2880::/31`).
	 */
	public static function verify_now( string $ip, string $user_agent, ?FileStore $store = null, int $ttl = 2592000 ): array {
		$out   = array(
			'bot'    => '',
			'group'  => '',
			'label'  => '',
			'method' => 'none',
			'range'  => '',
		);
		$claim = BotSignatures::identify( $user_agent );
		if ( null === $claim ) {
			return $out;
		}
		$out['bot']   = $claim['bot'];
		$out['group'] = $claim['group'];
		$out['label'] = $claim['label'];

		if ( '' !== $claim['group'] ) {
			$range = BotSignatures::match_range( $ip, $claim['group'] );
			if ( null !== $range ) {
				$out['method'] = 'range';
				$out['range']  = $range;
				return $out;
			}
		}
		if ( $claim['suffixes'] ) {
			$store = $store ?? new FileStore( BanStore::storage_dir() );
			if ( true === $store->bot_verdict( $ip, $ttl, BotSignatures::verdict_group( $claim['bot'] ) ) ) {
				$out['method'] = 'dns';
			}
		}
		return $out;
	}

	/**
	 * Has this ADDRESS passed a forward-confirmed reverse-DNS check for any bot? For a caller that has no
	 * User-Agent to go on (the question is about the address alone), where {@see verify_now()} cannot be
	 * asked: it needs a claimed bot, and a verdict made for one bot rightly proves nothing about another
	 * (KAN-141). A verdict written before KAN-141 (no group) counts here, as it always did. A plain file
	 * read: no DNS, no network.
	 *
	 * @param string         $ip    Client address.
	 * @param FileStore|null $store Verdict cache; the plugin's own when null.
	 * @param int            $ttl   Seconds a cached verdict stays valid.
	 */
	public static function dns_verified_address( string $ip, ?FileStore $store = null, int $ttl = 2592000 ): bool {
		if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return false;
		}
		$store = $store ?? new FileStore( BanStore::storage_dir() );
		return true === $store->bot_verdict( $ip, $ttl );
	}

	/**
	 * Queue an address for the background reverse-DNS check (the cron in {@see run()}), the path to
	 * a `dns` result from {@see verify_now()}. Does no DNS itself. Nothing is queued when the
	 * User-Agent claims no bot, the bot has no trusted suffix, the address is already inside the
	 * bot's published ranges, or a verdict for THIS bot's group is cached (one made for another bot
	 * answers nothing here).
	 *
	 * @param string         $ip         Client address.
	 * @param string         $user_agent Raw User-Agent header.
	 * @param FileStore|null $store      Queue and verdict cache; the plugin's own when null.
	 * @param int            $ttl        Seconds a cached verdict stays valid.
	 * @return bool Whether the address was handed to the queue.
	 */
	public static function queue_dns_check( string $ip, string $user_agent, ?FileStore $store = null, int $ttl = 2592000 ): bool {
		$claim = BotSignatures::identify( $user_agent );
		if ( null === $claim || ! $claim['suffixes'] || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return false;
		}
		if ( '' !== $claim['group'] && null !== BotSignatures::match_range( $ip, $claim['group'] ) ) {
			return false;
		}
		$store = $store ?? new FileStore( BanStore::storage_dir() );
		$group = BotSignatures::verdict_group( $claim['bot'] );
		if ( null !== $store->bot_verdict( $ip, $ttl, $group ) ) {
			return false;
		}
		$store->queue_bot_verification( $ip, $claim['bot'], $claim['suffixes'], $group );
		return true;
	}

	/**
	 * Forward-confirmed reverse DNS: resolve the IP's PTR record, require the hostname to end in
	 * one of the given trusted suffixes, then forward-resolve that hostname and require the
	 * result to include the original IP. Both halves matter — a bare PTR lookup alone is
	 * attacker-controllable (anyone can configure reverse DNS for IP space they control); the
	 * forward round-trip is what actually proves the claimed owner controls that hostname.
	 * Suffixes are resolved by the caller (builtin {@see BotSignatures::suffixes_for()}
	 * or an admin-provided custom suffix) — this method itself has no opinion on signature names.
	 *
	 * An IPv6 client is forward-confirmed against the hostname's AAAA records. Before KAN-139 only
	 * IPv4 addresses could ever be confirmed: the forward lookup was `gethostbynamel()`, IPv4 only.
	 *
	 * @param array<string> $suffixes Trusted hostname suffixes, e.g. `['googlebot.com']`.
	 */
	public static function forward_confirm( string $ip, array $suffixes ): bool {
		// A public suffix (`github.io`, `duckdns.org`) proves nothing: anyone can get a name under it and point
		// their own server's reverse DNS at it (KAN-162). A rule saved before that was refused keeps it stored,
		// so it is dropped here as well.
		$suffixes = array_values( array_filter( array_map( 'strval', $suffixes ), static fn( string $s ): bool => '' !== $s && ! BotTrust::is_public_suffix( $s ) ) );
		if ( ! $suffixes ) {
			return false;
		}

		$host = @gethostbyaddr( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		if ( ! is_string( $host ) || '' === $host || $host === $ip ) {
			return false;
		}
		$host = strtolower( rtrim( $host, '.' ) );

		$matches_suffix = false;
		foreach ( $suffixes as $suffix ) {
			$suffix = strtolower( $suffix );
			if ( $host === $suffix || str_ends_with( $host, '.' . $suffix ) ) {
				$matches_suffix = true;
				break;
			}
		}
		if ( ! $matches_suffix ) {
			return false;
		}

		$want = Ip::canonical( $ip );
		if ( false !== strpos( $want, ':' ) ) {
			$records = false;
			if ( function_exists( 'dns_get_record' ) ) {
				// A failed lookup raises an E_WARNING ("DNS Query failed"). It means "not confirmed",
				// not a fault of ours, so it is handled for this one call only (restored in the finally)
				// and the return value decides: false or an empty array is simply unverified.
				// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_set_error_handler -- not a logging handler: it only swallows the E_WARNING of one failed DNS lookup and is restored in the finally below.
				set_error_handler( static fn(): bool => true );
				try {
					$records = dns_get_record( $host, DNS_AAAA );
				} finally {
					restore_error_handler();
				}
			}
			foreach ( is_array( $records ) ? $records : array() as $record ) {
				if ( isset( $record['ipv6'] ) && Ip::canonical( (string) $record['ipv6'] ) === $want ) {
					return true;
				}
			}
			return false;
		}

		$forward = @gethostbynamel( $host ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		return is_array( $forward ) && in_array( $want, array_map( array( Ip::class, 'canonical' ), $forward ), true );
	}
}
