<?php
/**
 * Spec-aware defaults for the DDoS burst shield.
 *
 * The owner cannot be expected to know what burst threshold is right for their server, so the
 * plugin derives one from what it can detect about the host. The guiding rule is deliberate:
 *
 *   A bigger machine is NOT a licence to absorb a flood.
 *
 * The burst threshold models *legitimate per-IP behaviour* — a real browser pulls one page every
 * second or two, and only a handful of those sub-requests ever reach PHP (static assets are
 * served by the web server and never hit the prepend). A single address doing many times that in
 * a few seconds is a flood on any host. So capacity only ever TIGHTENS the threshold on a small,
 * low-worker host (where the pool collapses quickly, so the ban must fire sooner) and never
 * loosens it on a large one: the recommendation is clamped to a fixed legitimate-behaviour
 * ceiling regardless of how much RAM or how many cores the box has.
 *
 * PHP cannot read pm.max_children directly, so worker capacity is estimated from memory_limit and
 * total system RAM (with CPU count as a sanity bound). The estimate steers the default; the owner
 * can always override it, and {@see assess()} flags an override that drifts into risky territory.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Firewall;

defined( 'ABSPATH' ) || exit;

/**
 * Detects coarse host capacity and recommends burst-shield settings from it.
 */
class DdosCapacity {

	/** Fixed short detection window, in seconds. Long enough to smooth a normal page load, short
	 *  enough to catch a burst. Capacity changes the request COUNT, never this window. */
	public const WINDOW = 10;

	/** Absolute upper bound on the recommended burst (requests per WINDOW): ~6 req/s from ONE IP
	 *  to PHP is already far above human browsing. The recommendation never exceeds this, however
	 *  large the machine — "a big machine is not a licence to absorb a flood". */
	public const BURST_CEILING = 60;

	/** Lower bound on the recommended burst: below this, a logged-out visitor clicking quickly
	 *  through uncached pages could be caught, so capacity never tightens past it automatically. */
	public const BURST_FLOOR = 24;

	/** Recommended base ban length, in seconds (escalates from here for repeat offenders). */
	public const BAN_BASE = 900;

	/**
	 * Best-effort host capacity. Every field is a coarse estimate and any may be null when the
	 * platform does not expose it (e.g. memory info on non-Linux); callers must tolerate that.
	 *
	 * @return array{workers:int,memory_limit_mb:?int,total_ram_mb:?int,cpus:?int,estimated:bool}
	 */
	public function detect(): array {
		$mem_limit_mb = self::memory_limit_mb();
		$total_ram_mb = self::total_ram_mb();
		$cpus         = self::cpu_count();

		// Estimate the concurrent PHP worker ceiling. With RAM and per-process memory known, the
		// classic cap is (usable RAM / memory per worker); we take half of total RAM as usable
		// (OS, DB and caches need the rest) and never assume a worker needs less than 48 MB.
		$estimated = false;
		if ( null !== $total_ram_mb && null !== $mem_limit_mb ) {
			$workers   = (int) floor( ( $total_ram_mb * 0.5 ) / max( 48, $mem_limit_mb ) );
			$estimated = true;
		} elseif ( null !== $cpus ) {
			// No memory signal: a common rule of thumb is a few PHP workers per core.
			$workers   = $cpus * 4;
			$estimated = true;
		} else {
			// Nothing to go on: assume a modest shared host rather than a big one.
			$workers = 10;
		}

		// A CPU count, when known, bounds the estimate from above: more workers than ~8 per core
		// rarely helps and would otherwise let a huge-RAM box look falsely limitless.
		if ( null !== $cpus ) {
			$workers = min( $workers, $cpus * 8 );
		}
		$workers = max( 2, min( 512, $workers ) );

		return array(
			'workers'         => $workers,
			'memory_limit_mb' => $mem_limit_mb,
			'total_ram_mb'    => $total_ram_mb,
			'cpus'            => $cpus,
			'estimated'       => $estimated,
		);
	}

	/**
	 * Recommended burst-shield settings for this host.
	 *
	 * The burst scales gently with the estimated worker count but is clamped to
	 * [BURST_FLOOR, BURST_CEILING]: a low-worker host gets a tighter threshold so the ban fires
	 * before the pool collapses; past a modest size the recommendation flattens at the ceiling and
	 * stops growing, so extra capacity is never spent tolerating more flood.
	 *
	 * @return array{enabled:bool,burst:int,window:int,ban:int,escalation_enabled:bool,escalation_multiplier:int,escalation_cap:int,escalation_window:int,basis:string,workers:int,estimated:bool}
	 */
	public function recommend(): array {
		$cap = $this->detect();
		$w   = (int) $cap['workers'];
		// base 20 + ~1.25 per estimated worker, then clamped. 8 workers -> 30; ~32 -> ceiling.
		$burst = (int) round( 20 + ( $w * 1.25 ) );
		$burst = max( self::BURST_FLOOR, min( self::BURST_CEILING, $burst ) );

		if ( $cap['estimated'] ) {
			$basis = sprintf(
				/* translators: 1: estimated worker count, 2: RAM in MB or ?, 3: per-process memory limit in MB or ? */
				__( 'Tuned to this server (~%1$d PHP workers estimated; %2$s MB RAM, %3$s MB per process). Capacity only tightens the limit on smaller hosts — it never raises it on larger ones.', 'loyal-security' ),
				$w,
				null !== $cap['total_ram_mb'] ? (string) $cap['total_ram_mb'] : '?',
				null !== $cap['memory_limit_mb'] ? (string) $cap['memory_limit_mb'] : '?'
			);
		} else {
			$basis = __( 'Server capacity could not be detected; using a conservative default suited to a modest shared host.', 'loyal-security' );
		}

		return array(
			'enabled'               => true,
			'burst'                 => $burst,
			'window'                => self::WINDOW,
			'ban'                   => self::BAN_BASE,
			'escalation_enabled'    => true,
			'escalation_multiplier' => 2,
			'escalation_cap'        => DAY_IN_SECONDS,
			'escalation_window'     => WEEK_IN_SECONDS,
			'basis'                 => $basis,
			'workers'               => $w,
			'estimated'             => (bool) $cap['estimated'],
		);
	}

	/**
	 * Flag burst-shield values that are risky for this host, so the UI can warn before saving.
	 * Each warning is a short, human-readable string.
	 *
	 * @param int $burst  Configured burst.
	 * @param int $window Configured window (seconds).
	 * @param int $ban    Configured ban length (seconds).
	 * @return string[] Warnings (empty when the values look safe).
	 */
	public function assess( int $burst, int $window, int $ban ): array {
		$warnings = array();
		$rec      = $this->recommend();

		// Per-IP requests-per-second the threshold allows before it trips.
		$rps = $window > 0 ? ( $burst / $window ) : $burst;

		if ( $burst < self::BURST_FLOOR ) {
			$warnings[] = __( 'This limit is very tight — a legitimate logged-out visitor clicking quickly through uncached pages could be banned. Consider the recommended value, or enable Detection-only first to preview.', 'loyal-security' );
		}
		if ( $burst > (int) round( $rec['burst'] * 2 ) || $rps > 12.0 ) {
			$warnings[] = __( 'This limit is high for your server — a single address could use most of the PHP workers before the ban fires. A bigger server does not make a flood safe; keeping this near the recommended value sheds the flood sooner.', 'loyal-security' );
		}
		if ( $window > 120 ) {
			$warnings[] = __( 'A long window reacts slowly to a sudden flood. A short window (around 10 seconds) catches a burst while it is still building.', 'loyal-security' );
		}
		if ( $ban < 60 ) {
			$warnings[] = __( 'A very short ban lets a flooding address return almost immediately. A few minutes or more keeps the fast-path ban in place long enough to shed the flood.', 'loyal-security' );
		}
		return $warnings;
	}

	/* ------------------------------ Detection helpers ---------------------------- */

	/** The configured memory_limit as whole MB, or null when unlimited or unknown. */
	private static function memory_limit_mb(): ?int {
		$raw = ini_get( 'memory_limit' );
		if ( false === $raw || '' === $raw || '-1' === (string) $raw ) {
			return null;
		}
		$bytes = self::bytes_from_shorthand( (string) $raw );
		return $bytes > 0 ? (int) round( $bytes / 1048576 ) : null;
	}

	/** Total physical RAM as whole MB from /proc/meminfo, or null (non-Linux / not readable). */
	private static function total_ram_mb(): ?int {
		$path = '/proc/meminfo';
		if ( ! @is_readable( $path ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors
			return null;
		}
		$data = @file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors
		if ( ! is_string( $data ) || ! preg_match( '/^MemTotal:\s+(\d+)\s*kB/mi', $data, $m ) ) {
			return null;
		}
		return (int) round( ( (int) $m[1] ) / 1024 );
	}

	/** Logical CPU count from /proc/cpuinfo, or null when not readable. */
	private static function cpu_count(): ?int {
		$path = '/proc/cpuinfo';
		if ( ! @is_readable( $path ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors
			return null;
		}
		$data = @file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors
		if ( ! is_string( $data ) ) {
			return null;
		}
		$n = preg_match_all( '/^processor\s*:/mi', $data );
		return $n > 0 ? (int) $n : null;
	}

	/**
	 * Parse a PHP shorthand byte value (e.g. "256M", "1G") into bytes.
	 *
	 * @param string $value Shorthand size string.
	 * @return int Size in bytes.
	 */
	private static function bytes_from_shorthand( string $value ): int {
		$value = trim( $value );
		$unit  = strtolower( substr( $value, -1 ) );
		$num   = (int) $value;
		switch ( $unit ) {
			case 'g':
				return $num * 1073741824;
			case 'm':
				return $num * 1048576;
			case 'k':
				return $num * 1024;
			default:
				return $num;
		}
	}
}
