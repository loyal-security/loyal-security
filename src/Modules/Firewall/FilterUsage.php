<?php
/**
 * What the site's visitors really ask for in filters, for the filter-cap setting.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Firewall;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Waf\FileStore;

/**
 * Turns the firewall's filter-term histogram ({@see FileStore::record_filter_terms()}) into the
 * few numbers the settings card shows: how many filtered page views there were, what 99% and 99.9%
 * of them stayed within, the largest, how many went over the current cap, and a suggested cap.
 *
 * The suggestion is advice, never applied on its own. Bot traffic is in the history too (there is
 * no way to tell it apart per request here), so a site under a filter walk sees a long tail; the
 * percentiles keep that tail from dragging the suggestion up unless the bot is most of the traffic.
 */
class FilterUsage {

	/** Filtered page views needed before a cap is suggested. */
	public const MIN_SAMPLES = 200;

	/**
	 * Summary of the last $days days.
	 *
	 * @param FileStore $store FileStore on the plugin's storage dir.
	 * @param int       $cap   The cap in force.
	 * @param int       $days  Days to look back.
	 * @return array{days:int,total:int,p99:int,p999:int,max:int,over_cap:int,suggested:int|null,top:int}
	 */
	public static function summary( FileStore $store, int $cap, int $days = 14 ): array {
		return self::from_histogram( $store->filter_terms_histogram( $days ), $cap, $days );
	}

	/**
	 * Summary of a histogram (terms => page views; FileStore::FT_TOP + 1 = "more than FT_TOP").
	 *
	 * @param array<int,int> $hist Histogram.
	 * @param int            $cap  The cap in force.
	 * @param int            $days Days the histogram covers.
	 * @return array{days:int,total:int,p99:int,p999:int,max:int,over_cap:int,suggested:int|null,top:int}
	 */
	public static function from_histogram( array $hist, int $cap, int $days = 14 ): array {
		ksort( $hist );
		$total = 0;
		$over  = 0;
		$max   = 0;
		foreach ( $hist as $terms => $count ) {
			$terms  = (int) $terms;
			$count  = max( 0, (int) $count );
			$total += $count;
			if ( $count > 0 ) {
				$max = max( $max, $terms );
			}
			if ( $terms > $cap ) {
				$over += $count;
			}
		}
		$p99       = self::percentile( $hist, $total, 0.99 );
		$p999      = self::percentile( $hist, $total, 0.999 );
		$suggested = null;
		if ( $total >= self::MIN_SAMPLES ) {
			// Half again above what 99.9% of page views used, never below 8 (room for a real shopper
			// on a shop with many filters), never above FT_TOP.
			$suggested = (int) min( FileStore::FT_TOP, max( 8, (int) ceil( $p999 * 1.5 ) ) );
		}
		return array(
			'days'      => $days,
			'total'     => $total,
			'p99'       => $p99,
			'p999'      => $p999,
			'max'       => $max,
			'over_cap'  => $over,
			'suggested' => $suggested,
			'top'       => FileStore::FT_TOP,
		);
	}

	/**
	 * Smallest term count that at least $share of page views stayed within (0 when empty).
	 *
	 * @param array<int,int> $hist  Sorted histogram.
	 * @param int            $total Sum of its counts.
	 * @param float          $share Share, e.g. 0.99.
	 */
	private static function percentile( array $hist, int $total, float $share ): int {
		if ( $total <= 0 ) {
			return 0;
		}
		$need = (int) ceil( $total * $share );
		$seen = 0;
		foreach ( $hist as $terms => $count ) {
			$seen += max( 0, (int) $count );
			if ( $seen >= $need ) {
				return (int) $terms;
			}
		}
		return (int) array_key_last( $hist );
	}
}
