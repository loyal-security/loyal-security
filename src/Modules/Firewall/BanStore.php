<?php
/**
 * IP ban storage (database) with sync to the pre-WordPress flat-file store.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Firewall;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Support\Ip;
use LoyalSecurity\Waf\FileStore;

/**
 * Authoritative ban list. Writes are mirrored into the WAF prepend's `bans.json` so the
 * Optimized-Mode firewall can enforce bans before WordPress loads.
 */
class BanStore {

	/**
	 * The one ban source that is NOT the site's own work: the IP reputation feed (Loyal Security Pro
	 * downloads public blocklists twice a day and bans every listed network, often thousands).
	 */
	public const FEED_SOURCE = 'ip_reputation';

	/** Dashboard ban lists (KAN-155/156): the bans this site made itself, the feed's bans, or both. */
	public const GROUP_SITE = 'site';
	public const GROUP_FEED = 'feed';
	public const GROUP_ALL  = 'all';

	/** Option holding the feed entries the owner chose to allow (kept out of the feed's bans). */
	public const FEED_EXCEPTIONS_OPTION = 'loyalsec_feed_exceptions';

	/** Most feed entries that can be allowed; one more is refused until the owner removes one. */
	public const MAX_FEED_EXCEPTIONS = 500;

	/** What {@see write_row()} did: nothing (invalid or not allowed), a write, or left the owner's own ban alone. */
	private const ROW_FAILED  = 0;
	private const ROW_WRITTEN = 1;
	private const ROW_SKIPPED = 2;

	private function table(): string {
		global $wpdb;
		return $wpdb->prefix . 'loyalsec_bans';
	}

	/**
	 * Add or update a ban.
	 *
	 * @param string   $ip       IP address (or use $cidr for ranges).
	 * @param string   $reason   Human reason.
	 * @param string   $type     'temporary' | 'permanent'.
	 * @param int|null $ttl      Seconds until expiry (temporary only).
	 * @param string   $source   Origin (manual|bruteforce|waf|ratelimit|geo|bot).
	 * @param string   $cidr     Optional CIDR range.
	 * An address and a range are separate bans (a range keeps its own row even when its base address is
	 * banned as well). A ban already in force is never shortened or downgraded by a later one: the longer
	 * expiry stays, and the owner's own (manual) ban keeps its reason and source against an automatic one
	 * (see {@see merged_update()}).
	 *
	 * @return bool False when the address is invalid, is a proxy in front of the site, or nothing could be
	 *              written. True also when a feed write ({@see FEED_SOURCE}) found the site's own ban for
	 *              that address and left it as it was.
	 */
	public function add( string $ip, string $reason = '', string $type = 'temporary', ?int $ttl = null, string $source = 'manual', string $cidr = '' ): bool {
		$ban    = self::canonical_ban( compact( 'ip', 'reason', 'type', 'ttl', 'source', 'cidr' ) );
		$result = $this->write_row( $ban );
		if ( self::ROW_FAILED === $result ) {
			return false;
		}
		if ( self::ROW_SKIPPED === $result ) {
			return true;
		}
		$this->sync_to_file();
		$this->announce( $ban );
		return true;
	}

	/**
	 * Add or update many bans and rewrite the prepend's ban file once, instead of once per ban.
	 * For bulk imports such as IP-reputation lists. The same rules as {@see add()} for every ban, but
	 * written with a few set-based statements in one transaction (KAN-164): thousands of bans take
	 * seconds, not minutes.
	 *
	 * @param array<int, array<string, mixed>> $bans Each: ip, and optionally reason, type, ttl, source, cidr (as for {@see add()}).
	 * @return int Number of bans in force as asked: written, or already stored exactly so (a feed ban for an
	 *             address the site banned itself is skipped, not counted).
	 */
	public function add_many( array $bans ): int {
		$listed = array();
		$result = $this->bulk_write( $bans, $listed );
		$this->finish_bulk( $result['changed'], 0 );
		return $result['written'];
	}

	/**
	 * Make the stored bans of one source exactly this list (KAN-163/164): new entries are added, entries still
	 * listed are kept as they are (their ban date stays the day they were first banned), and the source's bans
	 * that are no longer listed are removed. Same rules as {@see add_many()} for each entry: the reputation
	 * feed never overwrites the site's own ban, and an entry the owner allowed stays out.
	 *
	 * @param string                           $source The source every ban in $bans carries (for example {@see FEED_SOURCE}).
	 * @param array<int, array<string, mixed>> $bans   As for {@see add_many()}; the source of each is set to $source.
	 * @return int Number of listed bans in force from this source after the call.
	 */
	public function sync_source( string $source, array $bans ): int {
		global $wpdb;
		if ( '' === $source ) {
			return 0;
		}
		foreach ( $bans as $i => $ban ) {
			if ( is_array( $ban ) ) {
				$bans[ $i ]['source'] = $source;
			}
		}
		$listed = array();
		$result = $this->bulk_write( $bans, $listed );

		// Remove the source's bans that are no longer listed (and any of its rows on the allowed list). Each
		// delete names the source again, so a row the owner took over since the read is never touched.
		$exceptions = self::FEED_SOURCE === $source ? array_flip( self::feed_exceptions() ) : array();
		$rows       = $wpdb->get_results( $wpdb->prepare( 'SELECT id, ip FROM %i WHERE source = %s', $this->table(), $source ), ARRAY_A ); // phpcs:ignore WordPress.DB
		$gone       = array();
		foreach ( (array) $rows as $row ) {
			$key = strtolower( (string) $row['ip'] );
			if ( ! isset( $listed[ $key ] ) || isset( $exceptions[ $key ] ) ) {
				$gone[] = (int) $row['id'];
			}
		}
		$removed = 0;
		foreach ( array_chunk( $gone, self::BULK_CHUNK ) as $chunk ) {
			$removed += (int) $wpdb->query( // phpcs:ignore WordPress.DB
				$wpdb->prepare( // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders -- one %d per id, built from the count of $chunk.
					'DELETE FROM %i WHERE source = %s AND id IN (' . implode( ',', array_fill( 0, count( $chunk ), '%d' ) ) . ')',
					array_merge( array( $this->table(), $source ), $chunk )
				)
			);
		}
		$this->finish_bulk( $result['changed'], $removed );
		return $result['written'];
	}

	/** Most rows read, inserted or deleted by one statement of a bulk write. */
	private const BULK_CHUNK = 500;

	/** Bulk writes running in this request ({@see in_bulk()}). */
	private static int $bulk_depth = 0;

	/**
	 * Whether a bulk write is announcing its bans right now. A listener that rebuilds something from the whole
	 * ban list (the web-server block) waits for `loyalsec_bans_bulk_written` instead of rebuilding per ban.
	 */
	public static function in_bulk(): bool {
		return self::$bulk_depth > 0;
	}

	/**
	 * After a bulk write: one ban-file sync, the ban-added action for every ban that changed (with
	 * {@see in_bulk()} true), one ban-removed action for a bulk removal, then `loyalsec_bans_bulk_written`.
	 *
	 * @param array<int, array<string, mixed>> $changed Bans written or changed.
	 * @param int                              $removed Rows removed.
	 */
	private function finish_bulk( array $changed, int $removed ): void {
		if ( ! $changed && ! $removed ) {
			return;
		}
		$this->sync_to_file();
		++self::$bulk_depth;
		try {
			foreach ( $changed as $ban ) {
				$this->announce( $ban );
			}
			if ( $removed ) {
				/** This action is documented in src/Modules/Firewall/BanStore.php */
				do_action( 'loyalsec_ban_removed', '' );
			}
		} finally {
			--self::$bulk_depth;
		}
		/**
		 * Fires once after a bulk ban write ({@see add_many()}, {@see sync_source()}), after the per-ban actions.
		 *
		 * @since 1.6.2
		 *
		 * @param int $changed Bans added or changed.
		 * @param int $removed Bans removed.
		 */
		do_action( 'loyalsec_bans_bulk_written', count( $changed ), $removed );
	}

	/**
	 * Write many bans with a few statements (no file sync, no action). Each ban follows exactly the rules of
	 * {@see write_row()}: new entries go in with multi-row inserts, existing rows get the
	 * {@see merged_update()} only when it changes something, and anything unusual (an entry listed twice, a
	 * range stored the old way, a row gone since the read) is handed to write_row() one at a time. The
	 * set-based statements run in one transaction, so the database does not flush to disk once per row. A
	 * failed statement (another request inserted one of the entries, a deadlock) rolls the whole
	 * transaction back, because a deadlock already undid all of it: the write is planned again from what is
	 * stored now and tried once more, and when that fails too, every entry is written on its own. The count
	 * and the announced bans are only ever what was really stored.
	 *
	 * @param array<int, array<string, mixed>> $bans   Raw bans (as for {@see add_many()}).
	 * @param array<string, bool>              $listed Filled with the row key of every valid entry, written or not.
	 * @return array{written: int, changed: array<int, array<string, mixed>>}
	 */
	private function bulk_write( array $bans, array &$listed ): array {
		$proxies    = self::proxy_ranges();
		$exceptions = array_flip( self::feed_exceptions() );
		$fresh      = array(); // Row key => ban, the first write of each entry.
		$again      = array(); // Second writes of an entry, written one by one through write_row() after the first.
		foreach ( $bans as $ban ) {
			if ( ! is_array( $ban ) ) {
				continue;
			}
			$ban  = self::canonical_ban(
				array(
					'ip'     => (string) ( $ban['ip'] ?? '' ),
					'reason' => (string) ( $ban['reason'] ?? '' ),
					'type'   => (string) ( $ban['type'] ?? 'temporary' ),
					'ttl'    => isset( $ban['ttl'] ) ? (int) $ban['ttl'] : null,
					'source' => (string) ( $ban['source'] ?? 'manual' ),
					'cidr'   => (string) ( $ban['cidr'] ?? '' ),
				)
			);
			$ip   = (string) $ban['ip'];
			$cidr = (string) $ban['cidr'];
			if ( ( '' === $cidr && ! Ip::is_valid( $ip ) ) || self::is_proxy_address( $ip, $cidr, $proxies ) ) {
				continue;
			}
			$key            = self::row_key( $ip, $cidr );
			$listed[ $key ] = true;
			if ( self::FEED_SOURCE === (string) $ban['source'] && isset( $exceptions[ $key ] ) ) {
				continue; // An entry the owner allowed stays out of the feed's bans (KAN-156).
			}
			if ( isset( $fresh[ $key ] ) ) {
				$again[] = $ban; // A second write of the same entry merges with the first, as two add() calls would.
				continue;
			}
			$fresh[ $key ] = $ban;
		}

		$written = 0;
		$changed = array();
		$plan    = null;
		$slow    = array();
		for ( $attempt = 0; $attempt < 2; $attempt++ ) {
			$plan = $this->bulk_plan( $fresh );
			$done = $this->bulk_apply( $plan['inserts'], $plan['updates'] );
			if ( null !== $done ) {
				$written = $plan['unchanged'] + $done['written'];
				$changed = $done['changed'];
				$slow    = array_merge( $plan['slow'], $done['slow'] );
				$plan    = null;
				break;
			}
		}
		if ( null !== $plan ) {
			// Both tries failed and nothing of them stayed: every entry that needs a write goes on its own.
			$written = $plan['unchanged'];
			$slow    = array_merge( $plan['slow'], array_column( $plan['inserts'], 1 ), array_column( $plan['updates'], 2 ) );
		}
		foreach ( array_merge( $slow, $again ) as $ban ) {
			if ( self::ROW_WRITTEN === $this->write_row( $ban ) ) {
				++$written;
				$changed[] = $ban;
			}
		}
		return array(
			'written' => $written,
			'changed' => $changed,
		);
	}

	/**
	 * What a bulk write has to do, from the rows stored now: which entries are new (inserts), which stored rows
	 * change (updates), which are already stored exactly so (counted, not written), and which go through
	 * write_row() one by one.
	 *
	 * @param array<string, array<string, mixed>> $fresh Row key => canonical ban, each entry once.
	 * @return array{unchanged: int, inserts: array<int, array>, updates: array<int, array>, slow: array<int, array<string, mixed>>}
	 */
	private function bulk_plan( array $fresh ): array {
		global $wpdb;
		// The stored rows of these entries, and of the base address of every range (a range stored the old way).
		$lookup = array();
		foreach ( $fresh as $key => $ban ) {
			$lookup[ $key ] = true;
			if ( '' !== (string) $ban['cidr'] ) {
				$lookup[ explode( '/', (string) $key, 2 )[0] ] = true;
			}
		}
		$existing = array();
		foreach ( array_chunk( array_keys( $lookup ), self::BULK_CHUNK ) as $chunk ) {
			$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB
				$wpdb->prepare( // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders -- one %s per key, built from the count of $chunk.
					'SELECT id, ip, cidr, reason, created_at, type, source, expires_at, hits FROM %i WHERE ip IN (' . implode( ',', array_fill( 0, count( $chunk ), '%s' ) ) . ')',
					array_merge( array( $this->table() ), array_map( 'strval', $chunk ) )
				),
				ARRAY_A
			);
			foreach ( (array) $rows as $row ) {
				$existing[ strtolower( (string) $row['ip'] ) ] = $row;
			}
		}

		$now       = time();
		$unchanged = 0;
		$inserts   = array();
		$updates   = array();
		$slow      = array();
		foreach ( $fresh as $key => $ban ) {
			$key  = (string) $key;
			$row  = $existing[ $key ] ?? null;
			$cidr = (string) $ban['cidr'];
			if ( '' === $cidr && $row && ! empty( $row['cidr'] ) ) {
				$slow[] = $ban; // A range stored the old way sits on this address: write_row() moves it first.
				continue;
			}
			if ( '' !== $cidr && ! $row ) {
				$base = $existing[ explode( '/', $key, 2 )[0] ] ?? null;
				if ( $base && strtolower( (string) $base['cidr'] ) === $key ) {
					$slow[] = $ban; // This range, stored the old way: write_row() moves it to its own key.
					continue;
				}
			}
			$expires = ( 'permanent' !== (string) $ban['type'] && $ban['ttl'] ) ? gmdate( 'Y-m-d H:i:s', $now + (int) $ban['ttl'] ) : null;
			if ( ! $row ) {
				$inserts[] = array( $key, $ban, $expires );
				continue;
			}
			if ( self::FEED_SOURCE === (string) $ban['source'] && self::FEED_SOURCE !== (string) $row['source'] && self::row_in_force( $row ) ) {
				continue; // The site's own ban in force stays (see write_row()).
			}
			$update = $this->merged_update( $row, $ban, $expires );
			if ( (string) $row['ip'] !== $key ) {
				$update['ip'] = $key;
			}
			if ( self::row_has( $row, $update ) ) {
				++$unchanged; // Already stored exactly so (a feed entry listed again): nothing to write or announce.
				continue;
			}
			$updates[] = array( (int) $row['id'], $update, $ban, $row );
		}
		return compact( 'unchanged', 'inserts', 'updates', 'slow' );
	}

	/**
	 * Run the inserts and updates of a {@see bulk_plan()} in one transaction.
	 *
	 * @param array<int, array> $inserts Each: row key, ban, expiry.
	 * @param array<int, array> $updates Each: row id, columns, ban, the row as the plan read it.
	 * @return array{written: int, changed: array<int, array<string, mixed>>, slow: array<int, array<string, mixed>>}|null
	 *         Null when a statement failed inside the transaction and all of it was rolled back.
	 */
	private function bulk_apply( array $inserts, array $updates ): ?array {
		global $wpdb;
		$written = 0;
		$changed = array();
		$slow    = array();
		if ( ! $inserts && ! $updates ) {
			return compact( 'written', 'changed', 'slow' );
		}
		$quiet = $wpdb->suppress_errors( true );
		// Only a transactional table can undo a failed statement. On any other (MyISAM) every statement stands as it
		// ran, so the plain path below runs: a failed statement's entries go one by one through write_row().
		$started   = $this->transactional() && false !== $wpdb->query( 'START TRANSACTION' ); // phpcs:ignore WordPress.DB
		$committed = false;
		try {
			$created = gmdate( 'Y-m-d H:i:s' );
			foreach ( array_chunk( $inserts, self::BULK_CHUNK ) as $chunk ) {
				// The same seven placeholders per row; an empty cidr or expiry is stored as NULL, as add() stores it.
				$args = array( $this->table() );
				foreach ( $chunk as $one ) {
					list( $key, $ban, $expires ) = $one;
					array_push( $args, $key, (string) $ban['cidr'], mb_substr( (string) $ban['reason'], 0, 191 ), (string) $ban['type'], (string) $ban['source'], $created, (string) $expires );
				}
				$done = $wpdb->query( // phpcs:ignore WordPress.DB
					$wpdb->prepare( // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders -- one group of seven placeholders per row of $chunk, seven values each in $args.
						'INSERT INTO %i (ip, cidr, reason, type, source, created_at, expires_at) VALUES ' . implode( ', ', array_fill( 0, count( $chunk ), "(%s, NULLIF(%s, ''), %s, %s, %s, %s, NULLIF(%s, ''))" ) ),
						$args
					)
				);
				if ( false === $done || (int) $done !== count( $chunk ) ) {
					if ( $started ) {
						return null; // Most likely another request inserted one of these entries just now; rolled back below.
					}
					foreach ( $chunk as $one ) {
						$slow[] = $one[1]; // No transaction: the statement wrote nothing (or part), each entry goes again on its own.
					}
					continue;
				}
				foreach ( $chunk as $one ) {
					++$written;
					$changed[] = $one[1];
				}
			}
			foreach ( $updates as $one ) {
				list( $id, $update, $ban, $seen ) = $one;
				// Only the row as it was planned: the plan read it without a lock, so the owner may have banned the
				// address in between (or the row ran out and was cleaned up). Then 0 rows change, and write_row()
				// decides again from what is stored now, never overwriting the owner's ban with the feed's.
				$where = array(
					'id'         => $id,
					'source'     => (string) $seen['source'],
					'type'       => (string) $seen['type'],
					'expires_at' => $seen['expires_at'],
				);
				$done  = $wpdb->update( $this->table(), $update, $where ); // phpcs:ignore WordPress.DB
				if ( false === $done && $started ) {
					return null;
				}
				if ( ! $done ) {
					$slow[] = $ban; // Changed or gone since the read (or, without a transaction, the update failed).
					continue;
				}
				++$written;
				$changed[] = $ban;
			}
			if ( $started && false === $wpdb->query( 'COMMIT' ) ) { // phpcs:ignore WordPress.DB
				return null;
			}
			$committed = true;
			return compact( 'written', 'changed', 'slow' );
		} finally {
			// Anything but a commit (a failed statement, an exception) rolls the whole transaction back.
			if ( $started && ! $committed ) {
				$wpdb->query( 'ROLLBACK' ); // phpcs:ignore WordPress.DB
			}
			$wpdb->suppress_errors( $quiet );
		}
	}

	/** @var array<string, bool> Per table: whether it can roll back ({@see transactional()}), read once per request. */
	private static array $transactional = array();

	/** Engines that can undo a transaction (as {@see \LoyalSecurity\Modules\Integrity\Baseline} lists them). */
	private const TRANSACTIONAL_ENGINES = array( 'innodb', 'xtradb', 'tokudb', 'rocksdb', 'ndbcluster', 'ndb' );

	/**
	 * Whether the ban table can roll a transaction back (InnoDB and the like; not MyISAM, which ignores ROLLBACK).
	 * Unknown counts as no: the plain path is always correct, only slower.
	 */
	private function transactional(): bool {
		global $wpdb;
		$table = $this->table();
		if ( ! isset( self::$transactional[ $table ] ) ) {
			$engine                        = $wpdb->get_var( $wpdb->prepare( 'SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s', $table ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- schema inspection, once per request.
			self::$transactional[ $table ] = in_array( strtolower( (string) $engine ), self::TRANSACTIONAL_ENGINES, true );
		}
		return self::$transactional[ $table ];
	}

	/**
	 * Whether a stored row already holds every column of an update (so writing it would change nothing).
	 *
	 * @param array<string, mixed> $row    The stored row.
	 * @param array<string, mixed> $update Columns to write.
	 */
	private static function row_has( array $row, array $update ): bool {
		foreach ( $update as $col => $value ) {
			$have = $row[ $col ] ?? null;
			if ( null === $value || null === $have ) {
				if ( null !== $value || null !== $have ) {
					return false;
				}
				continue;
			}
			if ( (string) $have !== (string) $value ) {
				return false;
			}
		}
		return true;
	}

	/** Cloudflare's edge and the configured trusted proxies ({@see is_proxy_address()}). */
	private static function proxy_ranges(): array {
		$proxies = Ip::CLOUDFLARE_RANGES;
		try {
			$settings = \LoyalSecurity\Plugin::instance()->container()->make( 'settings' );
			$proxies  = array_merge( $proxies, array_filter( array_map( 'trim', array_map( 'strval', (array) $settings->get( 'firewall', 'trusted_proxies', array() ) ) ) ) );
		} catch ( \Throwable $e ) {
			// Settings not available (very early or during uninstall): Cloudflare's ranges still apply.
			unset( $e );
		}
		return $proxies;
	}

	/**
	 * Whether an address or range belongs to a proxy in front of the site (Cloudflare's edge or a
	 * configured trusted proxy). Those addresses carry many visitors' traffic, so banning one
	 * would block real visitors instead of the attacker.
	 *
	 * @param string             $ip      Address.
	 * @param string             $cidr    Range ('' for the address alone).
	 * @param array<string>|null $proxies The proxy list when the caller already has it (a bulk write); null reads it.
	 */
	public static function is_proxy_address( string $ip, string $cidr = '', ?array $proxies = null ): bool {
		$proxies = $proxies ?? self::proxy_ranges();
		if ( '' === $cidr ) {
			return Ip::is_valid( $ip ) && Ip::in_ranges( $ip, $proxies );
		}
		// Two ranges overlap when either one's network address lies inside the other.
		$base = explode( '/', $cidr, 2 )[0];
		if ( Ip::is_valid( $base ) && Ip::in_ranges( $base, $proxies ) ) {
			return true;
		}
		foreach ( $proxies as $proxy ) {
			$proxy_base = explode( '/', $proxy, 2 )[0];
			if ( Ip::is_valid( $proxy_base ) && Ip::cidr_match( $proxy_base, $cidr ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * The ban with its address (and range) in the one spelling it is stored and looked up by
	 * ({@see Ip::canonical()}): IPv6 compressed and lower case, IPv4-mapped as IPv4. A range's
	 * `ip` column is stored as the whole range (see {@see row_key()}); the base address passed in
	 * `ip` by the Add ban form is only the address the ban hooks announce.
	 *
	 * @param array<string, mixed> $ban ip, reason, type, ttl, source, cidr.
	 * @return array<string, mixed>
	 */
	private static function canonical_ban( array $ban ): array {
		$ban['ip']   = Ip::canonical_cidr( (string) $ban['ip'] );
		$ban['cidr'] = Ip::canonical_cidr( (string) $ban['cidr'] );
		return $ban;
	}

	/**
	 * Insert or update one ban row (no file sync, no action).
	 *
	 * A reputation-feed write never overwrites a ban that is still in force and was not made by the feed
	 * (manual, brute-force, burst, honeypot ...): the owner's ban stays, and would otherwise vanish from the
	 * site's list and be deleted when the feed stops listing the address. Other writes onto a feed row follow
	 * {@see merged_update()}.
	 *
	 * @param array<string, mixed> $ban ip, reason, type, ttl, source, cidr.
	 * @return int One of the ROW_* constants.
	 */
	private function write_row( array $ban ): int {
		global $wpdb;

		$ip     = (string) $ban['ip'];
		$cidr   = (string) $ban['cidr'];
		$type   = (string) $ban['type'];
		$reason = (string) $ban['reason'];
		$ttl    = $ban['ttl'];

		if ( '' === $cidr && ! Ip::is_valid( $ip ) ) {
			return self::ROW_FAILED;
		}
		if ( self::is_proxy_address( $ip, $cidr ) ) {
			return self::ROW_FAILED;
		}
		$is_feed = self::FEED_SOURCE === (string) $ban['source'];
		$key     = self::row_key( $ip, $cidr );
		// An entry the owner chose to allow stays out of the reputation feed's bans (KAN-156).
		if ( $is_feed && in_array( $key, self::feed_exceptions(), true ) ) {
			return self::ROW_FAILED;
		}

		$expires = null;
		if ( 'permanent' !== $type && $ttl ) {
			$expires = gmdate( 'Y-m-d H:i:s', time() + (int) $ttl );
		}

		// Two tries: the row can be deleted (a feed refresh pruning its bans) or inserted by another
		// request between the lookup and the write; the second pass sees the new state. A write that
		// still found nothing to change is reported as failed, never as a ban that exists.
		for ( $attempt = 0; $attempt < 2; $attempt++ ) {
			$existing_row = $this->find_row( $key, $ip, $cidr );

			if ( $existing_row && $is_feed && self::FEED_SOURCE !== (string) $existing_row['source'] && self::row_in_force( $existing_row ) ) {
				return self::ROW_SKIPPED;
			}

			if ( ! $existing_row ) {
				$inserted = $wpdb->insert( // phpcs:ignore WordPress.DB
					$this->table(),
					array(
						'ip'         => $key,
						'cidr'       => '' !== $cidr ? $cidr : null,
						'reason'     => mb_substr( $reason, 0, 191 ),
						'type'       => $type,
						'source'     => (string) $ban['source'],
						'created_at' => gmdate( 'Y-m-d H:i:s' ),
						'expires_at' => $expires,
					)
				);
				if ( $inserted ) {
					return self::ROW_WRITTEN;
				}
				continue; // Most likely the unique key: someone else inserted this entry just now.
			}

			$update = $this->merged_update( $existing_row, $ban, $expires );
			if ( (string) $existing_row['ip'] !== $key ) {
				$update['ip'] = $key; // A range stored the old way (its base address) moves to its own key.
			}
			$changed = $wpdb->update( $this->table(), $update, array( 'id' => (int) $existing_row['id'] ) ); // phpcs:ignore WordPress.DB
			if ( false === $changed ) {
				continue;
			}
			// 0 rows is also what an update that changes nothing reports; the row has to still be there.
			if ( $changed || $wpdb->get_var( $wpdb->prepare( "SELECT id FROM %i WHERE id = %d", $this->table(), (int) $existing_row['id'] ) ) ) { // phpcs:ignore WordPress.DB
				return self::ROW_WRITTEN;
			}
		}
		return self::ROW_FAILED;
	}

	/**
	 * The value of the unique `ip` column for a ban: the address for a single address, the range itself
	 * ("203.0.113.0/24") for a range. A range and the single address that is its base address are two
	 * different bans and each keeps its own row. (Range bans written before KAN-168 hold the base
	 * address here; {@see find_row()} finds and moves those.)
	 */
	private static function row_key( string $ip, string $cidr ): string {
		return '' !== $cidr ? $cidr : $ip;
	}

	/**
	 * The stored row a write lands on, or null. For a range write, a range stored the old way (its base
	 * address in `ip`, the same range in `cidr`) counts as the same ban. For an address write, an old-way
	 * range sitting on that address is moved to its own key first, so it does not stand in the address's way.
	 *
	 * @return array<string, mixed>|null
	 */
	private function find_row( string $key, string $ip, string $cidr ): ?array {
		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT id, ip, cidr, created_at, type, source, expires_at, hits FROM %i WHERE ip = %s", $this->table(), $key ), ARRAY_A ); // phpcs:ignore WordPress.DB
		if ( '' !== $cidr ) {
			if ( ! $row ) {
				$base = explode( '/', $cidr, 2 )[0];
				$row  = $wpdb->get_row( $wpdb->prepare( "SELECT id, ip, cidr, created_at, type, source, expires_at, hits FROM %i WHERE ip = %s AND cidr = %s", $this->table(), $base, $cidr ), ARRAY_A ); // phpcs:ignore WordPress.DB
			}
			return $row ? $row : null;
		}
		if ( $row && ! empty( $row['cidr'] ) ) {
			// Free the address: the old-way range there is keyed by its range from now on.
			$moved = $wpdb->update( $this->table(), array( 'ip' => (string) $row['cidr'] ), array( 'id' => (int) $row['id'] ) ); // phpcs:ignore WordPress.DB
			return false === $moved ? array( 'id' => 0 ) + $row : null; // Could not move it: the caller's write then fails, never overwrites the range.
		}
		return $row ? $row : null;
	}

	/** Whether a stored ban is still in force (a NULL expiry reads as permanent, exactly as is_banned() does). */
	private static function row_in_force( array $row ): bool {
		return 'permanent' === $row['type'] || null === $row['expires_at'] || strtotime( $row['expires_at'] . ' UTC' ) > time();
	}

	/**
	 * The columns to write onto an existing row (KAN-168). Precedence:
	 * - A ban that has run out (not yet cleaned up) is replaced by the new one, which starts now.
	 * - A reputation-feed row is taken over by the owner's own ban (the explicit ban wins). An automatic ban
	 *   takes it over only when it is at least as strong; a shorter one leaves the feed's ban as it is
	 *   (KAN-178: a one-hour brute-force ban never turns a permanent feed ban into a one-hour one).
	 * - Otherwise the ban in force is only ever extended: a write never shortens it, so a temporary ban
	 *   cannot downgrade a permanent one and a short ban cannot cut a long one (the longer expiry stays;
	 *   to end a ban early, remove it). The reason and source follow the stronger party: the owner's own
	 *   ban (source "manual") replaces an automatic one's, an automatic ban never replaces the owner's
	 *   (it may still extend the time), and between two automatic bans the newer one is named.
	 *
	 * @param array<string, mixed> $row     The stored row.
	 * @param array<string, mixed> $ban     The write: reason, type, source, cidr.
	 * @param string|null          $expires The write's expiry (UTC, 'Y-m-d H:i:s'), null for none.
	 * @return array<string, mixed>
	 */
	private function merged_update( array $row, array $ban, ?string $expires ): array {
		$type   = (string) $ban['type'];
		$cidr   = (string) $ban['cidr'];
		$update = array(
			'reason'     => mb_substr( (string) $ban['reason'], 0, 191 ),
			'type'       => $type,
			'source'     => (string) $ban['source'],
			'cidr'       => '' !== $cidr ? $cidr : null,
			'expires_at' => $expires,
			'hits'       => 0,
		);
		// The ban date is when this ban started: a ban that had already run out (not yet cleaned
		// up) or a row from before dates were stored starts again now. A ban still running keeps it.
		$was_expired = null !== $row['expires_at'] && strtotime( $row['expires_at'] . ' UTC' ) <= time();
		if ( $was_expired || self::is_unset_date( (string) $row['created_at'] ) ) {
			$update['created_at'] = gmdate( 'Y-m-d H:i:s' );
		}
		if ( ! self::row_in_force( $row ) ) {
			return $update;
		}
		$feed_row = self::FEED_SOURCE === (string) $row['source'];
		if ( $feed_row && self::FEED_SOURCE === (string) $ban['source'] ) {
			unset( $update['hits'] ); // The feed listing an entry again is the same ban: it keeps its hit count (and its date, above).
			return $update;
		}
		if ( $feed_row && 'manual' === (string) $ban['source'] ) {
			return $update; // The owner's own ban replaces the feed's as it is asked (when it runs out, the next feed refresh lists the entry again).
		}

		if ( 'permanent' === $type ) {
			$new_longer = true;
		} elseif ( 'permanent' === $row['type'] ) {
			$new_longer = false;
		} elseif ( null === $expires ) {
			$new_longer = true; // No expiry reads as permanent (is_banned() and the ban file agree).
		} else {
			$new_longer = null !== $row['expires_at'] && strtotime( $expires . ' UTC' ) >= strtotime( $row['expires_at'] . ' UTC' );
		}
		if ( ! $new_longer ) {
			$update['type']       = $row['type'];
			$update['expires_at'] = $row['expires_at'];
			if ( $feed_row ) {
				// An automatic ban on an entry the feed lists for longer (KAN-178): the feed's ban stays as it is,
				// with its reason and source, so the feed still manages it. The address is banned either way.
				// Accepted trade-off: when the feed drops the entry before the shorter automatic ban would have
				// ended, the feed refresh removes the ban, and that remaining time with it.
				unset( $update['reason'], $update['source'], $update['cidr'], $update['hits'] );
				return $update;
			}
		}
		$owner_new = 'manual' === (string) $ban['source'];
		$owner_old = 'manual' === (string) $row['source'];
		if ( $owner_old && ! $owner_new ) {
			unset( $update['reason'], $update['source'] );
		}
		unset( $update['hits'] ); // A ban still running keeps its hit count.
		return $update;
	}

	/**
	 * Fire the ban-added action for one written ban.
	 *
	 * @param array<string, mixed> $ban ip, reason, type, source, cidr.
	 */
	private function announce( array $ban ): void {
		/**
		 * Fires after a ban is added or updated. Used by integrations (e.g. Cloudflare sync)
		 * to mirror the ban to an external edge firewall.
		 *
		 * @since 1.0.0
		 *
		 * @param string $ip     Banned IP address (the subnet base for CIDR bans).
		 * @param array  $context { reason, type, source, cidr } describing the ban.
		 */
		do_action(
			'loyalsec_ban_added',
			(string) $ban['ip'],
			array(
				'reason' => (string) $ban['reason'],
				'type'   => (string) $ban['type'],
				'source' => (string) $ban['source'],
				'cidr'   => (string) $ban['cidr'],
			)
		);
	}

	/**
	 * Remove a ban by IP, in any spelling of the address.
	 *
	 * A range ("203.0.113.0/24") removes that range, also when it is still stored the old way (its base
	 * address in the `ip` column, KAN-178): the dashboard names the entry a row shows, so a Remove click on a
	 * row that moved since the list was loaded still lifts what the row showed. An address removes the row
	 * stored under that address.
	 *
	 * @param string $ip       Address (or range).
	 * @param bool   $by_owner False for a lift the plugin makes by itself (an administrator's own address): it is not
	 *                         evidence about the limit that made the ban, so it is not written to the lifted-ban log.
	 */
	public function remove( string $ip, bool $by_owner = true ): bool {
		return $this->delete_matching( Ip::canonical_cidr( $ip ), '', $by_owner ) > 0;
	}

	/**
	 * Remove the ban on an address or range only while it still comes from one source: what an automatic actor
	 * (Sentinel) undoes. A ban the owner made, or took over, since then is the owner's and stays (KAN-178): when
	 * Sentinel only extended the owner's ban, undoing Sentinel's action leaves the owner's ban in place.
	 *
	 * @param string $ip     Address (or range), any spelling.
	 * @param string $source The source the ban must still have (for example `ai_sentinel`).
	 * @return bool|string True when the ban was removed, or when there is no ban there any more (it ran out or was
	 *                     lifted). The source of the ban that keeps the entry banned, when one from another source
	 *                     holds it now (the owner's `manual`, a later automatic ban) or a range in force covers the
	 *                     address: a non-empty string, so a caller that only tests for success still reads it as done. False when the database could not be read or written.
	 */
	public function remove_if_source( string $ip, string $source ): bool|string {
		global $wpdb;
		$key = Ip::canonical_cidr( $ip );
		if ( '' === $key || '' === $source ) {
			return false;
		}
		$deleted = $this->delete_matching( $key, $source, false );
		if ( $deleted < 0 ) {
			return false;
		}
		$now = gmdate( 'Y-m-d H:i:s' );
		if ( 0 === $deleted ) {
			// Nothing of that source was there: is the entry banned by someone else now (a ban still in force)?
			if ( false !== strpos( $key, '/' ) ) {
				$other = $wpdb->get_var( $wpdb->prepare( "SELECT source FROM %i WHERE ( ip = %s OR ( ip = %s AND cidr = %s ) ) AND ( type = 'permanent' OR expires_at IS NULL OR expires_at > %s ) ORDER BY id ASC LIMIT 1", $this->table(), $key, explode( '/', $key, 2 )[0], $key, $now ) ); // phpcs:ignore WordPress.DB
			} else {
				$other = $wpdb->get_var( $wpdb->prepare( "SELECT source FROM %i WHERE ip = %s AND ( type = 'permanent' OR expires_at IS NULL OR expires_at > %s ) LIMIT 1", $this->table(), $key, $now ) ); // phpcs:ignore WordPress.DB
			}
			if ( '' !== (string) $wpdb->last_error ) {
				return false;
			}
			if ( null !== $other ) {
				$other = (string) $other;
				if ( $source === $other ) {
					return false; // Still there: the delete lost a race with another write of the same source.
				}
				return '' !== $other ? $other : 'manual';
			}
		}
		// The address's own ban is gone (or there was none), but a range in force may still hold it.
		if ( false === strpos( $key, '/' ) ) {
			$range = $this->covering_range( $key );
			if ( '' !== $range ) {
				$other = (string) $wpdb->get_var( $wpdb->prepare( "SELECT source FROM %i WHERE cidr = %s AND ( type = 'permanent' OR expires_at IS NULL OR expires_at > %s ) ORDER BY id ASC LIMIT 1", $this->table(), $range, $now ) ); // phpcs:ignore WordPress.DB
				return '' !== $other ? $other : 'manual';
			}
		}
		return true;
	}

	/**
	 * Delete the ban stored for one row key (see {@see remove()} for what an address and a range match), then
	 * sync the ban file and fire the removal action.
	 *
	 * @param string $key      Canonical address or range.
	 * @param string $source   Only a ban with this source ('' = any).
	 * @param bool   $by_owner Written to the lifted-ban log.
	 * @return int Rows deleted; -1 when the delete failed.
	 */
	private function delete_matching( string $key, string $source, bool $by_owner ): int {
		global $wpdb;
		if ( '' === $key ) {
			return 0;
		}
		if ( false !== strpos( $key, '/' ) ) {
			$base    = explode( '/', $key, 2 )[0];
			$sources = (array) $wpdb->get_col( $wpdb->prepare( "SELECT source FROM %i WHERE ( ip = %s OR ( ip = %s AND cidr = %s ) ) AND ( %s = '' OR source = %s )", $this->table(), $key, $base, $key, $source, $source ) ); // phpcs:ignore WordPress.DB
			$deleted = $wpdb->query( $wpdb->prepare( "DELETE FROM %i WHERE ( ip = %s OR ( ip = %s AND cidr = %s ) ) AND ( %s = '' OR source = %s )", $this->table(), $key, $base, $key, $source, $source ) ); // phpcs:ignore WordPress.DB
		} else {
			$sources = (array) $wpdb->get_col( $wpdb->prepare( "SELECT source FROM %i WHERE ip = %s AND ( %s = '' OR source = %s )", $this->table(), $key, $source, $source ) ); // phpcs:ignore WordPress.DB
			$deleted = $wpdb->query( $wpdb->prepare( "DELETE FROM %i WHERE ip = %s AND ( %s = '' OR source = %s )", $this->table(), $key, $source, $source ) ); // phpcs:ignore WordPress.DB
		}
		if ( false === $deleted ) {
			return -1;
		}
		$this->sync_to_file();
		$ip = $key;
		if ( $deleted ) {
			$made_by = (string) ( $sources[0] ?? '' );
			if ( $by_owner ) {
				self::note_lift( $ip, $made_by );
			}
			/**
			 * Fires after a ban is removed. Used by integrations that mirror the ban list elsewhere
			 * (the web-server ban block, Cloudflare sync).
			 *
			 * @param string $ip     Unbanned address.
			 * @param string $source What had made the ban (`ddos`, `manual`, `sentinel` and so on); '' when unknown.
			 */
			do_action( 'loyalsec_ban_removed', $ip, $made_by );
		}
		return (int) $deleted;
	}

	/** Option: the bans the owner lifted lately (time, source, a short hash of the address), newest last. */
	public const LIFTED_OPTION = 'loyalsec_ban_lifted';

	/** Days the lifted-ban log is kept, and the most entries it holds. */
	private const LIFTED_DAYS = 60;
	private const LIFTED_MAX  = 300;

	/**
	 * Remember that a ban was lifted by hand, and what had made it. A burst-shield ban that the owner lifts again and
	 * again is evidence the burst limit is too tight for the site's real visitors (Sentinel's limit suggestions read
	 * it); a ban that merely expired is not recorded here. The address is kept only as a short hash.
	 *
	 * @param string $ip     Lifted address.
	 * @param string $source Source of the ban ('' when unknown).
	 */
	private static function note_lift( string $ip, string $source ): void {
		$now  = time();
		$list = get_option( self::LIFTED_OPTION, array() );
		$list = is_array( $list ) ? $list : array();
		$list = array_values( array_filter( $list, static fn( $e ) => is_array( $e ) && $now - (int) ( $e[0] ?? 0 ) < self::LIFTED_DAYS * DAY_IN_SECONDS ) );
		// Keyed with the site's own salt: ten characters of a bare hash of an IPv4 address could be searched for.
		$salt   = function_exists( 'wp_salt' ) ? wp_salt( 'auth' ) : 'loyalsec';
		$list[] = array( $now, substr( $source, 0, 24 ), substr( hash_hmac( 'sha256', 'lift|' . $ip, $salt ), 0, 10 ) );
		if ( count( $list ) > self::LIFTED_MAX ) {
			$list = array_slice( $list, -self::LIFTED_MAX );
		}
		update_option( self::LIFTED_OPTION, $list, false );
	}

	/**
	 * How many different addresses the owner lifted a ban from since a time, for one source.
	 *
	 * @param string $source   Ban source (`ddos`).
	 * @param int    $since_ts UNIX time.
	 */
	public static function lifted_addresses_since( string $source, int $since_ts ): int {
		$list = get_option( self::LIFTED_OPTION, array() );
		$seen = array();
		foreach ( is_array( $list ) ? $list : array() as $e ) {
			if ( is_array( $e ) && (int) ( $e[0] ?? 0 ) >= $since_ts && (string) ( $e[1] ?? '' ) === $source ) {
				$seen[ (string) ( $e[2] ?? '' ) ] = true;
			}
		}
		return count( $seen );
	}

	/**
	 * Lift the ban on one exact address (Live Traffic "Unblock"). Never touches a range: an address inside a
	 * banned range stays banned by it, and the answer says which range (so the caller can tell the owner).
	 *
	 * @return array{removed: bool, covered_by: string} Whether an exact ban was removed; the range still
	 *                                                 banning the address ('' when none).
	 */
	public function lift_address( string $ip ): array {
		global $wpdb;
		$ip      = Ip::canonical( $ip );
		$sources = (array) $wpdb->get_col( $wpdb->prepare( "SELECT source FROM %i WHERE ip = %s AND ( cidr IS NULL OR cidr = '' )", $this->table(), $ip ) ); // phpcs:ignore WordPress.DB
		$deleted = (int) $wpdb->query( $wpdb->prepare( "DELETE FROM %i WHERE ip = %s AND ( cidr IS NULL OR cidr = '' )", $this->table(), $ip ) ); // phpcs:ignore WordPress.DB
		$this->sync_to_file();
		if ( $deleted ) {
			$source = (string) ( $sources[0] ?? '' );
			self::note_lift( $ip, $source );
			/** This action is documented in src/Modules/Firewall/BanStore.php */
			do_action( 'loyalsec_ban_removed', $ip, $source );
		}
		return array(
			'removed'    => $deleted > 0,
			'covered_by' => $this->covering_range( $ip ),
		);
	}

	/**
	 * The range ban still in force that holds an address ('' when none).
	 */
	public function covering_range( string $ip ): string {
		global $wpdb;
		$ip = Ip::canonical( $ip );
		if ( ! Ip::is_valid( $ip ) ) {
			return '';
		}
		$ranges = $wpdb->get_col( // phpcs:ignore WordPress.DB
			$wpdb->prepare(
				"SELECT cidr FROM %i WHERE cidr IS NOT NULL AND cidr <> '' AND ( type = %s OR expires_at IS NULL OR expires_at > %s ) ORDER BY id ASC",
				$this->table(),
				'permanent',
				gmdate( 'Y-m-d H:i:s' )
			)
		);
		foreach ( (array) $ranges as $range ) {
			if ( Ip::cidr_match( $ip, (string) $range ) ) {
				return (string) $range;
			}
		}
		return '';
	}

	/**
	 * Remove every ban that originated from a given source (e.g. 'ip_reputation').
	 *
	 * Used to prune bulk-imported bans without touching manual or engine-issued ones.
	 *
	 * @param string $source Source tag stored in the `source` column.
	 * @return int Number of rows removed.
	 */
	public function remove_by_source( string $source ): int {
		global $wpdb;
		$deleted = $wpdb->delete( $this->table(), array( 'source' => $source ) ); // phpcs:ignore WordPress.DB
		$this->sync_to_file();
		if ( $deleted ) {
			/** This action is documented in src/Modules/Firewall/BanStore.php */
			do_action( 'loyalsec_ban_removed', '' );
		}
		return (int) $deleted;
	}

	/**
	 * Count bans that originated from a given source.
	 *
	 * @param string $source Source tag stored in the `source` column.
	 */
	public function count_by_source( string $source ): int {
		global $wpdb;
		return (int) $wpdb->get_var( // phpcs:ignore WordPress.DB
			$wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE source = %s", $this->table(), $source )
		);
	}

	/**
	 * Is an IP currently banned? Any spelling of the address matches.
	 */
	public function is_banned( string $ip ): bool {
		global $wpdb;
		$ip  = Ip::canonical( $ip );
		$row = $wpdb->get_row( // phpcs:ignore WordPress.DB
			$wpdb->prepare( "SELECT type, expires_at FROM %i WHERE ip = %s", $this->table(), $ip ),
			ARRAY_A
		);
		if ( $row ) {
			// NULL expiry is treated as permanent regardless of type - this matches the
			// prepend exactly (sync_to_file() maps it to expiry 0, which FileStore::is_banned()
			// reads as permanent), so both modes agree.
			if ( 'permanent' === $row['type'] || null === $row['expires_at'] ) {
				return true;
			}
			if ( strtotime( $row['expires_at'] . ' UTC' ) > time() ) {
				return true;
			}
			// An EXPIRED exact match must not short-circuit the range check below: the IP can
			// still sit inside a permanently banned CIDR block (a lapsed 1-hour ban on one
			// address was un-banning it from its whole banned /24 - while the prepend's
			// FileStore, which does fall through to ranges, kept blocking it: mode drift).
		}

		// CIDR ranges: the ban file mirrors every range with a sorted index (sync_to_file()), so
		// use its binary search rather than matching each range in turn on every request.
		$now = gmdate( 'Y-m-d H:i:s' );
		$dir = self::storage_dir();
		if ( '' !== $dir && is_file( $dir . '/bans.json' ) ) {
			if ( ! ( new FileStore( $dir ) )->in_banned_range( $ip ) ) {
				return false;
			}
			// The file lists ranges without their end, so a temporary range that ran out stays in it until the
			// next clean-up (KAN-178). Only when such a range holds this address is the database asked whether a
			// range still in force does too.
			$lapsed = $wpdb->get_col( $wpdb->prepare( "SELECT cidr FROM %i WHERE cidr IS NOT NULL AND cidr <> '' AND type <> %s AND expires_at IS NOT NULL AND expires_at <= %s", $this->table(), 'permanent', $now ) ); // phpcs:ignore WordPress.DB
			if ( ! $lapsed || ! Ip::in_ranges( $ip, array_map( 'strval', $lapsed ) ) ) {
				return true;
			}
			return '' !== $this->covering_range( $ip );
		}
		$ranges = $wpdb->get_col( $wpdb->prepare( "SELECT cidr FROM %i WHERE cidr IS NOT NULL AND cidr <> '' AND ( type = %s OR expires_at IS NULL OR expires_at > %s )", $this->table(), 'permanent', $now ) ); // phpcs:ignore WordPress.DB
		return $ranges && Ip::in_ranges( $ip, array_map( 'strval', $ranges ) );
	}

	/**
	 * Paginated list for the dashboard.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public function list( int $limit = 100, int $offset = 0 ): array {
		global $wpdb;
		$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB
			$wpdb->prepare( "SELECT * FROM %i ORDER BY created_at DESC LIMIT %d OFFSET %d", $this->table(), $limit, $offset ),
			ARRAY_A
		);
		return is_array( $rows ) ? $rows : array();
	}

	public function count(): int {
		global $wpdb;
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i", $this->table() ) ); // phpcs:ignore WordPress.DB
	}

	/**
	 * Which list a ban belongs to (KAN-155). The feed's bans are the one group by themselves, every
	 * other source is "the site's own": manual bans (the Ban form, Live Traffic), brute-force,
	 * burst/DDoS, the honeypot trap, Under Attack Mode, Sentinel's approved actions, and the two
	 * imports an administrator starts by hand (another security plugin, Cloudflare's block list). A
	 * source this plugin does not know yet therefore lands in the site's list, where an
	 * administrator can see and lift it, never hidden behind the feed.
	 */
	public static function group_of( string $source ): string {
		return self::FEED_SOURCE === $source ? self::GROUP_FEED : self::GROUP_SITE;
	}

	/**
	 * Names of the sources, as the dashboard shows them (the search box matches these as well as
	 * the stored source name). Keep in step with BAN_SOURCE_LABELS in FirewallPanel.js.
	 *
	 * @return array<string, string>
	 */
	public static function source_labels(): array {
		return array(
			'manual'        => __( 'Manual', 'loyal-security' ),
			'bruteforce'    => __( 'Brute-force protection', 'loyal-security' ),
			'ddos'          => __( 'DDoS protection', 'loyal-security' ),
			'honeypot'      => __( 'Honeypot trap', 'loyal-security' ),
			'imported'      => __( 'Imported', 'loyal-security' ),
			'ip_reputation' => __( 'IP reputation feed', 'loyal-security' ),
			'cloudflare'    => __( 'Cloudflare', 'loyal-security' ),
			'under_attack'  => __( 'Under Attack Mode', 'loyal-security' ),
			'ai_sentinel'   => __( 'Sentinel AI', 'loyal-security' ),
		);
	}

	/** A stored ban date that means "not recorded" (rows from before dates were kept). */
	private static function is_unset_date( string $value ): bool {
		return '' === $value || 0 === strpos( $value, '0000-00-00' );
	}

	/**
	 * What the dashboard's search box looks for, as the values the (fixed) SQL of {@see query()} takes: part of an
	 * address (IPv4 or IPv6, any case), a whole address that sits inside a banned range, a word of the reason, the
	 * source (its stored name or its label) or the type. Nothing here is put into SQL text: every value goes in
	 * through a placeholder.
	 *
	 * @return array{on: int, like: string, sources: string, types: string, ip: string, ids: string}
	 */
	private function search_terms( string $search, string $group ): array {
		global $wpdb;
		$q = strtolower( trim( mb_substr( $search, 0, 100 ) ) );
		$t = array(
			'on'      => 0,
			'like'    => '',
			'sources' => '',
			'types'   => '',
			'ip'      => '-',
			'ids'     => '',
		);
		if ( '' === $q ) {
			return $t;
		}
		$t['on']   = 1;
		$t['like'] = '%' . $wpdb->esc_like( $q ) . '%';

		$sources = array();
		foreach ( self::source_labels() as $slug => $label ) {
			if ( false !== mb_stripos( $label, $q ) ) {
				$sources[] = $slug;
			}
		}
		$t['sources'] = implode( ',', $sources );
		$types        = array();
		foreach ( array( 'permanent', 'temporary' ) as $type ) {
			if ( strlen( $q ) >= 3 && 0 === strpos( $type, $q ) ) {
				$types[] = $type;
			}
		}
		$t['types'] = implode( ',', $types );

		if ( Ip::is_valid( $q ) ) {
			// A whole address: its own row (in the canonical spelling) and every banned range holding it.
			$t['ip'] = Ip::canonical( $q );
			$ranges  = $wpdb->get_results( // phpcs:ignore WordPress.DB
				$wpdb->prepare( "SELECT id, cidr, source FROM %i WHERE cidr IS NOT NULL AND cidr <> ''", $this->table() ),
				ARRAY_A
			);
			$ids = array();
			foreach ( (array) $ranges as $row ) {
				if ( ( self::GROUP_ALL === $group || self::group_of( (string) $row['source'] ) === $group ) && Ip::cidr_match( $t['ip'], (string) $row['cidr'] ) ) {
					$ids[] = (int) $row['id'];
					if ( count( $ids ) >= 200 ) {
						break;
					}
				}
			}
			$t['ids'] = implode( ',', $ids );
		}
		return $t;
	}

	/**
	 * One page of the dashboard's ban list (KAN-155/156): server-side filtering, search, sorting and
	 * paging, so a thousand feed bans never reach the browser at once. Only bans that are still in force
	 * are listed (a NULL expiry reads as permanent, exactly as is_banned() does).
	 *
	 * @param array<string, mixed> $args group (site|feed|all, default site), search, order (asc|desc, default desc:
	 *                                   newest ban first), limit (1-200), offset.
	 * @return array{items: array<int, array<string, mixed>>, total: int}
	 */
	public function query( array $args = array() ): array {
		global $wpdb;
		$group = (string) ( $args['group'] ?? self::GROUP_SITE );
		if ( ! in_array( $group, array( self::GROUP_SITE, self::GROUP_FEED, self::GROUP_ALL ), true ) ) {
			$group = self::GROUP_SITE;
		}
		$ascending = 'asc' === strtolower( (string) ( $args['order'] ?? 'desc' ) );
		$limit     = max( 1, min( 200, (int) ( $args['limit'] ?? 50 ) ) );
		$offset    = max( 0, (int) ( $args['offset'] ?? 0 ) );
		$terms     = $this->search_terms( (string) ( $args['search'] ?? '' ), $group );

		// The same conditions in the count and in both page queries; every value is a placeholder.
		$params = array(
			$this->table(),
			gmdate( 'Y-m-d H:i:s' ),
			$group,
			self::FEED_SOURCE,
			$group,
			$terms['on'],
			$terms['like'],
			$terms['like'],
			$terms['like'],
			$terms['like'],
			$terms['sources'],
			$terms['types'],
			$terms['ip'],
			$terms['ids'],
		);
		$total = (int) $wpdb->get_var( // phpcs:ignore WordPress.DB
			$wpdb->prepare( // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- the arguments are one array ($params) holding exactly one value per placeholder.
				"SELECT COUNT(*) FROM %i WHERE ( type = 'permanent' OR expires_at IS NULL OR expires_at > %s ) AND ( %s = 'all' OR ( source = %s ) = ( %s = 'feed' ) ) AND ( %d = 0 OR ip LIKE %s OR cidr LIKE %s OR reason LIKE %s OR source LIKE %s OR FIND_IN_SET( source, %s ) OR FIND_IN_SET( type, %s ) OR ip = %s OR FIND_IN_SET( id, %s ) )",
				$params
			)
		);
		$params[] = $limit;
		$params[] = $offset;
		if ( $ascending ) {
			$sql = $wpdb->prepare( // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- the arguments are one array ($params) holding exactly one value per placeholder.
				"SELECT * FROM %i WHERE ( type = 'permanent' OR expires_at IS NULL OR expires_at > %s ) AND ( %s = 'all' OR ( source = %s ) = ( %s = 'feed' ) ) AND ( %d = 0 OR ip LIKE %s OR cidr LIKE %s OR reason LIKE %s OR source LIKE %s OR FIND_IN_SET( source, %s ) OR FIND_IN_SET( type, %s ) OR ip = %s OR FIND_IN_SET( id, %s ) ) ORDER BY created_at ASC, id ASC LIMIT %d OFFSET %d",
				$params
			);
		} else {
			$sql = $wpdb->prepare( // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- the arguments are one array ($params) holding exactly one value per placeholder.
				"SELECT * FROM %i WHERE ( type = 'permanent' OR expires_at IS NULL OR expires_at > %s ) AND ( %s = 'all' OR ( source = %s ) = ( %s = 'feed' ) ) AND ( %d = 0 OR ip LIKE %s OR cidr LIKE %s OR reason LIKE %s OR source LIKE %s OR FIND_IN_SET( source, %s ) OR FIND_IN_SET( type, %s ) OR ip = %s OR FIND_IN_SET( id, %s ) ) ORDER BY created_at DESC, id DESC LIMIT %d OFFSET %d",
				$params
			);
		}
		$rows = $wpdb->get_results( $sql, ARRAY_A ); // phpcs:ignore WordPress.DB

		$items = array();
		foreach ( (array) $rows as $row ) {
			$created = self::is_unset_date( (string) $row['created_at'] ) ? 0 : (int) strtotime( $row['created_at'] . ' UTC' );
			$expires = ! empty( $row['expires_at'] ) ? (int) strtotime( $row['expires_at'] . ' UTC' ) : 0;
			$row['group']         = self::group_of( (string) $row['source'] );
			$row['created_ts']    = $created;
			$row['created_local'] = $created ? wp_date( 'Y-m-d H:i:s', $created ) : '';
			$row['expires_ts']    = 'permanent' === $row['type'] ? 0 : $expires;
			$row['expires_local'] = $row['expires_ts'] ? wp_date( 'Y-m-d H:i:s', $row['expires_ts'] ) : '';
			$items[]              = $row;
		}
		return array(
			'items' => $items,
			'total' => $total,
		);
	}

	/**
	 * How many active bans each list holds (the feed button and the site card's badge).
	 *
	 * @return array{site: int, feed: int}
	 */
	public function group_counts(): array {
		global $wpdb;
		$row = $wpdb->get_row( // phpcs:ignore WordPress.DB
			$wpdb->prepare(
				"SELECT COALESCE(SUM(source <> %s), 0) AS site, COALESCE(SUM(source = %s), 0) AS feed FROM %i WHERE ( type = %s OR expires_at IS NULL OR expires_at > %s )",
				self::FEED_SOURCE,
				self::FEED_SOURCE,
				$this->table(),
				'permanent',
				gmdate( 'Y-m-d H:i:s' )
			),
			ARRAY_A
		);
		return array(
			'site' => (int) ( $row['site'] ?? 0 ),
			'feed' => (int) ( $row['feed'] ?? 0 ),
		);
	}

	/**
	 * Feed entries the owner allowed: exact addresses/ranges as stored in the `ip` column. The next
	 * feed refresh skips them (see write_row()).
	 *
	 * @return string[]
	 */
	public static function feed_exceptions(): array {
		$list = get_option( self::FEED_EXCEPTIONS_OPTION, array() );
		return is_array( $list ) ? array_values( array_filter( array_map( 'strval', $list ) ) ) : array();
	}

	/**
	 * Lift a feed ban and keep that address or range out of the feed's bans from now on.
	 *
	 * @return bool False when it is not a feed ban, not a valid entry, or the allowed list is full
	 *              ({@see MAX_FEED_EXCEPTIONS}; nothing is dropped to make room).
	 */
	public function allow_feed_entry( string $ip ): bool {
		global $wpdb;
		$ip = Ip::canonical_cidr( $ip );
		if ( '' === $ip ) {
			return false;
		}
		if ( ! $this->is_feed_ban( $ip ) || self::feed_exceptions_full( $ip ) ) {
			return false;
		}
		$list   = array_values( array_diff( self::feed_exceptions(), array( $ip ) ) );
		$list[] = $ip;
		update_option( self::FEED_EXCEPTIONS_OPTION, $list, false );
		$this->remove( $ip );
		return true;
	}

	/**
	 * Whether the stored ban for this address or range came from the reputation feed.
	 */
	public function is_feed_ban( string $ip ): bool {
		global $wpdb;
		$ip = Ip::canonical_cidr( $ip );
		return '' !== $ip && self::FEED_SOURCE === (string) $wpdb->get_var( $wpdb->prepare( "SELECT source FROM %i WHERE ip = %s", $this->table(), $ip ) ); // phpcs:ignore WordPress.DB
	}

	/**
	 * Whether the allowed list is full, so allowing this entry would need one more place (an entry that is
	 * already on the list never does).
	 */
	public static function feed_exceptions_full( string $ip ): bool {
		$list = self::feed_exceptions();
		return count( $list ) >= self::MAX_FEED_EXCEPTIONS && ! in_array( Ip::canonical_cidr( $ip ), $list, true );
	}

	/**
	 * Take an entry off the allowed list: the next feed refresh bans it again if it is still listed.
	 */
	public static function disallow_feed_entry( string $ip ): bool {
		$ip   = Ip::canonical_cidr( $ip );
		$list = self::feed_exceptions();
		if ( ! in_array( $ip, $list, true ) ) {
			return false;
		}
		update_option( self::FEED_EXCEPTIONS_OPTION, array_values( array_diff( $list, array( $ip ) ) ), false );
		return true;
	}

	/**
	 * Remove the temporary bans that ran out, and rewrite the ban file when any did (the file lists ranges
	 * without their end, so a temporary range leaves it here). Run by the hourly ban clean-up.
	 *
	 * @return int Rows removed.
	 */
	public function purge_expired(): int {
		global $wpdb;
		$deleted = (int) $wpdb->query( // phpcs:ignore WordPress.DB
			$wpdb->prepare( 'DELETE FROM %i WHERE type = %s AND expires_at IS NOT NULL AND expires_at < %s', $this->table(), 'temporary', gmdate( 'Y-m-d H:i:s' ) )
		);
		if ( $deleted > 0 ) {
			$this->sync_to_file();
		}
		return $deleted;
	}

	/**
	 * Mirror the active ban list into the WAF prepend's flat file. A ban that ran out and was not cleaned up
	 * yet is left out (KAN-178): the file keeps no end for a range, so an expired temporary range written
	 * here would stay banned in Optimized Mode.
	 */
	public function sync_to_file(): void {
		global $wpdb;

		$ips    = array();
		$ranges = array();

		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT ip, cidr, type, expires_at FROM %i WHERE type = %s OR expires_at IS NULL OR expires_at > %s', $this->table(), 'permanent', gmdate( 'Y-m-d H:i:s' ) ), ARRAY_A ); // phpcs:ignore WordPress.DB
		foreach ( (array) $rows as $row ) {
			if ( ! empty( $row['cidr'] ) ) {
				$ranges[] = $row['cidr'];
				continue;
			}
			$expiry = 0;
			if ( 'permanent' !== $row['type'] && ! empty( $row['expires_at'] ) ) {
				$expiry = (int) strtotime( $row['expires_at'] . ' UTC' );
			}
			// Keyed by the canonical spelling the prepend looks up; should two rows still spell
			// one address differently, the stronger ban wins (0 = permanent).
			$key = Ip::canonical( (string) $row['ip'] );
			if ( isset( $ips[ $key ] ) && ( 0 === $ips[ $key ] || ( 0 !== $expiry && $ips[ $key ] >= $expiry ) ) ) {
				continue;
			}
			$ips[ $key ] = $expiry;
		}

		$dir = self::storage_dir();
		if ( $dir ) {
			( new FileStore( $dir ) )->write_bans( $ips, $ranges );
		}
	}

	/**
	 * Upgrade step (LOYALSEC_DB_VERSION 1.4.0, again for 1.4.2; run by {@see \LoyalSecurity\Core\Installer}):
	 * rewrite stored addresses into their canonical spelling, so bans saved before lookups were
	 * canonicalised still match, and (1.4.2) move ranges stored the old way to their own key. Then
	 * refresh the prepend's ban file, whose keys must use the same spelling, on `init` when called earlier, because the private storage folder is only
	 * settled after the storage migration (init priority 0).
	 */
	public static function upgrade_stored_ips(): bool {
		$store   = new self();
		$changed = $store->canonicalise_stored();
		if ( false === $changed ) {
			return false;
		}
		if ( 0 === $changed ) {
			return true;
		}
		if ( did_action( 'init' ) ) {
			$store->sync_to_file();
		} else {
			add_action( 'init', array( $store, 'sync_to_file' ), 5 );
		}
		return true;
	}

	/**
	 * Rewrite every stored ban into the canonical spelling of its address, and every range into its own
	 * key (the range itself in `ip`; 1.5.x stored its base address there). Rows that turn out to be the
	 * same address or the same range are merged into one: the strongest ban in force is kept as it is
	 * (permanent, else the latest expiry), so a merge never shortens a ban; between equally strong ones the
	 * site's own over the reputation feed's, then a range, then the oldest row; the others are deleted BEFORE
	 * it is renamed, so the unique `ip`
	 * key is never hit. Idempotent: a second run
	 * finds nothing to change. The rewrite is atomic: any failed read or write rolls back,
	 * and the caller leaves the old database version in place so the next request can retry.
	 *
	 * @return int|false Rows updated or deleted, or false when the rewrite did not commit.
	 */
	public function canonicalise_stored(): int|false {
		global $wpdb;
		$quiet     = $wpdb->suppress_errors( true );
		$started   = false;
		$committed = false;
		try {
			// A non-transactional table cannot safely undo duplicate deletion on a later
			// rename failure. Refuse the rewrite instead of claiming rollback protection.
			$engine = $wpdb->get_var( $wpdb->prepare( 'SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = %s', $this->table() ) ); // phpcs:ignore WordPress.DB
			if ( 'innodb' !== strtolower( (string) $engine ) || false === $wpdb->query( 'START TRANSACTION' ) ) { // phpcs:ignore WordPress.DB
				return false;
			}
			$started = true;
			$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB
				$wpdb->prepare( "SELECT id, ip, cidr, type, source, expires_at FROM %i ORDER BY id ASC FOR UPDATE", $this->table() ),
				ARRAY_A
			);
			if ( ! is_array( $rows ) || '' !== $wpdb->last_error ) {
				return false;
			}
			// One group per ban as it is keyed now (see row_key()): a range by its range, also when it is still
			// stored the old way (its base address in `ip`, KAN-178), so it meets the same range stored the new
			// way (a feed row) and the two become one row; an address by its address.
			$groups = array();
			foreach ( (array) $rows as $row ) {
				$range = empty( $row['cidr'] ) ? '' : Ip::canonical_cidr( (string) $row['cidr'] );
				$key   = false !== strpos( $range, '/' ) ? $range : Ip::canonical_cidr( (string) $row['ip'] );
				$groups[ $key ][] = $row;
			}
			// Ranges first: moving a range stored the old way to its own key frees its base address, which an
			// address's row may be renamed to below.
			uksort(
				$groups,
				static function ( $a, $b ) {
					return array( false === strpos( (string) $a, '/' ), (string) $a ) <=> array( false === strpos( (string) $b, '/' ), (string) $b );
				}
			);

			$now      = gmdate( 'Y-m-d H:i:s' );
			$strength = static function ( array $row ): string {
				// Sorts as text: 'z' (permanent, or no expiry, which is_banned() also reads as
				// permanent) above any 'Y-m-d H:i:s' expiry.
				return ( 'permanent' === $row['type'] || null === $row['expires_at'] ) ? 'z' : (string) $row['expires_at'];
			};
			// Which row of a group is kept: the strongest ban in force (permanent, else the latest expiry), so a
			// merge never shortens a ban; between equally strong ones the site's own over the reputation feed's
			// (the next feed refresh would delete a feed row, and the owner's ban with it), then a range, then the
			// oldest. A stronger row from another source is kept as it is, its source managing it, as
			// merged_update() does: the owner's one-hour ban never becomes a permanent ban of the owner's that
			// nothing would ever lift.
			$rank = static function ( array $row ) use ( $strength, $now ): array {
				$in_force = 'z' === $strength( $row ) || (string) $row['expires_at'] > $now;
				return array( $in_force, $strength( $row ), self::FEED_SOURCE !== (string) ( $row['source'] ?? '' ), ! empty( $row['cidr'] ), -(int) $row['id'] );
			};

			$changed = 0;
			foreach ( $groups as $canonical => $group ) {
				$canonical = (string) $canonical;
				if ( 1 === count( $group ) && $canonical === $group[0]['ip']
					&& ( empty( $group[0]['cidr'] ) || Ip::canonical_cidr( (string) $group[0]['cidr'] ) === $group[0]['cidr'] ) ) {
					continue;
				}
				usort(
					$group,
					static function ( $a, $b ) use ( $rank ) {
						return $rank( $b ) <=> $rank( $a );
					}
				);
				$keep = array_shift( $group );
				foreach ( $group as $dup ) {
					$deleted = $wpdb->delete( $this->table(), array( 'id' => (int) $dup['id'] ) ); // phpcs:ignore WordPress.DB
					if ( false === $deleted ) {
						return false;
					}
					$changed += $deleted;
				}
				if ( false !== strpos( $canonical, '/' ) ) {
					$cidr = $canonical;
				} else {
					$cidr = empty( $keep['cidr'] ) ? $keep['cidr'] : Ip::canonical_cidr( (string) $keep['cidr'] );
				}
				if ( $canonical !== $keep['ip'] || $cidr !== $keep['cidr'] ) {
					$updated = $wpdb->update( $this->table(), array( 'ip' => $canonical, 'cidr' => $cidr ), array( 'id' => (int) $keep['id'] ) ); // phpcs:ignore WordPress.DB
					if ( false === $updated ) {
						return false;
					}
					$changed += $updated;
				}
			}
			if ( false === $wpdb->query( 'COMMIT' ) ) { // phpcs:ignore WordPress.DB
				return false;
			}
			$committed = true;
			return $changed;
		} finally {
			if ( $started && ! $committed ) {
				$wpdb->query( 'ROLLBACK' ); // phpcs:ignore WordPress.DB
			}
			$wpdb->suppress_errors( $quiet );
		}
	}

	/**
	 * Resolve the private storage directory shared with the prepend: the randomly named
	 * `uploads/loyal-security/data-<key>` folder (see {@see \LoyalSecurity\Support\Storage}).
	 */
	public static function storage_dir(): string {
		return \LoyalSecurity\Support\Storage::private_dir();
	}
}
