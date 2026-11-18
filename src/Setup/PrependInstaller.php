<?php
/**
 * Safe deployment of the auto_prepend_file directive (with backup, verify, rollback).
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Setup;

defined( 'ABSPATH' ) || exit;

/**
 * Writes the `auto_prepend_file` directive that activates Optimized Mode, using the
 * strategy recommended by {@see ServerProbe}. Every change is backed up first and verified
 * by a live self-test request. Only a self-test that shows the site broken (a server error)
 * rolls back at once. One that cannot confirm (a busy server, a blocked loopback, or PHP
 * still using its cached .user.ini) leaves the deploy "pending" and checks again on WP-Cron
 * with backoff, and the admin is told the outcome (see activation_status() and
 * Admin\Notices). A .user.ini deploy is never judged until user_ini.cache_ttl has passed,
 * because until then a loopback that passes says nothing about the other PHP workers.
 *
 * Deliberately uses native file_get_contents()/file_put_contents() rather than
 * Support\Filesystem/WP_Filesystem: this class writes to the site's root .htaccess/.user.ini,
 * which (for .htaccess) also carries WordPress's own rewrite rules. A silent failure/
 * behavioural difference from a WP_Filesystem fallback method here breaks all
 * pretty-permalink routing (including the REST API), a far bigger blast radius than the
 * discouraged-function lint finding this trades for. Every read is checked for `false` before
 * use, and writes bail out rather than proceed on an unreadable existing file.
 */
class PrependInstaller {

	private const MARK_BEGIN = '# BEGIN Loyal Security WAF';
	private const MARK_END   = '# END Loyal Security WAF';

	/** The markers this plugin wraps its own blocks in. */
	private const MARKERS = array(
		array( self::MARK_BEGIN, self::MARK_END ),
	);

	/** Option recording an activation that is not confirmed yet, could not be, or failed. */
	public const STATUS_OPTION = 'loyalsec_waf_activation';

	/** WP-Cron hook that runs the next self-test of a pending deploy (see run_check()). */
	public const VERIFY_HOOK = 'loyalsec_verify_prepend';

	/** Self-tests a deploy that cannot be confirmed gets before its final verdict. */
	private const MAX_CHECKS = 5;

	/** Wait before re-testing a deploy that could not be confirmed; doubles after each test. */
	private const RETRY_DELAY = MINUTE_IN_SECONDS;

	/** Extra wait after user_ini.cache_ttl, so the last cached worker has re-read the file. */
	private const SETTLE_MARGIN = 15;

	/** HTTP statuses of a busy or overloaded server, not of a deploy that broke the site. */
	private const BUSY_CODES = array( 408, 429, 502, 503, 504 );

	private ServerProbe $probe;

	public function __construct( ServerProbe $probe ) {
		$this->probe = $probe;
	}

	/**
	 * Whether this request is for a subsite of a multisite network. `auto_prepend_file` is one
	 * directive for the whole install, so only the main site may deploy or remove it (KAN-82).
	 */
	public static function is_network_subsite(): bool {
		return function_exists( 'is_multisite' ) && is_multisite() && get_current_blog_id() !== self::main_site_id();
	}

	/**
	 * The one site that owns the install-wide directive: the main site of the main network. On an
	 * install with several networks, `is_main_site()` is true for the main site of EACH network, so a
	 * second network could repoint a directive that serves all of them.
	 */
	public static function main_site_id(): int {
		if ( function_exists( 'get_main_network_id' ) ) {
			return (int) get_main_site_id( get_main_network_id() );
		}
		return (int) get_main_site_id();
	}

	/**
	 * The mode stored for THIS site, as the plugin's own code should read it. A subsite never owns
	 * Optimized Mode, so a value left in its options (by 1.5.6, which let any site deploy) is ignored
	 * and counts as Standard.
	 */
	public static function local_mode(): string {
		return self::is_network_subsite() ? 'standard' : (string) get_option( 'loyalsec_waf_mode', 'standard' );
	}

	/**
	 * The mode that applies to this site: on a subsite of a network, the main site's, because the
	 * pre-WordPress firewall is shared by every site on the install and is controlled from the main
	 * site. A subsite's own stored value is never used to describe it.
	 */
	public static function effective_mode(): string {
		if ( self::is_network_subsite() && function_exists( 'get_blog_option' ) ) {
			return (string) get_blog_option( self::main_site_id(), 'loyalsec_waf_mode', 'standard' );
		}
		return (string) get_option( 'loyalsec_waf_mode', 'standard' );
	}

	/**
	 * The text for a result code. Before `init` WordPress 6.7 treats a translation as a
	 * doing-it-wrong notice, so the early callers (the stale-copy guard runs on plugins_loaded)
	 * get the code and an untranslated text; everything shown to an admin runs later.
	 *
	 * @param string $code Result code.
	 */
	public static function message_for( string $code ): string {
		$late = did_action( 'init' ) > 0;
		switch ( $code ) {
			case 'reverted':
				return $late ? __( 'Reverted to Standard Mode.', 'loyal-security' ) : 'Reverted to Standard Mode.';
			case 'rollback_failed':
				return $late
					? __( 'Could not remove the Optimized Mode setting automatically. Delete the “Loyal Security WAF” block from .htaccess, or the auto_prepend_file line from .user.ini, by hand.', 'loyal-security' )
					: 'Could not remove the Optimized Mode setting automatically. Delete the “Loyal Security WAF” block from .htaccess, or the auto_prepend_file line from .user.ini, by hand.';
			case 'network_managed':
				return $late
					? __( 'On a multisite network Optimized Mode is shared by every site and is managed from the main site. Open the Loyal Security Setup Wizard on the main site to change it.', 'loyal-security' )
					: 'On a multisite network Optimized Mode is shared by every site and is managed from the main site. Open the Loyal Security Setup Wizard on the main site to change it.';
		}
		return '';
	}

	/**
	 * Deploy the prepend directive.
	 *
	 * @return array{ok:bool,strategy:string,message:string,target:string}
	 */
	public function deploy(): array {
		if ( self::is_network_subsite() ) {
			return array( 'ok' => false, 'strategy' => '', 'code' => 'network_managed', 'message' => self::message_for( 'network_managed' ), 'target' => '' );
		}
		$info     = $this->probe->detect();
		$strategy = $info['strategy'];
		$prepend  = $info['prepend_path'];

		if ( ! is_file( $prepend ) ) {
			return array( 'ok' => false, 'strategy' => $strategy, 'message' => __( 'Prepend script missing.', 'loyal-security' ), 'target' => '' );
		}

		// Checked before the other-firewall test below: Playground's own setup file is in
		// auto_prepend_file, which would otherwise read as "another firewall is installed".
		if ( ! empty( $info['playground'] ) ) {
			return array(
				'ok'       => false,
				'strategy' => 'manual',
				'message'  => __( 'Optimized Mode is not available in WordPress Playground, because Playground has no server configuration to change. Loyal Security runs in Standard Mode here, which still inspects every request once WordPress starts. On a real server you can deploy Optimized Mode from this page.', 'loyal-security' ),
				'target'   => '',
			);
		}

		// PHP runs only one auto_prepend_file. If another firewall (Wordfence's Extended
		// Protection, for example) or the host already uses it, taking it over would silently
		// switch theirs off. Stay in Standard Mode instead, which protects the site as well.
		$other = $this->foreign_prepend( $strategy, (string) $info['user_ini_name'] );
		if ( '' !== $other ) {
			return array(
				'ok'       => false,
				'strategy' => $strategy,
				'message'  => sprintf(
					/* translators: %s: file name of the other prepend script. */
					__( 'Another program already runs before WordPress on this site (%s), for example another security plugin’s firewall. PHP allows only one, so Loyal Security stays in Standard Mode, which still inspects every request once WordPress starts. To use Optimized Mode, switch the other firewall off first.', 'loyal-security' ),
					basename( $other )
				),
				'target'   => '',
			);
		}

		if ( 'htaccess' === $strategy ) {
			return $this->deploy_htaccess( $prepend );
		}
		if ( 'user_ini' === $strategy ) {
			return $this->deploy_user_ini( $prepend, (string) $info['user_ini_name'] );
		}

		return array(
			'ok'       => false,
			'strategy' => 'manual',
			'message'  => sprintf(
				/* translators: %s: the auto_prepend_file line to add to the PHP configuration. */
				__( 'Automatic deployment is not available for this server. Add %s to your PHP configuration manually.', 'loyal-security' ),
				'auto_prepend_file = "' . $prepend . '"'
			),
			'target'   => '',
		);
	}

	/**
	 * Apache mod_php: add a marked block to the root .htaccess.
	 */
	private function deploy_htaccess( string $prepend ): array {
		$file = \LoyalSecurity\Support\Paths::root() . '.htaccess';

		// No Host-header rewrite rule here: HostHeaderGuard checks the host inside WordPress,
		// where it also knows the other domains a multilingual or mapped site serves. A rule
		// allowing only the siteurl host redirected those domains, and looped where home and
		// siteurl use different hosts.
		$block = self::MARK_BEGIN . "\n"
			. '<IfModule mod_php.c>' . "\n"
			. 'php_value auto_prepend_file "' . $prepend . '"' . "\n"
			. '</IfModule>' . "\n"
			. '<IfModule mod_php7.c>' . "\n"
			. 'php_value auto_prepend_file "' . $prepend . '"' . "\n"
			. '</IfModule>' . "\n"
			. self::MARK_END . "\n";

		// Read, strip and write under one lock, so two deploys or rollbacks running at once
		// cannot each write back a copy the other has already changed. Released before the
		// self-test, which can take up to 10 seconds.
		$error = $this->with_config_lock(
			function () use ( $file, $block ): string {
				$existing = '';
				if ( is_file( $file ) ) {
					$raw = file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- see class docblock note.
					if ( false === $raw ) {
						return __( 'Could not read the existing .htaccess — refusing to overwrite it blind.', 'loyal-security' );
					}
					$existing = $raw;
				}
				$this->backup( $file, $existing );

				// strip_block() also takes the blank line written after our block, so the file
				// is the same after every deploy and a rollback restores it exactly.
				$cleaned = $this->strip_block( $existing );
				$content = $block . "\n" . $cleaned;

				// Safety net: never let a previously non-trivial .htaccess collapse to just our block.
				if ( strlen( trim( $existing ) ) > 40 && strlen( trim( $cleaned ) ) === 0 ) {
					return __( 'Existing .htaccess content looked wrong after stripping our block — refusing to overwrite it.', 'loyal-security' );
				}

				// phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- must write the server-root .htaccess itself to deploy the prepend directive; wp_upload_dir() is a different, unrelated path. See class docblock note on native I/O.
				if ( $content !== $existing && false === file_put_contents( $file, $content, LOCK_EX ) ) {
					return __( 'Could not write .htaccess.', 'loyal-security' );
				}
				return '';
			}
		);
		if ( '' !== $error ) {
			return array( 'ok' => false, 'strategy' => 'htaccess', 'message' => $error, 'target' => $file );
		}

		return $this->finish( 'htaccess', $file );
	}

	/**
	 * CGI/FPM: write/update .user.ini in the web root.
	 */
	private function deploy_user_ini( string $prepend, string $name ): array {
		$file     = \LoyalSecurity\Support\Paths::root() . $name;
		$existing = '';
		if ( is_file( $file ) ) {
			$raw = file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- see class docblock note.
			if ( false === $raw ) {
				return array(
					'ok'       => false,
					'strategy' => 'user_ini',
					/* translators: %s: file name, e.g. .user.ini. */
					'message'  => sprintf( __( 'Could not read the existing %s — refusing to overwrite it blind.', 'loyal-security' ), $name ),
					'target'   => $file,
				);
			}
			$existing = $raw;
		}
		$this->backup( $file, $existing );

		// Remove any prior auto_prepend_file line, then append ours.
		$lines = preg_split( '/\R/', $existing ) ?: array();
		$kept  = array();
		foreach ( $lines as $line ) {
			if ( '' === trim( $line ) ) {
				continue;
			}
			if ( preg_match( '/^\s*auto_prepend_file\s*=/', $line ) ) {
				continue;
			}
			$kept[] = $line;
		}
		$kept[]  = 'auto_prepend_file = "' . $prepend . '"';
		$content = implode( "\n", $kept ) . "\n";

		// Unchanged and already running on this request (a re-deploy after an update, say):
		// PHP has nothing new to re-read, so there is no activation window to wait out.
		$status = self::activation_status();
		if ( $content === $existing && defined( 'LOYALSEC_WAF_PREPEND' ) && 'pending' !== ( $status['state'] ?? '' ) ) {
			self::clear_status();
			update_option( 'loyalsec_waf_mode', 'optimized' );
			return array( 'ok' => true, 'strategy' => 'user_ini', 'target' => $file, 'message' => __( 'Optimized Mode active and verified.', 'loyal-security' ) );
		}

		// phpcs:ignore PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected, WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- must write the server-root .user.ini itself to deploy the prepend directive; wp_upload_dir() is a different, unrelated path. See class docblock note on native I/O.
		if ( false === file_put_contents( $file, $content, LOCK_EX ) ) {
			return array(
				'ok'       => false,
				'strategy' => 'user_ini',
				/* translators: %s: file name, e.g. .user.ini. */
				'message'  => sprintf( __( 'Could not write %s.', 'loyal-security' ), $name ),
				'target'   => $file,
			);
		}

		update_option( 'loyalsec_waf_mode', 'optimized' );

		// No self-test now: each PHP worker keeps its cached copy of the old file for up to
		// user_ini.cache_ttl, so a loopback that passes (or fails) here says nothing about the
		// requests other workers serve. The verdict waits until every cache has expired.
		$ttl    = $this->user_ini_cache_ttl();
		$settle = time() + $ttl + self::SETTLE_MARGIN;
		$this->mark_pending( 'user_ini', 0, $settle, $settle, '' );

		return array(
			'ok'       => true,
			'pending'  => true,
			'strategy' => 'user_ini',
			'target'   => $file,
			'message'  => sprintf(
				/* translators: 1: file name, e.g. .user.ini, 2: how long PHP keeps that file cached, e.g. "5 mins". */
				__( 'Deployed via %1$s. PHP re-reads %1$s only every %2$s, so Optimized Mode is activating and will be checked again automatically after that. Until then Standard Mode keeps inspecting every request.', 'loyal-security' ),
				$name,
				human_time_diff( 0, max( MINUTE_IN_SECONDS, $ttl ) )
			),
		);
	}

	/**
	 * Verify the prepend executes by issuing a self-test request. No side effects.
	 *
	 * `reason` tells a broken deploy from one that merely cannot be confirmed right now:
	 * 'active', 'broken' (a server error: the deploy may have taken the site down), 'busy'
	 * (no answer, or the server was overloaded) or 'inactive' (a normal answer, but the
	 * prepend did not run on it).
	 *
	 * @return array{ok:bool,active:bool,reason:string,message:string}
	 */
	public function verify(): array {
		$response = wp_remote_get(
			home_url( '/?loyalsec_selftest=1' ),
			array(
				'timeout'   => 10,
				'sslverify' => \LoyalSecurity\Support\Http::local_sslverify(),
				'headers'   => array( 'X-LoyalSec-Selftest' => '1' ),
			)
		);
		if ( is_wp_error( $response ) ) {
			return array( 'ok' => false, 'active' => false, 'reason' => 'busy', 'message' => $response->get_error_message() );
		}
		$code   = (int) wp_remote_retrieve_response_code( $response );
		$header = wp_remote_retrieve_header( $response, 'x-loyalsec-waf' );
		if ( 'active' === $header || 'blocked' === $header ) {
			return array( 'ok' => true, 'active' => true, 'reason' => 'active', 'message' => __( 'Optimized Mode is active.', 'loyal-security' ) );
		}
		if ( in_array( $code, self::BUSY_CODES, true ) ) {
			return array(
				'ok'      => false,
				'active'  => false,
				'reason'  => 'busy',
				/* translators: %d: HTTP status code. */
				'message' => sprintf( __( 'The site was too busy to answer the self-test (HTTP %d).', 'loyal-security' ), $code ),
			);
		}
		if ( $code >= 500 ) {
			return array(
				'ok'      => false,
				'active'  => false,
				'reason'  => 'broken',
				/* translators: %d: HTTP status code. */
				'message' => sprintf( __( 'The site answered the self-test with a server error (HTTP %d).', 'loyal-security' ), $code ),
			);
		}
		// With display_errors on, PHP answers a fatal error in the firewall with a normal status
		// and the error text in the page. The site is just as broken as with a 500.
		if ( self::is_kernel_fatal( (string) wp_remote_retrieve_body( $response ) ) ) {
			return array(
				'ok'      => false,
				'active'  => false,
				'reason'  => 'broken',
				/* translators: %d: HTTP status code. */
				'message' => sprintf( __( 'The site answered the self-test with a PHP error in the firewall (HTTP %d).', 'loyal-security' ), $code ),
			);
		}
		return array( 'ok' => true, 'active' => false, 'reason' => 'inactive', 'message' => __( 'The site answered the self-test, but the firewall did not run on it.', 'loyal-security' ) );
	}

	/**
	 * Whether this request is a self-test sent by verify(). Such a request must not deploy
	 * anything itself: that deploy would send a self-test of its own, and so on.
	 */
	public static function is_selftest_request(): bool {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- presence check only; nothing is read or acted on.
		return isset( $_SERVER['HTTP_X_LOYALSEC_SELFTEST'] ) || isset( $_GET['loyalsec_selftest'] );
	}

	/**
	 * Whether a self-test answer shows a PHP fatal or parse error raised in the deployed
	 * firewall files. Only the start of the page is read (the firewall runs before anything
	 * else prints), and the error must name a file in the firewall's folder, so a page that
	 * merely quotes a PHP error does not count.
	 *
	 * @param string $body The self-test response body.
	 */
	private static function is_kernel_fatal( string $body ): bool {
		if ( '' === $body ) {
			return false;
		}
		$text = str_replace( '\\', '/', wp_strip_all_tags( substr( $body, 0, 32768 ) ) );
		if ( ! preg_match( '/\b(?:Parse|Fatal) error\s*:/i', $text, $m, PREG_OFFSET_CAPTURE ) ) {
			return false;
		}
		return false !== stripos( substr( $text, (int) $m[0][1], 4096 ), '/' . \LoyalSecurity\Support\Storage::FOLDER . '/waf-kernel/' );
	}

	/**
	 * Self-test a deploy that is waiting for its verdict, and act on the result: confirm it,
	 * roll it back, or schedule the next test. Runs on WP-Cron ({@see self::VERIFY_HOOK}) and
	 * from the Setup Wizard's Verify button. With nothing pending it is a plain verify().
	 *
	 * @return array<string, mixed>
	 */
	public function run_check(): array {
		$status = self::activation_status();
		$state  = (string) ( $status['state'] ?? '' );
		// A rollback that failed is retried here (WP-Cron, or the Verify button) until it works.
		if ( 'rollback_failed' === $state && 'optimized' === get_option( 'loyalsec_waf_mode', 'standard' ) ) {
			return $this->retry_rollback( $status );
		}
		$check = $this->verify();
		if ( 'optimized' !== get_option( 'loyalsec_waf_mode', 'standard' ) || ( 'pending' !== $state && 'unverified' !== $state ) ) {
			return $check;
		}

		// A server error is a broken site whenever it shows up: undo the deploy at once.
		if ( 'broken' === $check['reason'] ) {
			return $this->fail( $check, (string) ( $status['strategy'] ?? '' ) );
		}

		// Inside the cache window some workers may still run the old .user.ini: a pass here
		// proves nothing for the others, and a miss is expected. Wait for the scheduled test.
		if ( time() < (int) ( $status['settle_at'] ?? 0 ) ) {
			$check['pending'] = true;
			$check['message'] = __( 'Optimized Mode is still activating: PHP can keep its cached settings for a few more minutes. It is checked again automatically.', 'loyal-security' );
			return $check;
		}

		if ( $check['active'] ) {
			self::clear_status();
			return $check;
		}

		$checks = (int) ( $status['checks'] ?? 0 ) + 1;
		if ( $checks < self::MAX_CHECKS ) {
			$this->mark_pending( (string) ( $status['strategy'] ?? '' ), $checks, (int) ( $status['settle_at'] ?? 0 ), time() + self::RETRY_DELAY * ( 2 ** ( $checks - 1 ) ), $check['message'] );
			$check['pending'] = true;
			return $check;
		}

		if ( 'busy' === $check['reason'] ) {
			// The site never answered the self-test, so there is no evidence the deploy is
			// wrong. Keep it: Standard Mode inspects any request the prepend misses. Say so.
			update_option(
				self::STATUS_OPTION,
				array(
					'state'     => 'unverified',
					'strategy'  => (string) ( $status['strategy'] ?? '' ),
					'checks'    => $checks,
					'settle_at' => (int) ( $status['settle_at'] ?? 0 ),
					'reason'    => mb_substr( $check['message'], 0, 300 ),
					'at'        => gmdate( 'Y-m-d H:i:s' ),
				),
				false
			);
			wp_clear_scheduled_hook( self::VERIFY_HOOK );
			return $check;
		}

		// Answered normally every time, but without the firewall: the directive has no effect.
		$check['message'] = __( 'The site answered every self-test, but the firewall did not run on any of them, so the server is not applying the setting.', 'loyal-security' );
		return $this->fail( $check, (string) ( $status['strategy'] ?? '' ) );
	}

	/**
	 * The recorded state of the last Optimized Mode activation, or an empty array when there is
	 * nothing to report. `state` is 'pending' (waiting for its self-test), 'unverified' (the
	 * site never answered the self-test; the deploy is kept) or 'failed' (rolled back to
	 * Standard Mode). `reason` is the last self-test's message.
	 *
	 * @return array<string, mixed>
	 */
	public static function activation_status(): array {
		$status = get_option( self::STATUS_OPTION, array() );
		return is_array( $status ) ? $status : array();
	}

	/**
	 * Confirm a pending activation from the request being served now, when the prepend ran on
	 * it. This request came from outside (an admin's browser), through whichever PHP worker
	 * served it, so once the cache window has passed it is proof the loopback cannot give.
	 *
	 * @return bool Whether an activation was confirmed.
	 */
	public static function confirm_from_request(): bool {
		$status = self::activation_status();
		$state  = (string) ( $status['state'] ?? '' );
		if ( 'pending' !== $state && 'unverified' !== $state ) {
			return false;
		}
		if ( ! defined( 'LOYALSEC_WAF_PREPEND' ) || time() < (int) ( $status['settle_at'] ?? 0 ) ) {
			return false;
		}
		if ( 'optimized' !== get_option( 'loyalsec_waf_mode', 'standard' ) ) {
			return false;
		}
		self::clear_status();
		return true;
	}

	/**
	 * Remove the deployed directive and restore Standard Mode.
	 *
	 * Reports the truth (KAN-83): `ok` is false when a file that holds the directive could not be read
	 * or written, or holds it in a form that cannot be removed safely, in which case the stored mode is
	 * left alone because the directive is still in force. `code` names the outcome ('reverted',
	 * 'rollback_failed' or 'network_managed'), `files` (on failure) says which file(s); the text in
	 * `message` is only translated once `init` has run, see {@see message_for()}.
	 *
	 * Both `.htaccess` and the per-directory ini file are looked at, whichever strategy the probe picks here:
	 * the directive may sit in the other one (a strategy that differs between the web server and the CLI,
	 * or a leftover from an earlier deploy). A file is only touched when it actually holds this plugin's
	 * directive, so a host-managed read-only file without it is never a failure.
	 *
	 * Under one lock the plan comes first: every file that must change has to be readable, writable and
	 * parseable (a block whose END marker was deleted cannot be removed safely, and is reported rather than
	 * passed as "nothing to do"). Each file is replaced by writing a temporary file next to it and renaming
	 * it over the original, so a failing disk or a crash cannot leave a half-written `.htaccess`. If a later
	 * file then fails, the files already changed are put back from their original bytes: the result is the
	 * old state or the new one, not a mixture. This is best effort, not a transaction: a restore can fail too,
	 * and then that file is named as well.
	 *
	 * @param string $strategy Unused since both files are always examined; kept so callers need not change.
	 * @return array{ok:bool,code:string,message:string,files?:string[]}
	 */
	public function rollback( string $strategy = '' ): array {
		if ( self::is_network_subsite() ) {
			return array( 'ok' => false, 'code' => 'network_managed', 'message' => self::message_for( 'network_managed' ) );
		}
		$info = $this->probe->detect(); // Only for the per-directory file name.
		$root = \LoyalSecurity\Support\Paths::root();
		$ini  = (string) $info['user_ini_name'];

		$failed_files = array();
		$this->with_config_lock(
			function () use ( $root, $ini, &$failed_files ): string {
				$plan = array();
				foreach ( array( '.htaccess' => true, $ini => false ) as $name => $is_htaccess ) {
					if ( '' === $name || ! is_file( $root . $name ) ) {
						continue;
					}
					$raw = file_get_contents( $root . $name ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- see class docblock note.
					if ( false === $raw ) {
						$failed_files[] = $name;
						continue;
					}
					$clean = $is_htaccess ? $this->strip_block( $raw ) : $this->strip_user_ini_directive( $raw );
					if ( $this->directive_remains( $clean, $is_htaccess ) ) {
						// A marker without its partner, or our line outside the markers: removing "something" here
						// could take other rules with it, so say it instead of reporting nothing to do.
						$failed_files[] = $name;
						continue;
					}
					if ( $clean === $raw ) {
						continue; // No directive of ours in this file: nothing to remove, whatever its permissions.
					}
					// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- pre-flight check before the first write, so a failure leaves nothing half done.
					if ( ! is_writable( $root . $name ) ) {
						$failed_files[] = $name;
						continue;
					}
					$plan[ $name ] = array( 'raw' => $raw, 'clean' => $clean );
				}
				if ( array() !== $failed_files ) {
					return 'blocked'; // Nothing has been written.
				}
				$written = array();
				foreach ( $plan as $name => $change ) {
					if ( ! $this->replace_file( $root . $name, $change['clean'] ) ) {
						$failed_files[] = $name;
						// Put the files already changed back, so the result is all or nothing.
						foreach ( $written as $done ) {
							if ( ! $this->replace_file( $root . $done, $plan[ $done ]['raw'] ) ) {
								$failed_files[] = $done;
							}
						}
						return 'write';
					}
					$written[] = $name;
				}
				return '';
			}
		);

		if ( array() !== $failed_files ) {
			// The directive is still in force somewhere, so the plugin must not claim Standard Mode.
			return array(
				'ok'      => false,
				'code'    => 'rollback_failed',
				'message' => self::message_for( 'rollback_failed' ),
				'files'   => array_values( array_unique( $failed_files ) ),
			);
		}

		update_option( 'loyalsec_waf_mode', 'standard' );
		self::clear_status();
		return array( 'ok' => true, 'code' => 'reverted', 'message' => self::message_for( 'reverted' ) );
	}

	/**
	 * Whether the directive is still in the text after this plugin's block / line was stripped: an orphaned BEGIN
	 * marker, or a `php_value auto_prepend_file` / `auto_prepend_file =` line pointing at this plugin's firewall copy.
	 *
	 * @param string $text        Contents after stripping.
	 * @param bool   $is_htaccess True for .htaccess, false for the per-directory ini file.
	 */
	private function directive_remains( string $text, bool $is_htaccess ): bool {
		if ( $is_htaccess && \LoyalSecurity\Support\Markers::present( $text, self::MARKERS ) ) {
			return true;
		}
		$pattern = $is_htaccess
			? '/^\s*php_value\s+auto_prepend_file\s+["\']?[^\r\n]*(?:loyalsec|loyal-security)/mi'
			: '/^\s*auto_prepend_file\s*=[^\r\n]*(?:loyalsec|loyal-security)/mi';
		return 1 === preg_match( $pattern, $text );
	}

	/**
	 * Replace a server configuration file: write a temporary file next to it and rename it over the original, so
	 * a failed or interrupted write never leaves a truncated file. Permissions are copied over (best effort). If
	 * a temporary file cannot be created or renamed (a folder that is not writable, a platform whose rename
	 * will not overwrite), the original is written in place and the result is read back.
	 *
	 * @param string $path    The file.
	 * @param string $content New contents.
	 * @return bool Whether the file now holds exactly $content.
	 */
	protected function replace_file( string $path, string $content ): bool {
		$tmp = $path . '.loyalsec-tmp';
		// phpcs:disable PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected, WordPress.WP.AlternativeFunctions -- must replace the server-root file itself; wp_upload_dir() is a different, unrelated path. See class docblock note on native I/O.
		if ( strlen( $content ) === @file_put_contents( $tmp, $content, LOCK_EX ) ) {
			$perms = @fileperms( $path );
			if ( false !== $perms ) {
				@chmod( $tmp, $perms & 0777 );
			}
			if ( @rename( $tmp, $path ) ) {
				return true;
			}
		}
		@unlink( $tmp );
		if ( false === @file_put_contents( $path, $content, LOCK_EX ) ) {
			return false;
		}
		return file_get_contents( $path ) === $content;
		// phpcs:enable
	}

	/**
	 * The ini file's contents without this plugin's auto_prepend_file line. Every other line, blank lines
	 * and the file's own line endings are kept byte for byte, so a host-managed file is not reformatted.
	 *
	 * @param string $raw File contents.
	 */
	private function strip_user_ini_directive( string $raw ): string {
		$parts = preg_split( '/(\r\n|\n|\r)/', $raw, -1, PREG_SPLIT_DELIM_CAPTURE ) ?: array();
		$out   = '';
		$count = count( $parts );
		for ( $i = 0; $i < $count; $i += 2 ) {
			$line = $parts[ $i ];
			// Only this plugin's own directive; another tool's prepend stays.
			if ( preg_match( '/^\s*auto_prepend_file\s*=/', $line ) && preg_match( '/loyalsec|loyal-security/i', $line ) ) {
				continue;
			}
			$out .= $line . ( $parts[ $i + 1 ] ?? '' );
		}
		return $out;
	}

	/* ------------------------------ helpers -------------------------------- */

	/**
	 * The path of an auto_prepend_file that is not this plugin's, or ''.
	 *
	 * Looks at the value PHP is running with and at the file this installer would edit (a
	 * directive written there may not be live yet: PHP caches .user.ini for minutes).
	 *
	 * @param string $strategy      Deployment strategy.
	 * @param string $user_ini_name Name of the per-directory ini file.
	 */
	private function foreign_prepend( string $strategy, string $user_ini_name ): string {
		$ours = static function ( string $path ): bool {
			return 1 === preg_match( '/loyalsec|loyal-security/i', $path );
		};

		$live = trim( (string) ini_get( 'auto_prepend_file' ) );
		if ( '' !== $live && ! $ours( $live ) ) {
			return $live;
		}

		$file = \LoyalSecurity\Support\Paths::root() . ( 'htaccess' === $strategy ? '.htaccess' : $user_ini_name );
		if ( '' === $user_ini_name && 'htaccess' !== $strategy ) {
			return '';
		}
		if ( ! is_file( $file ) ) {
			return '';
		}
		$raw = (string) file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- see class docblock note.
		if ( 'htaccess' === $strategy ) {
			$raw = $this->strip_block( $raw );
		}
		if ( preg_match_all( '/^\s*(?:php_value\s+)?auto_prepend_file\s*=?\s*["\']?([^"\'\r\n]*)/mi', $raw, $m ) ) {
			foreach ( $m[1] as $path ) {
				$path = trim( $path );
				if ( '' !== $path && 'none' !== strtolower( $path ) && ! $ours( $path ) ) {
					return $path;
				}
			}
		}
		return '';
	}

	/**
	 * Self-test a deploy whose directive is live at once (.htaccess). A server error rolls it
	 * back now; a test that cannot confirm it leaves it pending for run_check() rather than
	 * switching the site back to Standard Mode on one busy or blocked loopback request.
	 */
	private function finish( string $strategy, string $target ): array {
		$check = $this->verify();
		if ( 'broken' === $check['reason'] ) {
			$failed = $this->fail( $check, $strategy );
			return array(
				'ok'       => false,
				'strategy' => $strategy,
				'target'   => $target,
				'message'  => $failed['message'],
			);
		}
		update_option( 'loyalsec_waf_mode', 'optimized' );
		if ( $check['active'] ) {
			self::clear_status();
			return array( 'ok' => true, 'strategy' => $strategy, 'target' => $target, 'message' => __( 'Optimized Mode active and verified.', 'loyal-security' ) );
		}

		$this->mark_pending( $strategy, 1, time(), time() + self::RETRY_DELAY, $check['message'] );
		return array(
			'ok'       => true,
			'pending'  => true,
			'strategy' => $strategy,
			'target'   => $target,
			/* translators: %s: why the self-test could not confirm the deploy. */
			'message'  => sprintf( __( 'Deployed, but the self-test could not confirm it yet (%s). Optimized Mode stays on and is checked again automatically; Standard Mode keeps inspecting every request until then.', 'loyal-security' ), $check['message'] ),
		);
	}

	/**
	 * Roll back a deploy whose self-test failed, and record why so the admin is told.
	 *
	 * @param array<string, mixed> $check    The failed verify() result.
	 * @param string               $strategy The strategy the directive was deployed with.
	 * @return array<string, mixed> The check, with a message saying what was done.
	 */
	private function fail( array $check, string $strategy ): array {
		$rolled      = $this->rollback( $strategy );
		$check['ok'] = false;
		if ( empty( $rolled['ok'] ) ) {
			// The setting could not be removed, so this is NOT "switched off": a distinct state that says what
			// is still in force and where, is retried in the background (see retry_rollback()) and never claims
			// Standard Mode.
			$this->mark_rollback_failed( $strategy, mb_substr( (string) $check['message'], 0, 300 ), (array) ( $rolled['files'] ?? array() ), 1 );
			/* translators: 1: why the self-test failed, 2: what to do by hand. */
			$check['message'] = sprintf( __( 'Self-test failed, and the setting could not be removed automatically. %1$s %2$s', 'loyal-security' ), $check['message'], (string) ( $rolled['message'] ?? '' ) );
			return $check;
		}
		update_option(
			self::STATUS_OPTION,
			array(
				'state'    => 'failed',
				'strategy' => $strategy,
				'reason'   => mb_substr( (string) $check['message'], 0, 300 ),
				'at'       => gmdate( 'Y-m-d H:i:s' ),
			),
			false
		);
		/* translators: %s: why the self-test failed. */
		$check['message'] = sprintf( __( 'Self-test failed; automatically rolled back to Standard Mode. %s', 'loyal-security' ), $check['message'] );
		return $check;
	}

	/**
	 * Record that Optimized Mode had to be switched off but could not be, and schedule another try.
	 *
	 * @param string   $strategy Strategy the directive was deployed with.
	 * @param string   $reason   Why it had to be switched off.
	 * @param string[] $files    The file(s) that could not be changed.
	 * @param int      $attempt  Which attempt this was.
	 */
	public function mark_rollback_failed( string $strategy, string $reason, array $files, int $attempt ): void {
		update_option(
			self::STATUS_OPTION,
			array(
				'state'    => 'rollback_failed',
				'strategy' => $strategy,
				'reason'   => $reason,
				'files'    => array_values( array_map( 'strval', $files ) ),
				'attempts' => $attempt,
				'at'       => gmdate( 'Y-m-d H:i:s' ),
			),
			false
		);
		wp_clear_scheduled_hook( self::VERIFY_HOOK );
		// 2, 4, 8 ... minutes, at most an hour: a permission that gets fixed is picked up without anyone clicking.
		wp_schedule_single_event( time() + min( HOUR_IN_SECONDS, MINUTE_IN_SECONDS * ( 2 ** min( 6, $attempt ) ) ), self::VERIFY_HOOK );
	}

	/**
	 * Try again to switch Optimized Mode off after a failed rollback. Success turns the record into the normal
	 * 'failed' (switched off) one; another failure keeps the truthful state and schedules a later try.
	 *
	 * @param array<string, mixed> $status The recorded status.
	 * @return array<string, mixed> A verify()-shaped result.
	 */
	private function retry_rollback( array $status ): array {
		$rolled = $this->rollback();
		if ( ! empty( $rolled['ok'] ) ) {
			update_option(
				self::STATUS_OPTION,
				array(
					'state'    => 'failed',
					'strategy' => (string) ( $status['strategy'] ?? '' ),
					'reason'   => (string) ( $status['reason'] ?? '' ),
					'at'       => gmdate( 'Y-m-d H:i:s' ),
				),
				false
			);
			wp_clear_scheduled_hook( self::VERIFY_HOOK );
			return array( 'ok' => false, 'active' => false, 'reason' => 'rolled_back', 'message' => self::message_for( 'reverted' ) );
		}
		$this->mark_rollback_failed( (string) ( $status['strategy'] ?? '' ), (string) ( $status['reason'] ?? '' ), (array) ( $rolled['files'] ?? array() ), (int) ( $status['attempts'] ?? 1 ) + 1 );
		return array( 'ok' => false, 'active' => false, 'reason' => 'rollback_failed', 'message' => self::message_for( 'rollback_failed' ) );
	}

	/**
	 * Record a deploy as waiting for its verdict and schedule its next self-test.
	 *
	 * @param string $strategy   The strategy the directive was deployed with.
	 * @param int    $checks     Self-tests already counted against it.
	 * @param int    $settle_at  When the directive is live for every request (cache expired).
	 * @param int    $next_check When to run the next self-test.
	 * @param string $reason     The last self-test's message, if any.
	 */
	private function mark_pending( string $strategy, int $checks, int $settle_at, int $next_check, string $reason ): void {
		update_option(
			self::STATUS_OPTION,
			array(
				'state'     => 'pending',
				'strategy'  => $strategy,
				'checks'    => $checks,
				'settle_at' => $settle_at,
				'reason'    => mb_substr( $reason, 0, 300 ),
				'at'        => gmdate( 'Y-m-d H:i:s' ),
			),
			false
		);
		wp_clear_scheduled_hook( self::VERIFY_HOOK );
		wp_schedule_single_event( max( $next_check, $settle_at ), self::VERIFY_HOOK );
	}

	private static function clear_status(): void {
		delete_option( self::STATUS_OPTION );
		wp_clear_scheduled_hook( self::VERIFY_HOOK );
	}

	/**
	 * How long PHP keeps a .user.ini cached (user_ini.cache_ttl, 300 seconds by default).
	 */
	private function user_ini_cache_ttl(): int {
		$ttl = ini_get( 'user_ini.cache_ttl' );
		return ( false === $ttl || '' === $ttl ) ? 300 : max( 0, (int) $ttl );
	}

	private function backup( string $file, string $contents ): void {
		// Stored under wp-content/uploads, never alongside the live file — see
		// Filesystem::backup_config_file()'s own docblock for why: a same-directory backup of
		// a server-root config file is a predictable-filename plaintext leak on any web server
		// that doesn't specifically deny it.
		\LoyalSecurity\Support\Filesystem::backup_config_file( $file, $contents );
	}

	/**
	 * Remove this plugin's block. deploy_htaccess() writes it at the top of the file followed
	 * by one blank line; when it is still at the top, that line goes with it.
	 *
	 * @param string $content File contents.
	 */
	private function strip_block( string $content ): string {
		$stripped = \LoyalSecurity\Support\Markers::strip( $content, self::MARKERS );
		if ( $stripped === $content || ! preg_match( '/\A[ \t]*' . preg_quote( self::MARK_BEGIN, '/' ) . '[ \t]*\r?$/m', $content ) ) {
			return $stripped;
		}
		if ( 0 === strncmp( $stripped, "\r\n", 2 ) ) {
			return substr( $stripped, 2 );
		}
		return ( 0 === strncmp( $stripped, "\n", 1 ) ) ? substr( $stripped, 1 ) : $stripped;
	}

	/**
	 * Run a read-modify-write of the server configuration file while holding an exclusive lock
	 * on a lock file in the plugin's private folder. Without a usable lock file it runs
	 * unlocked, as before. The operating system drops the lock if the request dies.
	 *
	 * @param callable $operation Returns '' or an error message.
	 */
	private function with_config_lock( callable $operation ): string {
		$dir    = \LoyalSecurity\Support\Storage::private_dir();
		$handle = '' === $dir ? false : @fopen( $dir . '/config-write.lock', 'c' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.PHP.NoSilencedErrors.Discouraged -- a lock file in the private folder; WP_Filesystem has no locking.
		if ( false !== $handle && ! flock( $handle, LOCK_EX ) ) {
			fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- see above.
			$handle = false;
		}
		try {
			return (string) $operation();
		} finally {
			if ( false !== $handle ) {
				flock( $handle, LOCK_UN );
				fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- see above.
			}
		}
	}
}
