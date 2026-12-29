<?php
/**
 * Suggested privacy-policy text: what the plugin keeps on this site, which cookies it sets and which other services it contacts.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Firewall;

defined( 'ABSPATH' ) || exit;

/**
 * Adds a section to WordPress's privacy-policy guide (Settings > Privacy): what the protection of real customers
 * (see {@see ImpactSignals} and {@see \LoyalSecurity\Waf\Impact}) keeps, every cookie the plugin sets, the records it keeps
 * on this site (with the retention this site actually uses, read from the same settings the daily prune reads), and the
 * other services it contacts. A service or record that a setting turns off is left out. The owner copies it into the
 * site's privacy policy. Every statement is checked against the code in docs/tests/kan223-privacy-text.php.
 */
final class PrivacyText {

	/**
	 * Hook the guide. Registered whatever the setting says: the text is only a suggestion, and the cookies of the browser
	 * check exist whenever that mode is on.
	 */
	public static function register_hooks(): void {
		add_action( 'admin_init', array( __CLASS__, 'add' ) );
	}

	/**
	 * Add the section to the privacy-policy guide.
	 */
	public static function add(): void {
		if ( ! function_exists( 'wp_add_privacy_policy_content' ) ) {
			return;
		}
		wp_add_privacy_policy_content( __( 'Loyal Security', 'loyal-security' ), wp_kses_post( wpautop( self::content() ) ) );
	}

	/**
	 * The suggested text, with the periods this site uses.
	 *
	 * @param \LoyalSecurity\Core\Settings|null $settings Settings (defaults to the plugin's).
	 */
	public static function content( ?\LoyalSecurity\Core\Settings $settings = null ): string {
		if ( null === $settings ) {
			$settings = \LoyalSecurity\Plugin::instance()->container()->make( 'settings' );
		}
		$hours = FirewallLimits::get( $settings, 'impact_seen_hours' );
		$days  = FirewallLimits::get( $settings, 'impact_customer_days' );

		$tutorial = '<strong class="privacy-policy-tutorial">' . esc_html__( 'Suggested text:', 'loyal-security' ) . '</strong> ';
		$text     = sprintf(
			/* translators: 1: how long a signed-in visit is remembered, for example "24 hours", 2: how long a paid order is remembered, for example "30 days". */
			esc_html__( 'To avoid blocking real customers who share an internet address with a busy visitor (an office, a school or a mobile network), our security firewall remembers, on this site\'s own server only, a one-way coded form of a visitor\'s internet address, not the address itself. It does so when a signed-in user was seen from that address (for %1$s) or when a paid order came from it (for %2$s). The code is made with a secret key of this site, so it cannot be turned back into an address, and it is never sent to anyone. While an order waits for payment the same coded form is kept with the order; it is removed as soon as the order is paid.', 'loyal-security' ),
			esc_html( self::hours( $hours ) ),
			esc_html( self::days( $days ) )
		);
		$cookies  = esc_html__( 'Signed-in visitors receive a cookie (loyalsec_pass) for up to 12 hours that proves they are signed in, so that the firewall does not treat them like a flood of requests. A visitor who is asked to confirm their browser during a flood of requests receives two short cookies (loyalsec_chal for up to 30 minutes and loyalsec_chalsol for up to 5 minutes). These cookies are needed to keep the site secure and available.', 'loyal-security' );
		$more     = '';
		if ( self::on( $settings, 'firewall' ) && (bool) $settings->get( 'firewall', 'whitelist_admins', true ) ) {
			$more .= '<p>' . esc_html__( 'Administrators and editors also receive a cookie (loyalsec_trust) so that the firewall, which runs before WordPress, can recognise them. It lasts up to 2 days at a time, is renewed while they keep using the site, and is removed when they sign out. It holds their user number and a signature, and is marked HttpOnly (scripts cannot read it) and SameSite Lax, and Secure when the site uses HTTPS.', 'loyal-security' ) . '</p>';
		}
		$more .= '<p>' . sprintf(
			/* translators: %s: how long a trusted device stays trusted, for example "30 days". */
			esc_html__( 'A user of two-factor sign-in who ticks "Trust this device" receives a cookie (loyalsec_td) for %s, so that the code is not asked for again on that browser. It holds the user number and a random code; the site keeps only a one-way form of that code, with the browser\'s identification and the dates, in the user\'s profile data. The cookie is marked HttpOnly and SameSite Lax, and Secure when the site uses HTTPS.', 'loyal-security' ),
			esc_html( self::duration( self::trusted_device_seconds() ) )
		) . '</p>';
		$html = '<h2>' . esc_html__( 'Loyal Security: keeping real customers online', 'loyal-security' ) . '</h2>'
			. '<p>' . $tutorial . $text . '</p>'
			. '<p>' . $cookies . '</p>'
			. $more;

		$html .= '<h2>' . esc_html__( 'Loyal Security: records kept on this site', 'loyal-security' ) . '</h2>'
			. '<p>' . esc_html__( 'The security plugin keeps these records on this site\'s own server. They are used to show what happened and to keep the site safe, and are not sent anywhere except as described under the other services below.', 'loyal-security' ) . '</p>'
			. '<ul>';
		foreach ( self::records( $settings ) as $item ) {
			$html .= '<li>' . $item . '</li>';
		}
		$html .= '</ul>'
			. '<p>' . esc_html__( 'When a person asks for their data or for its erasure, the Export Personal Data and Erase Personal Data tools of WordPress include these records where they can be tied to that person\'s email address. Erasing anonymises the security log entries instead of deleting them, so the record of what happened on the site stays, and deletes the sign-in attempts, passkeys and trusted devices. Blocked and allowed IP addresses cannot be tied to a person by an email address and are kept until the block or the allowance ends. An entry about a suspicious comment can only be found while the comment still exists, and only for the 50 most recent comments of the address. Copies of the log that an add-on keeps outside this site are not changed by these tools.', 'loyal-security' ) . '</p>';
		if ( function_exists( 'is_multisite' ) && is_multisite() ) {
			$html .= '<p>' . esc_html__( 'On a network of sites each site keeps its own records, and the personal-data tools work on the site they are run from. Passkeys and trusted devices belong to the whole network and are removed when the request is processed on the main site.', 'loyal-security' ) . '</p>';
		}

		$services = self::services( $settings );
		if ( $services ) {
			$html .= '<h2>' . esc_html__( 'Loyal Security: other services this site contacts', 'loyal-security' ) . '</h2>'
				. '<p>' . esc_html__( 'The plugin makes these requests from this site\'s server. Its own requests identify themselves as "LoyalSecurity" with the plugin version and do not carry the site\'s address, except where stated.', 'loyal-security' ) . '</p>'
				. '<ul>';
			foreach ( $services as $item ) {
				$html .= '<li>' . $item . '</li>';
			}
			$html .= '</ul>';
		}

		return $html;
	}

	/**
	 * Seconds a trusted device stays trusted (the cookie and the record), from the code that issues it.
	 */
	public static function trusted_device_seconds(): int {
		return method_exists( \LoyalSecurity\Modules\Auth\TrustedDevice::class, 'lifetime_seconds' ) ? \LoyalSecurity\Modules\Auth\TrustedDevice::lifetime_seconds() : 30 * DAY_IN_SECONDS;
	}

	/**
	 * A length of time in the unit that states it exactly: whole days, else whole hours, else minutes (36 hours is not
	 * "2 days").
	 *
	 * @param int $seconds Seconds.
	 */
	public static function duration( int $seconds ): string {
		$seconds = max( 60, $seconds );
		if ( 0 === $seconds % DAY_IN_SECONDS ) {
			return self::days( intdiv( $seconds, DAY_IN_SECONDS ) );
		}
		if ( 0 === $seconds % HOUR_IN_SECONDS ) {
			return self::hours( intdiv( $seconds, HOUR_IN_SECONDS ) );
		}
		$n = (int) ceil( $seconds / MINUTE_IN_SECONDS );
		/* translators: %s: number of minutes. */
		return sprintf( _n( '%s minute', '%s minutes', $n, 'loyal-security' ), number_format_i18n( $n ) );
	}

	/**
	 * "1 hour", "24 hours".
	 *
	 * @param int $n Hours.
	 */
	public static function hours( int $n ): string {
		/* translators: %s: number of hours. */
		return sprintf( _n( '%s hour', '%s hours', $n, 'loyal-security' ), number_format_i18n( $n ) );
	}

	/**
	 * "1 day", "30 days".
	 *
	 * @param int $n Days.
	 */
	public static function days( int $n ): string {
		/* translators: %s: number of days. */
		return sprintf( _n( '%s day', '%s days', $n, 'loyal-security' ), number_format_i18n( $n ) );
	}

	/**
	 * How many requests the near-miss buffer keeps (read from the buffer; the number only as a fallback while an update
	 * is half loaded).
	 */
	private static function near_miss_capacity(): int {
		return method_exists( \LoyalSecurity\Modules\Telemetry\NearMissBuffer::class, 'capacity' ) ? \LoyalSecurity\Modules\Telemetry\NearMissBuffer::capacity() : 200;
	}

	/**
	 * Whether a module is on: the module setting every feature setting sits behind.
	 *
	 * @param \LoyalSecurity\Core\Settings $settings Settings.
	 * @param string                       $module   Module id.
	 */
	private static function on( \LoyalSecurity\Core\Settings $settings, string $module ): bool {
		return (bool) $settings->get( $module, 'enabled', true );
	}

	/**
	 * What is kept on this site, one sentence each, with this site's retention. Live Traffic and the alert history are
	 * only listed while their setting is on.
	 *
	 * @param \LoyalSecurity\Core\Settings $settings Settings.
	 * @return string[] Escaped sentences.
	 */
	public static function records( \LoyalSecurity\Core\Settings $settings ): array {
		$r = \LoyalSecurity\Core\PersonalData::retention( $settings );

		$items = array();

		$log = sprintf(
			/* translators: %s: how long the security log is kept, for example "90 days". */
			esc_html__( 'Security log: each security-relevant event (a sign-in, a blocked request, a change to a user, a plugin or a setting) is recorded with the time, the visitor\'s IP address and browser, the address that was requested, for a signed-in user the account, and sometimes details such as the user name or email address involved. When a proxy or CDN sits in front of the site, the headers it adds with the visitor\'s address are kept too. This includes what the firewall blocks. Entries are kept for %s.', 'loyal-security' ),
			esc_html( self::days( $r['events_days'] ) )
		);
		if ( $r['events_max'] > 0 ) {
			$log .= ' ' . sprintf(
				/* translators: %s: the most entries kept, formatted as a number. */
				_n( 'At most the latest %s entry is kept.', 'At most the latest %s entries are kept.', $r['events_max'], 'loyal-security' ),
				esc_html( number_format_i18n( $r['events_max'] ) )
			);
		}
		$items[] = $log;

		$attempts = sprintf(
			/* translators: %s: how long sign-in attempts are kept, for example "30 days". */
			esc_html__( 'Sign-in attempts: each attempt to sign in is recorded with the IP address, the user name or email address that was typed, whether it worked and the time, to stop password guessing. Attempts are kept for %s.', 'loyal-security' ),
			esc_html( self::days( $r['attempts_days'] ) )
		);
		if ( $r['attempts_max'] > 0 ) {
			$attempts .= ' ' . sprintf(
				/* translators: %s: the most attempts kept, formatted as a number. */
				_n( 'At most the latest %s attempt is kept.', 'At most the latest %s attempts are kept.', $r['attempts_max'], 'loyal-security' ),
				esc_html( number_format_i18n( $r['attempts_max'] ) )
			);
		}
		$items[] = $attempts;

		$items[] = esc_html__( 'Blocked addresses: an IP address the firewall blocked is kept with the reason and the dates. A temporary block is removed when it ends; a permanent one stays until an administrator removes it.', 'loyal-security' );

		if ( self::on( $settings, 'firewall' ) ) {
			if ( (bool) $settings->get( 'firewall', 'auto_whitelist_admins', true ) ) {
				/** This filter is documented in src/Modules/Firewall/FirewallModule.php */
				$allow_for = max( HOUR_IN_SECONDS, (int) apply_filters( 'loyalsec_auto_whitelist_ttl', 30 * DAY_IN_SECONDS ) );
				/** This filter is documented in src/Modules/Firewall/FirewallModule.php */
				$allow_max = max( 1, (int) apply_filters( 'loyalsec_auto_whitelist_max', 25 ) );
				$items[]   = sprintf(
					/* translators: 1: how long an administrator's address is remembered, for example "30 days", 2: the most addresses remembered. */
					esc_html__( 'Allowed administrator addresses: when an administrator signs in, the firewall remembers their IP address as allowed, so that a burst of requests can never lock them out. An address is forgotten after %1$s, and at most %2$s are kept. They are saved in the plugin\'s settings and in the firewall\'s configuration file.', 'loyal-security' ),
					esc_html( self::duration( $allow_for ) ),
					esc_html( number_format_i18n( $allow_max ) )
				);
			}

			$items[] = esc_html__( 'Firewall working files: to count requests and slow down floods, the firewall keeps counters and short-lived marks for each IP address in a private folder on the server, for as long as the counting window or the slowing down lasts, and cleans them up by itself. A block that happens before WordPress has loaded is first written to a private file there and is moved into the security log shortly afterwards.', 'loyal-security' );

			if ( method_exists( LoginStuffing::class, 'mode' ) && 'off' !== LoginStuffing::mode( $settings ) ) {
				$items[] = esc_html__( 'Password guessing across many addresses: after a failed sign-in, the firewall counts for one hour the failures and the different internet addresses (as one-way codes made with a secret key of this site) for each username (also only as a one-way code) and for the whole site. These counters are kept in a private folder on the server and are never sent to anyone.', 'loyal-security' );
				$items[] = sprintf(
					/* translators: %s: how long the cookie is kept, for example "90 days". */
					esc_html__( 'After you sign in, your browser gets a cookie (loyalsec_known_device, for %s) that marks it as one that has signed in to your account, so that it is not asked for extra verification while someone else is guessing passwords. It holds your user number, its end date and a signature.', 'loyal-security' ),
					esc_html( self::days( LoginStuffing::DEVICE_DAYS ) )
				);
				if ( 'on' === LoginStuffing::mode( $settings ) ) {
					$items[] = esc_html__( 'While sign-ins need verification, a visitor without that cookie may be asked to pass a short automatic browser check, which keeps a cookie tied to the IP address and the kind of browser for 30 minutes.', 'loyal-security' );
				}
			}

			if ( self::checkout_counted( $settings ) ) {
				$items[] = esc_html__( 'Checkout protection: to recognise someone testing stolen cards, the firewall counts, for each internet address, the card payment attempts and paid orders (for 30 minutes), the declined payments and the different billing email addresses among them (for one hour), and for the whole shop the payment attempts, the paid orders and the addresses with a declined payment (for 30 minutes). Payments by bank transfer, cheque or cash on delivery are not counted. These counters are kept in a private folder on the server. The internet address and the email address are kept only as one-way codes made with a secret key of this site, never as such, and are never sent to anyone. An order carries the coded internet address until it is paid; a declined order keeps it. When money is paid for an order (not a free order, and not cash on delivery or bank transfer), the coded address it came from is also remembered in the private folder for a limited time (30 days by default) so that customers from it get a larger allowance. The shop also keeps the number of card payment attempts and paid orders per hour, for 8 days, without any detail of an order or a customer.', 'loyal-security' );
				$items[] = esc_html__( 'Adding a card under My Account is counted in the same way, with the email address of the account (also only as a one-way code) in place of the billing email. So that a saved card is not counted as an unpaid attempt, the site\'s database holds an entry that ties your account number to the coded internet address until the card is saved or refused, for 10 minutes at most.', 'loyal-security' );
				if ( 'on' === CheckoutGuard::mode( $settings ) ) {
					$items[] = esc_html__( 'When an internet address looks like it is testing stolen cards, card payments from it, including adding a card under My Account, are paused for a short time (15 minutes by default) and the shopper is told when to try again. The coded internet address is kept in the private folder until the pause ends and for an hour more, so that one later declined card does not pause it again, and removed within about two hours after the pause.', 'loyal-security' );
					$items[] = esc_html__( 'When the whole shop looks like it is being used to test stolen cards, guests and customers who have not paid before are asked for a quick check before they pay by card or add a card under My Account, for a short time (60 minutes by default). The visitor\'s browser answers a short automatic check and keeps cookies for it: loyalsec_checkout_pass for up to 30 minutes (tied to the kind of browser and, loosely, to the network the visitor comes from, not to the exact internet address) and loyalsec_chalsol for up to 5 minutes. When the check is shown, or a payment is refused until it is done, the browser also gets loyalsec_checkout_check, which only makes the checkout or Add payment method page show the check and is removed once it is done or the extra checking ends. Only counts and times are kept about the brake itself, and how many payments each passed check was used for (for 30 minutes).', 'loyal-security' );
				}
			}
		}

		if ( self::on( $settings, 'notifications' ) && (bool) $settings->get( 'notifications', 'history_enabled', true ) ) {
			$alerts = sprintf(
				/* translators: %s: how long the history of alerts is kept, for example "90 days". */
				esc_html__( 'Alerts sent: a history of the security alerts the plugin sent by email (the time, the kind of alert, the subject and the email address it went to) is kept for %s.', 'loyal-security' ),
				esc_html( self::days( $r['notifications_days'] ) )
			);
			if ( $r['notifications_max'] > 0 ) {
				$alerts .= ' ' . sprintf(
					/* translators: %s: the most entries kept, formatted as a number. */
					_n( 'At most the latest %s entry is kept.', 'At most the latest %s entries are kept.', $r['notifications_max'], 'loyal-security' ),
					esc_html( number_format_i18n( $r['notifications_max'] ) )
				);
			}
			$items[] = $alerts;
		}

		if ( self::on( $settings, 'traffic' ) && (bool) $settings->get( 'traffic', 'capture_all', true ) ) {
			$items[] = sprintf(
				/* translators: %s: how many requests Live Traffic keeps, formatted as a number. */
				esc_html__( 'Live Traffic: the latest %s requests to the site (the time, the address requested, the response, the visitor\'s IP address and country, the kind of browser, the page they came from, and, for a request the firewall blocked, the rule that matched and the decoded text of the part of the request that matched it) are kept in a private file on the server. Older ones are overwritten.', 'loyal-security' ),
				esc_html( number_format_i18n( $r['traffic_entries'] ) )
			);
		}

		if ( self::near_miss_on( $settings ) ) {
			$items[] = sprintf(
				/* translators: %s: how many requests the buffer keeps, formatted as a number. */
				esc_html__( 'Suspicious requests that were let through: because an administrator agreed to firewall-bypass reports, requests that looked suspicious but were not blocked are kept in a private file, with the IP address, the address, the parameters, the body and the headers of each request. The file is cut back to the latest %s requests only when it grows past 1 MB, so it can hold more than that in between, and entries are not removed because of their age. Cookies, authorization headers, nonces, passwords and email addresses (also in their usual encoded forms) are removed before anything is written; a name typed into a form field, a user name for instance, can remain in the address or the body. They are used only to prepare a bypass report.', 'loyal-security' ),
				esc_html( number_format_i18n( self::near_miss_capacity() ) )
			);
		}

		if ( self::on( $settings, 'csp' ) ) {
			$items[] = esc_html__( 'Content-Security-Policy reports: when the site\'s content-security policy is on, browsers send reports of blocked content, each with the sender\'s IP address. With Optimized Mode the report is first held for a few minutes in a private file on the server, with that IP address, until it is processed.', 'loyal-security' );
		}

		$items[] = esc_html__( 'Two-factor sign-in: for a user who turns it on, an encrypted secret and one-way forms of the backup codes are kept in the database. Passkeys (a name, a credential ID, a public key and dates) and trusted devices (a one-way code, the browser\'s identification and dates) are kept in the user\'s profile data. A trusted device is forgotten when its time is up; the rest stays until the user or an administrator removes it.', 'loyal-security' );

		return $items;
	}

	/**
	 * Whether checkout protection counts on this site: WooCommerce is active and its mode is not off (KAN-289).
	 *
	 * @param \LoyalSecurity\Core\Settings $settings Settings.
	 */
	private static function checkout_counted( \LoyalSecurity\Core\Settings $settings ): bool {
		return class_exists( 'WooCommerce' ) && method_exists( CheckoutGuard::class, 'mode' ) && 'off' !== CheckoutGuard::mode( $settings );
	}

	/**
	 * Whether the near-miss buffer is being written: the telemetry module is on, its setting is on and the consent for
	 * bypass reports was given (TelemetryModule::boot() registers the capture under exactly these three).
	 *
	 * @param \LoyalSecurity\Core\Settings $settings Settings.
	 */
	private static function near_miss_on( \LoyalSecurity\Core\Settings $settings ): bool {
		return self::on( $settings, 'telemetry' )
			&& (bool) $settings->get( 'telemetry', 'near_miss_capture', true )
			&& \LoyalSecurity\Modules\Telemetry\BypassReporter::consent_given();
	}

	/**
	 * The other services the plugin contacts, one sentence each. A service is only listed while it can be used: its
	 * setting is on, a provider or key is set, or the consent was given.
	 *
	 * @param \LoyalSecurity\Core\Settings $settings Settings.
	 * @return string[] Escaped sentences.
	 */
	public static function services( \LoyalSecurity\Core\Settings $settings ): array {
		$items = array();

		if ( self::on( $settings, 'threatintel' ) ) {
			$items[] = esc_html__( 'Loyal Security threat feed (licensekit.loyalsecuritywp.com): twice a day, and when an administrator asks for it, the plugin downloads the latest firewall rules and malware signatures. It sends the name and version of what it already has, the feed channel and the subscription key if one was entered. To list vulnerabilities in the installed software it also sends the folder names of the installed plugins and themes. The visitors\' data is not sent.', 'loyal-security' );
		}

		$items[] = esc_html__( 'Loyal Security server (licensekit.loyalsecuritywp.com), only when an administrator asks: suggesting a firewall rule to the Loyal Security team sends the rule, its category and the plugin version; the connection test sends the time; both also send a random installation ID and a one-way code of the subscription key (if one was entered) in the request headers. Showing the plans sends only the name of the product.', 'loyal-security' );

		if ( self::on( $settings, 'auth' ) && (bool) $settings->get( 'auth', 'breach_check', true ) ) {
			$items[] = esc_html__( 'Password breach check (api.pwnedpasswords.com, Have I Been Pwned): when someone signs in, at most once a day per user, the first five characters of a one-way code (SHA-1) of the password are sent to find out whether it appears in a known breach. The password itself, the user name and the email address are never sent. It never blocks a sign-in.', 'loyal-security' );
		}

		if ( self::on( $settings, 'integrity' ) ) {
			$items[] = esc_html__( 'WordPress.org (api.wordpress.org, downloads.wordpress.org): to check that the files of WordPress and of plugins from WordPress.org are unchanged, the plugin downloads their official checksums. The request for a plugin carries only that plugin\'s name and version. The request for WordPress itself is made by WordPress\'s own function, so, as with WordPress updates, it carries the WordPress version, the language and this site\'s address.', 'loyal-security' );
		}

		if ( self::on( $settings, 'firewall' ) && (bool) $settings->get( 'firewall', 'bot_verify_enabled', true ) ) {
			$items[] = esc_html__( 'Reverse DNS lookups of crawlers: when a visitor\'s browser identification claims to be a known search-engine or other crawler, the firewall looks up its IP address in reverse DNS, a request that this server makes to its own DNS resolver (not to the plugin\'s servers), to confirm that the crawler is genuine. The answer is kept on the server for a while.', 'loyal-security' );
		}

		if ( self::on( $settings, 'incident' ) ) {
			$items[] = esc_html__( 'WordPress.org repairs (downloads.wordpress.org, core.svn.wordpress.org): only when an administrator repairs a changed WordPress or plugin file, the plugin downloads the original from WordPress.org. The request names the WordPress version or the plugin and its version, and the file. A package download is made by WordPress\'s own function, so it carries this site\'s address.', 'loyal-security' );
		}

		$captcha = (string) $settings->get( 'auth', 'captcha_provider', 'none' );
		if ( self::on( $settings, 'auth' ) && 'none' !== $captcha && '' !== (string) $settings->get( 'auth', 'captcha_site_key', '' ) ) {
			$forms = array();
			if ( (bool) $settings->get( 'auth', 'captcha_protect_login', true ) ) {
				$forms[] = esc_html__( 'sign-in', 'loyal-security' );
			}
			if ( (bool) $settings->get( 'auth', 'captcha_protect_register', true ) ) {
				$forms[] = esc_html__( 'registration', 'loyal-security' );
			}
			if ( (bool) $settings->get( 'auth', 'captcha_protect_lostpassword', true ) ) {
				$forms[] = esc_html__( 'lost-password', 'loyal-security' );
			}
			// The script is loaded on every login-screen form once a provider is set, whichever forms are protected.
			$list = $forms ? implode( ', ', $forms ) : esc_html__( 'login screen', 'loyal-security' );
			$items[] = 'turnstile' === $captcha
				? sprintf(
					/* translators: %s: the forms that carry the check, for example "sign-in, registration, lost-password". */
					esc_html__( 'Cloudflare Turnstile (Cloudflare\'s challenge service): the sign-in screens (WordPress and, with WooCommerce, My Account) load a script from Cloudflare, and on the %s forms the visitor\'s check result and IP address are sent to Cloudflare to verify it.', 'loyal-security' ),
					$list
				)
				: sprintf(
					/* translators: %s: the forms that carry the check, for example "sign-in, registration, lost-password". */
					esc_html__( 'Google reCAPTCHA (www.google.com): the sign-in screens (WordPress and, with WooCommerce, My Account) load a script from Google, and on the %s forms the visitor\'s check result and IP address are sent to Google to verify it.', 'loyal-security' ),
					$list
				);
		}

		if ( '' !== trim( (string) $settings->get( 'hardening', 'safe_browsing_api_key', '' ) ) ) {
			$items[] = esc_html__( 'Google Safe Browsing (safebrowsing.googleapis.com): when an administrator runs the check, the site\'s address is sent to Google to find out whether it has been flagged, using the key an administrator entered.', 'loyal-security' );
		}

		if ( self::on( $settings, 'telemetry' ) && \LoyalSecurity\Modules\Telemetry\BypassReporter::consent_given() ) {
			$items[] = esc_html__( 'Firewall bypass reports (licensekit.loyalsecuritywp.com): because an administrator agreed to it, when an attack is confirmed to have got past the firewall (malware found, a changed WordPress file or an unexpected administrator account), the plugin sends up to 15 requests from the time before it, so that the attack can be recognised. A request taken from the buffer of suspicious requests carries its address, parameters, body, headers and browser identification, with cookies, authorization headers, nonces and email addresses removed (a name typed into a form field can remain). A request taken from Live Traffic carries its address, response, country and kind of browser. For an unexpected administrator or a changed role, the request that caused it is sent with its address and browser. Every request carries the IP address of its sender (or a coded form of it if sharing it is turned off). The report also names the event that triggered it (the rule and score of the finding, how many files are affected), the time window it covers and how confident the link between the requests and the finding is (high, medium or low). It describes the busiest address in the recent security log as well: that IP address (or a coded form of it if sharing it is turned off), its country, its score, the kinds of events it caused and how many. The plugin also sends the path of the affected file inside the site\'s folder, the names of the matching rules, the firewall mode, the version numbers of the firewall and malware rule sets, the plugin, WordPress and PHP versions and a random installation ID. An administrator can withdraw the agreement at any time.', 'loyal-security' );
		}

		return $items;
	}
}
