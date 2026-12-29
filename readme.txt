=== Loyal Security - Firewall & Malware Scanner ===
Contributors: totalsecuritywp
Tags: security, firewall, malware scanner, waf, two factor authentication
Requires at least: 6.6
Tested up to: 7.2
Requires PHP: 8.0
Stable tag: 1.7.0
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Free, lightweight WordPress security: firewall, malware scanner, two-factor login, backups and activity log in one plugin.

== Description ==

Loyal Security is a free, lightweight WordPress security plugin that protects your site from hackers, bots and malware. It combines a firewall, malware scanner, two-factor authentication, backups and an activity log in one plugin, and it is built to keep your site fast and your server load low.

**Everything is free. No locked features, no trial, no usage limits.**

= Lightweight and easy on your server =

* **Attacks are stopped before WordPress loads.** In Optimized Mode the firewall runs before WordPress, your database and your plugins start, so bad requests cost your server very little.
* **Flood and bot protection.** Rate limiting, burst shielding and a bad-bot blocker stop repeat offenders early and help keep your site responsive under attack.
* **Heavy jobs run in small background steps.** Scans and integrity checks don't hog your server, and backups check for free disk space before they start.
* **Fewer outside requests.** Firewall and scanner rules are bundled with the plugin, and WordPress.org checksums are kept locally once verified.
* **No bloat.** Nothing to compile or install. The dashboard uses the React that already ships with WordPress, and live screens stop refreshing when the browser tab is hidden.
* **Storage stays under control.** Logs, scan data and backups have limits and retention settings, so your database and disk don't keep growing.
* **Safe by design.** If the firewall can't load, it steps aside instead of breaking your site.

= Easy to set up and use =

* **Quick setup** — one page, two questions: where alerts go and how often to back up.
* **Optimized Mode** — one button runs the firewall before WordPress starts, where your hosting allows it. It tests itself and switches back if something is wrong.
* **Plain-language alerts** — the dashboard and emails explain what happened and what to do.
* **Security Score** — an A–F grade for your site, shown in the admin bar.
* **Works with any theme**, and automatically detects real visitor addresses behind Cloudflare.

= Complete WordPress security in one plugin =

**Firewall and attack protection**

* **Dual Web Application Firewall** — blocks SQL injection, cross-site scripting, file inclusion and other common attacks.
* **Brute-force protection** — sign-in lockouts, login CAPTCHA (also on the WooCommerce My Account forms), detection of password guessing spread over many addresses, and a custom login URL.
* **WooCommerce checkout protection** — watches payment results to spot card testing. It starts in watch-only mode.
* **Country blocking** — works with or without a CDN.
* **Virtual patching** — shields vulnerable plugins and themes until you can update them.
* **Live Traffic monitor** — see requests in real time and block or unblock with one click.
* **Server hardening** — .htaccess and Nginx rules, wp-config hardening, REST API and XML-RPC restrictions.
* **CSP - Content Security Policy manager** — builds a policy from what your site actually loads, with a report-only mode.

**Malware scanning and clean-up**

* **Malware scanner** — on-demand scans plus an automatic weekly scan.
* **File integrity monitoring** — compares core and plugin files with official WordPress.org checksums and alerts you when files change.
* **Database scanner** — finds injected scripts, spam links and rogue admin accounts.
* **Vulnerability notices** — flags plugins and themes with known security issues on your Plugins, Themes and Updates screens.
* **Safe clean-up** — quarantine suspicious files and restore clean copies in one click.

**Login security**

* **Two-factor authentication** — authenticator apps, passkeys and backup codes.
* **Password policy and breached-password warnings**, plus session management.

**Backups, logs and alerts**

* **Backup and restore** — scheduled or on-demand, with a recovery tool that works even if WordPress won't load.
* **Audit log** — who did what, with CSV export.
* **Email notifications** — urgent alerts at once and the rest in a summary, your choice for each kind of alert and your own rules, several recipients, follow-ups for repeats, quiet hours, an hourly limit and a history that shows why you got each one.
* **WP-CLI commands** — `wp loyal-security status | scan | firewall | backup | twofa`.

= Checkout protection for WooCommerce shops =

Card testing is when bots try stolen card numbers at your checkout, which can cost you gateway fees and chargebacks. Checkout protection counts payment results per visitor address and for the whole shop.

* **It starts in watch-only mode.** Nothing is refused. Under Firewall > Checkout protection you see how often it would have paused a checkout, and you switch it on when you are happy with that.
* **When on**, an address showing a card-testing pattern has its checkout paused for a short time (15 minutes by default) with a clear message. The rest of your shop keeps working and nobody is banned.
* **In a shop-wide wave of unpaid attempts**, guests and customers who have not paid before are asked to pass the plugin's own quick browser check before paying, also when they use the Add payment method form under My Account. It ends by itself, you get an email according to your notification settings, and you can end it sooner.
* **Made for real shoppers.** Getting a card wrong a few times does not pause anyone. Administrators, shop managers and addresses on your allowed list are not counted, and bank transfer, cheque and cash on delivery are not counted. Express wallet buttons (Apple Pay, Google Pay, PayPal) and signed-in customers who have paid before are left out of the pause, and a few customers sharing one address (an office, a mobile network) are much less likely to be taken for a card-testing bot. A pause message suggests another payment method or contacting the shop.
* **Private.** It keeps counts and keyed hashes on your own server, never card numbers, and contacts no outside service.

= Loyal Security Pro =

Loyal Security Pro is a separate plugin for people who run security across many sites. You don't need it for anything listed above. It adds:

* **Sentinel AI** — AI-assisted review of suspicious activity with reversible responses and autonomous site protection mode.
* **Hourly threat-intelligence updates**, plus extra firewall and malware rules published for Pro sites.
* **Under Attack Mode** — a one-click emergency shield with automatic expiry.
* **Faster scheduled scans and auto-quarantine** — daily or twice-daily scans, with infected files isolated the moment they are found.
* **Threat hunting, uptime monitoring and compliance reports.**
* **Webhook, PagerDuty and OpsGenie alerts, and Cloudflare edge sync.**
* **WooCommerce-aware backups and staging restores.**
* **Agency tools** — white-label dashboard, role management and a multi-site hub.

== Installation ==

1. Install the plugin from **Plugins → Add New**, or upload the `loyal-security` folder to `/wp-content/plugins/`.
2. Activate it.
3. Open **Loyal Security** in the admin menu and answer the two questions of Quick setup: where alerts go and how often to back up. Protection is already on by then.
4. Turn on two-factor authentication for your admin accounts.

Requires PHP 8.0 or later. If your host doesn't support the faster Optimized Mode, the plugin uses Standard Mode automatically.

== External services ==

Everything runs on your own server. By default the plugin contacts only three services, and each can be switched off in Settings. Everything else stays off until you turn it on or click a button. The plugin's own requests identify themselves as `LoyalSecurity/<version>`, and your site's URL, visitors' personal data and content are never sent unless stated below.

= Loyal Security threat-intelligence service (licensekit.loyalsecuritywp.com) — on by default =

Used twice a day, and when you click "Sync now", to update the vulnerability database and receive new firewall rules, malware signatures and virtual patches. It sends the dataset name and version, the feed channel ("free" or "pro"), the Pro subscription key if one is stored, and, for the vulnerability dataset only, the slugs (folder names) of your installed plugins and themes so you only get relevant advisories. Turn it off in Settings → Threat Intelligence ("Sync the threat feed automatically" or "Enabled"); the plugin keeps using the rules it has.

Only when you use them:

* The "About Pro" screen fetches the public plan list. No site data is sent.
* "Test connection" sends a timestamp, an anonymous install ID and, if present, a hash of the subscription key.
* Firewall-bypass reports are off until an administrator consents under Loyal Security → Bypass Telemetry (in the Advanced view; you can withdraw at any time). They send the attacking request (method, path, parameters, IP address, country), the matching rule names, plugin/WordPress/PHP versions (major.minor) and an anonymous install ID, with cookies, authorization headers and nonces removed.
* With the same consent, a virtual patch you approve can be shared as a rule suggestion. It sends the rule and its category, the plugin version, a timestamp, an anonymous install ID and, if present, a hash of the subscription key.

[Terms](https://loyalsecuritywp.com/terms.html) · [Privacy policy](https://loyalsecuritywp.com/privacy.html)

= Have I Been Pwned (api.pwnedpasswords.com) — on by default =

At login, to warn users whose password appears in a known breach. Only the first five characters of the password's SHA-1 hash are sent (k-anonymity), never the password, username or email address. It never blocks a login. Turn it off in Settings → Identity & Access → "Check passwords against known breaches".

[Terms](https://haveibeenpwned.com/TermsOfUse) · [Privacy policy](https://haveibeenpwned.com/Privacy)

= WordPress.org (api.wordpress.org, downloads.wordpress.org, core.svn.wordpress.org) — on by default =

File integrity checks download the official checksums for WordPress core and your WordPress.org plugins (plugin slug and version), automatically each week and whenever you start a check. Repair or reinstall downloads the official package or file. These are the same public services WordPress uses for updates, and these requests go through WordPress's own functions, so they use WordPress's standard user agent, which includes your site address, exactly as WordPress updates do. Turn off the scheduled check, or the whole module, in Settings → File Integrity Monitoring.

[Privacy policy](https://wordpress.org/about/privacy/) · WordPress.org publishes no separate terms for these endpoints; the software is governed by the [GPL](https://wordpress.org/about/license/).

= Cloudflare Turnstile (challenges.cloudflare.com) — only if you choose it =

Only if you select Turnstile as your login CAPTCHA and enter your keys. The script loads on the forms you protect (sign-in, registration, lost password, and the same forms on WooCommerce My Account), and the visitor's CAPTCHA token and IP address are sent to Cloudflare to verify it.

[Terms](https://www.cloudflare.com/website-terms/) · [Privacy policy](https://www.cloudflare.com/privacypolicy/) · [Turnstile addendum](https://www.cloudflare.com/turnstile-privacy-policy/)

= Google reCAPTCHA v3 (www.google.com) — only if you choose it =

Only if you select reCAPTCHA v3 as your login CAPTCHA and enter your keys. The script loads on the forms you protect (sign-in, registration, lost password, and the same forms on WooCommerce My Account), and the visitor's CAPTCHA token and IP address are sent to Google to verify it.

[Terms](https://policies.google.com/terms) · [Privacy policy](https://policies.google.com/privacy)

= Google Safe Browsing (safebrowsing.googleapis.com) — only if you add a key =

Only if you enter your own API key under Settings → Hardening. Your site's home URL is sent to check whether Google has flagged it. Nothing is sent without a key.

[Terms](https://developers.google.com/terms) · [Privacy policy](https://policies.google.com/privacy)

= Content Security Policy scanner — only when you click "Scan" =

To suggest which domains your policy should allow, the scanner loads a few of your own pages and the external stylesheets they already use (such as Google Fonts or a CDN), with a plain request that carries no site data. Those providers' own terms apply, exactly as when a visitor loads your site.

= Your server's DNS =

To confirm that a visitor claiming to be Googlebot, Bingbot or similar really is one, the plugin does a reverse and forward DNS lookup of the visitor's IP address through your server's normal resolver. The result is cached.

== Frequently Asked Questions ==

= Is anything limited or locked? =

No. Every feature in this plugin is complete. Loyal Security Pro is a separate plugin with extra features; installing it unlocks nothing here.

= Will it slow down my site or increase server load? =

It is built not to. In Optimized Mode the firewall runs before WordPress loads, so malicious requests are blocked before WordPress, the database or your plugins start. Scans and integrity checks run in small background steps, and storage for logs and backups is limited. If your host can't run Optimized Mode, Standard Mode still runs as early as possible inside WordPress.

= Can I use it with another security plugin? =

You can, but two firewalls or scanners at once can conflict. We recommend turning off other firewall plugins first. If you are switching from Wordfence, Sucuri or Solid Security, Loyal Security can import their IP block and allow lists from your own database. It only reads them and sends nothing anywhere. It is not affiliated with those products.

= Does it work behind Cloudflare? =

Yes. Real visitor addresses are detected automatically. For another proxy or load balancer, add its address under Firewall → Trusted proxies.

= Can checkout protection stop a real customer from paying? =

It starts in watch-only mode, which refuses nothing, so check the counts under Firewall > Checkout protection before you switch it on. When on, it looks for card-testing patterns, not for a customer who mistypes a card a few times. A pause covers only checkout and ends by itself. The quick browser check runs by itself and needs JavaScript and cookies, which card checkouts normally need anyway. If an app or a headless front end takes your payments, a developer can leave it out of the check with the `loyalsec_checkout_guard_verify_exempt` filter. The limits are settings you can change. If something goes wrong inside the plugin, the payment is let through.

= What if the firewall breaks my site? =

It is built to fail safe: if its files are missing, it does nothing instead of breaking your site, and the Setup Wizard rolls back automatically if its self-test fails.

If your site still won't load, open `.htaccess` (or `.user.ini`) in your site's root folder and delete the Loyal Security block: the lines between `# BEGIN Loyal Security WAF` and `# END Loyal Security WAF`, or the `auto_prepend_file` line that mentions Loyal Security. On `.user.ini` sites PHP can take up to five minutes to notice. Once the site loads, switch the firewall to Standard Mode in Loyal Security, or the next plugin update will turn Optimized Mode back on. If you can't edit the file, ask your host.

= What happens to my data if I delete the plugin? =

Your logs, scan history and settings are kept in case you reinstall. Firewall and server changes are always removed. For a full wipe, turn on "Delete all data on uninstall" under Settings first.

= Where does the country data come from? =

From Cloudflare or your trusted proxy when available. Otherwise from a table bundled with the plugin: [IP Geolocation by DB-IP](https://db-ip.com), licensed [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Looking up an address never contacts an outside service. Admin screens and emails that show a country link to DB-IP; the visitor-facing block page only does if you turn on "Show the DB-IP credit on the block page" in Firewall settings.

= How does the plugin know which domain endings are shared? =

It uses the [Public Suffix List](https://publicsuffix.org) by Mozilla, bundled unchanged as `data/public_suffix_list.dat` under the [Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/). It is only read on your server, when you save a bot rule and in the background check; nothing is sent anywhere.

= My site has WP-Cron turned off. Do integrity checks and snapshots still work? =

Yes. They run in small steps while Scanner & Integrity is open, and a check that is still running carries on when you open the screen again. To let them finish in the background with nobody watching, call `wp-cron.php` from a real system cron every few minutes, as WordPress recommends when WP-Cron is turned off.

= How do I report a security issue in the plugin? =

Please report it privately through our [support page](https://loyalsecuritywp.com/support.html), not in the public support forum, so it can be fixed first.

== Screenshots ==

1. Dashboard overview with the admin-bar Security Score and at-a-glance module status.
2. Firewall panel — web application firewall, sign-in lockout, bot management and active virtual patches.
3. Malware scanner — findings list with one-click quarantine and repair.
4. Live Traffic monitor — real-time request feed with user-agent classification.

== Changelog ==

= 1.7.0 =
* New: Checkout protection for WooCommerce against card testing, under Firewall > Checkout protection. It starts in watch-only mode, which refuses nothing and shows how often it would have acted. Switch it on to pause checkout for an address showing that pattern and to ask guests and customers who have not paid before for a quick browser check during a shop-wide wave of unpaid attempts.
* New: Checkout protection also covers the Add payment method form under WooCommerce My Account and card saving there with Stripe and WooPayments. Customers who have paid before are never stopped there.
* New: If you use a CAPTCHA, it now also covers the WooCommerce My Account sign-in, registration and lost-password forms. A visitor who cannot pass it can use the plugin's own browser check instead. Checkout does not show a CAPTCHA.
* New: Detection of password guessing spread over many addresses. It starts in watch-only mode; switch it on under Firewall to ask for verification for a while. No account is locked.
* New: Declared compatible with WooCommerce High-Performance Order Storage and the Cart and Checkout blocks.
* Improvement: With a trusted proxy set up, WooCommerce's own checkout rate limit (WooCommerce 9.8 or later, when you have it on) sees real visitor addresses.
* Improvement: When the firewall's request limit applies to a checkout attempt, the shopper is told to wait and that nothing was charged.
* Fix: Password reset and new account emails work again when a CAPTCHA is enabled.
* Fix: With "Require auth for entire REST API" on, the routes that payment providers call (WooPayments, PayPal Payments, Mollie, Klarna and others) and the ones your checkout page uses are now let through on WooCommerce shops, so payment confirmations still arrive. The setting lists them, and your own integrations can be added to the always-public list.
* Fix: "Disable XML-RPC" keeps xmlrpc.php open on sites that use WooPayments or are connected to WordPress.com through WooCommerce or Jetpack. Pingbacks stay refused.
* Improvement: Alert emails are clearer: they start with whether you need to do anything, say what happened and who did it, open the right screen and include a plain-text version. The summary lists what needs attention first.
* Improvement: The audit log check alert says what is missing or changed, alerts from scheduled checks say what found them, and a problem that has not changed is emailed once and then listed in your summary.
* Improvement: A scan now sends one email listing what it found, instead of one email per finding. The first critical finding is still emailed at once.
* Improvement: Alerts still waiting to be sent are emailed when the plugin is deactivated.
* Improvement: Alerts raised during quiet hours are sent together when quiet hours end.
* Improvement: Far fewer routine emails: repeat visits from a banned address, new customer and subscriber accounts, hardening findings you were already told about, and WordPress's own background requests no longer raise one.
* Improvement: Activating or deactivating a plugin sends one alert that names it.
* New: An email summary (hourly, every 6 hours, daily or weekly; daily at 08:00 by default) collects what needs no action right away, such as blocked attacks. Urgent alerts are still emailed at once, repeats are followed up together, and your own changes arrive as one activity summary.
* New: A surge alert when many attacks are blocked in a short time, and an alert to the previous address when alerts are redirected or turned off.
* New: Several alert recipients. Choose for each one which levels and categories they get and send them a test email. An alert nobody else takes goes to your main address.
* New: Your own notification rules, under Notifications > My rules. Choose what a rule is about, when it applies (how often, which account, address, country or hour), how it is sent and to whom, and try it on past events first. A rule cannot hold back an urgent safety alert.
* New: A rebuilt Notifications screen with five tabs. Overview shows the urgent alerts you have not seen, when the next summary goes and whether email is getting through.
* New: Under What to send, choose for a whole category, a group or a single kind of alert whether it is urgent, goes into the summary or stays in the dashboard, or start from Quiet, Balanced or Everything.
* New: The alert history adds up alerts of the same kind, shows why you got each one and lists what is still waiting, with a Send now button.
* New: Set how often repeats are followed up, where your own changes are reported, how many wrong two-factor codes make an urgent alert, and the email language of each recipient.
* Improvement: You are asked to confirm before you switch off a safety alert, and the main recipient is told by email. Part of the hourly email limit is kept for critical alerts.
* Improvement: Summary emails read as summaries: calm styling, your administrators' names and site time.
* Improvement: Alerts over the hourly limit, or that could not be sent, are kept and sent later, with a notice in wp-admin while sending fails.
* Improvement: If you had unticked an email category, urgent safety alerts in it (such as a new administrator, changed files or malware) are now sent anyway. Alert types you muted stay off.
* Improvement: Quick setup is now one short page. It shows what already protects your site and asks two things: where alerts go and how often to back up.
* Improvement: The Two-Factor screen says clearly whether two-factor is required on your site, and the Dashboard shows your security score higher up.
* Improvement: Opening another screen of the plugin starts at its top.
* Improvement: Ticking email categories no longer affects alerts that have no checkbox of their own, such as audit log, threat feed and shop alerts.
* Improvement: The malware scanner recognises the plugin's own repair backups.
* Improvement: The custom login URL email uses the same layout as the alert emails.

= 1.6.3 =
* Fix: With a CAPTCHA switched on, password reset and new account emails are sent again from WooCommerce, from the Users screens in wp-admin and after registration.

= 1.6.2 =
* Improvement: Visitors who type your address with or without "www" are sent to your main address without a "forged Host header" warning in the activity log.
* New: Domain aliases. List your other domains under Settings > Hardening and visits on them are sent to your main domain without a warning. If these visits keep reaching WordPress, the dashboard explains how to set the redirect on your server instead.
* Improvement: Every Attack Surface Scan fix can be undone from the same screen, and each server rule can be switched on and off on its own under Hardening > Server rules.
* Improvement: The plugin's screens list every proxy or load balancer your visitors come through that is not trusted yet, including services with several addresses such as Azure App Service, and add them to Trusted proxies in one click.
* Improvement: On Apache servers, ZIP files in your media library can be downloaded again. If you prefer to block them too, switch on "Also block ZIP files in uploads" under Hardening > Server rules.
* Improvement: Bot rules no longer accept a shared domain ending (such as github.io, duckdns.org or amazonaws.com) as a trusted DNS suffix. If one of your rules used one, enter the exact domain your bot's reverse DNS ends in instead.
* Improvement: Importing thousands of IP bans now takes seconds.
* Improvement: The security grade in the admin bar is shown as a letter inside a shield, readable on every admin colour scheme, and always matches the grade on the Dashboard, including after you change settings, activate or deactivate a plugin or update your site.
* Improvement: In Settings and other switch lists, only the switch itself changes a setting; clicking the name beside it no longer does.
* Improvement: The counters on the Dashboard (WAF blocks, Active bans, Open findings, Quarantined, Failed logins) open the matching screen when you select them. WAF blocks and Failed logins open the Audit Log for the last 24 hours, and the Audit Log can show any recent time window.
* New: "Show me what to set" on the notice about redirecting your other addresses on the server: it lists each address and gives ready-to-copy Apache and nginx settings with short Plesk and cPanel steps.
* Improvement: Bot Management on the Firewall screen shows tiles for trusted crawlers, blocked signatures, verified bots, faceted-search protection, filter campaigns and suggested range bans; each opens a short summary with a link to its settings.
* Improvement: Removing a ban from the ban list always removes the entry shown, and temporary range bans end on time in both firewall modes.
* Improvement: A short automatic ban no longer shortens a longer ban that is already in place on the same address.
* Improvement: Optimized Mode: updates switch the firewall to the new version in one step, so it keeps protecting your site throughout the update, including updates made with WP-CLI or a scheduled task.
* Improvement: Optimized Mode: firewall settings are saved in one step, so a settings change never lets a request through unchecked.
* Improvement: Optimized Mode: the firewall copy repairs itself after an update, also when it runs from a moved folder, and still updates on hosts that do not allow new folders in its storage location. When nothing can be written, the previous copy keeps protecting and the dashboard tells you.
* New: The privacy-policy suggestion (Settings > Privacy > Policy Guide) now covers cookies, the records kept on your site and for how long, firewall working files, allowed administrator addresses, crawler checks, Content-Security-Policy reports, what a bypass report contains and the other services the plugin contacts. It follows your settings.
* New: WordPress Export Personal Data and Erase Personal Data now cover Loyal Security's records. Erasing anonymises security log entries (including entries that name more than one person) and deletes the person's sign-in attempts, passkeys and trusted devices. Failed sign-in attempts are shown without the sender's IP address.
* Improvement: Deleting a user also removes their two-factor record.
* New: Loyal Security and Loyal Security Pro now check each other's version. If Loyal Security Pro is older than 1.11.5, a quiet note on Loyal Security's screens says so. Until Pro is updated, Erase Personal Data leaves the security log entries as they are (when Pro's audit-log chain is on) and says so; everything else is erased at once, and a new erasure request for the same address after the update finishes the log entries.
* Improvement: The recovery page's form fields are now labelled for screen readers.
* Improvement: Sites whose database creates new tables as MyISAM no longer repeat the plugin's database upgrade every 15 minutes.
* Improvement: An upgrade that cannot create one of the plugin's tables is no longer marked as finished; it is retried automatically.
* Improvement: The plugin no longer sends no-op column changes to the database on every schema check (MariaDB and older MySQL), and a database upgrade that is interrupted or runs in several requests at once is handled more robustly.
* New: A notice on the Loyal Security screen when the scan results table upgrade has not finished after several days. It explains how to run wp-cron.php from a system cron and where to find details in the debug log.
* Improvement: CSP violation reports are recorded only while the CSP Manager and violation logging are on.
* Improvement: CSP: in Optimized Mode, violations show the time they happened, and busy sites no longer fall behind processing them.
* Improvement: CSP: the pending-review count, the dashboard notice and the hourly email no longer count sources your policy already allows.
* Improvement: CSP: Google country sites added automatically for the Google Analytics service are removed when you switch that service off and return to Pending Review. Sources you added yourself are kept.
* Improvement: "Block concurrent sessions" now applies after a successful sign-in, ending the account's other sessions.
* Improvement: The admin screens in the dark theme meet the 4.5:1 text contrast level, and the light theme's link and warning colours are darker.
* Improvement: A malware scan that cannot build its file list now reports an error instead of finishing as a clean empty scan.
* Improvement: The Event Guide explains the Sentinel AI event types.
* Improvement: The setup wizard reports a failed save instead of saying the settings were applied.
* Improvement: Dashboard requests that hang now time out with a clear message, and live updates pause while the browser tab is hidden.
* Improvement: A second two-factor enrolment is refused on an account that already has two-factor on.
* Improvement: Public REST namespaces in the hardening settings match whole path segments ("wc" no longer also opens "wc-admin"). Add each namespace you want public.
* Improvement: The trap-page, host-header, REST, CORS and login-address checks read the address exactly as the visitor sent it.
* Improvement: Known vulnerabilities in the findings list read clearly: the vulnerability's title, the plugin or theme with its installed version, the version to update to, its CVSS score and severity. A plugin with several of them is one row that expands, and entries with the same title are merged. "Ignore all in this group" ignores them together.
* Improvement: The dashboard recommendation for open findings says "known vulnerabilities in installed plugins or themes" when that is all that is open, instead of "malware".
* Improvement: The Attack Surface Scan shows how many days ago it last ran and, when the result is more than 7 days old, suggests running it again.
* New: Sites that block thousands of requests a day in Standard Mode get a dashboard suggestion to switch to Optimized Mode, with a button to the Setup Wizard. It is not shown where Optimized Mode is already on or cannot be set up.
* New: On the Loyal Security screens, notices from other plugins are collected into one bar ("3 notices from other plugins") that opens on a click or Enter. Loyal Security's own notices and WordPress's update notice stay where they are.
* Improvement: An address inside the Loyal Security screens that does not exist now shows "Page not found" with a link to the Dashboard.
* New: If visitors keep arriving under another address of yours, the dashboard and Settings > Hardening suggest it as a domain alias. Nothing is added until you click, and you can dismiss each suggestion.
* Improvement: The audit log storage card shows how many days the log really covers when the event limit is reached first, and which event types fill it.
* New: When a bot keeps coming from many addresses of one network, the Firewall screen suggests banning that range for a few days. It shows how many addresses and requests were involved, and offers no ban button if a signed-in visitor, a customer or a search engine was seen on that range.

= 1.6.1 =
* New: Filter cap. The firewall refuses a page view that asks for more filters at once than you allow (24 by default). Under Firewall > Faceted-Search Abuse Protection you can also see a cap suggested for your site.
* New: Filter campaigns. A bot walking your shop's filters from many addresses is limited as one group, starting in shadow mode. Find it under Firewall > Filter campaigns.
* New: Protect real customers. A busy shared address with signed-in visitors or paying customers behind it is slowed down instead of banned. Settings are under Firewall > Protect real customers.
* New: An optional browser check for busy addresses. It starts in count-only mode, which changes nothing, so you can see how often it would appear before you switch it on.
* New: Virtual patches can be rate limits, made with the Loyal Security Pro rule builder, which now sits on the Firewall screen.
* New: More firewall and Content Security Policy limits are settings you can change, each with a safe range.
* New: Settings > Privacy > Policy Guide has a suggested section for your privacy policy.
* Improvement: The admin screens work on a phone.
* Improvement: The Content Security Policy review list, integrity checks and malware scans are more dependable on busy and very large sites.
* Change: Tested with WordPress 7.2.

= 1.6.0 =
* New: Multisite support for Optimized Mode. A super admin sets it up once from the main site and it covers the whole network.
* New: Smarter bot recognition. Search engine, social preview, uptime monitor and AI crawlers are verified by their published IP addresses as well as by DNS.
* New: The firewall whitelist accepts IP ranges (CIDR, IPv4 and IPv6).
* New: Choose whether vulnerability warnings appear on the Plugins and Themes screens.
* New: "Add all to CSP" in the Content Security Policy violation log, with a confirmation step.
* Improvement: Lighter on your server. Integrity checks, scans and Content Security Policy reporting do less work, and long jobs run in small background steps.
* Improvement: Simpler DDoS / Burst Protection settings, and clearer Active bans, Bot management and CSP screens.
* Improvement: Content Security Policy Report-Only learning now samples about 1 in 10 page views, so collecting reports costs a busy site very little. On quiet sites, choose "every page view" under "Send reports from" in the CSP settings.
* Improvement: Better keyboard and screen-reader support in admin dialogs and controls.
* Change: Two-factor trusted devices now start fresh whenever two-factor is turned off or set up again. Users who had trusted devices are asked for a code once after updating.
* Fix: Several stability and compatibility fixes for integrity findings, CSP reports, database upgrades and custom bot rules.

= 1.5.6 =
* Fix: Optimized Mode is refreshed automatically after the plugin is updated.

= 1.5.5 =
* Fix: Two-factor recovery codes now work with current WordPress password hashing.
* Fix: Custom Login URL handling of redirects and login-related links. On Nginx, see the updated server rules in the plugin.
* Fix: Passkey sign-in works on sites that require REST API authentication.
* New: The burst/DDoS shield now works in Optimized Mode, stopping floods before WordPress loads.
* New: Repeat flooding from the same address is banned for progressively longer, up to a limit you set.
* New: Burst-shield settings, a "Recommended for your server" suggestion, and a Detection-only test mode.
* New: Warnings when a flood-protection value is too tight or too loose for your server.
* New: Optional web-server-level IP blocking for Apache and LiteSpeed, self-tested and rolled back automatically if the site stops answering. Nginx servers get a deny-list include file. Not effective behind a CDN, where the web server only sees the CDN's address.
* Fix: Improved Optimized Mode stability and activation handling, including right after an update.
* Fix: Reduced first-request overhead after updating a site in Optimized Mode.
* Fix: The Setup Wizard recognises OpenResty, Angie and Tengine as nginx-style servers.
* Fix: Vulnerability findings link to the matching virtual patch whether it is built in or delivered by the feed.
* Fix: IPv6 addresses are handled consistently in bans and allowlists in both firewall modes, and existing bans are updated automatically.
* New: Signed file manifests let the integrity scanner verify Loyal Security and Loyal Security Pro files offline.
* Fix: Integrity checks use the current signed manifest after updates.
* Fix: The malware scanner ignores the plugin's own repair-backup copies.
* Fix: Hardening checks on nginx-style servers no longer raise false file-exposure warnings.
* Fix: Vulnerability information refreshes after each scheduled feed sync.
* Fix: Settings search scrolls to toggle switches.
* Fix: Passkey sign-in button spacing.

= 1.5.0 – 1.5.4 =
* New: Fully translatable. Translations from translate.wordpress.org load automatically.
* New: Country blocking now works without a CDN, using bundled IP-to-country data.
* New: Real visitor IP detection behind Cloudflare, Azure and other proxies.
* New: Author privacy options: redirect or hide author archives, and hide author names.
* New: Optional Strict-Transport-Security, Cross-Origin-Opener-Policy and Cross-Origin-Resource-Policy headers.
* New: Custom login URL on Nginx, with server rules to copy before saving.
* New: Audit log controls, storage limits for everything the plugin keeps, a free-space check before backups, and `wp loyal-security logs stats|prune`.
* New: The Attack Surface Scan tests whether sensitive files can actually be downloaded.
* Improvement: Updated firewall signatures and wider request inspection after an independent penetration test, with more vulnerability scanners blocked.
* Improvement: Far fewer false positives on checkouts, forms, webhooks, editors and integrations (application passwords, WooCommerce API keys, Jetpack, WPML, Polylang).
* Improvement: Too many failed sign-ins now lock sign-in only, not the whole site. Routine alerts the firewall already handled no longer send email.
* Improvement: Wider malware and database scanning, with fewer false alarms for third-party plugins.
* Improvement: Forwarded visitor addresses are read more strictly. If your site sits behind more than one proxy, add each of them under Firewall → Trusted proxies.
* Improvement: On multisite, only super admins manage Loyal Security.
* Improvement: Plugin data is stored in a private folder, moved automatically when you update.
* Fix: Many stability, accuracy and display fixes across the firewall, scanner, Live Traffic, integrity monitoring, hardening and the Setup Wizard.

= 1.4.8 – 1.4.14 =
* Change: Passkey sign-in goes through the standard WordPress login form, and the breached-password check has an on/off setting.
* New: The standalone recovery tool is downloaded from Backup & Recovery and uploaded by you.
* Improvement: More reliable backups and restores, with checksum verification for database backups.
* Improvement: No feature limits. Full scan history, Live Traffic with filters and payload details, and configurable audit log and backup retention.
* Improvement: Hardened input handling, output escaping and database queries.
* Change: The REST namespace is now `loyal-security/v1` and the management capability is `manage_loyal_security`. Roles you granted access to are moved across automatically.
* Change: Requires WordPress 6.6 or later.

= 1.0.0 – 1.4.7 =
* Initial releases introducing the dual-mode Web Application Firewall, heuristic malware detection, file integrity monitoring, two-factor authentication, database scanning, and live traffic monitoring.

== Upgrade Notice ==

= 1.7.0 =
Alert emails change: urgent ones still arrive at once, most others you get now come in a daily summary (see Notifications). Urgent safety alerts are sent even for unticked categories. Adds WooCommerce checkout protection, watch-only at first. CAPTCHA now covers My Account forms too: test them.

= 1.6.3 =
Recommended if you use a CAPTCHA: password reset and new account emails from WooCommerce and wp-admin are sent again. Coming from 1.6.1 or older with Loyal Security Pro? Update Pro to 1.11.5 too.

= 1.6.2 =
Update Loyal Security Pro to 1.11.5 with or before this release. Until then Erase Personal Data leaves log entries as they are; after updating Pro, make a new erasure request. Review the bot-verification domains under Firewall.

= 1.6.1 =
Adds a filter cap and filter campaign rules that stop bots walking shop filters from many addresses. Check the suggested cap under Firewall > Faceted-Search Abuse Protection.

= 1.6.0 =
Users with two-factor will enter a code once after updating. Multisite: Optimized Mode is now managed from the main site. CSP Report-Only now samples about 1 in 10 page views; on quiet sites choose "every page view" in the CSP settings.

= 1.5.6 =
Recommended for sites that use Optimized Mode.

= 1.5.5 =
If you use Custom Login URL on Nginx, re-copy the updated server rules shown in the plugin after updating.
