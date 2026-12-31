=== Secure Defaults ===
Contributors: hmontoto
Tags: security, hardening, two-factor, xmlrpc, rest-api
Requires at least: 6.0
Tested up to: 7.2
Stable tag: 0.1.1
Requires PHP: 8.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Baseline security hardening for WordPress. Disables comments, XML-RPC, restricts REST API, and removes unnecessary head output.

== Description ==

Secure Defaults applies opinionated security hardening as a baseline for any WordPress installation. It works through WordPress hooks. The only data it stores is its own settings, each user's two-factor configuration and recent failed logins (with IPs and usernames hashed). All of it is removed when you uninstall it.

**Security features:**

* Two-factor authentication with Google Authenticator or any TOTP app, mandatory for administrators and editors after 7 days
* Limit failed logins per user and IP address
* Disable comments globally (all post types, REST endpoint, admin UI)
* Disable XML-RPC and pingbacks
* Restrict REST API to authenticated users, except the public routes you choose (Gutenberg-safe)
* Hide `/wp/v2/users` REST endpoints from anonymous visitors
* Prevent user enumeration (`?author=N`, users sitemap, login and lost password errors)
* Disable file editor in wp-admin (`DISALLOW_FILE_EDIT`)
* Remove noisy dashboard widgets

**Cleanup features:**

* Remove RSD, WLW, generator meta, shortlink and REST link from `<head>`
* Remove WordPress version from RSS feeds
* Disable emoji scripts, styles and DNS prefetch
* Disable oEmbed scripts and discovery

Every feature can be toggled independently via WordPress filters:

`add_filter('secure_defaults_disable_comments', '__return_false');`

See the full filter list in the FAQ section.

== Installation ==

1. Upload the plugin folder to `/wp-content/plugins/`.
2. Activate the plugin from **Plugins > Installed Plugins**.

Features are enabled by default. Use the **Secure Defaults** menu to choose which roles must use two-factor authentication, the login limits and the public REST API routes.

== Frequently Asked Questions ==

= How do I disable a specific feature? =

Add the relevant filter to your theme's `functions.php` or a site-specific plugin:

`add_filter('secure_defaults_disable_comments', '__return_false');`

Available filters:

* `secure_defaults_two_factor_auth`
* `secure_defaults_login_attempt_limit`
* `secure_defaults_login_attempt_limit_settings`
* `secure_defaults_client_ip`
* `secure_defaults_2fa_required_roles`
* `secure_defaults_2fa_grace_days`
* `secure_defaults_2fa_allow_application_passwords`
* `secure_defaults_disable_comments`
* `secure_defaults_disable_xmlrpc`
* `secure_defaults_restrict_rest_api`
* `secure_defaults_public_rest_routes`
* `secure_defaults_restrict_rest_users`
* `secure_defaults_prevent_user_enumeration`
* `secure_defaults_disable_author_archives` (off by default)
* `secure_defaults_admin_hardening`
* `secure_defaults_clean_head`
* `secure_defaults_disable_emojis`
* `secure_defaults_disable_embeds`

= I lost my phone. How do I log in? =

Use one of your recovery codes, or ask an administrator to reset two-factor authentication from your user profile. With server access, run `wp secure-defaults 2fa reset <user>` or add `define('SECURE_DEFAULTS_DISABLE_2FA', true);` to `wp-config.php`.

= My site is behind Cloudflare or a proxy =

Cloudflare is recognised automatically. For other proxies, check the IP address shown in the **Secure Defaults** menu: if it is not yours, add the proxy's address to "Trusted proxies". Otherwise all visitors share one address and could lock each other out after too many failed logins.

= Why did my application passwords stop working? =

They skip two-factor authentication, so they are turned off for the roles that must use it. Allow them with the `secure_defaults_2fa_allow_application_passwords` filter.

= Does the plugin contact external services? =

No. The QR code is drawn in your browser with the bundled [qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator) library (MIT).

= Will this break the Gutenberg block editor? =

No. The REST API restriction only applies to unauthenticated requests. Logged-in users, including Gutenberg, are never blocked.

= A plugin fails for visitors who are not logged in =

It may need the REST API. The routes that Complianz needs are allowed by default. For other plugins, add theirs under **REST API** in the **Secure Defaults** menu. End a route with `/*` to allow everything below it. You can also use a filter:

`add_filter('secure_defaults_public_rest_routes', fn (array $routes): array => [...$routes, '/my-forms/v1/submit']);`

= Will this break other plugins that use XML-RPC? =

Yes, intentionally. If you need XML-RPC for a specific plugin, disable the feature:
`add_filter('secure_defaults_disable_xmlrpc', '__return_false');`

= Does deactivating the plugin undo all changes? =

Yes. Deactivating the plugin immediately restores WordPress defaults. Two-factor data and settings are kept until you uninstall it. The only exception is `DISALLOW_FILE_EDIT` — if it was already defined in `wp-config.php`, the plugin does not touch it.

== Screenshots ==

== Changelog ==

= 0.2.0 =
* New: settings to choose which REST API routes visitors can use, in the "Secure Defaults" menu.

= 0.1.1 =
* New: `secure_defaults_public_rest_routes` filter to allow REST API routes for anonymous visitors.
* Fixed: the REST API restriction blocked the consent features of Complianz for visitors.

= 0.1.0 =
* New: two-factor authentication with Google Authenticator or any TOTP app. Mandatory for administrators and editors after 7 days.
* New: limit of failed logins per user and IP address, with support for Cloudflare and trusted proxies.
* New: "Secure Defaults" menu with the settings of both features.
* New: optional filter to disable author archives.
* Changed: application passwords are turned off for the roles that must use two-factor authentication.
* Changed: the users REST endpoints are only hidden from anonymous visitors, so the block editor works in full.
* Fixed: filters added in a theme's functions.php had no effect.
* Fixed: usernames could be discovered through author queries, the users sitemap, and login and lost password errors.
* Fixed: HTML from untrusted oEmbed providers was not sanitised.

= 0.0.1 =
* Initial release.

== Upgrade Notice ==

= 0.2.0 =
Choose the public REST API routes from the "Secure Defaults" menu.

= 0.1.1 =
Fixes the consent features of Complianz for visitors who are not logged in.

= 0.1.0 =
Administrators and editors will have 7 days to set up two-factor authentication. Their application passwords stop working.

= 0.0.1 =
Initial release.
