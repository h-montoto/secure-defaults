# Secure Defaults

A lightweight, production-ready WordPress plugin that applies opinionated security hardening as a baseline for any WordPress installation.

It works through WordPress hooks. The only data it stores is its own settings, each user's two-factor configuration and recent failed logins (with IPs and usernames hashed). All of it is removed when you uninstall it. Deactivating the plugin restores the original behaviour.

---

## Requirements

- PHP **8.0** or higher
- WordPress **6.0** or higher

---

## Installation

1. Copy the `secure-defaults/` directory into `wp-content/plugins/`.
2. Activate the plugin from **Plugins > Installed Plugins**.

That's it. Every feature is enabled by default unless noted below.

---

## What it does

### Security

| Feature | Filter to disable |
|---------|-------------------|
| Two-factor authentication with an authenticator app | `secure_defaults_two_factor_auth` |
| Limit failed logins per user and IP | `secure_defaults_login_attempt_limit` |
| Disable comments globally (all post types, REST endpoint, admin UI) | `secure_defaults_disable_comments` |
| Disable XML-RPC and pingbacks | `secure_defaults_disable_xmlrpc` |
| Restrict REST API to authenticated users, except [public routes](#public-rest-api-routes) | `secure_defaults_restrict_rest_api` |
| Hide `/wp/v2/users` REST endpoints from anonymous visitors | `secure_defaults_restrict_rest_users` |
| Prevent user enumeration (`?author=N`, users sitemap, login and lost password errors) | `secure_defaults_prevent_user_enumeration` |
| Disable file editor in wp-admin (`DISALLOW_FILE_EDIT`) | `secure_defaults_admin_hardening` |
| Remove dashboard widgets (Recent Comments, WP Events & News) | `secure_defaults_admin_hardening` |

**Optional, off by default:** redirect author archives (`/author/name/`) to the home page for anonymous visitors. Themes commonly link to them, so you have to opt in:

```php
add_filter('secure_defaults_disable_author_archives', '__return_true');
```

### Cleanup

| Feature | Filter to disable |
|---------|-------------------|
| Remove RSD, WLW, generator, shortlink, REST link from `<head>` | `secure_defaults_clean_head` |
| Remove WP version from RSS feeds (`the_generator`) | `secure_defaults_clean_head` |
| Disable emoji scripts, styles, and DNS prefetch | `secure_defaults_disable_emojis` |
| Disable oEmbed scripts, rewrite rules, and REST route | `secure_defaults_disable_embeds` |

---

## Two-factor authentication

Works with Google Authenticator and any other TOTP app (Authy, 1Password, Microsoft Authenticator...). The QR code is drawn in the browser: no data is sent to external services.

- **Who**: any user can enable it under **Profile > Two-factor authentication** (**Users** for administrators). It is mandatory for administrators and editors, who have 7 days to set it up. After that, they must do it to log in.
- **Settings**: the **Secure Defaults** menu in wp-admin sets the mandatory roles and the number of days.
- **Recovery codes**: 10 single-use codes, shown when 2FA is enabled.
- **Wrong codes**: 5 failures lock the second step for 15 minutes and notify the user by email.
- **Application passwords**: turned off for the mandatory roles, because they skip the second factor. **Existing integrations that use them with those accounts will stop working.**

Code overrides the settings page:

```php
add_filter('secure_defaults_2fa_required_roles', fn () => ['administrator']);
add_filter('secure_defaults_2fa_grace_days', fn () => 14);

// Allow application passwords for one integration account
add_filter('secure_defaults_2fa_allow_application_passwords', fn ($allow, $user) => 'integration' === $user->user_login, 10, 2);
```

### If someone loses their phone

1. Log in with a recovery code.
2. Or ask an administrator to reset it from **Users > Edit**.
3. Or use WP-CLI: `wp secure-defaults 2fa reset <user>`.
4. As a last resort, add `define('SECURE_DEFAULTS_DISABLE_2FA', true);` to `wp-config.php`, and remove it afterwards.

Secrets are encrypted with the WordPress salts. If you change the salts in `wp-config.php`, app codes stop working: use a recovery code and set 2FA up again.

Logins that do not go through `wp_signon()`, such as some magic-link or SSO plugins, are not covered.

---

## Login attempt limit

| Limit | Default |
|-------|---------|
| Failures with the same username from the same IP | 5 |
| Failures from the same IP, adding up all usernames | 20 |
| Time locked | 15 minutes |

Change them in the **Secure Defaults** menu, or by code:

```php
add_filter('secure_defaults_login_attempt_limit_settings', function (array $settings): array {
    $settings['max_per_ip'] = 50;
    return $settings;
});
```

Unlock with WP-CLI: `wp secure-defaults login unlock --ip=<ip>`, `--username=<username>` or `--all`.

The answer is the same whether or not the account exists. Accounts are never locked as a whole, because anyone could then keep their owner out. This means that the limit does little against attacks from many IPs: two-factor authentication is the protection there. IPv6 addresses are grouped by /64.

### Behind Cloudflare or a reverse proxy

| Your site | What to do |
|-----------|------------|
| No proxy | Nothing |
| Cloudflare | Nothing: its addresses are recognised |
| Another proxy, and the web server restores the visitor's IP (`mod_remoteip`, `ngx_http_realip_module`) | Nothing |
| Another proxy, without restoring the IP (also between Cloudflare and WordPress) | Add the proxy's address to **Trusted proxies** in the **Secure Defaults** menu |

The menu shows the IP address detected for you, and warns if there seems to be a proxy that is not configured. Until you add it, its visitors share an address and **could lock each other out**.

Proxy headers are ignored unless the connection comes from Cloudflare or a trusted proxy, because anyone can forge them. Trusted proxies must send `X-Forwarded-For`. For anything else, provide the address by code:

```php
add_filter('secure_defaults_client_ip', fn (string $ip): string => my_visitor_ip() ?? $ip);
```

---

## Configuration

Every feature can be toggled via a WordPress filter. Add the relevant code to your theme's `functions.php` or a site-specific plugin.

### Disable a single feature

```php
// Do not limit failed logins
add_filter('secure_defaults_login_attempt_limit', '__return_false');

// Turn two-factor authentication off
add_filter('secure_defaults_two_factor_auth', '__return_false');

// Keep comments enabled
add_filter('secure_defaults_disable_comments', '__return_false');

// Keep XML-RPC enabled
add_filter('secure_defaults_disable_xmlrpc', '__return_false');

// Allow public REST API access (to open only some routes, see "Public REST API routes")
add_filter('secure_defaults_restrict_rest_api', '__return_false');

// Keep /wp/v2/users endpoint available
add_filter('secure_defaults_restrict_rest_users', '__return_false');

// Allow author enumeration
add_filter('secure_defaults_prevent_user_enumeration', '__return_false');

// Allow file editing in wp-admin
add_filter('secure_defaults_admin_hardening', '__return_false');

// Keep full <head> output
add_filter('secure_defaults_clean_head', '__return_false');

// Keep emoji support
add_filter('secure_defaults_disable_emojis', '__return_false');

// Keep oEmbed support
add_filter('secure_defaults_disable_embeds', '__return_false');
```

### Public REST API routes

Some plugins need the REST API for visitors who are not logged in. The routes that Complianz uses for its cookie banner, consent, privacy requests and website scan are allowed by default. Manage them under **REST API** in the **Secure Defaults** menu: turn the Complianz ones off, or add the ones your site needs, exactly or with a trailing `/*` for everything below a path.

Code overrides the settings page:

```php
add_filter('secure_defaults_public_rest_routes', function (array $routes): array {
    $routes[] = '/my-forms/v1/submit';
    $routes[] = '/my-shop/v1/cart/*';

    return $routes;
});
```

A blocked route answers with a 401 status and the `rest_not_authorized` code. Allowed routes still apply their own permission checks.

### Disable everything (use as a conditional baseline)

```php
$features = [
    'two_factor_auth',
    'login_attempt_limit',
    'disable_comments',
    'disable_xmlrpc',
    'restrict_rest_api',
    'restrict_rest_users',
    'prevent_user_enumeration',
    'admin_hardening',
    'clean_head',
    'disable_emojis',
    'disable_embeds',
];

foreach ($features as $feature) {
    add_filter("secure_defaults_{$feature}", '__return_false');
}
```

---

## What it does NOT do automatically

These require server-level configuration and are intentionally outside the scope of a PHP plugin:

- **Block `wp-comments-post.php`** directly (recommended via `.htaccess` or nginx):
  ```nginx
  location = /wp-comments-post.php { deny all; }
  ```

- **Block `xmlrpc.php`** at the web server level:
  ```nginx
  location = /xmlrpc.php { deny all; }
  ```

- **Security response headers** (Content-Security-Policy, X-Frame-Options, etc.) — set these in your web server config or a dedicated header plugin.

---

## Safety guarantees

- **REST API**: Logged-in users (including the Gutenberg block editor) are never blocked. The restriction only applies to unauthenticated requests outside the public routes. Explicit authentication from other plugins (Application Passwords, OAuth) is respected.
- **DISALLOW_FILE_EDIT**: Checked with `defined()` before defining — safe if already set in `wp-config.php`.
- **Deactivation**: Restores WordPress defaults immediately, including password-only logins. Two-factor data is kept until you uninstall the plugin.
- **Lost password**: The form always answers that the email was sent. If the mail server fails, visitors no longer see it: check your mail logs.
- **Author archives**: Public `/author/name/` archives keep working by default; only unauthenticated `?author=N` probing is blocked.

---

## Development

```bash
composer install
composer test
```

---

## License

GPL-2.0-or-later — see [https://www.gnu.org/licenses/gpl-2.0.html](https://www.gnu.org/licenses/gpl-2.0.html)
