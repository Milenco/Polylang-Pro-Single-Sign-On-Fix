# Polylang Pro Single-Sign-On Fix

Fixes cross-domain **preview SSO** for [Polylang Pro](https://polylang.pro/) when using separate language domains (`force_lang=3`).

## The Problem

Polylang Pro's built-in SSO only triggers on **language switches**. When a user is logged in on the main domain (e.g. `example.nl`) and opens a preview URL on a secondary domain (e.g. `example.com`), there is no language switch — SSO never fires — and the preview returns a **404**.

This is because Polylang's `pll_xdata_check` compares the `pll_language` cookie against the current domain's language. If there's no mismatch, it returns an empty response and the SSO chain (`pll_xdata_check` → `pll_xdata_get` → `pll_xdata_set`) never executes.

## The Solution

This plugin adds an **SSO bounce chain** that bypasses Polylang's language-switch requirement:

```
.com/preview (not logged in)
  → .nl/admin-ajax.php?action=polylang_sso_fix_bounce (logged in here)
    → creates a Polylang-compatible xdata session in wp_options
    → .com/admin-ajax.php?action=pll_xdata_set&key=... (Polylang logs the user in)
      → .com/preview (now authenticated ✓)
```

## Requirements

- WordPress 6.2+
- PHP 8.3+
- [Polylang Pro](https://polylang.pro/) with separate domains enabled (`force_lang=3`)
- Both domains must share the **same WordPress database** (standard Polylang Pro multi-domain setup)

## Installation

1. Download or clone this repository into `wp-content/plugins/polylang-sso-fix/`
2. Activate the plugin in WordPress admin

## Configuration

No configuration needed. The plugin reads your Polylang domain settings automatically.

### Debug Logging

Add this to `wp-config.php` to enable debug logging:

```php
define( 'PLL_SSO_FIX_DEBUG', true );
```

Log entries appear in your PHP error log prefixed with `[Polylang SSO Fix]`.

## How It Works

The plugin hooks into four WordPress actions/filters:

| Hook | Purpose |
|---|---|
| `allowed_redirect_hosts` | Adds Polylang language domains so `wp_safe_redirect()` allows cross-domain bounces |
| `template_redirect` | Detects preview requests on secondary domains and initiates the bounce |
| `wp_ajax_polylang_sso_fix_bounce` | Creates the xdata session on the main domain and redirects to `pll_xdata_set` |
| `wp_ajax_nopriv_polylang_sso_fix_bounce` | Redirects unauthenticated users to the login page first |

### Security

- **HMAC token verification** — Bounce URLs are signed with `wp_hash()` (WordPress salts) and verified on the receiving end. Works cross-domain because both domains share the same database/salts.
- **5-minute TTL** — Tokens and xdata sessions expire after 5 minutes.
- **Domain validation** — Redirect targets are validated against known Polylang language domains only.
- **`wp_safe_redirect()`** — All redirects use the safe variant that checks `allowed_redirect_hosts`.
- **Stale session cleanup** — Orphaned `pll_xdata_` entries in `wp_options` are automatically cleaned up.

## Related WordPress Core Tickets

This plugin exists because WordPress core does not natively handle cross-domain authentication well:

- **[#55440](https://core.trac.wordpress.org/ticket/55440)** — *SameSite cookie attribute support* — WordPress does not set `SameSite=None` on auth cookies, which blocks cross-domain XHR with credentials in modern browsers.
- **[#37000](https://core.trac.wordpress.org/ticket/37000)** — *Allow `SameSite` cookie flag to be set* — Long-standing request for SameSite support in WordPress's cookie handling.

## Credits

Inspired by [ikovacic/polylang-pro-sso-fix](https://github.com/ikovacic/polylang-pro-sso-fix) by Igor Kovacic, which took a SameSite=None cookie approach. This plugin takes a different approach (SSO bounce) that doesn't require modifying cookie attributes.

## License

GPLv2 or later — same as WordPress.