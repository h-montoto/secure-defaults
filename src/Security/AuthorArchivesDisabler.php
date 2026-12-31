<?php

declare(strict_types=1);

namespace SecureDefaults\Security;

defined('ABSPATH') || exit;

use SecureDefaults\Core\Module;

/**
 * Redirects author archives (/author/name/) to the home page for anonymous visitors.
 */
final class AuthorArchivesDisabler implements Module
{
    public function register(): void
    {
        add_action('template_redirect', [$this, 'redirectAuthorArchives'], 1);
    }

    public function redirectAuthorArchives(): void
    {
        // The query var also covers unknown authors: a 404 there would reveal which names exist
        if (is_user_logged_in() || (!is_author() && '' === (string) get_query_var('author_name'))) {
            return;
        }

        // Temporary, so browsers do not cache it once the visitor logs in or the feature is disabled
        wp_safe_redirect(home_url('/'), 302);
        exit;
    }
}
