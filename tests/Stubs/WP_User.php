<?php

declare(strict_types=1);

/** Minimal stand-in for the WordPress core class. */
class WP_User
{
    /** @param list<string> $roles */
    public function __construct(public int $ID, public array $roles = [], public string $user_registered = '2020-01-01 00:00:00')
    {
    }
}
