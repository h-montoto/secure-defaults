<?php

declare(strict_types=1);

namespace SecureDefaults\Utils;

defined('ABSPATH') || exit;

/**
 * Lists that settings forms send as text and code provides as arrays.
 */
final class TextList
{
    /**
     * Items as written, valid or not, separated by whitespace or commas.
     *
     * @param mixed $list
     * @return list<string>
     */
    public static function parse($list): array
    {
        $items = is_string($list) ? preg_split('/[\s,]+/', $list) : $list;

        return array_values(array_filter((array) $items, static fn ($item): bool => is_string($item) && '' !== $item));
    }
}
