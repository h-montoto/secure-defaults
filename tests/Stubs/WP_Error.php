<?php

declare(strict_types=1);

/** Minimal stand-in for the WordPress core class. */
class WP_Error
{
    /** @var array<string, string> */
    private array $errors = [];

    public function __construct(string $code = '', string $message = '')
    {
        if ('' !== $code) {
            $this->add($code, $message);
        }
    }

    public function add(string $code, string $message): void
    {
        $this->errors[$code] = $message;
    }

    public function remove(string $code): void
    {
        unset($this->errors[$code]);
    }

    public function has_errors(): bool
    {
        return [] !== $this->errors;
    }

    /** @return list<string> */
    public function get_error_codes(): array
    {
        return array_keys($this->errors);
    }

    public function get_error_code(): string
    {
        return $this->get_error_codes()[0] ?? '';
    }
}
