<?php

declare(strict_types=1);

/** Minimal stand-in for the WordPress core class. */
class WP_Error
{
    /** @param mixed $data */
    public function __construct(private string $code = '', private string $message = '', private $data = null)
    {
    }

    public function get_error_code(): string
    {
        return $this->code;
    }

    public function get_error_message(): string
    {
        return $this->message;
    }

    /** @return mixed */
    public function get_error_data()
    {
        return $this->data;
    }
}
