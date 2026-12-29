<?php

declare(strict_types=1);

namespace Sritterkh\LaravelOpenId;

/**
 * The messages of the package for users, translated (lang/<locale>/messages.php, publishable as "openid-lang").
 */
final class Messages
{
    private function __construct() {}

    public static function get(string $key): string
    {
        $text = __('openid::messages.' . $key);

        return \is_string($text) ? $text : $key;
    }
}
