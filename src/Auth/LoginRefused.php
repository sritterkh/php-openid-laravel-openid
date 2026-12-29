<?php

declare(strict_types=1);

namespace Sritterkh\LaravelOpenId\Auth;

use RuntimeException;
use Sritterkh\LaravelOpenId\Messages;

/**
 * The login was valid, but the user may not sign in to the application. The message is shown to the user; keep it
 * free of internal details.
 */
final class LoginRefused extends RuntimeException
{
    public static function notLinked(): self
    {
        return new self(Messages::get('not_linked'));
    }

    public static function accessDenied(): self
    {
        return new self(Messages::get('access_denied'));
    }
}
