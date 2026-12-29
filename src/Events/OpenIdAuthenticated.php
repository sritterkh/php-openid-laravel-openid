<?php

declare(strict_types=1);

namespace Sritterkh\LaravelOpenId\Events;

use Illuminate\Contracts\Auth\Authenticatable;
use Sritterkh\LaravelOpenId\Auth\OpenIdLogin;

/**
 * A user signed in with an OpenID Provider, after the login of the guard. Listeners can e.g. synchronise roles or
 * permissions from the claims ({@see OpenIdLogin::claims()}).
 */
final readonly class OpenIdAuthenticated
{
    public function __construct(
        public Authenticatable $user,
        public OpenIdLogin $login,
    ) {}
}
