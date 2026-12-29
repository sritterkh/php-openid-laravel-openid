<?php

declare(strict_types=1);

namespace Sritterkh\LaravelOpenId\Auth;

use Illuminate\Contracts\Auth\Authenticatable;

/**
 * Finds, links or creates the user of a validated login (configuration "openid.user_resolver").
 */
interface UserResolver
{
    /**
     * @throws LoginRefused if the user may not sign in; its message is shown to the user
     */
    public function resolve(OpenIdLogin $login): Authenticatable;
}
