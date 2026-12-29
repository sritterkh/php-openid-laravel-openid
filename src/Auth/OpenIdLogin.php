<?php

declare(strict_types=1);

namespace Sritterkh\LaravelOpenId\Auth;

use Sritterkh\IntegrationKit\Claims\ClaimSet;
use Sritterkh\LaravelOpenId\Provider\Provider;
use Sritterkh\OpenIdConnect\AuthenticationResult;

/**
 * A successful, validated login at a provider: passed to the user resolver and the event {@see \Sritterkh\LaravelOpenId\Events\OpenIdAuthenticated}.
 */
final readonly class OpenIdLogin
{
    public function __construct(
        public Provider $provider,
        public AuthenticationResult $result,
        public string $guard,
    ) {}

    /**
     * The claims of ID token and UserInfo response.
     *
     * @return array<string, mixed>
     */
    public function claims(): array
    {
        return $this->result->claims()->all();
    }

    /**
     * The claims by reference, including those of one source ("access_token:roles", "userinfo:department").
     */
    public function claimSet(): ClaimSet
    {
        return ClaimSet::fromResult($this->result);
    }

    public function issuer(): string
    {
        return $this->result->idToken->issuer();
    }

    public function subject(): string
    {
        return $this->result->idToken->subject();
    }
}
