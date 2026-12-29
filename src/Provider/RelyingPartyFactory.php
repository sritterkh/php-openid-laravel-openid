<?php

declare(strict_types=1);

namespace Sritterkh\LaravelOpenId\Provider;

use Illuminate\Contracts\Routing\UrlGenerator;
use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OAuth\Http\Environment;
use Sritterkh\OAuth\Jar\CacheRequestObjectPublisher;
use Sritterkh\OpenIdConnect\RelyingParty;

/**
 * Creates the relying party of a provider with the URLs of the application (routes of the package).
 */
final class RelyingPartyFactory
{
    public const string ROUTE_LOGIN = 'openid.login';
    public const string ROUTE_CALLBACK = 'openid.callback';
    public const string ROUTE_INITIATE = 'openid.initiate';
    public const string ROUTE_LOGGED_OUT = 'openid.logged-out';
    public const string ROUTE_REQUEST_OBJECT = 'openid.request-object';
    public const string ROUTE_BACK_CHANNEL_LOGOUT = 'openid.backchannel-logout';
    public const string ROUTE_FRONT_CHANNEL_LOGOUT = 'openid.frontchannel-logout';

    /** @var array<string, RelyingParty> */
    private array $relyingParties = [];

    public function __construct(
        public readonly Environment $environment,
        private readonly UrlGenerator $urls,
    ) {}

    /**
     * @throws OAuthException
     */
    public function create(Provider $provider): RelyingParty
    {
        return $this->relyingParties[$provider->identifier] ??= RelyingParty::create(
            $provider->relyingPartyConfiguration($this->redirectUri($provider), $this->postLogoutRedirectUri($provider), $this->requestObjects($provider)),
            $this->environment,
        );
    }

    public function redirectUri(Provider $provider): string
    {
        return $this->urls->route(self::ROUTE_CALLBACK, ['provider' => $provider->identifier]);
    }

    public function postLogoutRedirectUri(Provider $provider): string
    {
        return $this->urls->route(self::ROUTE_LOGGED_OUT, ['provider' => $provider->identifier]);
    }

    /**
     * The URLs to register at the provider.
     *
     * @return array<string, string>
     */
    public function registration(Provider $provider): array
    {
        return [
            'redirect_uris' => $this->redirectUri($provider),
            'post_logout_redirect_uris' => $this->postLogoutRedirectUri($provider),
            'initiate_login_uri' => $this->urls->route(self::ROUTE_INITIATE, ['provider' => $provider->identifier]),
            'backchannel_logout_uri' => $this->urls->route(self::ROUTE_BACK_CHANNEL_LOGOUT, ['provider' => $provider->identifier]),
            'frontchannel_logout_uri' => $this->urls->route(self::ROUTE_FRONT_CHANNEL_LOGOUT, ['provider' => $provider->identifier]),
        ];
    }

    /**
     * Request objects passed by reference: kept in the cache until they expire, served by the route
     * {@see self::ROUTE_REQUEST_OBJECT}.
     */
    public function requestObjects(Provider $provider): CacheRequestObjectPublisher
    {
        $url = $this->urls->route(self::ROUTE_REQUEST_OBJECT, ['provider' => $provider->identifier, 'id' => 'ID']);

        return new CacheRequestObjectPublisher($this->environment->cache, substr($url, 0, -2), $this->environment->clock);
    }
}
