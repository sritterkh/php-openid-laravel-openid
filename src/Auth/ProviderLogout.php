<?php

declare(strict_types=1);

namespace Sritterkh\LaravelOpenId\Auth;

use Illuminate\Auth\AuthManager;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Psr\Log\LoggerInterface;
use Sritterkh\IntegrationKit\Http\TargetPath;
use Sritterkh\LaravelOpenId\Http\TransactionCookies;
use Sritterkh\LaravelOpenId\Provider\ProviderRegistry;
use Sritterkh\LaravelOpenId\Provider\RelyingPartyFactory;
use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OpenIdConnect\Logout\LogoutRequest;

/**
 * Logs the user out of the application and, for users who signed in with a provider that supports it, out of the
 * provider (OpenID Connect RP-Initiated Logout 1.0). Use it in your own logout route, or POST to the route
 * "openid.logout".
 */
final readonly class ProviderLogout
{
    public function __construct(
        private ProviderRegistry $providers,
        private RelyingPartyFactory $relyingParties,
        private TransactionCookies $cookies,
        private AuthManager $auth,
        private LoggerInterface $logger,
        private string $defaultTarget = '/',
    ) {}

    /**
     * @param string|null $target path of the application after the logout
     */
    public function logout(Request $request, ?string $target = null): RedirectResponse
    {
        $login = OpenIdSession::get($request);
        $guard = $this->auth->guard($login['guard'] ?? null);
        if ($guard instanceof StatefulGuard) {
            $guard->logout();
        }
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        $target = TargetPath::sanitize($target) ?? $this->defaultTarget;
        $redirect = $login !== null ? $this->startAtProvider($login) : null;
        if ($redirect === null) {
            return new RedirectResponse($target);
        }

        $response = new RedirectResponse($redirect['url']);
        if ($redirect['state'] !== null) {
            $this->cookies->writeLogout(['state' => $redirect['state'], 'target' => $target], $request, $response);
        }

        return $response;
    }

    /**
     * @param array{guard: string, provider: string, id_token: string, issuer: string, subject: string, sid: string|null} $login
     *
     * @return array{url: string, state: string|null}|null
     */
    private function startAtProvider(array $login): ?array
    {
        try {
            $provider = $this->providers->find($login['provider']);
            if ($provider === null || !$provider->logoutAtProvider) {
                return null;
            }
            $logout = $this->relyingParties->create($provider)->logout();
            if (!$logout->isSupported()) {
                return null;
            }
            $redirect = $logout->start(new LogoutRequest($login['id_token'], $this->relyingParties->postLogoutRedirectUri($provider)));
        } catch (OAuthException $exception) {
            $this->logger->warning('The logout at provider "{provider}" cannot be started: {message}', ['provider' => $login['provider'], 'message' => $exception->getMessage()]);

            return null;
        }

        return ['url' => $redirect->url, 'state' => $redirect->state];
    }
}
