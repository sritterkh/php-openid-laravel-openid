<?php

declare(strict_types=1);

namespace Sritterkh\LaravelOpenId\Http\Controllers;

use Illuminate\Auth\AuthManager;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Container\Container;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Routing\Redirector;
use Illuminate\Routing\Router;
use Psr\Log\LoggerInterface;
use Sritterkh\IntegrationKit\Claims\ClaimSet;
use Sritterkh\IntegrationKit\Http\TargetPath;
use Sritterkh\IntegrationKit\Http\TransactionCookie;
use Sritterkh\IntegrationKit\Logout\SessionRevocations;
use Sritterkh\LaravelOpenId\Auth\LoginRefused;
use Sritterkh\LaravelOpenId\Auth\OpenIdLogin;
use Sritterkh\LaravelOpenId\Auth\OpenIdSession;
use Sritterkh\LaravelOpenId\Auth\ProviderLogout;
use Sritterkh\LaravelOpenId\Auth\UserResolver;
use Sritterkh\LaravelOpenId\Events\OpenIdAuthenticated;
use Sritterkh\LaravelOpenId\Http\TransactionCookies;
use Sritterkh\LaravelOpenId\Messages;
use Sritterkh\LaravelOpenId\Provider\Provider;
use Sritterkh\LaravelOpenId\Provider\ProviderRegistry;
use Sritterkh\LaravelOpenId\Provider\RelyingPartyFactory;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Exception\ErrorCode;
use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OpenIdConnect\Exception\InvalidLogoutTokenException;
use Sritterkh\OpenIdConnect\Logout\FrontChannelLogout;
use Sritterkh\OpenIdConnect\Request\AuthenticationRequest;
use Symfony\Bridge\PsrHttpMessage\HttpMessageFactoryInterface;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\HttpKernel\Exception\ServiceUnavailableHttpException;

/**
 * The endpoints of the package: login, callback, third-party initiated login, logout, return from the logout at the
 * provider and request objects by reference.
 */
final readonly class OpenIdController
{
    /** Query or form parameter naming the page of the application after login or logout. */
    public const string TARGET_PARAMETER = 'redirect_to';

    /** Error bag key of the message of a failed login. */
    public const string ERROR_KEY = 'openid';

    public function __construct(
        private ProviderRegistry $providers,
        private RelyingPartyFactory $relyingParties,
        private TransactionCookies $cookies,
        private HttpMessageFactoryInterface $psr,
        private AuthManager $auth,
        private Repository $config,
        private Container $container,
        private Dispatcher $events,
        private Router $router,
        private Redirector $redirector,
        private LoggerInterface $logger,
        private SessionRevocations $revocations,
    ) {}

    /**
     * Starts the login: redirects to the provider. "redirect_to" names the page after the login; without it, the
     * page the user was on the way to (redirect()->intended()).
     */
    public function login(Request $request, string $provider): RedirectResponse
    {
        $provider = $this->provider($provider);
        $authenticationRequest = new AuthenticationRequest();
        if ($request->query('register') === '1') {
            $authenticationRequest = $authenticationRequest->forRegistration();
        }
        $target = TargetPath::sanitize($request->query(self::TARGET_PARAMETER));
        if ($target === null && $request->hasSession()) {
            $intended = $request->session()->get('url.intended');
            $target = \is_string($intended) ? TargetPath::sanitize(self::pathOf($intended)) : null;
        }

        return $this->start($request, $provider, $authenticationRequest, $target);
    }

    /**
     * Third-party initiated login (OpenID Connect Core 1.0, section 4): only targets of this application are
     * accepted.
     */
    public function initiate(Request $request, string $provider): RedirectResponse
    {
        $provider = $this->provider($provider);
        try {
            $login = $this->relyingParties->create($provider)->initiateLogin($this->psr->createRequest($request), [$request->getSchemeAndHttpHost() . $request->getBasePath() . '/']);
        } catch (OAuthException $exception) {
            $this->logger->notice('A third-party initiated login of provider "{provider}" was refused: {message}', ['provider' => $provider->identifier, 'message' => $exception->getMessage()]);

            throw new NotFoundHttpException('The login cannot be started.', $exception);
        }

        return $this->start($request, $provider, $login->authenticationRequest(), TargetPath::sanitize(self::pathOf($login->targetLinkUri ?? '')));
    }

    /**
     * The provider returns: validates the response (state, PKCE, issuer, ID token), checks the access conditions,
     * resolves the user and signs them in.
     */
    public function callback(Request $request, string $provider): RedirectResponse
    {
        $provider = $this->provider($provider);
        $cookie = $this->cookies->transactions($request);
        $state = $request->isMethod('POST') ? $request->request->get('state') : $request->query->get('state');
        $target = null;

        try {
            $result = $this->relyingParties->create($provider)->handleCallback($this->psr->createRequest($request), $cookie);
        } catch (OAuthException $exception) {
            $this->logger->warning('Login with provider "{provider}" failed: {message}', ['provider' => $provider->identifier, 'message' => $exception->getMessage(), 'code' => $exception->errorCode()->value]);

            return $this->failure($request, $cookie, match ($exception->errorCode()) {
                ErrorCode::AccessDenied => 'cancelled',
                ErrorCode::TransactionNotFound, ErrorCode::TransactionExpired => 'expired',
                default => 'failed',
            });
        } finally {
            $data = \is_string($state) ? $cookie->dataOf($state) : null;
            $target = TargetPath::sanitize($data['target'] ?? null);
        }
        if ($result->transaction?->redirectUri !== $this->relyingParties->redirectUri($provider)) {
            return $this->failure($request, $cookie, 'failed');
        }
        if (!$provider->access->allows(ClaimSet::fromResult($result))) {
            $this->logger->notice('Login with provider "{provider}" refused by the access conditions.', ['provider' => $provider->identifier]);

            return $this->failure($request, $cookie, 'access_denied');
        }

        $login = new OpenIdLogin($provider, $result, $this->guardName($provider));
        $guard = $this->auth->guard($login->guard);
        if (!$guard instanceof StatefulGuard) {
            throw ConfigurationException::invalid(\sprintf('The guard "%s" of provider "%s" cannot keep a login; use a session guard.', $login->guard, $provider->identifier));
        }
        try {
            $user = $this->userResolver()->resolve($login);
        } catch (LoginRefused $exception) {
            $this->logger->notice('Login with provider "{provider}" refused: {message}', ['provider' => $provider->identifier, 'message' => $exception->getMessage()]);

            return $this->withCookie($request, $cookie, $this->failureRedirect()->withErrors([self::ERROR_KEY => $exception->getMessage()]));
        }

        $guard->login($user, $this->config->get('openid.remember') === true);
        $request->session()->regenerate();
        OpenIdSession::put($request, $login, $this->now());
        $this->events->dispatch(new OpenIdAuthenticated($user, $login));

        if ($target !== null) {
            $request->session()->forget('url.intended');
            $response = new RedirectResponse($target);
        } else {
            $response = $this->redirector->intended(self::string($this->config->get('openid.redirects.login'), '/'));
        }

        return $this->withCookie($request, $cookie, $response);
    }

    /**
     * Logs out of the application and, if supported and enabled, out of the provider the user signed in with.
     */
    public function logout(Request $request, ProviderLogout $logout): RedirectResponse
    {
        return $logout->logout($request, self::string($request->input(self::TARGET_PARAMETER), ''));
    }

    /**
     * The user returns from the logout at the provider.
     */
    public function loggedOut(Request $request, string $provider): RedirectResponse
    {
        $provider = $this->provider($provider);
        $pending = $this->cookies->readLogout($request);
        $target = self::string($this->config->get('openid.redirects.logout'), '/');
        if ($pending !== null && isset($pending['state'])) {
            try {
                $this->relyingParties->create($provider)->logout()->verifyReturn($this->psr->createRequest($request), $pending['state']);
                $target = TargetPath::sanitize($pending['target'] ?? null) ?? $target;
            } catch (OAuthException) {
                $this->logger->notice('Return from the logout at provider "{provider}" with an unknown state.', ['provider' => $provider->identifier]);
            }
        }
        $response = new RedirectResponse($target);
        $this->cookies->clearLogout($request, $response);

        return $response;
    }

    /**
     * Request objects passed by reference (RFC 9101, section 5.2), fetched by the provider.
     */
    public function requestObject(string $provider, string $id): Response
    {
        $requestObject = $this->relyingParties->requestObjects($this->provider($provider))->find($id);
        if ($requestObject === null) {
            throw new NotFoundHttpException('Unknown request object.');
        }

        return new Response($requestObject, 200, ['Content-Type' => 'application/oauth-authz-req+jwt', 'Cache-Control' => 'no-store']);
    }

    /**
     * OpenID Connect Back-Channel Logout 1.0: the provider posts a logout token when a session ends; logins bound to
     * that session (or all logins of the user until now) end with their next request.
     */
    public function backChannelLogout(Request $request, string $provider): Response
    {
        $headers = ['Cache-Control' => 'no-store'];
        $context = ['provider' => $provider];
        try {
            $configuration = $this->providers->find($provider);
            if ($configuration === null) {
                return new Response('{"error":"invalid_request"}', 404, $headers + ['Content-Type' => 'application/json']);
            }
            $token = $this->relyingParties->create($configuration)->backChannelLogout()->handle($this->psr->createRequest($request));
        } catch (InvalidLogoutTokenException $exception) {
            $this->logger->warning('Rejected a back-channel logout of provider "{provider}": {message}', $context + ['message' => $exception->getMessage()]);

            return new Response('{"error":"invalid_request","error_description":"The logout token is invalid."}', 400, $headers + ['Content-Type' => 'application/json']);
        } catch (OAuthException $exception) {
            // e.g. the keys of the provider cannot be loaded: the provider may retry
            $this->logger->error('Back-channel logout of provider "{provider}" failed: {message}', $context + ['message' => $exception->getMessage()]);

            return new Response('', 503, $headers);
        }

        $this->revocations->revoke($token->issuer, $token->subject, $token->sessionId, $this->now());
        $this->logger->info('Back-channel logout of provider "{provider}".', $context);

        return new Response('', 200, $headers);
    }

    /**
     * OpenID Connect Front-Channel Logout 1.0: the provider embeds this page in an iframe; logins bound to the named
     * provider session end with their next request.
     */
    public function frontChannelLogout(Request $request, string $provider): Response
    {
        $headers = ['Content-Type' => 'text/html; charset=UTF-8'] + FrontChannelLogout::RESPONSE_HEADERS;
        $provider = $this->provider($provider);
        try {
            $logout = $this->relyingParties->create($provider)->frontChannelLogout()->handle($this->psr->createRequest($request));
        } catch (InvalidLogoutTokenException|OAuthException $exception) {
            $this->logger->warning('Rejected a front-channel logout of provider "{provider}": {message}', ['provider' => $provider->identifier, 'message' => $exception->getMessage()]);

            return new Response('', 400, $headers);
        }
        $this->revocations->revoke($logout['issuer'], null, $logout['sessionId'], $this->now());

        return new Response('<!DOCTYPE html><title>Logout</title>', 200, $headers);
    }

    private function now(): int
    {
        return $this->relyingParties->environment->clock->now()->getTimestamp();
    }

    private function start(Request $request, Provider $provider, AuthenticationRequest $authenticationRequest, ?string $target): RedirectResponse
    {
        try {
            $redirect = $this->relyingParties->create($provider)->authorize($authenticationRequest);
        } catch (OAuthException $exception) {
            $this->logger->error('Starting the login with provider "{provider}" failed: {message}', ['provider' => $provider->identifier, 'message' => $exception->getMessage(), 'exception' => $exception]);

            throw new ServiceUnavailableHttpException(null, Messages::get('unavailable'), $exception);
        }

        $cookie = $this->cookies->transactions($request);
        $cookie->saveWithData($redirect->transaction, ['target' => $target]);

        return $this->withCookie($request, $cookie, new RedirectResponse($redirect->url));
    }

    private function failure(Request $request, TransactionCookie $cookie, string $message): RedirectResponse
    {
        return $this->withCookie($request, $cookie, $this->failureRedirect()->withErrors([self::ERROR_KEY => Messages::get($message)]));
    }

    /**
     * The configured failure page, else the route "login", else the home page.
     */
    private function failureRedirect(): RedirectResponse
    {
        $path = $this->config->get('openid.redirects.failure');
        if (\is_string($path) && $path !== '') {
            return $this->redirector->to($path);
        }

        return $this->redirector->to($this->router->has('login') ? $this->redirector->getUrlGenerator()->route('login') : '/');
    }

    private function withCookie(Request $request, TransactionCookie $cookie, RedirectResponse $response): RedirectResponse
    {
        $this->cookies->applyTransactions($cookie, $request, $response);

        return $response;
    }

    private function guardName(Provider $provider): string
    {
        return $provider->guard ?? self::string($this->config->get('openid.guard'), $this->auth->getDefaultDriver());
    }

    private function userResolver(): UserResolver
    {
        $class = $this->config->get('openid.user_resolver');
        $resolver = $this->container->make(\is_string($class) && $class !== '' ? $class : UserResolver::class);

        return $resolver instanceof UserResolver ? $resolver : throw ConfigurationException::invalid('"openid.user_resolver" must name a class implementing ' . UserResolver::class . '.');
    }

    private function provider(string $identifier): Provider
    {
        try {
            return $this->providers->find($identifier) ?? throw new NotFoundHttpException('Unknown login provider.');
        } catch (OAuthException $exception) {
            $this->logger->error('The configuration of provider "{provider}" is invalid: {message}', ['provider' => $identifier, 'message' => $exception->getMessage()]);

            throw new ServiceUnavailableHttpException(null, Messages::get('unavailable'), $exception);
        }
    }

    /**
     * The path and query of a URL, e.g. the intended URL, which Laravel keeps as absolute URL.
     */
    private static function pathOf(string $url): ?string
    {
        $path = parse_url($url, \PHP_URL_PATH);
        $query = parse_url($url, \PHP_URL_QUERY);

        return \is_string($path) ? $path . (\is_string($query) ? '?' . $query : '') : null;
    }

    private static function string(mixed $value, string $default): string
    {
        return \is_string($value) && $value !== '' ? $value : $default;
    }
}
