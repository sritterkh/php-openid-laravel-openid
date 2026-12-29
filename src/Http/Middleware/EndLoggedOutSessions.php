<?php

declare(strict_types=1);

namespace Sritterkh\LaravelOpenId\Http\Middleware;

use Closure;
use Illuminate\Auth\AuthManager;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Http\Request;
use Psr\Log\LoggerInterface;
use Sritterkh\IntegrationKit\Logout\SessionRevocations;
use Sritterkh\LaravelOpenId\Auth\OpenIdSession;
use Symfony\Component\HttpFoundation\Response;

/**
 * Ends logins whose provider session was logged out by back- or front-channel logout: the user is logged out of the
 * guard and the session is invalidated. Added to the middleware group "web" (openid.session_revocations.middleware).
 */
final readonly class EndLoggedOutSessions
{
    public function __construct(
        private SessionRevocations $revocations,
        private AuthManager $auth,
        private LoggerInterface $logger,
    ) {}

    /**
     * @param Closure(Request): Response $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        $login = OpenIdSession::get($request);
        if ($login !== null && $this->revocations->isRevoked($login['issuer'], $login['subject'], $login['sid'], $login['login_time'])) {
            $guard = $this->auth->guard($login['guard']);
            if ($guard instanceof StatefulGuard) {
                $guard->logout();
            }
            $request->session()->invalidate();
            $request->session()->regenerateToken();
            $this->logger->info('Ended a login with provider "{provider}": the provider session was logged out.', ['provider' => $login['provider']]);
        }

        return $next($request);
    }
}
