<?php

declare(strict_types=1);

namespace Sritterkh\LaravelOpenId\Http;

use Illuminate\Http\Request;
use Psr\Clock\ClockInterface;
use SensitiveParameter;
use Sritterkh\IntegrationKit\Crypto\SecretBox;
use Sritterkh\IntegrationKit\Http\StateCookie;
use Sritterkh\IntegrationKit\Http\TransactionCookie;
use Symfony\Component\HttpFoundation\Response;

/**
 * Pending authorization transactions in an encrypted cookie bound to the browser, and the state of an RP-initiated
 * logout. A cookie instead of the session: the provider may return with a cross-site POST (response mode
 * "form_post"), which carries no SameSite=Lax session cookie. The keys are derived from the application key; the
 * cookies are excluded from Laravel's cookie encryption, they are encrypted already.
 */
final class TransactionCookies
{
    public const string TRANSACTIONS = 'laravel_openid_tx';
    public const string LOGOUT = 'laravel_openid_logout';
    public const int MAX_PENDING = 3;

    private readonly SecretBox $transactions;
    private readonly SecretBox $logout;

    public function __construct(#[SensitiveParameter] string $secret, private readonly ClockInterface $clock)
    {
        $this->transactions = new SecretBox($secret, 'transactions', 'laravel-openid-tx:', 'laravel_openid', 'The cookie cannot be decrypted; was the application key changed?');
        $this->logout = new SecretBox($secret, 'logout', 'laravel-openid-logout:', 'laravel_openid', 'The cookie cannot be decrypted; was the application key changed?');
    }

    public function transactions(Request $request): TransactionCookie
    {
        $value = $request->cookies->get(self::TRANSACTIONS);

        return new TransactionCookie(self::TRANSACTIONS, $this->transactions, self::MAX_PENDING)->load(\is_string($value) ? $value : null, $this->now());
    }

    /**
     * Writes the transaction cookie if transactions were added or taken.
     */
    public function applyTransactions(TransactionCookie $cookie, Request $request, Response $response): Response
    {
        $header = $cookie->header($request->isSecure());
        if ($header !== null) {
            $response->headers->set('Set-Cookie', $header, false);
        }

        return $response;
    }

    /**
     * @return array<string, string>|null state and target of the logout
     */
    public function readLogout(Request $request): ?array
    {
        $value = $request->cookies->get(self::LOGOUT);

        return $this->logoutCookie()->read(\is_string($value) ? $value : null, $this->now());
    }

    /**
     * @param array<string, string> $data
     */
    public function writeLogout(array $data, Request $request, Response $response): Response
    {
        $response->headers->set('Set-Cookie', $this->logoutCookie()->header($data, $this->now(), $request->isSecure()), false);

        return $response;
    }

    public function clearLogout(Request $request, Response $response): Response
    {
        $response->headers->set('Set-Cookie', $this->logoutCookie()->clearHeader($request->isSecure()), false);

        return $response;
    }

    private function logoutCookie(): StateCookie
    {
        return new StateCookie(self::LOGOUT, $this->logout);
    }

    private function now(): int
    {
        return $this->clock->now()->getTimestamp();
    }
}
