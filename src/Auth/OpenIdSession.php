<?php

declare(strict_types=1);

namespace Sritterkh\LaravelOpenId\Auth;

use Illuminate\Http\Request;

/**
 * The login with a provider in the session of the application: guard, provider, ID token (for the logout at the
 * provider), issuer, subject and session ID at the provider.
 */
final class OpenIdSession
{
    public const string KEY = 'openid.login';

    private function __construct() {}

    /**
     * @param int $loginTime Unix time of the login, compared with back-channel logouts of all sessions of the user
     */
    public static function put(Request $request, OpenIdLogin $login, int $loginTime): void
    {
        $request->session()->put(self::KEY, [
            'guard' => $login->guard,
            'provider' => $login->provider->identifier,
            'id_token' => $login->result->idToken->raw,
            'issuer' => $login->issuer(),
            'subject' => $login->subject(),
            'sid' => $login->result->idToken->sessionId(),
            'login_time' => $loginTime,
        ]);
    }

    /**
     * @return array{guard: string, provider: string, id_token: string, issuer: string, subject: string, sid: string|null, login_time: int}|null
     */
    public static function get(Request $request): ?array
    {
        if (!$request->hasSession()) {
            return null;
        }
        $value = $request->session()->get(self::KEY);
        if (!\is_array($value)) {
            return null;
        }
        foreach (['guard', 'provider', 'id_token', 'issuer', 'subject'] as $key) {
            if (!\is_string($value[$key] ?? null)) {
                return null;
            }
        }

        /** @var array{guard: string, provider: string, id_token: string, issuer: string, subject: string, sid?: mixed, login_time?: mixed} $value */
        return [
            'guard' => $value['guard'],
            'provider' => $value['provider'],
            'id_token' => $value['id_token'],
            'issuer' => $value['issuer'],
            'subject' => $value['subject'],
            'sid' => \is_string($value['sid'] ?? null) ? $value['sid'] : null,
            'login_time' => \is_int($value['login_time'] ?? null) ? $value['login_time'] : 0,
        ];
    }
}
