<?php

declare(strict_types=1);

use Sritterkh\LaravelOpenId\Auth\EloquentUserResolver;

return [
    /*
     * The guard users are signed in with; null is the default guard (auth.defaults.guard). A provider can name its
     * own guard, e.g. for an administration area with a separate user model.
     */
    'guard' => env('OPENID_GUARD'),

    // Whether the login is remembered beyond the session ("remember me").
    'remember' => false,

    /*
     * Finds, links and creates the user of a login. The default works with the Eloquent user provider of the guard
     * and the table openid_identities; implement Sritterkh\LaravelOpenId\Auth\UserResolver for anything else.
     */
    'user_resolver' => EloquentUserResolver::class,

    // Container binding of a PSR-18 HTTP client for the requests to the providers; null: Guzzle.
    'http_client' => null,

    // Cache store for metadata, keys and request objects; null: the default store.
    'cache_store' => env('OPENID_CACHE_STORE'),

    // Log channel; null: the default channel. Tokens, codes and secrets are never logged.
    'log_channel' => env('OPENID_LOG_CHANNEL'),

    /*
     * Back- and front-channel logout: the provider reports ended sessions, and the logins bound to them end with
     * their next request (middleware added to the group "web"). The store must outlive deployments, or logouts are
     * forgotten; the retention (seconds) must cover the longest lifetime of a login.
     */
    'session_revocations' => [
        'middleware' => true,
        'cache_store' => env('OPENID_REVOCATION_STORE'),
        'retention' => 30 * 86400,
    ],

    'routes' => [
        'enabled' => true,
        'prefix' => 'openid',
        'middleware' => ['web'],
    ],

    'redirects' => [
        // After the login, unless the user was on the way to another page of the application.
        'login' => '/',
        // After a failed login, with the message in the error bag ("openid"); null: the route "login" or "/".
        'failure' => null,
        // After the logout.
        'logout' => '/',
    ],

    /*
     * The OpenID Providers, by identifier (part of the URLs: /openid/<identifier>/callback). Everything except the
     * keys below "title" is the array schema of sritterkh/openid-connect: client authentication, scopes, security
     * profiles, signed request objects, DPoP, mutual TLS. Secrets may be plain values (from env()) or references
     * ("env://NAME", "file:///path").
     *
     * Per provider (all optional):
     *   'title'              => 'Company account'                 label of the login button
     *   'guard'              => 'admin'                           guard of the users of this provider
     *   'logout_at_provider' => true                              RP-initiated logout when users log out
     *   'access'             => ['match' => 'any', 'rules' => [['claim' => 'groups', 'value' => 'staff']]]
     *   'users'              => [
     *       'create' => true,                                     create users unknown to the application
     *       'link_by_verified_email' => false,                    link existing users with the same verified address
     *       'attributes' => ['name' => 'name', 'email' => 'email'],  column => claim, set on creation
     *       'update_attributes' => true,                          update them at every login
     *   ]
     */
    'providers' => array_filter([
        // A provider from the environment, enough for the common case.
        'default' => env('OPENID_ISSUER') === null ? null : [
            'title' => env('OPENID_TITLE', 'Single sign-on'),
            'issuer' => env('OPENID_ISSUER'),
            'client' => [
                'id' => env('OPENID_CLIENT_ID'),
                'authentication' => array_filter(['method' => 'auto', 'secret' => env('OPENID_CLIENT_SECRET')], static fn(mixed $value): bool => is_string($value) && $value !== ''),
            ],
            'scopes' => ['profile', 'email'],
        ],
    ], static fn(mixed $provider): bool => $provider !== null),
];
