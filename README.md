# OpenID Connect for Laravel

OpenID Connect login for Laravel 13.

[![CI](https://github.com/sritterkh/php-openid/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sritterkh/php-openid/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Part of [php-openid](https://github.com/sritterkh/php-openid). Built on
[`sritterkh/openid-connect`](https://github.com/sritterkh/php-openid-openid-connect): PKCE, issuer identification
(RFC 9207), pushed authorization requests and full ID token validation are always on. Security profiles (OAuth 2.1,
FAPI 2.0), signed request objects, DPoP and mutual TLS each need one configuration entry.

Laravel 12 is not supported: it requires `brick/math` below 0.15, the JOSE library (`web-token/jwt-library` 5) 0.18
or later.

> [!NOTE]
> This is a read-only split of the php-openid monorepository. Please open issues and pull requests
> [there](https://github.com/sritterkh/php-openid).

## Installation

```bash
composer require sritterkh/laravel-openid
php artisan vendor:publish --tag=openid-migrations
php artisan migrate
```

The service provider is discovered automatically. The migration creates `openid_identities`, which links identities
at providers (issuer and subject) to your users.

## Quick start: one provider from the environment

```dotenv
OPENID_ISSUER=https://id.example.com/realms/company
OPENID_CLIENT_ID=laravel
OPENID_CLIENT_SECRET=…
```

Register `https://your-app.example/openid/default/callback` as redirect URI at the provider, then link to the login:

```blade
<a href="{{ route('openid.login', ['provider' => 'default']) }}">Sign in with your company account</a>

@error('openid')
    <p role="alert">{{ $message }}</p>
@enderror
```

To start the login whenever a guest requests a protected page, point the route `login` to it:

```php
Route::get('/login', fn () => redirect()->route('openid.login', ['provider' => 'default']))->name('login');
```

After the login, users return to the page they were on the way to (`redirect()->intended()`), or to the path in
`?redirect_to=/account`. Targets outside the application are ignored.

## Configuration

```bash
php artisan vendor:publish --tag=openid-config
```

`config/openid.php` holds any number of providers. Everything except the keys of the package is the array schema of
`sritterkh/openid-connect`; the client authentication defaults to the strongest method the provider supports.

```php
'providers' => [
    'keycloak' => [
        'title' => 'Company account',
        'issuer' => 'https://id.example.com/realms/company',
        'client' => [
            'id' => 'laravel',
            'authentication' => ['method' => 'private_key_jwt', 'key' => 'file:///run/secrets/oidc-key.pem'],
        ],
        'scopes' => ['profile', 'email'],
        'profiles' => ['fapi2'],                        // optional security profiles
        'access' => [                                   // who may sign in (optional)
            'match' => 'any',
            'rules' => [['claim' => 'groups', 'value' => 'staff']],
        ],
        'users' => [
            'create' => true,                           // create users unknown to the application
            'link_by_verified_email' => false,          // link existing users with the same verified address
            'attributes' => ['name' => 'name', 'email' => 'email'],  // column => claim
            'update_attributes' => true,                // update them at every login
        ],
        'guard' => 'web',                               // optional, default: openid.guard or the default guard
        'logout_at_provider' => true,
    ],
],
```

Secrets may be plain values from `env()` or references (`env://NAME`, `file:///path`). Columns for keys, passwords,
tokens and timestamps can never be set from claims; an e-mail address the provider marks as unverified is never taken.

### Users

The default resolver uses the Eloquent user provider of the guard. It looks for the user linked to the identity, then
(if enabled) for a user with the same verified e-mail address, and otherwise creates one with a random password that is
never disclosed. Add the trait `HasOpenIdIdentities` to your user model to list or unlink identities:

```php
use Sritterkh\LaravelOpenId\Auth\HasOpenIdIdentities;

class User extends Authenticatable
{
    use HasOpenIdIdentities;
}
```

### Claims

Access conditions and attributes name claims. Claims come from the ID token and the UserInfo response combined. A prefix takes a claim from one source:
`id_token:groups`, `userinfo:groups` or `access_token:roles`. Claims of the access token are available if the provider
issues access tokens as JWT (RFC 9068), e.g. Keycloak's `access_token:realm_access.roles` or the `roles` of Microsoft
Entra ID; they are then read automatically and verified with the keys of the provider. Nested claims are addressed
with dots; a claim whose name contains dots itself (a URL) takes precedence.

```php
'access' => ['rules' => [['claim' => 'access_token:realm_access.roles', 'value' => 'laravel']]],
'users' => ['attributes' => ['name' => 'name', 'email' => 'email', 'department' => 'userinfo:department']],
```

In listeners and resolvers, `$login->claimSet()->get('access_token:roles')` resolves the same references.

For anything else, implement `Sritterkh\LaravelOpenId\Auth\UserResolver` and set `openid.user_resolver`; throw
`LoginRefused` to refuse a user with a message.

Roles and permissions are yours to map: listen to `Sritterkh\LaravelOpenId\Events\OpenIdAuthenticated`, which carries
the user and the claims.

```php
Event::listen(function (OpenIdAuthenticated $event) {
    $event->user->syncRoles(in_array('admins', $event->login->claims()['groups'] ?? [], true) ? ['admin'] : []);
});
```

### Logout

POST to the route `openid.logout` (with the CSRF token) to log out of the application and, if the provider supports
it, out of the provider (RP-initiated logout); `logout_at_provider => false` disables the latter. In your own logout
route, use `Sritterkh\LaravelOpenId\Auth\ProviderLogout::logout($request)`.

The provider can end logins too, when the user logs out elsewhere or an administrator ends the session. Register
`openid.backchannel-logout` as `backchannel_logout_uri` (Back-Channel Logout 1.0, the provider posts a signed logout
token) or `openid.frontchannel-logout` as `frontchannel_logout_uri` (Front-Channel Logout 1.0, an iframe with `iss`
and `sid`). The logout is noted, and the middleware `EndLoggedOutSessions`, added to the group `web`, logs the user
out of the guard at the next request; a logout token without `sid` ends all logins of the user made until then.

```php
'session_revocations' => [
    'middleware' => true,                              // false: add EndLoggedOutSessions yourself
    'cache_store' => env('OPENID_REVOCATION_STORE'),    // null: openid.cache_store
    'retention' => 30 * 86400,                         // at least the longest lifetime of a login
],
```

Use a store that survives deployments (database, Redis): a flushed store forgets the logouts. Logins restored by a
"remember me" cookie in a new session are not bound to a provider session and are not ended.

### Routes

| Route | Path | Purpose |
|---|---|---|
| `openid.login` | `GET /openid/{provider}/login` | starts the login (`?redirect_to=`, `?register=1` for sign-up) |
| `openid.callback` | `GET\|POST /openid/{provider}/callback` | the redirect URI; also for response mode `form_post` |
| `openid.initiate` | `GET\|POST /openid/{provider}/initiate` | third-party initiated login |
| `openid.logout` | `POST /openid/logout` | logout, also at the provider |
| `openid.logged-out` | `GET /openid/{provider}/logged-out` | the post-logout redirect URI |
| `openid.request-object` | `GET /openid/{provider}/request-object/{id}` | signed request objects by reference |
| `openid.backchannel-logout` | `POST /openid/{provider}/backchannel-logout` | back-channel logout, without CSRF token |
| `openid.frontchannel-logout` | `GET /openid/{provider}/frontchannel-logout` | front-channel logout, embedded by the provider |

Prefix and middleware are configurable (`openid.routes`). The callback has no CSRF token: the response is bound to
the browser by an encrypted transaction cookie (keys derived from `APP_KEY`), which also works when the provider
returns with a cross-site POST.

## Checking the configuration

```bash
php artisan openid:assess                 # URLs to register, security grade, findings
php artisan openid:assess --min-grade=B   # in pipelines: fails below grade B
```

## Translations

Messages are in English and German. Publish them with `php artisan vendor:publish --tag=openid-lang` to change them.

## Protocol options

The providers in `config/openid.php` take the array schema of `sritterkh/openid-connect`. Redirect and post-logout
URIs are set by the package; secrets and keys from `env()` can be given as values.

| Feature | Configuration below `openid.providers.<id>` |
|---|---|
| Client authentication | `client.authentication.method`: `auto` (the default when a `secret` or `key` is given), `client_secret_basic`, `client_secret_post`, `client_secret_jwt`, `private_key_jwt` (with `key`, `key_passphrase`, `algorithm`), `tls_client_auth`, `self_signed_tls_client_auth`, `none` |
| Mutual TLS (client certificate, certificate-bound tokens) | `extensions.mtls`: `certificate` and `key` (paths), `passphrase` |
| Pushed authorization requests | used when the provider offers them; `settings.require_pushed_authorization_requests: true` makes them mandatory |
| Signed request objects | `extensions.jar`: `key`, `key_passphrase`, `algorithm`; `by_reference: true` passes them by reference |
| DPoP | `extensions.dpop`: `required` (default `true`), `key`, `algorithm` |
| Issuer identification (RFC 9207) | automatic; `settings.require_issuer_parameter: true` also requires it from providers that don't advertise it |
| Security profiles | `profiles`: `oauth21`, `fapi2-security`, `legacy`; the baseline (RFC 9700) is always active |
| Encrypted ID tokens and UserInfo | `openid_connect.id_token_decryption`: `key`, `key_passphrase`, `algorithms`, `content_algorithms` |
| UserInfo | `openid_connect.fetch_userinfo` (default `true`) |
| Authentication age | `openid_connect.default_max_age`, `openid_connect.require_auth_time` |
| Request objects by reference | served on the route `openid.request-object`, register it as `request_uris` |
| Sign-up at the provider | `route('openid.login', ['provider' => 'keycloak', 'register' => 1])` |
| Login initiated by the provider | route `openid.initiate`, register it as `initiate_login_uri` |
| Response mode `form_post` | the callback route accepts cross-site POSTs; the transaction is kept in an encrypted cookie |

`php artisan openid:assess` lists every URL to register. All features with their specifications and conformance
tests: [features](https://sritterkh.github.io/php-openid/features/).

## License

MIT, see [LICENSE](LICENSE).
