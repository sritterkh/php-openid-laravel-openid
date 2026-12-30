# Changelog

All notable changes to `sritterkh/laravel-openid` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.3.0] - 2026-12-30

### Fixed

- Keys and passphrases given as values (e.g. from `env()`) also work in `extensions.jar`, `extensions.dpop` and
  `openid_connect.id_token_decryption`, not only in `client.authentication`.

## [1.2.0] - 2026-12-29

First release.

### Added

- Package for Laravel 13 with an auto-discovered service provider; providers in `config/openid.php` in the
  array schema of `sritterkh/openid-connect`, one provider from the environment out of the box; Guzzle, cache store,
  clock and log channel of the application.
- Routes for login, callback (also as cross-site POST), third-party initiated login, logout, return from logout and
  request objects by reference; transactions in an encrypted cookie bound to the browser; open redirect protection.
- Login with the session guard (per provider configurable), access conditions on claims, users of the Eloquent user
  provider linked by issuer and subject (table `openid_identities`, trait `HasOpenIdIdentities`), optionally linked
  by verified e-mail address and created at the first login; own resolvers via `UserResolver`; event
  `OpenIdAuthenticated`.
- RP-initiated logout at the provider (`ProviderLogout`, route `openid.logout`).
- Command `openid:assess`: URLs to register, security grade and findings, `--min-grade` for pipelines.
- Messages in English and German.
- Claims from one source in access conditions, mappings and the user identifier: `id_token:…`, `userinfo:…` and
  `access_token:…` (access tokens issued as JWT, read automatically when referenced), nested claims with dots, e.g.
  `access_token:realm_access.roles`.
- Back-channel and front-channel logout: routes `openid.backchannel-logout` and `openid.frontchannel-logout`; the
  middleware `EndLoggedOutSessions` (added to the group `web`) ends logins bound to a logged-out provider session, or
  all logins of a user up to a logout without `sid`; logouts are kept in a cache store (`session_revocations`). The
  assess command lists both URLs.
