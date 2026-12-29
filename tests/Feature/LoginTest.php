<?php

declare(strict_types=1);

namespace Sritterkh\LaravelOpenId\Tests\Feature;

use Illuminate\Contracts\Config\Repository;
use Illuminate\Foundation\Application;
use Illuminate\Support\Facades\Event;
use Orchestra\Testbench\Attributes\DefineEnvironment;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use Sritterkh\LaravelOpenId\Auth\EloquentUserResolver;
use Sritterkh\LaravelOpenId\Auth\OpenIdIdentity;
use Sritterkh\LaravelOpenId\Auth\OpenIdSession;
use Sritterkh\LaravelOpenId\Auth\ProviderLogout;
use Sritterkh\LaravelOpenId\Events\OpenIdAuthenticated;
use Sritterkh\LaravelOpenId\Http\Controllers\OpenIdController;
use Sritterkh\LaravelOpenId\Http\Middleware\EndLoggedOutSessions;
use Sritterkh\LaravelOpenId\Http\TransactionCookies;
use Sritterkh\LaravelOpenId\OpenIdServiceProvider;
use Sritterkh\LaravelOpenId\Tests\Fixtures\User;

#[CoversClass(OpenIdController::class)]
#[CoversClass(EloquentUserResolver::class)]
#[CoversClass(ProviderLogout::class)]
#[CoversClass(TransactionCookies::class)]
#[CoversClass(OpenIdSession::class)]
#[CoversClass(OpenIdServiceProvider::class)]
#[CoversClass(EndLoggedOutSessions::class)]
final class LoginTest extends TestCase
{
    #[Test]
    public function aLoginCreatesTheUserAndLinksTheIdentity(): void
    {
        Event::fake([OpenIdAuthenticated::class]);

        $this->signIn('alice')->assertRedirect('/');

        $user = User::query()->where('email', 'alice@example.org')->sole();
        self::assertSame('Alice', $user->name);
        self::assertNotNull($user->getAttribute('email_verified_at'));
        $this->assertAuthenticatedAs($user);
        $identity = $user->openIdIdentities()->sole();
        self::assertSame(['op', 'https://op.test', 'alice'], [$identity->provider, $identity->issuer, $identity->subject]);
        Event::assertDispatched(OpenIdAuthenticated::class, static fn(OpenIdAuthenticated $event): bool => $event->user === $user || $event->user->getAuthIdentifier() === $user->id);
    }

    #[Test]
    public function theNextLoginFindsTheLinkedUserAndUpdatesTheAttributes(): void
    {
        $this->signIn('alice');
        $this->browse('POST', '/openid/logout');
        $this->provider->addUser('alice', ['email' => 'alice@example.org', 'email_verified' => true, 'name' => 'Alice Liddell', 'groups' => ['members']]);

        $this->signIn('alice');

        self::assertSame('Alice Liddell', User::query()->sole()->name);
        self::assertCount(1, OpenIdIdentity::query()->get());
    }

    #[Test]
    public function protectedPagesStartTheLoginAndReturnAfterIt(): void
    {
        $this->browse('GET', '/protected')->assertRedirect('/login');
        $this->browse('GET', '/login')->assertRedirect('/openid/op/login');

        $this->signIn('alice')->assertRedirect('/protected');
        $this->browse('GET', '/protected')->assertOk()->assertSee('protected page of ');
    }

    #[Test]
    public function accessConditionsRefuseUsers(): void
    {
        $this->signIn('guest')->assertRedirect('/login')->assertSessionHasErrors(['openid' => 'Your account at the login provider does not have access to this application.']);

        $this->assertGuest();
        self::assertCount(0, User::query()->get());
    }

    #[Test]
    public function accessConditionsAndAttributesCanUseOneSource(): void
    {
        $this->provider
            ->issueJwtAccessTokens(['alice' => ['realm_access' => ['roles' => ['staff']]], 'bob' => ['realm_access' => ['roles' => []]]])
            ->addUserInfoClaims('alice', ['nickname' => 'Ally']);
        $this->config()->set('openid.providers.op.access', ['rules' => [['claim' => 'access_token:realm_access.roles', 'value' => 'staff']]]);
        $this->config()->set('openid.providers.op.users.attributes', ['name' => 'userinfo:nickname', 'email' => 'id_token:email']);

        $this->signIn('alice')->assertRedirect('/');
        self::assertSame('Ally', User::query()->sole()->name);
        $this->browse('POST', '/openid/logout');

        $this->signIn('bob')->assertSessionHasErrors(['openid' => 'Your account at the login provider does not have access to this application.']);
        $this->assertGuest();
    }

    #[Test]
    public function unknownUsersAreRefusedIfTheProviderDoesNotCreateUsers(): void
    {
        $this->config()->set('openid.providers.op.users.create', false);

        $this->signIn('alice')->assertRedirect('/login')->assertSessionHasErrors('openid');
        $this->assertGuest();
    }

    #[Test]
    public function existingUsersAreLinkedByVerifiedEmailAddressIfEnabled(): void
    {
        $this->config()->set('openid.providers.op.users', ['create' => false, 'link_by_verified_email' => true]);
        $alice = User::query()->create(['name' => 'Alice', 'email' => 'alice@example.org', 'password' => 'secret-password']);
        $bob = User::query()->create(['name' => 'Bob', 'email' => 'bob@example.org', 'password' => 'secret-password']);

        $this->signIn('alice');
        $this->assertAuthenticatedAs($alice);
        $this->browse('POST', '/openid/logout');

        // The provider does not vouch for Bob's address.
        $this->signIn('bob')->assertSessionHasErrors('openid');
        $this->assertGuest();
        self::assertCount(0, $bob->openIdIdentities()->get());
    }

    #[Test]
    public function callbacksWithoutTheTransactionAreRejected(): void
    {
        $callback = $this->provider->authorize($this->startLogin(), 'alice');
        $this->forgetCookies();

        $this->browse('GET', $callback)->assertRedirect('/login')->assertSessionHasErrors(['openid' => 'The sign-in took too long or was started in another browser. Please try again.']);
        $this->assertGuest();
    }

    #[Test]
    public function cancelledLoginsAreReported(): void
    {
        $this->browse('GET', $this->provider->deny($this->startLogin()))
            ->assertRedirect('/login')
            ->assertSessionHasErrors(['openid' => 'The sign-in was cancelled.']);
    }

    #[Test]
    public function messagesAreTranslated(): void
    {
        $this->app?->setLocale('de');

        $this->browse('GET', $this->provider->deny($this->startLogin()))->assertSessionHasErrors(['openid' => 'Die Anmeldung wurde abgebrochen.']);
    }

    #[Test]
    public function theProviderMayReturnWithACrossSitePost(): void
    {
        // CSRF protection is active outside of the "testing" environment; the transaction cookie binds the response.
        $this->app?->instance('env', 'local');
        $callback = $this->provider->authorize($this->startLogin('/home'), 'alice');
        parse_str((string) parse_url($callback, \PHP_URL_QUERY), $parameters);

        /** @var array<string, string> $parameters */
        $this->browse('POST', '/openid/op/callback', $parameters)->assertRedirect('/home');
        $this->assertAuthenticated();
        // Other POST routes remain protected.
        $this->browse('POST', '/openid/logout')->assertStatus(419);
    }

    #[Test]
    public function targetsOfOtherSitesAreIgnored(): void
    {
        $this->signIn('alice', 'https://evil.example/')->assertRedirect('/');
        $this->signIn('alice', '//evil.example/')->assertRedirect('/');
    }

    #[Test]
    public function loggingOutEndsTheSessionAtTheProvider(): void
    {
        $this->signIn('alice');

        $location = (string) $this->browse('POST', '/openid/logout', ['redirect_to' => '/home'])->headers->get('Location');
        $this->assertGuest();
        self::assertStringStartsWith('https://op.test/logout?', $location);
        parse_str((string) parse_url($location, \PHP_URL_QUERY), $query);
        self::assertSame('http://localhost/openid/op/logged-out', $query['post_logout_redirect_uri'] ?? null);
        self::assertIsString($query['id_token_hint'] ?? null);
        self::assertIsString($query['state'] ?? null);

        $this->browse('GET', '/openid/op/logged-out?state=' . rawurlencode($query['state']))->assertRedirect('/home');
        $this->browse('GET', '/openid/op/logged-out?state=unknown')->assertRedirect('/');
    }

    #[Test]
    public function theLogoutAtTheProviderCanBeDisabled(): void
    {
        $this->config()->set('openid.providers.op.logout_at_provider', false);
        $this->signIn('alice');

        $this->browse('POST', '/openid/logout')->assertRedirect('/');
        $this->assertGuest();
    }

    #[Test]
    public function backChannelLogoutsEndTheLoginsOfTheProviderSession(): void
    {
        $this->signIn('alice');
        $this->browse('GET', '/protected')->assertOk();

        $response = $this->browse('POST', '/openid/op/backchannel-logout', ['logout_token' => $this->provider->logoutToken('laravel', 'alice', 'sid-alice')]);
        $response->assertOk();
        self::assertStringContainsString('no-store', (string) $response->headers->get('Cache-Control'));

        $this->browse('GET', '/protected')->assertRedirect('/login');
        $this->assertGuest();
    }

    #[Test]
    public function backChannelLogoutsOfTheUserEndAllItsLogins(): void
    {
        $this->signIn('alice');
        $this->browse('POST', '/openid/op/backchannel-logout', ['logout_token' => $this->provider->logoutToken('laravel', 'alice')])->assertOk();

        $this->browse('GET', '/protected')->assertRedirect('/login');
    }

    #[Test]
    public function backChannelLogoutsOfOtherSessionsKeepTheLogin(): void
    {
        $this->signIn('alice');
        $this->browse('POST', '/openid/op/backchannel-logout', ['logout_token' => $this->provider->logoutToken('laravel', 'alice', 'sid-other')])->assertOk();

        $this->browse('GET', '/protected')->assertOk();
    }

    #[Test]
    public function invalidLogoutTokensAreRejected(): void
    {
        $this->signIn('alice');
        $this->browse('POST', '/openid/op/backchannel-logout', ['logout_token' => $this->provider->logoutToken('other-client', 'alice', 'sid-alice')])->assertStatus(400);
        $this->browse('POST', '/openid/op/backchannel-logout')->assertStatus(400);
        $this->browse('POST', '/openid/unknown/backchannel-logout')->assertNotFound();

        $this->browse('GET', '/protected')->assertOk();
    }

    #[Test]
    public function frontChannelLogoutsEndTheLoginsOfTheProviderSession(): void
    {
        $this->signIn('alice');
        $this->browse('GET', '/openid/op/frontchannel-logout?' . http_build_query(['iss' => 'https://op.test', 'sid' => 'sid-alice']))->assertOk();
        $this->browse('GET', '/openid/op/frontchannel-logout?' . http_build_query(['iss' => 'https://other.test', 'sid' => 'sid-alice']))->assertStatus(400);

        $this->browse('GET', '/protected')->assertRedirect('/login');
    }

    #[Test]
    #[DefineEnvironment('withoutRevocationMiddleware')]
    public function theMiddlewareCanBeDisabled(): void
    {
        $this->signIn('alice');
        $this->browse('POST', '/openid/op/backchannel-logout', ['logout_token' => $this->provider->logoutToken('laravel', 'alice', 'sid-alice')])->assertOk();

        $this->browse('GET', '/protected')->assertOk();
    }

    protected function withoutRevocationMiddleware(Application $app): void
    {
        $config = $app->make('config');
        \assert($config instanceof Repository);
        $config->set('openid.session_revocations.middleware', false);
    }

    #[Test]
    public function unknownProvidersAndRequestObjectsAreNotFound(): void
    {
        $this->browse('GET', '/openid/unknown/login')->assertNotFound();
        $this->browse('GET', '/openid/op/request-object/unknown')->assertNotFound();
    }

    #[Test]
    public function invalidProvidersAreUnavailable(): void
    {
        $this->config()->set('openid.providers.broken', ['issuer' => 'not a URL']);

        $this->browse('GET', '/openid/broken/login')->assertStatus(503);
    }

    private function config(): Repository
    {
        $config = $this->app?->make('config');
        \assert($config instanceof Repository);

        return $config;
    }
}
