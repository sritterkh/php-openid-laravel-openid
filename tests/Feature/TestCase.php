<?php

declare(strict_types=1);

namespace Sritterkh\LaravelOpenId\Tests\Feature;

use DateTimeImmutable;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Foundation\Application;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\Auth;
use Illuminate\Testing\TestResponse;
use Orchestra\Testbench\TestCase as Testbench;
use Sritterkh\LaravelOpenId\Http\TransactionCookies;
use Sritterkh\LaravelOpenId\OpenIdServiceProvider;
use Sritterkh\LaravelOpenId\Tests\Fixtures\User;
use Sritterkh\OAuthTestKit\Clock\FrozenClock;
use Sritterkh\OAuthTestKit\Provider\FakeOpenIdProvider;
use Symfony\Component\HttpFoundation\Cookie;

/**
 * A Laravel application with the package; the provider "op" is a fake OpenID Provider (binding "test.provider").
 */
abstract class TestCase extends Testbench
{
    public const string CLIENT_SECRET = 'a-client-secret-with-at-least-32-bytes!';

    protected FakeOpenIdProvider $provider;

    /** @var array<string, string> cookies of the package, carried from response to request like a browser */
    private array $cookies = [];

    protected function setUp(): void
    {
        parent::setUp();
        $this->provider = new FakeOpenIdProvider('https://op.test', new FrozenClock(new DateTimeImmutable()))
            ->registerClient('laravel', self::CLIENT_SECRET, ['http://localhost/openid/op/callback'])
            ->allowPostLogoutRedirect('laravel', 'http://localhost/openid/op/logged-out')
            ->addUser('alice', ['email' => 'alice@example.org', 'email_verified' => true, 'name' => 'Alice', 'groups' => ['members']])
            ->addUser('bob', ['email' => 'bob@example.org', 'email_verified' => false, 'name' => 'Bob', 'groups' => ['members']])
            ->addUser('guest', ['email' => 'guest@example.org', 'email_verified' => true, 'name' => 'Guest', 'groups' => []]);
        $this->app?->instance('test.provider', $this->provider);
    }

    /**
     * @return list<class-string>
     */
    protected function getPackageProviders($app): array
    {
        return [OpenIdServiceProvider::class];
    }

    /**
     * @param Application $app
     */
    protected function defineEnvironment($app): void
    {
        $config = $app->make('config');
        \assert($config instanceof Repository);
        $config->set('app.key', 'base64:' . base64_encode(str_repeat('k', 32)));
        $config->set('auth.providers.users.model', User::class);
        $config->set('openid.http_client', 'test.provider');
        $config->set('openid.providers', [
            'op' => [
                'title' => 'Test provider',
                'issuer' => 'https://op.test',
                'client' => ['id' => 'laravel', 'authentication' => ['method' => 'client_secret_basic', 'secret' => self::CLIENT_SECRET]],
                'scopes' => ['profile', 'email'],
                'access' => ['rules' => [['claim' => 'groups', 'value' => 'members']]],
            ],
        ]);
        $config->set('logging.default', 'null');
    }

    protected function defineDatabaseMigrations(): void
    {
        $this->loadLaravelMigrations();
        $this->loadMigrationsFrom(__DIR__ . '/../../database/migrations');
    }

    /**
     * @param Router $router
     */
    protected function defineRoutes($router): void
    {
        $router->group(['middleware' => 'web'], static function (Router $router): void {
            $router->get('/login', static fn() => redirect()->route('openid.login', ['provider' => 'op']))->name('login');
            $router->get('/home', static fn(): string => 'home of ' . (\is_scalar(Auth::id()) ? (string) Auth::id() : 'nobody'));
            $router->get('/protected', static fn(): string => 'protected page of ' . (string) Auth::id())->middleware('auth');
        });
    }

    /**
     * A request like a browser: with the cookies of the package from earlier responses.
     *
     * @param array<string, string> $data
     *
     * @return TestResponse<\Symfony\Component\HttpFoundation\Response>
     */
    protected function browse(string $method, string $uri, array $data = []): TestResponse
    {
        // The cookies of the package are not encrypted by Laravel; they are passed as they are.
        $response = $this->call($method, $uri, $data, $this->cookies);
        foreach ($response->headers->getCookies() as $cookie) {
            if (\in_array($cookie->getName(), [TransactionCookies::TRANSACTIONS, TransactionCookies::LOGOUT], true)) {
                $this->remember($cookie);
            }
        }

        return $response;
    }

    /**
     * Starts the login, lets the provider authenticate the user and returns to the callback.
     *
     * @return TestResponse<\Symfony\Component\HttpFoundation\Response>
     */
    protected function signIn(string $subject, ?string $target = null): TestResponse
    {
        return $this->browse('GET', $this->provider->authorize($this->startLogin($target), $subject));
    }

    /**
     * @return string the authorization URL at the provider
     */
    protected function startLogin(?string $target = null): string
    {
        $location = (string) $this->browse('GET', '/openid/op/login' . ($target !== null ? '?redirect_to=' . rawurlencode($target) : ''))->headers->get('Location');
        self::assertStringStartsWith('https://op.test/', $location);

        return $location;
    }

    protected function forgetCookies(): void
    {
        $this->cookies = [];
    }

    private function remember(Cookie $cookie): void
    {
        if ($cookie->getValue() === null || $cookie->getValue() === '' || $cookie->isCleared()) {
            unset($this->cookies[$cookie->getName()]);
        } else {
            $this->cookies[$cookie->getName()] = $cookie->getValue();
        }
    }
}
