<?php

declare(strict_types=1);

namespace Sritterkh\LaravelOpenId;

use Illuminate\Contracts\Auth\Middleware\AuthenticatesRequests;
use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Contracts\Http\Kernel as HttpKernelContract;
use Illuminate\Contracts\Routing\UrlGenerator;
use Illuminate\Cookie\Middleware\EncryptCookies;
use Illuminate\Foundation\Http\Kernel as HttpKernel;
use Illuminate\Log\LogManager;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;
use Psr\Clock\ClockInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Log\LoggerInterface;
use Psr\SimpleCache\CacheInterface;
use Sritterkh\IntegrationKit\Logout\SessionRevocations;
use Sritterkh\LaravelOpenId\Auth\EloquentUserResolver;
use Sritterkh\LaravelOpenId\Auth\ProviderLogout;
use Sritterkh\LaravelOpenId\Auth\UserResolver;
use Sritterkh\LaravelOpenId\Console\AssessCommand;
use Sritterkh\LaravelOpenId\Http\EnvironmentFactory;
use Sritterkh\LaravelOpenId\Http\Middleware\EndLoggedOutSessions;
use Sritterkh\LaravelOpenId\Http\TransactionCookies;
use Sritterkh\LaravelOpenId\Provider\ProviderRegistry;
use Sritterkh\LaravelOpenId\Provider\RelyingPartyFactory;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Http\Environment;
use Sritterkh\OAuth\Http\SystemClock;
use Symfony\Bridge\PsrHttpMessage\HttpMessageFactoryInterface;

/**
 * Registers the services, routes, migration, translations and command of the package (auto-discovered).
 */
final class OpenIdServiceProvider extends ServiceProvider
{
    /** Container binding of the clock of the package; tests replace it. */
    public const string CLOCK = 'openid.clock';

    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/../config/openid.php', 'openid');

        $this->app->singleton(self::CLOCK, static fn(): ClockInterface => new SystemClock());
        $this->app->singleton(ProviderRegistry::class, static function (Application $app): ProviderRegistry {
            $providers = self::config($app)->get('openid.providers');

            return new ProviderRegistry(\is_array($providers) ? $providers : []);
        });
        $this->app->singleton('openid.environment', static function (Application $app): Environment {
            $config = self::config($app);
            $clientId = $config->get('openid.http_client');
            $client = \is_string($clientId) && $clientId !== '' ? $app->make($clientId) : null;
            if ($client !== null && !$client instanceof ClientInterface) {
                throw ConfigurationException::invalid('"openid.http_client" must name a PSR-18 HTTP client.');
            }
            $store = $config->get('openid.cache_store');
            $cache = $app->make(CacheFactory::class)->store(\is_string($store) && $store !== '' ? $store : null);
            $channel = $config->get('openid.log_channel');
            $logger = $app->make(LogManager::class);
            $clock = $app->make(self::CLOCK);

            return EnvironmentFactory::create(
                $client,
                $cache instanceof CacheInterface ? $cache : throw ConfigurationException::invalid('The cache store must implement PSR-16.'),
                \is_string($channel) && $channel !== '' ? $logger->channel($channel) : $logger,
                $clock instanceof ClockInterface ? $clock : null,
            );
        });
        $this->app->singleton(RelyingPartyFactory::class, static function (Application $app): RelyingPartyFactory {
            $environment = $app->make('openid.environment');
            \assert($environment instanceof Environment);

            return new RelyingPartyFactory($environment, $app->make(UrlGenerator::class));
        });
        $this->app->singleton(TransactionCookies::class, static function (Application $app): TransactionCookies {
            $key = self::config($app)->get('app.key');
            if (!\is_string($key) || \strlen($key) < 32) {
                throw ConfigurationException::invalid('The application key (APP_KEY) is missing; run "php artisan key:generate".');
            }
            $clock = $app->make(self::CLOCK);
            \assert($clock instanceof ClockInterface);

            return new TransactionCookies($key, $clock);
        });
        $this->app->singleton(SessionRevocations::class, static function (Application $app): SessionRevocations {
            $config = self::config($app);
            $store = $config->get('openid.session_revocations.cache_store') ?? $config->get('openid.cache_store');
            $cache = $app->make(CacheFactory::class)->store(\is_string($store) && $store !== '' ? $store : null);
            $retention = $config->get('openid.session_revocations.retention');

            return new SessionRevocations(
                $cache instanceof CacheInterface ? $cache : throw ConfigurationException::invalid('The cache store must implement PSR-16.'),
                \is_int($retention) && $retention > 0 ? $retention : SessionRevocations::DEFAULT_RETENTION,
            );
        });
        $this->app->when(EndLoggedOutSessions::class)->needs(LoggerInterface::class)->give(static fn(Application $app): LoggerInterface => self::logger($app));
        $this->app->singleton(HttpMessageFactoryInterface::class, static fn(): HttpMessageFactoryInterface => EnvironmentFactory::psrHttpFactory());
        $this->app->bind(UserResolver::class, EloquentUserResolver::class);
        $this->app->when(EloquentUserResolver::class)->needs(ClockInterface::class)->give(self::CLOCK);
        $this->app->when(EloquentUserResolver::class)->needs(LoggerInterface::class)->give(static fn(Application $app): LoggerInterface => self::logger($app));
        $this->app->when(ProviderLogout::class)->needs(LoggerInterface::class)->give(static fn(Application $app): LoggerInterface => self::logger($app));
        $this->app->when(ProviderLogout::class)->needs('$defaultTarget')->give(static function (Application $app): string {
            $target = self::config($app)->get('openid.redirects.logout');

            return \is_string($target) && $target !== '' ? $target : '/';
        });
        $this->app->when(Http\Controllers\OpenIdController::class)->needs(LoggerInterface::class)->give(static fn(Application $app): LoggerInterface => self::logger($app));
    }

    public function boot(): void
    {
        $this->loadTranslationsFrom(__DIR__ . '/../lang', 'openid');
        // The cookies of the package are encrypted already, with keys derived from the application key.
        EncryptCookies::except([TransactionCookies::TRANSACTIONS, TransactionCookies::LOGOUT]);

        $config = self::config($this->app);
        if ($config->get('openid.routes.enabled', true) !== false) {
            $prefix = $config->get('openid.routes.prefix', 'openid');
            $middleware = $config->get('openid.routes.middleware', ['web']);
            Route::prefix(\is_string($prefix) ? $prefix : 'openid')
                ->middleware(\is_array($middleware) || \is_string($middleware) ? $middleware : ['web'])
                ->group(__DIR__ . '/../routes/openid.php');
        }

        if ($config->get('openid.session_revocations.middleware', true) !== false) {
            // through the HTTP kernel: it replaces the middleware groups of the router with its own
            $kernel = $this->app->make(HttpKernelContract::class);
            if ($kernel instanceof HttpKernel) {
                $kernel->appendMiddlewareToGroup('web', EndLoggedOutSessions::class);
                // after the session is started, before "auth" decides about the request
                $kernel->addToMiddlewarePriorityBefore(AuthenticatesRequests::class, EndLoggedOutSessions::class);
            }
        }

        if ($this->app->runningInConsole()) {
            $this->publishes([__DIR__ . '/../config/openid.php' => $this->app->configPath('openid.php')], 'openid-config');
            $this->publishesMigrations([__DIR__ . '/../database/migrations' => $this->app->databasePath('migrations')], 'openid-migrations');
            $this->publishes([__DIR__ . '/../lang' => $this->app->langPath('vendor/openid')], 'openid-lang');
            $this->commands([AssessCommand::class]);
        }
    }

    private static function config(Application $app): Repository
    {
        $config = $app->make('config');
        \assert($config instanceof Repository);

        return $config;
    }

    private static function logger(Application $app): LoggerInterface
    {
        $manager = $app->make(LogManager::class);
        $channel = self::config($app)->get('openid.log_channel');

        return \is_string($channel) && $channel !== '' ? $manager->channel($channel) : $manager;
    }
}
