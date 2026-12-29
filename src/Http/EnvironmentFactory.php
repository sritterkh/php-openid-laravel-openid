<?php

declare(strict_types=1);

namespace Sritterkh\LaravelOpenId\Http;

use GuzzleHttp\Client;
use Nyholm\Psr7\Factory\Psr17Factory;
use Psr\Clock\ClockInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Log\LoggerInterface;
use Psr\SimpleCache\CacheInterface;
use Sritterkh\Jose\WebToken\WebTokenJoseProvider;
use Sritterkh\OAuth\Http\Environment;
use Sritterkh\OAuth\Http\SystemClock;
use Symfony\Bridge\PsrHttpMessage\Factory\PsrHttpFactory;

/**
 * The environment of the libraries from the services of the application: an HTTP client (Guzzle by default), a cache
 * store, the clock and a log channel.
 */
final class EnvironmentFactory
{
    private function __construct() {}

    public static function create(
        ?ClientInterface $client,
        CacheInterface $cache,
        LoggerInterface $logger,
        ?ClockInterface $clock = null,
    ): Environment {
        $factory = new Psr17Factory();

        return new Environment(
            $client ?? new Client(['timeout' => 10, 'connect_timeout' => 5, 'http_errors' => false, 'allow_redirects' => false]),
            $factory,
            $factory,
            $cache,
            new WebTokenJoseProvider(),
            $clock ?? new SystemClock(),
            logger: $logger,
        );
    }

    public static function psrHttpFactory(): PsrHttpFactory
    {
        $factory = new Psr17Factory();

        return new PsrHttpFactory($factory, $factory, $factory, $factory);
    }
}
