<?php

declare(strict_types=1);

namespace Sritterkh\LaravelOpenId\Tests\Unit;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\LaravelOpenId\Provider\Provider;
use Sritterkh\LaravelOpenId\Provider\ProviderRegistry;
use Sritterkh\LaravelOpenId\Provider\UserOptions;
use Sritterkh\OAuth\Exception\ConfigurationException;

#[CoversClass(Provider::class)]
#[CoversClass(ProviderRegistry::class)]
#[CoversClass(UserOptions::class)]
final class ProviderTest extends TestCase
{
    #[Test]
    public function secretsFromTheEnvironmentBecomeReferences(): void
    {
        $provider = Provider::fromArray('op', [
            'issuer' => 'https://op.test',
            'client' => ['id' => 'app', 'authentication' => ['secret' => 'env-secret', 'key' => "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n", 'key_passphrase' => 'env://PASSPHRASE']],
            'title' => 'Company',
            'guard' => 'admin',
            'logout_at_provider' => false,
            'users' => ['create' => false],
        ]);

        self::assertSame('Company', $provider->title);
        self::assertSame('admin', $provider->guard);
        self::assertFalse($provider->logoutAtProvider);
        self::assertFalse($provider->users->create);
        self::assertSame([
            'issuer' => 'https://op.test',
            'client' => ['id' => 'app', 'authentication' => [
                'secret' => 'plain:env-secret',
                'key' => "inline:-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
                'key_passphrase' => 'env://PASSPHRASE',
            ]],
        ], $provider->protocol, 'keys of the package are not passed to the libraries');
    }

    #[Test]
    public function identifiersArePartOfUrls(): void
    {
        $this->expectException(ConfigurationException::class);
        Provider::fromArray('a/b', ['issuer' => 'https://op.test']);
    }

    #[Test]
    public function theClientCertificateIsPresentedByGuzzle(): void
    {
        self::assertSame(['cert' => '/certs/client.pem'], Provider::tlsOptions(['certificate' => 'file:///certs/client.pem']));
        self::assertSame(
            ['cert' => '/certs/client.pem', 'ssl_key' => ['/certs/client.key', 'secret']],
            Provider::tlsOptions(['certificate' => '/certs/client.pem', 'key' => 'file:///certs/client.key', 'passphrase' => 'plain:secret']),
        );
        self::assertSame(['cert' => ['/certs/client.pem', 'secret']], Provider::tlsOptions(['certificate' => '/certs/client.pem', 'passphrase' => 'secret']));

        $this->expectException(ConfigurationException::class);
        Provider::tlsOptions([]);
    }

    #[Test]
    public function theRegistryCreatesTheProvidersOnce(): void
    {
        $registry = new ProviderRegistry(['a' => ['issuer' => 'https://a.test'], 'b' => ['issuer' => 'https://b.test'], 'c' => 'not a provider']);

        self::assertSame(['a', 'b'], $registry->identifiers());
        self::assertSame($registry->find('a'), $registry->find('a'));
        self::assertNull($registry->find('c'));
        self::assertNull($registry->find('unknown'));
        self::assertCount(2, $registry->all());
    }

    #[Test]
    public function userOptionsHaveSafeDefaults(): void
    {
        $options = UserOptions::fromArray(null, 'users');

        self::assertTrue($options->create);
        self::assertFalse($options->linkByVerifiedEmail);
        self::assertSame(['name' => 'name', 'email' => 'email'], $options->attributes);
        self::assertSame('email', $options->emailColumn());
        self::assertNull(UserOptions::fromArray(['attributes' => ['name' => 'name']], 'users')->emailColumn());
    }

    /**
     * @return iterable<string, array{mixed}>
     */
    public static function invalidUserOptions(): iterable
    {
        yield 'not an array' => ['yes'];
        yield 'password from a claim' => [['attributes' => ['password' => 'sub']]];
        yield 'remember token from a claim' => [['attributes' => ['remember_token' => 'sub']]];
        yield 'key from a claim' => [['attributes' => ['id' => 'sub']]];
        yield 'verification from a claim' => [['attributes' => ['email_verified_at' => 'updated_at']]];
        yield 'claim is not a name' => [['attributes' => ['name' => ['given_name']]]];
        yield 'option is not a boolean' => [['create' => 'no']];
    }

    #[Test]
    #[DataProvider('invalidUserOptions')]
    public function credentialsCannotBeSetFromClaims(mixed $config): void
    {
        $this->expectException(ConfigurationException::class);
        UserOptions::fromArray($config, 'users');
    }
}
