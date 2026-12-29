<?php

declare(strict_types=1);

namespace Sritterkh\LaravelOpenId\Provider;

use GuzzleHttp\Client;
use Sritterkh\IntegrationKit\Access\AccessRules;
use Sritterkh\IntegrationKit\Claims\ClaimSet;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Exception\ProfileViolationException;
use Sritterkh\OAuth\Extension\ExtensionRegistry;
use Sritterkh\OAuth\Jar\Jar;
use Sritterkh\OAuth\Jar\RequestObjectPublisher;
use Sritterkh\OAuth\Mtls\Mtls;
use Sritterkh\OpenIdConnect\Configuration\RelyingPartyConfiguration;

/**
 * A configured OpenID Provider: the protocol configuration (array schema of sritterkh/openid-connect) plus what the
 * package needs to sign users in.
 */
final readonly class Provider
{
    /** Keys of the package; everything else is the protocol configuration. */
    private const array PACKAGE_KEYS = ['title', 'guard', 'logout_at_provider', 'access', 'users'];

    /**
     * @param array<string, mixed> $protocol
     */
    public function __construct(
        public string $identifier,
        public string $title,
        public array $protocol,
        public ?string $guard = null,
        public bool $logoutAtProvider = true,
        public AccessRules $access = new AccessRules(),
        public UserOptions $users = new UserOptions(),
    ) {}

    /**
     * @param array<array-key, mixed> $config the configuration of the provider (config/openid.php)
     *
     * @throws ConfigurationException
     */
    public static function fromArray(string $identifier, array $config): self
    {
        if (preg_match('/^[A-Za-z0-9_-]{1,64}$/', $identifier) !== 1) {
            throw ConfigurationException::invalid(\sprintf('"%s" is not a valid provider identifier; use letters, digits, "-" and "_".', $identifier));
        }
        $string = static fn(string $key): ?string => \is_string($config[$key] ?? null) && $config[$key] !== '' ? $config[$key] : null;
        $protocol = array_filter(
            $config,
            static fn(mixed $value, int|string $key): bool => \is_string($key) && !\in_array($key, self::PACKAGE_KEYS, true),
            \ARRAY_FILTER_USE_BOTH,
        );

        return new self(
            $identifier,
            $string('title') ?? $identifier,
            self::references($protocol),
            $string('guard'),
            ($config['logout_at_provider'] ?? true) !== false,
            AccessRules::fromArray($config['access'] ?? null, 'openid.providers.' . $identifier . '.access'),
            UserOptions::fromArray($config['users'] ?? null, 'openid.providers.' . $identifier . '.users'),
        );
    }

    /**
     * The protocol configuration for the given URLs of the application.
     *
     * @throws ConfigurationException
     * @throws ProfileViolationException
     */
    public function relyingPartyConfiguration(string $redirectUri, ?string $postLogoutRedirectUri, ?RequestObjectPublisher $publisher = null): RelyingPartyConfiguration
    {
        // Claims of the access token ("access_token:roles") are read if the configuration refers to them.
        $config = ClaimSet::enableAccessTokenClaims($this->protocol, [...$this->access->references(), ...$this->users->claimReferences()]);
        $config['redirect_uris'] = [$redirectUri];
        if ($postLogoutRedirectUri !== null) {
            $options = \is_array($config['openid_connect'] ?? null) ? $config['openid_connect'] : [];
            $options['post_logout_redirect_uris'] = [$postLogoutRedirectUri];
            $config['openid_connect'] = $options;
        }

        return RelyingPartyConfiguration::fromArray('laravel-openid-' . $this->identifier, $config, extensions: self::extensions($publisher));
    }

    /**
     * Secrets and keys from env() are plain values; the libraries expect references.
     *
     * @param array<string, mixed> $protocol
     *
     * @return array<string, mixed>
     */
    private static function references(array $protocol): array
    {
        $client = \is_array($protocol['client'] ?? null) ? $protocol['client'] : [];
        $authentication = \is_array($client['authentication'] ?? null) ? $client['authentication'] : [];
        foreach (['secret', 'key_passphrase'] as $field) {
            if (\is_string($authentication[$field] ?? null) && $authentication[$field] !== '' && !self::isReference($authentication[$field])) {
                $authentication[$field] = 'plain:' . $authentication[$field];
            }
        }
        if (\is_string($authentication['key'] ?? null) && (str_starts_with(ltrim($authentication['key']), '-----BEGIN') || str_starts_with(ltrim($authentication['key']), '{'))) {
            $authentication['key'] = 'inline:' . trim($authentication['key']);
        }
        if ($authentication !== []) {
            $client['authentication'] = $authentication;
            $protocol['client'] = $client;
        }

        return $protocol;
    }

    private static function isReference(string $value): bool
    {
        return preg_match('/^(plain:|inline:|[a-z][a-z0-9+.-]*:\/\/)/i', $value) === 1;
    }

    /**
     * Options of a Guzzle client presenting the client certificate.
     *
     * @param array<array-key, mixed> $options {"certificate": path, "key": path, "passphrase": secret}
     *
     * @return array{cert: string|array{string, string}, ssl_key?: string|array{string, string}}
     *
     * @throws ConfigurationException
     */
    public static function tlsOptions(array $options): array
    {
        $path = static fn(mixed $value): ?string => \is_string($value) && $value !== '' ? (preg_replace('#^file://#', '', $value) ?? $value) : null;
        $certificate = $path($options['certificate'] ?? null) ?? throw ConfigurationException::invalid('Mutual TLS requires "certificate", the path of the client certificate.');
        $passphrase = \is_string($options['passphrase'] ?? null) && $options['passphrase'] !== '' ? (preg_replace('/^plain:/', '', $options['passphrase']) ?? '') : null;
        $key = $path($options['key'] ?? null);

        $tls = ['cert' => $passphrase !== null && $key === null ? [$certificate, $passphrase] : $certificate];
        if ($key !== null) {
            $tls['ssl_key'] = $passphrase !== null ? [$key, $passphrase] : $key;
        }

        return $tls;
    }

    /**
     * The built-in extensions, with request objects by reference served by the application and mutual TLS with
     * Guzzle.
     */
    private static function extensions(?RequestObjectPublisher $publisher): ExtensionRegistry
    {
        $registry = new ExtensionRegistry();
        $registry->register(Jar::KEY, static function (array $options) use ($publisher): Jar {
            $byReference = ($options['by_reference'] ?? false) === true;
            unset($options['by_reference']);
            $jar = Jar::fromArray($options);

            return $byReference && $publisher !== null ? Jar::byReference($publisher, $jar->key, $jar->algorithm) : $jar;
        });
        $registry->register(Mtls::KEY, static fn(array $options): Mtls => Mtls::withClient(new Client(self::tlsOptions($options) + ['timeout' => 10, 'http_errors' => false])));

        return $registry;
    }
}
