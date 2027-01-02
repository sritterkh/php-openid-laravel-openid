<?php

declare(strict_types=1);

namespace Sritterkh\LaravelOpenId\Provider;

use Sritterkh\OAuth\Exception\ConfigurationException;

/**
 * The providers of the configuration (openid.providers), created when first used.
 */
final class ProviderRegistry
{
    /** @var array<string, Provider> */
    private array $providers = [];

    /**
     * @param array<array-key, mixed> $config provider identifier => configuration
     */
    public function __construct(private readonly array $config) {}

    /**
     * @return list<string>
     */
    public function identifiers(): array
    {
        return array_values(array_filter(\array_map(\strval(...), array_keys(array_filter($this->config, \is_array(...)))), static fn(string $identifier): bool => $identifier !== ''));
    }

    /**
     * @throws ConfigurationException if the configuration of the provider is invalid
     */
    public function find(string $identifier): ?Provider
    {
        if (isset($this->providers[$identifier])) {
            return $this->providers[$identifier];
        }
        $config = $this->config[$identifier] ?? null;

        return \is_array($config) ? $this->providers[$identifier] = Provider::fromArray($identifier, $config) : null;
    }

    /**
     * @return list<Provider>
     *
     * @throws ConfigurationException
     */
    public function all(): array
    {
        return array_values(array_filter(\array_map($this->find(...), $this->identifiers())));
    }
}
