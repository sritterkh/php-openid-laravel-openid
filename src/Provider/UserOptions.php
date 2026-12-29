<?php

declare(strict_types=1);

namespace Sritterkh\LaravelOpenId\Provider;

use Sritterkh\IntegrationKit\Claims\ClaimSet;
use Sritterkh\OAuth\Exception\ConfigurationException;

/**
 * How the users of a provider are found, linked and created by the {@see \Sritterkh\LaravelOpenId\Auth\EloquentUserResolver}.
 *
 * Attributes are columns of the user model, set from claims. Keys, passwords, tokens and timestamps can never be set
 * from claims.
 */
final readonly class UserOptions
{
    public const array DEFAULT_ATTRIBUTES = ['name' => 'name', 'email' => 'email'];

    /**
     * @param array<string, string> $attributes column => claim
     */
    public function __construct(
        public bool $create = true,
        public bool $linkByVerifiedEmail = false,
        public array $attributes = self::DEFAULT_ATTRIBUTES,
        public bool $updateAttributes = true,
    ) {
        foreach (array_keys($attributes) as $column) {
            if (!self::isMappableColumn($column)) {
                throw ConfigurationException::invalid(\sprintf('The column "%s" cannot be set from claims.', $column));
            }
        }
    }

    /**
     * @throws ConfigurationException
     */
    public static function fromArray(mixed $config, string $key): self
    {
        if ($config === null) {
            return new self();
        }
        if (!\is_array($config)) {
            throw ConfigurationException::invalid(\sprintf('"%s" must be an array.', $key));
        }
        $attributes = $config['attributes'] ?? self::DEFAULT_ATTRIBUTES;
        if (!\is_array($attributes) || array_filter($attributes, static fn(mixed $claim, int|string $column): bool => \is_string($column) && \is_string($claim) && $claim !== '', \ARRAY_FILTER_USE_BOTH) !== $attributes) {
            throw ConfigurationException::invalid(\sprintf('"%s.attributes" must map columns to claim names.', $key));
        }
        foreach (['create', 'link_by_verified_email', 'update_attributes'] as $option) {
            if (isset($config[$option]) && !\is_bool($config[$option])) {
                throw ConfigurationException::invalid(\sprintf('"%s.%s" must be true or false.', $key, $option));
            }
        }

        return new self(
            ($config['create'] ?? true) === true,
            ($config['link_by_verified_email'] ?? false) === true,
            $attributes,
            ($config['update_attributes'] ?? true) === true,
        );
    }

    /**
     * The column holding the e-mail address: the one mapped from the claim "email".
     */
    public function emailColumn(): ?string
    {
        foreach ($this->attributes as $column => $claim) {
            if (ClaimSet::parse($claim)[1] === 'email') {
                return $column;
            }
        }

        return null;
    }

    /**
     * The claims referenced by the attributes.
     *
     * @return list<string>
     */
    public function claimReferences(): array
    {
        return array_values($this->attributes);
    }

    public static function isMappableColumn(string $column): bool
    {
        return preg_match('/^[a-z][a-z0-9_]{0,63}$/i', $column) === 1
            && preg_match('/^(id|uuid|ulid|created_at|updated_at|deleted_at|email_verified_at)$|password|token|secret/i', $column) !== 1;
    }
}
