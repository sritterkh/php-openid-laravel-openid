<?php

declare(strict_types=1);

namespace Sritterkh\LaravelOpenId\Auth;

use DateTimeImmutable;
use Illuminate\Auth\AuthManager;
use Illuminate\Auth\EloquentUserProvider;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Config\Repository;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;
use Psr\Clock\ClockInterface;
use Psr\Log\LoggerInterface;
use Sritterkh\LaravelOpenId\Provider\UserOptions;
use Sritterkh\OAuth\Exception\ConfigurationException;

/**
 * Users of the Eloquent user provider of the guard, linked to identities at providers in the table openid_identities.
 *
 * Order: linked identity → (optional) user with the same verified e-mail address → new user, if the provider creates
 * users. Mapped attributes are set on creation and, unless disabled, updated at every login.
 */
final readonly class EloquentUserResolver implements UserResolver
{
    public function __construct(
        private AuthManager $auth,
        private Repository $config,
        private ClockInterface $clock,
        private LoggerInterface $logger,
    ) {}

    public function resolve(OpenIdLogin $login): Authenticatable
    {
        $prototype = $this->model($login->guard);
        $options = $login->provider->users;
        $claims = $login->claims();

        $identity = OpenIdIdentity::query()
            ->where('authenticatable_type', $prototype->getMorphClass())
            ->where('issuer', $login->issuer())
            ->where('subject', $login->subject())
            ->first();
        if ($identity instanceof OpenIdIdentity) {
            $user = $prototype->newQuery()->whereKey($identity->authenticatable_id)->first();
            if ($user instanceof Model && $user instanceof Authenticatable) {
                $identity->forceFill(['last_login_at' => $this->now()])->save();

                return $options->updateAttributes ? $this->update($user, $options, $claims) : $user;
            }
            // The user was deleted; the identity is linked anew.
            $identity->delete();
        }

        $email = self::verifiedEmail($claims);
        $column = $options->emailColumn();
        if ($options->linkByVerifiedEmail && $email !== null && $column !== null) {
            $user = $prototype->newQuery()->where($column, $email)->first();
            if ($user instanceof Model && $user instanceof Authenticatable) {
                $this->link($user, $login);
                $this->logger->info('Linked user {user} to an identity of provider "{provider}" by verified e-mail address.', ['user' => $user->getKey(), 'provider' => $login->provider->identifier]);

                return $options->updateAttributes ? $this->update($user, $options, $claims) : $user;
            }
        }

        if (!$options->create) {
            throw LoginRefused::notLinked();
        }

        $user = $prototype->getConnection()->transaction(function () use ($prototype, $options, $claims, $login): Model {
            $user = $prototype->newInstance();
            $user->forceFill($this->attributes($user, $options, $claims));
            $schema = $user->getConnection()->getSchemaBuilder();
            $password = $user instanceof Authenticatable ? $user->getAuthPasswordName() : 'password';
            if ($schema->hasColumn($user->getTable(), $password)) {
                // A random, never disclosed password: the account is used through OpenID Connect.
                $user->forceFill([$password => Hash::make(Str::password(64))]);
            }
            if (($claims['email_verified'] ?? null) === true && $schema->hasColumn($user->getTable(), 'email_verified_at')) {
                $user->forceFill(['email_verified_at' => $this->now()]);
            }
            $user->save();
            $this->link($user, $login);

            return $user;
        });
        $this->logger->info('Created user {user} for an identity of provider "{provider}".', ['user' => $user->getKey(), 'provider' => $login->provider->identifier]);

        return $user instanceof Authenticatable ? $user : throw ConfigurationException::invalid('The user model does not implement Authenticatable.');
    }

    /**
     * A new instance of the user model of the guard.
     */
    private function model(string $guard): Model
    {
        $name = $this->config->get('auth.guards.' . $guard . '.provider');
        $provider = \is_string($name) ? $this->auth->createUserProvider($name) : null;
        if (!$provider instanceof EloquentUserProvider) {
            throw ConfigurationException::invalid(\sprintf('The guard "%s" does not use the Eloquent user provider. Implement %s for other user providers.', $guard, UserResolver::class));
        }
        $model = $provider->createModel();
        if (!$model instanceof Model || !$model instanceof Authenticatable) {
            throw ConfigurationException::invalid(\sprintf('The user model of the guard "%s" must be an Eloquent model implementing Authenticatable.', $guard));
        }

        return $model;
    }

    private function link(Model $user, OpenIdLogin $login): void
    {
        $identity = new OpenIdIdentity();
        $identity->forceFill([
            'authenticatable_type' => $user->getMorphClass(),
            'authenticatable_id' => (string) self::scalar($user->getKey()),
            'provider' => $login->provider->identifier,
            'issuer' => $login->issuer(),
            'subject' => $login->subject(),
            'last_login_at' => $this->now(),
        ])->save();
    }

    /**
     * @param array<string, mixed> $claims
     */
    private function update(Model&Authenticatable $user, UserOptions $options, array $claims): Model&Authenticatable
    {
        $user->forceFill($this->attributes($user, $options, $claims));
        if ($user->isDirty()) {
            $user->save();
        }

        return $user;
    }

    /**
     * Column values from claims. The e-mail address is only taken if the provider does not mark it as unverified.
     *
     * @param array<string, mixed> $claims
     *
     * @return array<string, string>
     */
    private function attributes(Model $user, UserOptions $options, array $claims): array
    {
        $attributes = [];
        foreach ($options->attributes as $column => $claim) {
            $value = $claims[$claim] ?? null;
            if ($column === $user->getKeyName() || !\is_scalar($value) || \is_bool($value) || (string) $value === '') {
                continue;
            }
            if ($claim === 'email' && (($claims['email_verified'] ?? null) === false || filter_var($value, \FILTER_VALIDATE_EMAIL) === false)) {
                continue;
            }
            $attributes[$column] = mb_substr((string) $value, 0, 255);
        }

        return $attributes;
    }

    /**
     * @param array<string, mixed> $claims
     */
    private static function verifiedEmail(array $claims): ?string
    {
        $email = $claims['email'] ?? null;

        return ($claims['email_verified'] ?? null) === true && \is_string($email) && filter_var($email, \FILTER_VALIDATE_EMAIL) !== false ? $email : null;
    }

    private static function scalar(mixed $value): int|string
    {
        return \is_int($value) || \is_string($value) ? $value : throw ConfigurationException::invalid('The key of the user model must be an integer or a string.');
    }

    private function now(): DateTimeImmutable
    {
        return $this->clock->now();
    }
}
