<?php

declare(strict_types=1);

namespace Sritterkh\LaravelOpenId\Tests\Fixtures;

use Illuminate\Foundation\Auth\User as Authenticatable;
use Sritterkh\LaravelOpenId\Auth\HasOpenIdIdentities;

/**
 * The user model of the test application (table "users" of the Laravel skeleton).
 *
 * @property int    $id
 * @property string $name
 * @property string $email
 */
final class User extends Authenticatable
{
    use HasOpenIdIdentities;

    protected $fillable = ['name', 'email', 'password'];

    protected $hidden = ['password', 'remember_token'];

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return ['email_verified_at' => 'datetime', 'password' => 'hashed'];
    }
}
