<?php

declare(strict_types=1);

namespace Sritterkh\LaravelOpenId\Auth;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\MorphTo;
use Illuminate\Support\Carbon;

/**
 * An identity at an OpenID Provider (issuer and subject) linked to a user of the application.
 *
 * @property int         $id
 * @property string      $authenticatable_type
 * @property string      $authenticatable_id
 * @property string      $provider
 * @property string      $issuer
 * @property string      $subject
 * @property Carbon|null $last_login_at
 * @property Carbon|null $created_at
 * @property Carbon|null $updated_at
 */
final class OpenIdIdentity extends Model
{
    protected $table = 'openid_identities';

    protected $fillable = ['provider', 'issuer', 'subject', 'last_login_at'];

    /**
     * @return MorphTo<Model, $this>
     */
    public function authenticatable(): MorphTo
    {
        return $this->morphTo();
    }

    /**
     * @return array<string, string>
     */
    protected function casts(): array
    {
        return ['last_login_at' => 'datetime'];
    }
}
