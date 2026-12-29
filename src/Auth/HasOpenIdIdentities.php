<?php

declare(strict_types=1);

namespace Sritterkh\LaravelOpenId\Auth;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\MorphMany;

/**
 * For user models: the identities at OpenID Providers linked to the user, e.g. to show or unlink them.
 *
 * @phpstan-require-extends Model
 */
trait HasOpenIdIdentities
{
    /**
     * @return MorphMany<OpenIdIdentity, $this>
     */
    public function openIdIdentities(): MorphMany
    {
        return $this->morphMany(OpenIdIdentity::class, 'authenticatable');
    }
}
