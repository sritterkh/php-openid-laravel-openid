<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/**
 * Identities at OpenID Providers (issuer and subject) linked to users of the application.
 */
return new class extends Migration {
    public function up(): void
    {
        Schema::create('openid_identities', static function (Blueprint $table): void {
            $table->id();
            // Polymorphic, with a string key: guards may use different user models with integer, UUID or ULID keys.
            $table->string('authenticatable_type');
            $table->string('authenticatable_id', 64);
            $table->string('provider', 64);
            $table->string('issuer');
            $table->string('subject');
            $table->timestamp('last_login_at')->nullable();
            $table->timestamps();

            $table->unique(['authenticatable_type', 'issuer', 'subject']);
            $table->index(['authenticatable_type', 'authenticatable_id']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('openid_identities');
    }
};
