<?php

declare(strict_types=1);

use Illuminate\Foundation\Http\Middleware\ValidateCsrfToken;
use Illuminate\Support\Facades\Route;
use Sritterkh\LaravelOpenId\Http\Controllers\OpenIdController;

// The protection against cross-site request forgery: PreventRequestForgery since Laravel 13 (its subclasses included),
// ValidateCsrfToken before.
$forgeryProtection = class_exists('Illuminate\\Foundation\\Http\\Middleware\\PreventRequestForgery')
    ? 'Illuminate\\Foundation\\Http\\Middleware\\PreventRequestForgery'
    : ValidateCsrfToken::class;

Route::controller(OpenIdController::class)->name('openid.')->group(static function () use ($forgeryProtection): void {
    Route::post('logout', 'logout')->name('logout');

    Route::prefix('{provider}')->where(['provider' => '[A-Za-z0-9_-]+'])->group(static function () use ($forgeryProtection): void {
        Route::get('login', 'login')->name('login');
        // The provider may return with a cross-site POST (response mode "form_post"); the transaction cookie binds
        // the response to the browser instead of a CSRF token. Third-party initiated logins may be POSTed as well.
        Route::match(['GET', 'POST'], 'callback', 'callback')->name('callback')->withoutMiddleware([$forgeryProtection]);
        Route::match(['GET', 'POST'], 'initiate', 'initiate')->name('initiate')->withoutMiddleware([$forgeryProtection]);
        Route::get('logged-out', 'loggedOut')->name('logged-out');
        Route::get('request-object/{id}', 'requestObject')->name('request-object')->where('id', '[A-Za-z0-9_-]+');
        // Requests of the provider (back channel) and pages it embeds (front channel), without a CSRF token.
        Route::post('backchannel-logout', 'backChannelLogout')->name('backchannel-logout')->withoutMiddleware([$forgeryProtection]);
        Route::get('frontchannel-logout', 'frontChannelLogout')->name('frontchannel-logout');
    });
});
