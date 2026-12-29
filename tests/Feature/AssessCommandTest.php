<?php

declare(strict_types=1);

namespace Sritterkh\LaravelOpenId\Tests\Feature;

use Illuminate\Testing\PendingCommand;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use Sritterkh\LaravelOpenId\Console\AssessCommand;

#[CoversClass(AssessCommand::class)]
final class AssessCommandTest extends TestCase
{
    #[Test]
    public function theProvidersAreAssessed(): void
    {
        $this->command([])
            ->expectsOutputToContain('http://localhost/openid/op/callback')
            ->expectsOutputToContain('client_secret_basic')
            ->assertSuccessful();
    }

    #[Test]
    public function gradesBelowTheMinimumFail(): void
    {
        // A client secret is not grade A.
        $this->command(['--min-grade' => 'A'])->expectsOutputToContain('is worse than A')->assertFailed();
    }

    #[Test]
    public function unknownProvidersFail(): void
    {
        $this->command(['provider' => ['unknown']])->expectsOutputToContain('Unknown provider.')->assertFailed();
    }

    /**
     * @param array<string, mixed> $parameters
     */
    private function command(array $parameters): PendingCommand
    {
        $command = $this->artisan('openid:assess', $parameters);
        self::assertInstanceOf(PendingCommand::class, $command);

        return $command;
    }
}
