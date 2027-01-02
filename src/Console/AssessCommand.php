<?php

declare(strict_types=1);

namespace Sritterkh\LaravelOpenId\Console;

use Illuminate\Console\Command;
use Sritterkh\LaravelOpenId\Provider\ProviderRegistry;
use Sritterkh\LaravelOpenId\Provider\RelyingPartyFactory;
use Sritterkh\OAuth\Exception\OAuthException;

/**
 * Connects to the providers and assesses their configuration: the URLs to register, the security grade and the
 * findings. Fails if a provider cannot be used or its grade is below --min-grade (for pipelines).
 */
final class AssessCommand extends Command
{
    private const array GRADES = ['A', 'B', 'C', 'D', 'F'];

    protected $signature = 'openid:assess
        {provider?* : Identifiers of the providers; default: all}
        {--min-grade= : Fail if a grade is worse, e.g. "B"}';

    protected $description = 'Tests the connection to the login providers and assesses the security of their configuration.';

    public function handle(ProviderRegistry $providers, RelyingPartyFactory $relyingParties): int
    {
        $requested = $this->argument('provider');
        $identifiers = \is_array($requested) && $requested !== [] ? array_values(array_filter($requested, \is_string(...))) : $providers->identifiers();
        $minimum = $this->option('min-grade');
        $limit = \is_string($minimum) ? array_search(strtoupper($minimum), self::GRADES, true) : false;
        $status = self::SUCCESS;
        if ($identifiers === []) {
            $this->components->warn('No providers are configured (openid.providers).');
        }

        foreach ($identifiers as $identifier) {
            $this->newLine();
            $this->components->info($identifier);
            try {
                $provider = $providers->find($identifier);
                if ($provider === null) {
                    $this->components->error('Unknown provider.');
                    $status = self::FAILURE;
                    continue;
                }
                foreach ($relyingParties->registration($provider) as $key => $url) {
                    $this->components->twoColumnDetail($key, $url);
                }
                $report = $relyingParties->create($provider)->assessSecurity();
            } catch (OAuthException $exception) {
                $this->components->error('The provider cannot be used: ' . $exception->getMessage());
                $status = self::FAILURE;
                continue;
            }

            $rows = [];
            foreach ($report->findings as $finding) {
                $rows[] = [$finding->rating->value, $finding->message . ($finding->recommendation !== null ? "\n→ " . $finding->recommendation : ''), $finding->reference ?? ''];
            }
            $this->table(['Rating', 'Finding', 'Reference'], $rows);
            $grade = $report->grade();
            $this->line(\sprintf('Grade <info>%s</info> (%d of 100 points)', $grade, $report->score));
            $position = array_search($grade, self::GRADES, true);
            if ($limit !== false && ($position === false || $position > $limit)) {
                $this->components->error(\sprintf('The grade %s is worse than %s.', $grade, strtoupper((string) $minimum)));
                $status = self::FAILURE;
            }
        }

        return $status;
    }
}
