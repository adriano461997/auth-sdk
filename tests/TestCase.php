<?php

namespace HongaYetu\AuthSDK\Tests;

use HongaYetu\AuthSDK\HongaAuthServiceProvider;
use Illuminate\Testing\TestResponse;
use Orchestra\Testbench\TestCase as Base;

abstract class TestCase extends Base
{
    protected const SEGREDO = 'segredo-de-teste-dos-avisos';

    protected function getPackageProviders($app): array
    {
        return [HongaAuthServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('app.key', 'base64:'.base64_encode(str_repeat('k', 32)));
        $app['config']->set('database.default', 'testing');
        $app['config']->set('honga-auth.client_id', 'cliente-de-teste');
        $app['config']->set('honga-auth.client_secret', 'segredo-do-cliente');
        $app['config']->set('honga-auth.base_url', 'https://central.test');
        $app['config']->set('honga-auth.webhook_secret', self::SEGREDO);
    }

    /**
     * Um aviso como a central o manda: o corpo cru e os cabeçalhos `X-Honga-*`.
     *
     * @param  array<string, mixed>  $corpo
     * @param  array<string, ?string>  $cabecalhos  o que mudar (`null` retira)
     */
    protected function aviso(array $corpo, array $cabecalhos = [], ?string $segredo = self::SEGREDO, ?string $evento = null): TestResponse
    {
        $cru = (string) json_encode($corpo, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        $todos = array_filter(array_merge([
            'Content-Type' => 'application/json',
            'X-Honga-Event' => $evento ?? ($corpo['event'] ?? null),
            'X-Honga-Event-Id' => $corpo['event_id'] ?? null,
            'X-Honga-Timestamp' => (string) time(),
            'X-Honga-Signature' => $segredo === null ? null : hash_hmac('sha256', $cru, $segredo),
        ], $cabecalhos), fn ($v) => $v !== null);

        return $this->call('POST', '/honga-auth/webhook', [], [], [], $this->transformHeadersToServerVars($todos), $cru);
    }
}
