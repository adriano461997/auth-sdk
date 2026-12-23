<?php

namespace HongaYetu\AuthSDK\Tests;

use HongaYetu\AuthSDK\Http\Middleware\GarantirContaHongaNaoBloqueada;
use HongaYetu\AuthSDK\Support\Ligado;
use Illuminate\Contracts\Http\Kernel;

class InterruptorDoBloqueioTest extends TestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        // `HONGA_BLOQUEIO_WEB=` no `.env`.
        $app['config']->set('honga-auth.bloqueio.web', '');
    }

    public function test_uma_variavel_vazia_conta_como_ligada(): void
    {
        $this->assertContains(GarantirContaHongaNaoBloqueada::class, app(Kernel::class)->getMiddlewareGroups()['web']);
    }

    public function test_so_se_desliga_de_proposito(): void
    {
        foreach ([null, '', true, '1', 'true'] as $valor) {
            $this->assertTrue(Ligado::sim($valor), var_export($valor, true));
        }

        foreach ([false, '0', 'false', 'off', 'no'] as $valor) {
            $this->assertFalse(Ligado::sim($valor), var_export($valor, true));
        }
    }
}
