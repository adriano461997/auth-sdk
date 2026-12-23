<?php

namespace HongaYetu\AuthSDK\Tests;

use HongaYetu\AuthSDK\Traits\HasHongaUser;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

class AssinaturaDoWebhookTest extends TestCase
{
    /** @return array<string, mixed> */
    private function corpo(array $extra = []): array
    {
        return $extra + [
            'event_id' => '11111111-1111-4111-8111-111111111111',
            'event' => 'session.revoked',
            'honga_user_id' => 7,
            'reason' => 'logout',
            'timestamp' => now()->toIso8601String(),
        ];
    }

    public function test_um_aviso_assinado_como_o_da_central_passa(): void
    {
        $this->aviso($this->corpo())->assertOk();
    }

    public function test_um_aviso_sem_assinatura_e_recusado(): void
    {
        $this->aviso($this->corpo(), segredo: null)->assertStatus(401);
    }

    public function test_um_aviso_com_a_assinatura_errada_e_recusado(): void
    {
        $this->aviso($this->corpo(), segredo: 'outro-segredo')->assertStatus(401);
    }

    public function test_sem_segredo_configurado_nada_passa_e_responde_401(): void
    {
        foreach ([null, '', '   '] as $segredo) {
            config(['honga-auth.webhook_secret' => $segredo]);

            $this->aviso($this->corpo(), segredo: (string) $segredo)->assertStatus(401);
            $this->aviso($this->corpo(), segredo: null)->assertStatus(401);
        }
    }

    public function test_um_aviso_com_o_carimbo_velho_do_futuro_ou_sem_carimbo_e_recusado(): void
    {
        $this->aviso($this->corpo(), ['X-Honga-Timestamp' => (string) (time() - 3600)])->assertStatus(401);
        $this->aviso($this->corpo(), ['X-Honga-Timestamp' => (string) (time() + 3600)])->assertStatus(401);
        $this->aviso($this->corpo(), ['X-Honga-Timestamp' => null])->assertStatus(401);
    }

    /** O carimbo do cabeçalho não é assinado: um corpo antigo repetido com um carimbo novo também se recusa. */
    public function test_um_corpo_assinado_ha_muitos_dias_e_recusado(): void
    {
        $this->aviso($this->corpo(['timestamp' => now()->subDays(10)->toIso8601String()]))->assertStatus(401);
    }

    public function test_um_reenvio_horas_depois_passa(): void
    {
        $this->aviso($this->corpo(['timestamp' => now()->subHours(5)->toIso8601String()]))->assertOk();
    }

    public function test_o_cabecalho_do_evento_nao_muda_o_que_o_corpo_assinado_diz(): void
    {
        $this->aviso($this->corpo(), evento: 'user.deleted')->assertStatus(400);
    }

    public function test_sem_evento_no_corpo_o_cabecalho_nao_escolhe_os_que_mexem_na_conta(): void
    {
        $corpo = ['honga_user_id' => 7, 'client_session_id' => 'abc', 'event_id' => '44444444-4444-4444-8444-444444444444'];

        foreach (['user.updated', 'user.deleted', 'session.revoked', 'user.bloqueado', 'user.desbloqueado'] as $evento) {
            $this->aviso($corpo, evento: $evento)->assertStatus(400);
        }
    }

    /** O `user.logout` e os `logigate.*` da central não levam `event` nem `timestamp` no corpo. */
    public function test_o_user_logout_da_central_que_nao_leva_evento_no_corpo_passa(): void
    {
        $this->aviso(['honga_user_id' => 7, 'client_session_id' => 'abc', 'event_id' => '33333333-3333-4333-8333-333333333333'], evento: 'user.logout')->assertOk();
    }

    public function test_o_corpo_e_conferido_tal_como_chega(): void
    {
        $cru = '{ "event" : "session.revoked",  "event_id":"22222222-2222-4222-8222-222222222222", "honga_user_id": 7 }';

        $this->call('POST', '/honga-auth/webhook', [], [], [], $this->transformHeadersToServerVars([
            'Content-Type' => 'application/json',
            'X-Honga-Timestamp' => (string) time(),
            'X-Honga-Signature' => hash_hmac('sha256', $cru, self::SEGREDO),
        ]), $cru)->assertOk();
    }

    public function test_uma_variavel_vazia_no_env_vale_o_valor_por_omissao(): void
    {
        $ficheiro = __DIR__.'/../config/honga-auth.php';

        foreach (['HONGA_WEBHOOK_TOLERANCE', 'HONGA_WEBHOOK_MAX_AGE'] as $variavel) {
            $_SERVER[$variavel] = $_ENV[$variavel] = '';
        }

        try {
            $config = require $ficheiro;
        } finally {
            unset($_SERVER['HONGA_WEBHOOK_TOLERANCE'], $_ENV['HONGA_WEBHOOK_TOLERANCE'], $_SERVER['HONGA_WEBHOOK_MAX_AGE'], $_ENV['HONGA_WEBHOOK_MAX_AGE']);
        }

        $this->assertSame(300, (int) $config['webhook_tolerance']);
        $this->assertSame(259200, (int) $config['webhook_max_age']);

        // Uma configuração publicada com o valor vazio também não vale 0.
        config(['honga-auth.webhook_tolerance' => '', 'honga-auth.webhook_max_age' => '']);

        $this->aviso($this->corpo(['timestamp' => now()->subHours(5)->toIso8601String()]), ['X-Honga-Timestamp' => (string) (time() - 100)])->assertOk();
        $this->aviso($this->corpo(), ['X-Honga-Timestamp' => (string) (time() - 3600)])->assertStatus(401);
    }

    public function test_um_aviso_que_falha_nao_fica_como_tratado(): void
    {
        (require __DIR__.'/../database/migrations/create_webhook_honga_sso_processados_table.php')->up();
        Schema::create('users', function (Blueprint $t) {
            $t->id();
            $t->unsignedBigInteger('honga_user_id')->nullable();
        });
        $corpo = $this->corpo(['event' => 'user.deleted']);

        config(['honga-auth.user_model' => 'Modelo\\QueNaoExiste']);
        $this->aviso($corpo)->assertStatus(500);
        $this->assertSame(0, DB::table('webhook_honga_sso_processados')->count());

        config(['honga-auth.user_model' => UtilizadorDoAviso::class]);
        $this->aviso($corpo)->assertOk()->assertJson(['status' => 'ok']);
        $this->aviso($corpo)->assertOk()->assertJson(['status' => 'duplicate']);
    }
}

class UtilizadorDoAviso extends Authenticatable
{
    use HasHongaUser;

    protected $table = 'users';

    public $timestamps = false;
}
