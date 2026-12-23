<?php

namespace HongaYetu\AuthSDK\Tests;

use HongaYetu\AuthSDK\Events\ContaHongaBloqueada;
use HongaYetu\AuthSDK\Events\ContaHongaDesbloqueada;
use HongaYetu\AuthSDK\Exceptions\ContaHongaBloqueadaException;
use HongaYetu\AuthSDK\Exceptions\HongaAuthException;
use HongaYetu\AuthSDK\Exceptions\InvalidTokenException;
use HongaYetu\AuthSDK\HongaAuthClient;
use HongaYetu\AuthSDK\HongaAuthServiceProvider;
use HongaYetu\AuthSDK\Http\Middleware\GarantirContaHongaNaoBloqueada;
use HongaYetu\AuthSDK\Support\ContasBloqueadas;
use HongaYetu\AuthSDK\Traits\HasHongaUser;
use Illuminate\Auth\Middleware\Authenticate;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\Request;
use Illuminate\Session\Middleware\StartSession;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;

class BloqueioDaContaTest extends TestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('honga-auth.user_model', Utilizador::class);
        $app['config']->set('auth.providers.users.model', Utilizador::class);
        $app['config']->set('session.driver', 'database');
        $app['config']->set('honga-auth.bloqueio.cache', 'array');
    }

    protected function defineRoutes($router): void
    {
        Route::get('/entrar', fn () => 'entrar')->name('login');
        Route::middleware('web')->get('/painel', fn () => 'dentro');
        Route::middleware(['web'])->post('/guardar', fn () => 'guardado');
        Route::middleware(['api', 'honga.conta'])->get('/api/eu', fn () => ['estado' => 'ok']);
        Route::middleware([StartSession::class, 'honga.conta', 'auth:web'])->get('/api/antes', fn () => 'dentro');
        Route::middleware([StartSession::class, 'auth:web', 'honga.conta'])->get('/api/depois', fn () => 'dentro');
        Route::middleware('honga.auth')->get('/api/central', fn () => ['estado' => 'ok']);
    }

    protected function setUp(): void
    {
        parent::setUp();

        Schema::create('users', function (Blueprint $t) {
            $t->id();
            $t->unsignedBigInteger('honga_user_id')->nullable();
            $t->rememberToken();
        });
        Schema::create('tokens', function (Blueprint $t) {
            $t->id();
            $t->unsignedBigInteger('utilizador_id');
        });
        Schema::create('sessions', function (Blueprint $t) {
            $t->string('id')->primary();
            $t->unsignedBigInteger('user_id')->nullable();
            $t->string('ip_address')->nullable();
            $t->text('user_agent')->nullable();
            $t->longText('payload');
            $t->integer('last_activity');
        });
        foreach (['create_webhook_honga_sso_processados_table', 'create_honga_contas_bloqueadas_table'] as $migracao) {
            (require __DIR__."/../database/migrations/{$migracao}.php")->up();
        }
    }

    private function pessoa(int $hongaId): Utilizador
    {
        $user = Utilizador::forceCreate(['honga_user_id' => $hongaId, 'remember_token' => 'antigo']);
        DB::table('tokens')->insert(['utilizador_id' => $user->id]);
        DB::table('sessions')->insert(['id' => Str::random(40), 'user_id' => $user->id, 'payload' => '', 'last_activity' => time()]);

        return $user;
    }

    /** @return array<string, mixed> */
    private function bloqueio(int $hongaId, string $evento = 'user.bloqueado', ?string $momento = null): array
    {
        return [
            'event_id' => (string) Str::uuid(),
            'event' => $evento,
            'honga_user_id' => $hongaId,
            'timestamp' => $momento ?? now()->format('Y-m-d\TH:i:s.uP'),
        ] + ($evento === 'user.bloqueado' ? ['motivo' => 'Uso indevido.', 'contacto' => 'geral@hongayetu.com'] : []);
    }

    private function estaBloqueada(int $hongaId): bool
    {
        return app(ContasBloqueadas::class)->bloqueio($hongaId) !== null;
    }

    public function test_o_bloqueio_acaba_com_os_tokens_e_as_sessoes_so_dessa_pessoa(): void
    {
        Event::fake([ContaHongaBloqueada::class]);
        $bloqueada = $this->pessoa(7);
        $outra = $this->pessoa(8);

        $this->aviso($this->bloqueio(7))->assertOk()->assertJson(['status' => 'ok']);

        $this->assertSame(0, DB::table('tokens')->where('utilizador_id', $bloqueada->id)->count());
        $this->assertSame(0, DB::table('sessions')->where('user_id', $bloqueada->id)->count());
        $this->assertNotSame('antigo', $bloqueada->fresh()->remember_token);
        $this->assertSame(1, DB::table('tokens')->where('utilizador_id', $outra->id)->count());
        $this->assertSame(1, DB::table('sessions')->where('user_id', $outra->id)->count());
        $this->assertSame('antigo', $outra->fresh()->remember_token);
        $this->assertTrue($this->estaBloqueada(7));
        $this->assertFalse($this->estaBloqueada(8));
        Event::assertDispatched(ContaHongaBloqueada::class, fn ($e) => $e->hongaUserId === 7 && $e->motivo === 'Uso indevido.');
    }

    public function test_um_bloqueio_sem_assinatura_nao_expulsa_ninguem(): void
    {
        $this->pessoa(7);

        $this->aviso($this->bloqueio(7), segredo: null)->assertStatus(401);

        $this->assertSame(1, DB::table('tokens')->count());
        $this->assertSame(1, DB::table('sessions')->count());
        $this->assertFalse($this->estaBloqueada(7));
    }

    public function test_um_bloqueio_sem_o_evento_assinado_e_recusado(): void
    {
        $corpo = $this->bloqueio(7);
        unset($corpo['event']);

        $this->aviso($corpo, evento: 'user.bloqueado')->assertStatus(400);
        $this->assertFalse($this->estaBloqueada(7));
    }

    public function test_quem_esta_bloqueado_e_recusado_na_web_e_na_api_e_os_outros_nao(): void
    {
        $bloqueada = $this->pessoa(7);
        $outra = $this->pessoa(8);
        $this->aviso($this->bloqueio(7))->assertOk();

        $this->actingAs($bloqueada)->get('/painel')->assertRedirect('/entrar')
            ->assertSessionHas('honga_conta_bloqueada.motivo', 'Uso indevido.');
        $this->assertGuest();

        $this->actingAs($bloqueada)->getJson('/api/eu')->assertStatus(401)
            ->assertJson(['codigo' => 'conta_honga_bloqueada', 'motivo' => 'Uso indevido.', 'contacto' => 'geral@hongayetu.com']);

        $this->actingAs($outra)->get('/painel')->assertOk()->assertSee('dentro');
        $this->actingAs($outra)->getJson('/api/eu')->assertOk();
    }

    public function test_o_desbloqueio_volta_a_deixar_entrar(): void
    {
        Event::fake([ContaHongaDesbloqueada::class]);
        $user = $this->pessoa(7);
        $this->aviso($this->bloqueio(7))->assertOk();
        $this->aviso($this->bloqueio(7, 'user.desbloqueado'))->assertOk();

        $this->actingAs($user)->get('/painel')->assertOk();
        Event::assertDispatched(ContaHongaDesbloqueada::class);
    }

    public function test_um_bloqueio_atrasado_nao_desfaz_um_desbloqueio_mais_novo(): void
    {
        $antigo = $this->bloqueio(7, momento: now()->subMinutes(10)->format('Y-m-d\TH:i:s.uP'));

        $this->aviso($this->bloqueio(7, 'user.desbloqueado'))->assertOk();
        $this->aviso($antigo)->assertOk()->assertJson(['status' => 'ignored']);

        $this->assertFalse($this->estaBloqueada(7));
    }

    public function test_um_aviso_que_falha_nao_fica_como_tratado(): void
    {
        $this->pessoa(7);
        $corpo = $this->bloqueio(7);

        config(['honga-auth.user_model' => 'Modelo\\QueNaoExiste']);
        $this->aviso($corpo)->assertStatus(500);

        config(['honga-auth.user_model' => Utilizador::class]);
        $this->aviso($corpo)->assertOk()->assertJson(['status' => 'ok']);
        $this->assertSame(0, DB::table('tokens')->count());
        $this->aviso($corpo)->assertOk()->assertJson(['status' => 'duplicate']);
    }

    public function test_sem_a_tabela_do_bloqueio_ninguem_fica_trancado(): void
    {
        Schema::drop('honga_contas_bloqueadas');
        $user = $this->pessoa(7);

        $this->aviso($this->bloqueio(7))->assertOk();

        $this->assertSame(0, DB::table('tokens')->count());
        $this->actingAs($user)->get('/painel')->assertOk();
    }

    public function test_o_honga_conta_corre_depois_do_auth_seja_qual_for_a_ordem(): void
    {
        $router = app('router');

        foreach (['/api/antes', '/api/depois'] as $uri) {
            $rota = $router->getRoutes()->match(Request::create($uri));
            $ordem = $router->gatherRouteMiddleware($rota);
            $this->assertGreaterThan(
                array_search(Authenticate::class.':web', $ordem, true),
                array_search(GarantirContaHongaNaoBloqueada::class, $ordem, true),
                $uri,
            );
        }
    }

    public function test_um_aviso_so_fica_marcado_depois_de_feito(): void
    {
        $this->pessoa(7);
        $corpo = $this->bloqueio(7);
        // Se o processo morresse aqui, com a marca já posta, a repetição não fazia nada.
        $marcado = null;
        Event::listen(ContaHongaBloqueada::class, function () use (&$marcado) {
            $marcado = DB::table('webhook_honga_sso_processados')->exists();
        });

        $this->aviso($corpo)->assertOk()->assertJson(['status' => 'ok']);
        $this->assertFalse($marcado);
        $this->assertTrue(DB::table('webhook_honga_sso_processados')->where('event_id', $corpo['event_id'])->exists());
    }

    public function test_um_aviso_recebido_sem_a_tabela_repete_se_depois_da_migration(): void
    {
        Schema::drop('honga_contas_bloqueadas');
        $this->pessoa(7);
        $corpo = $this->bloqueio(7);
        $this->aviso($corpo)->assertOk()->assertJson(['status' => 'sem_tabela']);

        (require __DIR__.'/../database/migrations/create_honga_contas_bloqueadas_table.php')->up();

        $this->aviso($corpo)->assertOk()->assertJson(['status' => 'ok']);
        $this->assertTrue($this->estaBloqueada(7));
    }

    public function test_um_momento_no_futuro_e_recusado(): void
    {
        $this->aviso($this->bloqueio(7, momento: now()->addMinutes(10)->format('Y-m-d\TH:i:s.uP')))->assertStatus(401);
        $this->assertFalse($this->estaBloqueada(7));
    }

    public function test_um_aviso_mais_novo_que_entra_a_meio_ganha(): void
    {
        $contas = app(ContasBloqueadas::class);
        $novo = (int) $this->microssegundos(now());
        $contas->aplicar(7, true, $novo - 10);
        $meteu = false;
        DB::listen(function ($consulta) use (&$meteu, $novo) {
            if (! $meteu && str_starts_with($consulta->sql, 'insert or ignore')) {
                $meteu = true;
                DB::table('honga_contas_bloqueadas')->update(['bloqueada' => false, 'evento_em' => $novo]);
            }
        });

        $this->assertFalse($contas->aplicar(7, true, $novo - 5));
        $this->assertTrue($meteu);
        $this->assertFalse($this->estaBloqueada(7));
    }

    public function test_os_grupos_guardam_o_que_outro_pacote_la_pos(): void
    {
        $router = app('router');
        $router->pushMiddlewareToGroup('web', 'outro.pacote');

        (new HongaAuthServiceProvider($this->app))->boot();

        $web = $router->getMiddlewareGroups()['web'];
        $this->assertContains('outro.pacote', $web);
        $this->assertCount(1, array_keys($web, GarantirContaHongaNaoBloqueada::class, true));
    }

    /** @return array<string, mixed> o 401 como a central o devolve */
    private function recusaDaCentral(): array
    {
        return [
            'error' => 'invalid_token', 'error_description' => 'x', 'estado' => 'erro', 'auth' => true,
            'codigo' => 'conta_honga_bloqueada', 'texto' => 'A tua conta Honga Yetu está bloqueada.',
            'motivo' => 'Uso indevido.', 'contacto' => 'geral@hongayetu.com',
        ];
    }

    public function test_o_cliente_reconhece_o_401_no_validate_no_refresh_e_na_troca_do_codigo(): void
    {
        Http::fake(['central.test/*' => Http::response($this->recusaDaCentral(), 401)]);
        $cliente = app(HongaAuthClient::class);

        foreach ([
            fn () => $cliente->validateToken('1|a'),
            fn () => $cliente->refreshToken('1|a'),
            fn () => $cliente->exchangeCodeForToken('codigo', 'https://app.test/volta'),
        ] as $chamada) {
            try {
                $chamada();
                $this->fail('Devia ter recusado.');
            } catch (ContaHongaBloqueadaException $e) {
                $this->assertSame('Uso indevido.', $e->motivo);
                $this->assertSame('geral@hongayetu.com', $e->contacto);
                $this->assertSame(401, $e->getStatusCode());
                $this->assertInstanceOf(InvalidTokenException::class, $e);
            }
        }

        $this->getJson('/api/central', ['Authorization' => 'Bearer 1|a'])->assertStatus(401)
            ->assertJson(['codigo' => 'conta_honga_bloqueada', 'motivo' => 'Uso indevido.']);
    }

    public function test_outros_erros_da_central_nao_sao_um_bloqueio(): void
    {
        foreach ([[401, ['error' => 'invalid_token']], [403, ['codigo' => 'conta_bloqueada']], [403, ['codigo' => 'conta_honga_bloqueada']], [500, []]] as $i => [$estado, $corpo]) {
            $this->app->forgetInstance(Factory::class);
            Http::clearResolvedInstances();
            Http::fake(['central.test/*' => Http::response($corpo, $estado)]);

            try {
                app(HongaAuthClient::class)->refreshToken('1|a');
                $this->fail('Devia ter falhado.');
            } catch (HongaAuthException $e) {
                $this->assertNotInstanceOf(ContaHongaBloqueadaException::class, $e, "caso {$i}");
            }
        }
    }

    public function test_a_resposta_em_cache_nao_passa_por_cima_do_bloqueio(): void
    {
        Http::fake(['central.test/*' => Http::response(['valid' => true, 'user' => ['id' => 7]])]);
        $cliente = app(HongaAuthClient::class);
        $cliente->validateToken('1|a');

        $this->aviso($this->bloqueio(7))->assertOk();

        $this->expectException(ContaHongaBloqueadaException::class);
        $cliente->validateToken('1|a');
    }

    /** @return array<string, mixed> */
    private function trocarCodigo(int $hongaId, ?\Closure $duranteOPedido = null): array
    {
        Http::fake(['central.test/*' => function () use ($hongaId, $duranteOPedido) {
            $duranteOPedido?->__invoke();

            return Http::response(['access_token' => '1|a', 'user' => ['id' => $hongaId]]);
        }]);

        return app(HongaAuthClient::class)->exchangeCodeForToken('codigo', 'https://app.test/volta');
    }

    private function microssegundos(Carbon $quando): string
    {
        return $quando->format('Y-m-d\TH:i:s.uP');
    }

    public function test_se_o_desbloqueio_se_perder_a_troca_do_codigo_tira_a_marca(): void
    {
        $this->aviso($this->bloqueio(7, momento: $this->microssegundos(now()->subMinute())))->assertOk();

        $this->trocarCodigo(7);

        $this->assertFalse($this->estaBloqueada(7));
    }

    public function test_um_validate_bom_nao_tira_a_marca(): void
    {
        $this->aviso($this->bloqueio(7, momento: $this->microssegundos(now()->subMinute())))->assertOk();
        Http::fake(['central.test/*' => Http::response(['valid' => true, 'user' => ['id' => 7]])]);

        try {
            app(HongaAuthClient::class)->validateToken('1|a');
            $this->fail('Devia ter recusado.');
        } catch (ContaHongaBloqueadaException) {
        }

        $this->assertTrue($this->estaBloqueada(7));
    }

    public function test_um_bloqueio_que_chega_durante_a_troca_do_codigo_fica(): void
    {
        $this->trocarCodigo(7, fn () => app(ContasBloqueadas::class)->aplicar(7, true, (int) now()->addSecond()->format('Uu'), 'Uso indevido.'));

        $this->assertTrue($this->estaBloqueada(7));
    }

    public function test_depois_da_troca_do_codigo_o_bloqueio_repetido_nao_volta_a_trancar(): void
    {
        $antigo = $this->bloqueio(7, momento: $this->microssegundos(now()->subMinute()));
        $this->aviso($antigo)->assertOk();
        $this->trocarCodigo(7);

        $this->aviso(['event_id' => (string) Str::uuid()] + $antigo)->assertOk()->assertJson(['status' => 'ignored']);

        $this->assertFalse($this->estaBloqueada(7));
    }

    public function test_um_bloqueio_atrasado_que_nunca_tinha_chegado_nao_tranca_depois_da_entrada(): void
    {
        $atrasado = $this->bloqueio(7, momento: $this->microssegundos(now()->subMinute()));
        $this->trocarCodigo(7);

        $this->aviso($atrasado)->assertOk()->assertJson(['status' => 'ignored']);

        $this->assertFalse($this->estaBloqueada(7));
    }

    public function test_o_bloqueio_e_o_desbloqueio_nao_tem_idade_maxima(): void
    {
        $this->aviso($this->bloqueio(7, momento: $this->microssegundos(now()->subDays(10))))->assertOk()->assertJson(['status' => 'ok']);
        $this->assertTrue($this->estaBloqueada(7));

        $this->aviso($this->bloqueio(7, 'user.desbloqueado', $this->microssegundos(now()->subDays(9))))->assertOk();
        $this->assertFalse($this->estaBloqueada(7));
    }

    public function test_com_varios_providers_nao_se_apagam_sessoes_pelo_numero_e_o_middleware_acaba_com_ela(): void
    {
        config([
            'auth.providers.administradores' => ['driver' => 'eloquent', 'model' => Administrador::class],
            'auth.guards.painel' => ['driver' => 'session', 'provider' => 'administradores'],
        ]);
        $user = $this->pessoa(7);

        $this->aviso($this->bloqueio(7))->assertOk();

        $this->assertSame(1, DB::table('sessions')->count());
        $this->assertSame(0, DB::table('tokens')->count());
        $this->actingAs($user)->get('/painel')->assertRedirect('/entrar');
        $this->assertGuest('web');
    }

    /** O que um painel Filament faz: sem o grupo `web`, com o guard dele e o middleware no `authMiddleware`. */
    public function test_um_painel_com_guard_proprio_fica_coberto_sem_o_grupo_web(): void
    {
        config([
            'auth.providers.administradores' => ['driver' => 'eloquent', 'model' => Administrador::class],
            'auth.guards.painel' => ['driver' => 'session', 'provider' => 'administradores'],
        ]);
        Route::middleware([StartSession::class, 'auth:painel', GarantirContaHongaNaoBloqueada::class])->get('/filament', fn () => 'painel');
        $admin = Administrador::forceCreate(['honga_user_id' => 7]);
        $outro = $this->pessoa(8);
        $this->aviso($this->bloqueio(7))->assertOk();

        $this->actingAs($outro, 'web')->actingAs($admin, 'painel')->withSession(['honga_access_token' => '1|a'])
            ->get('/filament')->assertRedirect('/entrar')->assertSessionMissing('honga_access_token');

        $this->assertGuest('painel');
        $this->assertAuthenticatedAs($outro, 'web');
    }

    public function test_o_middleware_ve_os_guards_de_sessao_mesmo_que_nao_sejam_o_do_pedido(): void
    {
        config([
            'auth.providers.administradores' => ['driver' => 'eloquent', 'model' => Administrador::class],
            'auth.guards.painel' => ['driver' => 'session', 'provider' => 'administradores'],
        ]);
        Route::middleware([StartSession::class, 'honga.conta'])->get('/sem-auth', fn () => 'dentro');
        $admin = Administrador::forceCreate(['honga_user_id' => 7]);
        $this->aviso($this->bloqueio(7))->assertOk();
        Auth::guard('painel')->setUser($admin);

        $this->get('/sem-auth')->assertRedirect('/entrar');
    }

    public function test_com_a_tabela_criada_o_bloqueio_custa_uma_consulta_por_pedido(): void
    {
        app(ContasBloqueadas::class)->bloqueio(7);
        // Um pedido novo: instância nova, a mesma cache.
        $this->app->forgetInstance(ContasBloqueadas::class);
        DB::enableQueryLog();

        app(ContasBloqueadas::class)->bloqueio(7);

        $this->assertCount(1, DB::getQueryLog());
    }

    public function test_o_nao_da_tabela_nao_fica_em_cache(): void
    {
        Schema::drop('honga_contas_bloqueadas');
        $this->assertNull(app(ContasBloqueadas::class)->bloqueio(7));

        (require __DIR__.'/../database/migrations/create_honga_contas_bloqueadas_table.php')->up();
        $this->aviso($this->bloqueio(7))->assertOk();

        $this->assertTrue($this->estaBloqueada(7));
    }

    public function test_o_callback_de_uma_conta_bloqueada_volta_ao_login_com_o_motivo(): void
    {
        Http::fake(['central.test/*' => Http::response($this->recusaDaCentral(), 401)]);

        $this->withSession(['honga_auth_state' => 'abc', 'honga_pending_user' => ['id' => 7]])->get('/honga-auth/callback?code=x&state=abc')
            ->assertRedirect('/entrar')
            ->assertSessionMissing('honga_pending_user')
            ->assertSessionHas('error', 'A tua conta Honga Yetu está bloqueada.')
            ->assertSessionHas('honga_conta_bloqueada.motivo', 'Uso indevido.');
    }
}

class Utilizador extends Authenticatable
{
    use HasApiTokens, HasHongaUser;

    protected $table = 'users';

    public $timestamps = false;
}

/** Faz do trait do Sanctum, que o pacote não exige. */
trait HasApiTokens
{
    public function tokens(): HasMany
    {
        return $this->hasMany(Token::class, 'utilizador_id');
    }
}

class Administrador extends Authenticatable
{
    protected $table = 'users';

    public $timestamps = false;
}

class Token extends Model
{
    protected $table = 'tokens';
}
