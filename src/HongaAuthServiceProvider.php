<?php

namespace HongaYetu\AuthSDK;

use HongaYetu\AuthSDK\Console\InstallCommand;
use HongaYetu\AuthSDK\Http\Middleware\GarantirContaHongaNaoBloqueada;
use HongaYetu\AuthSDK\Http\Middleware\HongaAuthMiddleware;
use HongaYetu\AuthSDK\Support\ContasBloqueadas;
use HongaYetu\AuthSDK\Support\Ligado;
use Illuminate\Contracts\Auth\Middleware\AuthenticatesRequests;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Routing\Router;
use Illuminate\Support\ServiceProvider;

class HongaAuthServiceProvider extends ServiceProvider
{
    /**
     * Register services.
     */
    public function register(): void
    {
        $this->mergeConfigFrom(
            __DIR__.'/../config/honga-auth.php',
            'honga-auth'
        );

        $this->app->singleton(HongaAuthClient::class, function ($app) {
            return new HongaAuthClient(
                config('honga-auth.client_id'),
                config('honga-auth.client_secret'),
                config('honga-auth.base_url')
            );
        });

        $this->app->alias(HongaAuthClient::class, 'honga-auth');

        $this->app->singleton(ContasBloqueadas::class);
    }

    /**
     * Bootstrap services.
     */
    public function boot(): void
    {
        $this->publishes([
            __DIR__.'/../config/honga-auth.php' => config_path('honga-auth.php'),
        ], 'honga-auth-config');

        $this->publishes([
            __DIR__.'/../database/migrations/add_honga_user_id_to_users_table.php' => database_path('migrations/'.date('Y_m_d_His', strtotime('-2 second')).'_add_honga_user_id_to_users_table.php'),
            __DIR__.'/../database/migrations/add_honga_profile_version_to_users_table.php' => database_path('migrations/'.date('Y_m_d_His', strtotime('-1 second')).'_add_honga_profile_version_to_users_table.php'),
            __DIR__.'/../database/migrations/create_webhook_honga_sso_processados_table.php' => database_path('migrations/'.date('Y_m_d_His').'_create_webhook_honga_sso_processados_table.php'),
        ], 'honga-auth-migrations');

        // À parte, para quem já publicou as outras não as ficar com duas vezes.
        $this->publishes([
            __DIR__.'/../database/migrations/create_honga_contas_bloqueadas_table.php' => database_path('migrations/2026_12_23_000000_create_honga_contas_bloqueadas_table.php'),
        ], 'honga-auth-bloqueio');

        $this->loadRoutesFrom(__DIR__.'/../routes/honga-auth.php');

        if ($this->app->runningInConsole()) {
            $this->commands([
                InstallCommand::class,
            ]);
        }

        $router = $this->app->make(Router::class);
        $router->aliasMiddleware('honga.auth', HongaAuthMiddleware::class);
        $router->aliasMiddleware('honga.conta', GarantirContaHongaNaoBloqueada::class);

        $this->registarNoKernel($router, Ligado::sim(config('honga-auth.bloqueio.web')));
    }

    /**
     * O `honga.conta` corre sempre depois do `auth:*`, seja qual for a ordem na rota (antes dele não há pessoa para
     * ver, e o bloqueio não valia), e entra no grupo `web` se estiver ligado.
     *
     * Pelo kernel, que é quem passa os grupos ao router: um acrescento feito só no router perdia-se se o kernel
     * só fosse resolvido depois (acontece nos testes das aplicações). O kernel reescreve os grupos do router, por
     * isso devolve-se o que outros pacotes lá tenham posto.
     */
    private function registarNoKernel(Router $router, bool $naWeb): void
    {
        $antes = $router->getMiddlewareGroups();
        $kernel = $this->app->make(Kernel::class);
        $temGrupo = method_exists($kernel, 'appendMiddlewareToGroup') && isset($kernel->getMiddlewareGroups()['web']);

        if (method_exists($kernel, 'addToMiddlewarePriorityAfter')) {
            $kernel->addToMiddlewarePriorityAfter(AuthenticatesRequests::class, GarantirContaHongaNaoBloqueada::class);
        } elseif (($posicao = array_search(AuthenticatesRequests::class, $router->middlewarePriority, true)) !== false) {
            array_splice($router->middlewarePriority, $posicao + 1, 0, [GarantirContaHongaNaoBloqueada::class]);
        }

        if ($naWeb && $temGrupo) {
            $kernel->appendMiddlewareToGroup('web', GarantirContaHongaNaoBloqueada::class);
        } elseif ($naWeb) {
            $router->pushMiddlewareToGroup('web', GarantirContaHongaNaoBloqueada::class);
        }

        foreach ($antes as $grupo => $middlewares) {
            foreach ($middlewares as $middleware) {
                $router->pushMiddlewareToGroup($grupo, $middleware);
            }
        }
    }
}
