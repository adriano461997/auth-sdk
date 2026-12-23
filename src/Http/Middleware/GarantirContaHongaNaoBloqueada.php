<?php

namespace HongaYetu\AuthSDK\Http\Middleware;

use Closure;
use HongaYetu\AuthSDK\Exceptions\ContaHongaBloqueadaException;
use HongaYetu\AuthSDK\Support\ContasBloqueadas;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Symfony\Component\HttpFoundation\Response;

/**
 * Recusa os pedidos de quem a central bloqueou (`honga.conta`). Nas rotas `web` entra sozinho; nas de API
 * põe-se no grupo ou ao lado do `auth:*` (corre sempre depois dele) e nos painéis Filament no `authMiddleware`. Vê o utilizador do pedido e o de cada
 * guard de sessão. Qualquer falha a saber quem é ou se está bloqueado deixa passar.
 */
class GarantirContaHongaNaoBloqueada
{
    public function __construct(private readonly ContasBloqueadas $contas) {}

    public function handle(Request $request, Closure $next): Response
    {
        $bloqueio = null;
        $guards = [];
        $vistos = [];

        foreach ($this->guards($request) as $guard) {
            try {
                $utilizador = $guard === null ? $request->user() : Auth::guard($guard)->user();
                $hongaUserId = (int) ($utilizador?->honga_user_id ?? 0);

                if ($hongaUserId <= 0) {
                    continue;
                }

                if (! array_key_exists($hongaUserId, $vistos)) {
                    $vistos[$hongaUserId] = $this->contas->bloqueio($hongaUserId);
                }

                if ($vistos[$hongaUserId] !== null) {
                    $bloqueio = $vistos[$hongaUserId];
                    $guards[] = $guard ?? Auth::getDefaultDriver();
                }
            } catch (\Throwable $e) {
                report($e);
            }
        }

        if ($bloqueio === null) {
            return $next($request);
        }

        return (new ContaHongaBloqueadaException($bloqueio['motivo'], $bloqueio['contacto']))
            ->render($request, array_values(array_unique($guards)));
    }

    /** @return list<?string> `null` é o do pedido */
    private function guards(Request $request): array
    {
        if (! $request->hasSession()) {
            return [null];
        }

        $deSessao = array_keys(array_filter(config('auth.guards', []), fn ($guard) => ($guard['driver'] ?? null) === 'session'));

        return [null, ...$deSessao];
    }
}
