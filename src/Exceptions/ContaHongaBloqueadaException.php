<?php

namespace HongaYetu\AuthSDK\Exceptions;

use HongaYetu\AuthSDK\Support\ContasBloqueadas;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Symfony\Component\HttpFoundation\Response;

/**
 * A central respondeu `401` com `codigo: conta_honga_bloqueada`, ou a pessoa tem o bloqueio marcado aqui.
 *
 * Estende a `InvalidTokenException` para os `catch` que as aplicações já têm continuarem a apanhá-la. Sem `catch`,
 * o Laravel chama o {@see render()}: termina a sessão local e responde com o motivo.
 */
class ContaHongaBloqueadaException extends InvalidTokenException
{
    public const CODIGO = 'conta_honga_bloqueada';

    public const CONTACTO = 'geral@hongayetu.com';

    public readonly string $motivo;

    public readonly string $contacto;

    public function __construct(string $motivo = '', ?string $contacto = null, ?string $texto = null)
    {
        $this->motivo = trim($motivo);
        $this->contacto = trim((string) $contacto) ?: self::CONTACTO;

        parent::__construct(trim((string) $texto) ?: $this->frase());
    }

    /**
     * Só é um bloqueio o `401` com este `codigo`. Um 401 qualquer, um 403 `conta_bloqueada` (a carteira PayYetu)
     * ou um erro da central não trancam ninguém.
     */
    public static function daResposta(int $estado, mixed $corpo): ?self
    {
        if ($estado !== 401 || ! is_array($corpo) || ($corpo['codigo'] ?? null) !== self::CODIGO) {
            return null;
        }

        $texto = static fn (string $campo): string => is_string($corpo[$campo] ?? null) ? $corpo[$campo] : '';

        return new self($texto('motivo'), $texto('contacto'), $texto('texto'));
    }

    /** O mesmo corpo que a central devolve. */
    public function paraArray(): array
    {
        return [
            'error' => 'invalid_token',
            'error_description' => $this->getMessage(),
            'estado' => 'erro',
            'auth' => true,
            'codigo' => self::CODIGO,
            'texto' => $this->getMessage(),
            'motivo' => $this->motivo,
            'contacto' => $this->contacto,
        ];
    }

    /** @param  list<string>  $guards  os guards onde a pessoa bloqueada está; vazio: o do pedido */
    public function render(Request $request, array $guards = []): Response
    {
        $this->terminarSessaoActual($request, $guards);

        if ($request->is('api/*') || $request->bearerToken() !== null || ($request->expectsJson() && ! $request->header('X-Inertia'))) {
            return response()->json($this->paraArray(), 401);
        }

        $rota = (string) config('honga-auth.routes.login_route', 'login');
        $destino = app('router')->has($rota) ? route($rota) : url('/');

        return redirect()->to($destino, $request->isMethod('GET') ? 302 : 303)
            ->with('error', $this->getMessage())
            ->with('honga_conta_bloqueada', $this->paraArray());
    }

    /**
     * Sai da sessão deste browser. Sem guards indicados, só se for a da pessoa: entrou pela conta Honga Yetu, ou
     * está marcada aqui como bloqueada. Um administrador que valide o token de outra pessoa não é posto fora, nem
     * quem estiver noutro guard do mesmo browser.
     *
     * @param  list<string>  $guards
     */
    public function terminarSessaoActual(Request $request, array $guards = []): void
    {
        try {
            if (! $request->hasSession()) {
                return;
            }

            if ($guards === []) {
                if (! $this->aSessaoEDaPessoa($request)) {
                    return;
                }

                $guards = [Auth::getDefaultDriver()];
            }

            foreach ($guards as $nome) {
                $guard = Auth::guard($nome);

                // Os guards de token (Sanctum) não têm sessão para terminar.
                if (method_exists($guard, 'logout')) {
                    $guard->logout();
                }
            }

            if ($this->ficaAlguem()) {
                // Fica outra pessoa noutro guard: saem só as chaves da conta Honga Yetu.
                $request->session()->forget(['honga_access_token', 'honga_token_expires_at', 'honga_session_id', 'honga_pending_user']);
                $request->session()->regenerate();
            } else {
                $request->session()->invalidate();
            }

            $request->session()->regenerateToken();
        } catch (\Throwable $e) {
            report($e);
        }
    }

    private function aSessaoEDaPessoa(Request $request): bool
    {
        if (! Auth::check()) {
            return false;
        }

        $hongaUserId = (int) (Auth::user()->honga_user_id ?? 0);

        return $hongaUserId > 0
            && ($request->session()->has('honga_access_token') || app(ContasBloqueadas::class)->bloqueio($hongaUserId) !== null);
    }

    private function ficaAlguem(): bool
    {
        foreach (config('auth.guards', []) as $nome => $guard) {
            if (($guard['driver'] ?? null) === 'session' && Auth::guard($nome)->check()) {
                return true;
            }
        }

        return false;
    }

    private function frase(): string
    {
        $motivo = $this->motivo;

        if ($motivo !== '' && ! preg_match('/[.!?…]$/u', $motivo)) {
            $motivo .= '.';
        }

        return 'A tua conta Honga Yetu está bloqueada.'.($motivo === '' ? '' : ' Motivo: '.$motivo).' Escreve para '.$this->contacto.'.';
    }
}
