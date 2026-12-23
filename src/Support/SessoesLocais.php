<?php

namespace HongaYetu\AuthSDK\Support;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;

/**
 * Acaba com o que mantém a pessoa dentro desta aplicação: os tokens, o «lembrar-me» e as sessões na base de dados.
 *
 * As sessões noutros sítios (redis, ficheiros), ou numa aplicação com vários tipos de conta, não se apagam aqui:
 * acabam no pedido seguinte, pelo middleware `honga.conta`.
 */
class SessoesLocais
{
    public function terminar(Model $user): void
    {
        $this->apagarTokens($user);
        $this->esquecerLembrarMe($user);
        $this->apagarSessoes($user);
    }

    private function apagarTokens(Model $user): void
    {
        if (! Ligado::sim(config('honga-auth.bloqueio.apagar_tokens'))) {
            return;
        }

        // Sanctum ou Passport: ambos chamam `HasApiTokens` ao trait.
        $temTokens = collect(class_uses_recursive($user))->contains(fn (string $trait) => class_basename($trait) === 'HasApiTokens');

        if ($temTokens) {
            $user->tokens()->delete();
        }
    }

    private function esquecerLembrarMe(Model $user): void
    {
        $coluna = method_exists($user, 'getRememberTokenName') ? $user->getRememberTokenName() : '';

        if ($coluna !== '' && Schema::connection($user->getConnectionName())->hasColumn($user->getTable(), $coluna)) {
            $user->forceFill([$coluna => Str::random(60)])->saveQuietly();
        }
    }

    private function apagarSessoes(Model $user): void
    {
        // Com mais de um provider nos guards de sessão, o `user_id` da tabela pode ser de um administrador com o
        // mesmo número: não se apaga por ele, e o middleware acaba com a sessão no pedido seguinte.
        if (config('session.driver') !== 'database' || $this->haVariosProvidersDeSessao()) {
            return;
        }

        DB::connection(config('session.connection'))
            ->table(config('session.table', 'sessions'))
            ->where('user_id', $user->getKey())
            ->delete();
    }

    private function haVariosProvidersDeSessao(): bool
    {
        return collect(config('auth.guards', []))->where('driver', 'session')->pluck('provider')->unique()->count() > 1;
    }
}
