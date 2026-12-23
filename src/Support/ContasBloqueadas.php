<?php

namespace HongaYetu\AuthSDK\Support;

use Illuminate\Contracts\Cache\Repository;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * Quem a central mandou bloquear, na tabela `honga_contas_bloqueadas`.
 *
 * Um erro nosso nunca tranca ninguém: sem a tabela, ou com a base a falhar, ninguém está bloqueado. O `evento_em`
 * (microssegundos) é o da central, para um aviso atrasado não desfazer um mais novo.
 */
class ContasBloqueadas
{
    public const TABELA = 'honga_contas_bloqueadas';

    private bool $temTabela = false;

    /** @return array{motivo: string, contacto: ?string}|null */
    public function bloqueio(int $hongaUserId): ?array
    {
        try {
            if (! $this->temTabela()) {
                return null;
            }

            $linha = DB::table(self::TABELA)->where('honga_user_id', $hongaUserId)->first();

            return $linha && $linha->bloqueada
                ? ['motivo' => (string) $linha->motivo, 'contacto' => $linha->contacto]
                : null;
        } catch (\Throwable $e) {
            $this->duvidarDaTabela();
            report($e);

            return null;
        }
    }

    /**
     * Grava o que veio no aviso. Devolve `false` quando o aviso é mais antigo do que o último aplicado e `null`
     * quando falta a tabela. Falha com excepção, para a central voltar a entregar.
     *
     * A linha tranca-se antes de comparar: com dois avisos ao mesmo tempo, fica o mais novo.
     */
    public function aplicar(int $hongaUserId, bool $bloqueada, int $eventoEm, ?string $motivo = null, ?string $contacto = null): ?bool
    {
        if (! $this->temTabela()) {
            HongaLogger::warning('Falta a tabela das contas bloqueadas: publica a migration (honga-auth-bloqueio).');

            return null;
        }

        try {
            // Fora da transacção: no MySQL, o INSERT repetido prende a linha partilhada, e dois ao mesmo tempo
            // ficavam à espera um do outro quando a quisessem só para si.
            DB::table(self::TABELA)->insertOrIgnore(
                ['honga_user_id' => $hongaUserId, 'bloqueada' => false, 'evento_em' => 0],
            );

            return DB::transaction(function () use ($hongaUserId, $bloqueada, $eventoEm, $motivo, $contacto): bool {
                $linha = DB::table(self::TABELA)->where('honga_user_id', $hongaUserId)->lockForUpdate()->first();

                if ($linha === null || (int) $linha->evento_em > $eventoEm) {
                    return false;
                }

                DB::table(self::TABELA)->where('honga_user_id', $hongaUserId)
                    ->update(['bloqueada' => $bloqueada, 'motivo' => $motivo, 'contacto' => $contacto, 'evento_em' => $eventoEm]);

                return true;
            }, 3);
        } catch (\Throwable $e) {
            $this->duvidarDaTabela();

            throw $e;
        }
    }

    /**
     * A central acabou de trocar um código pela pessoa: se o aviso do desbloqueio se perdeu, a marca sai aqui. Só
     * sai um bloqueio anterior ao início desse pedido, e fica gravado o momento, para o aviso repetido não voltar
     * a trancar.
     */
    public function esquecer(int $hongaUserId, int $inicioDoPedido): void
    {
        try {
            if (! $this->temTabela()) {
                return;
            }

            // A linha cria-se mesmo sem bloqueio anterior: um aviso atrasado, que nunca chegou a ser aplicado,
            // também não pode trancar quem a central acabou de deixar entrar.
            DB::table(self::TABELA)->insertOrIgnore(
                ['honga_user_id' => $hongaUserId, 'bloqueada' => false, 'evento_em' => $inicioDoPedido],
            );
            DB::table(self::TABELA)->where('honga_user_id', $hongaUserId)->where('evento_em', '<', $inicioDoPedido)
                ->update(['bloqueada' => false, 'motivo' => null, 'contacto' => null, 'evento_em' => $inicioDoPedido]);
        } catch (\Throwable $e) {
            $this->duvidarDaTabela();
            report($e);
        }
    }

    /**
     * Só se guarda o «sim»: sem a tabela pergunta-se sempre, para a migration valer logo. Guarda-se fora da base de
     * dados (ficheiros, por omissão), senão a pergunta à cache custava a consulta que se quer poupar.
     */
    private function temTabela(): bool
    {
        if ($this->temTabela) {
            return true;
        }

        try {
            if ($this->cache()->get($this->chave())) {
                return $this->temTabela = true;
            }
        } catch (\Throwable $e) {
            HongaLogger::warning('Cache do bloqueio indisponível.', ['erro' => $e->getMessage()]);
        }

        if (! Schema::hasTable(self::TABELA)) {
            return false;
        }

        try {
            $this->cache()->forever($this->chave(), true);
        } catch (\Throwable $e) {
            HongaLogger::warning('Cache do bloqueio indisponível.', ['erro' => $e->getMessage()]);
        }

        return $this->temTabela = true;
    }

    private function duvidarDaTabela(): void
    {
        $this->temTabela = false;

        try {
            $this->cache()->forget($this->chave());
        } catch (\Throwable $e) {
            HongaLogger::warning('Cache do bloqueio indisponível.', ['erro' => $e->getMessage()]);
        }
    }

    private function cache(): Repository
    {
        return Cache::store(config('honga-auth.bloqueio.cache') ?: 'file');
    }

    private function chave(): string
    {
        return 'honga_auth:tabela_bloqueio:'.sha1((string) DB::connection()->getDatabaseName());
    }
}
