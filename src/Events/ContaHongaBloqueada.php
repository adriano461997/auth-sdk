<?php

namespace HongaYetu\AuthSDK\Events;

use Illuminate\Support\Collection;

/** A central bloqueou a conta. Para a aplicação fechar o que é só dela (tokens próprios, ligações em tempo real). */
final class ContaHongaBloqueada
{
    public function __construct(
        public readonly int $hongaUserId,
        public readonly string $motivo,
        public readonly string $contacto,
        public readonly Collection $utilizadores,
    ) {}
}
