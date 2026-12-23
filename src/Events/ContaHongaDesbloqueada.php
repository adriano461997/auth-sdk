<?php

namespace HongaYetu\AuthSDK\Events;

use Illuminate\Support\Collection;

final class ContaHongaDesbloqueada
{
    public function __construct(
        public readonly int $hongaUserId,
        public readonly Collection $utilizadores,
    ) {}
}
