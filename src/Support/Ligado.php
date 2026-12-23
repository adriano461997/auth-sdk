<?php

namespace HongaYetu\AuthSDK\Support;

/** Um interruptor que só se desliga de propósito: uma variável vazia no `.env` conta como ligada. */
class Ligado
{
    public static function sim(mixed $valor): bool
    {
        return $valor === null || $valor === '' || filter_var($valor, FILTER_VALIDATE_BOOL);
    }
}
