# Contrato dos avisos da central e do bloqueio da conta (SDK 1.6)

Os cabeçalhos e os eventos estão no `Modules/HongaAuth/docs/webhook-contract.md` da central. Aqui fica o que o
SDK exige de um aviso.

| Verificação | Resposta se falhar |
|---|---|
| `HONGA_WEBHOOK_SECRET` configurado (só espaços conta como vazio) | 401, com `Log::error` |
| `X-Honga-Signature`: HMAC-SHA256 hexadecimal do **corpo cru**, comparado em tempo constante | 401 |
| `X-Honga-Timestamp` (desta tentativa) a menos de 300 s (`webhook_tolerance`) | 401 |
| `timestamp` do corpo, quando vem, com menos de 72 h (`webhook_max_age`), menos nos dois do bloqueio | 401 |
| `event` do corpo, quando vem, igual ao `X-Honga-Event` | 400 |
| `event` no corpo para `user.updated`, `user.deleted`, `session.revoked`, `user.bloqueado`, `user.desbloqueado` | 400 |

- Responde-se 4xx e não 5xx: na central, um 5xx conta para o disjuntor do destino e atrasa os outros avisos do
  mesmo serviço, também os de pagamento.
- O `X-Honga-Timestamp` e os outros cabeçalhos não entram na assinatura. Por isso o `event` e o `event_id` do
  corpo mandam sobre os cabeçalhos.
- Um aviso que falhe a ser tratado (4xx ou 5xx) não fica marcado como tratado.

## `user.bloqueado` e `user.desbloqueado` (a central ainda não os envia)

```json
{
  "event_id": "0b0e7c3a-6f0a-4a52-9a3e-2f6f0d1c9b11",
  "event": "user.bloqueado",
  "honga_user_id": 1234,
  "timestamp": "2026-12-23T10:42:31.123456+00:00",
  "motivo": "O texto que a pessoa lê.",
  "contacto": "geral@hongayetu.com"
}
```

```json
{
  "event_id": "5d2a9c10-1b7e-4f0c-8d55-6c1a2e9b7f30",
  "event": "user.desbloqueado",
  "honga_user_id": 1234,
  "timestamp": "2026-12-23T11:05:02.000000+00:00"
}
```

- `event`, `event_id` e `timestamp` são **obrigatórios no corpo**.
- `timestamp` é o momento do bloqueio ou do desbloqueio, com microssegundos, e não muda nas repetições. Um aviso
  mais antigo do que o último aplicado é ignorado. Não têm idade máxima. Um momento mais de 300 s no futuro é recusado
  (401). Sem os microssegundos, um bloqueio no mesmo segundo de uma entrada pode ser ignorado.
- O `event_id` só se marca no fim, por isso um aviso pode ser tratado duas vezes: o que ouvir o `ContaHongaBloqueada`
  tem de aguentar a repetição.
- Sem a tabela, a resposta é 200 com `status: sem_tabela`: fecham-se as sessões que se puderem, e o aviso pode ser
  repetido depois da migration.
- Não vai mais nada: nem nome, email ou telefone, nem a nota interna, nem quem bloqueou.
- Destino: o `webhook_url` dos projectos onde a pessoa entrou, menos os da PayYetu, e só os que têm segredo dos
  avisos.

## O 401 da central

No `/oauth/token`, no `/api/v1/auth/validate` e no `/api/v1/auth/refresh`: estado 401 com
`codigo: conta_honga_bloqueada`, `texto`, `motivo` e `contacto`. O SDK lança a `ContaHongaBloqueadaException`
(estende a `InvalidTokenException`). Mais nenhuma resposta conta como bloqueio.

## Instalar numa aplicação

1. `composer update hongayetu/auth-sdk`.
2. `php artisan vendor:publish --tag=honga-auth-bloqueio` e `php artisan migrate`.
3. Nas rotas `web` o bloqueio entra sozinho (desliga-se com `HONGA_BLOQUEIO_WEB=false`; vazio conta como ligado).
4. **Obrigatório** nas rotas de API com sessão ou token da aplicação: `honga.conta`, no fim do grupo `api` ou junto do
   `auth:*`. Corre sempre depois do `auth:*`, seja qual for a ordem. Com um middleware de autenticação próprio (um
   `sanctum.optional`, por exemplo), põe-no depois dele. Apagar os tokens não chega: a entrada por palavra-passe local e
   um registo a meio criam outros sem passar pela central.
5. Ouvir o `ContaHongaBloqueada` para fechar o que for só da aplicação.

### Painéis Filament

Um painel não usa o grupo `web`. Acrescenta o middleware a cada `PanelProvider`, depois do `Authenticate`, e como
persistente para valer também nos pedidos do Livewire:

```php
use HongaYetu\AuthSDK\Http\Middleware\GarantirContaHongaNaoBloqueada;

->authMiddleware([
    Authenticate::class,
    GarantirContaHongaNaoBloqueada::class,
], isPersistent: true)
```

Usa a classe e não o nome `honga.conta`: o Livewire compara classes. Vale para qualquer guard do painel, desde que o
modelo tenha o `honga_user_id`.

## Limites

- Na dúvida, deixa entrar: sem a tabela, ou com a base ou a cache a falhar, ninguém é recusado. Os avisos é que falham
  com 5xx, para a central os repetir.
- Custa uma consulta por chave primária em cada pedido com sessão ou token.
- A tabela ganha uma linha por cada pessoa que entra, bloqueada ou não: é o que impede um bloqueio atrasado de a trancar.
- Com os tokens apagados, uma aplicação móvel recebe um 401 comum. A pessoa lê o motivo quando tentar entrar.
- As ligações em tempo real já abertas não fecham: ouve o `ContaHongaBloqueada`.
- As sessões só se apagam logo com `SESSION_DRIVER=database` e um só provider nos guards de sessão. Senão acabam no
  pedido seguinte.
- Se o `user.desbloqueado` se perder, a marca só sai quando a pessoa voltar a entrar pela conta e a aplicação trocar
  o código **pelo SDK** (`exchangeCodeForToken`), o que também deixa gravado o momento, para um bloqueio atrasado não
  voltar a trancar. Um `validate` bom não a tira, e uma aplicação móvel que só valide o
  token continua recusada.
- O momento do bloqueio é o relógio da central e o do início da troca é o do satélite: com os relógios afastados, a
  comparação desloca-se o mesmo.
