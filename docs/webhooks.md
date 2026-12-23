# Contrato dos avisos da central (SDK 1.5.2)

Os cabeçalhos e os eventos estão no `Modules/HongaAuth/docs/webhook-contract.md` da central. Aqui fica o que o
SDK exige de um aviso.

| Verificação | Resposta se falhar |
|---|---|
| `HONGA_WEBHOOK_SECRET` configurado (só espaços conta como vazio) | 401, com `Log::error` |
| `X-Honga-Signature`: HMAC-SHA256 hexadecimal do **corpo cru**, comparado em tempo constante | 401 |
| `X-Honga-Timestamp` (desta tentativa) a menos de 300 s (`webhook_tolerance`) | 401 |
| `timestamp` do corpo, quando vem, com menos de 72 h (`webhook_max_age`) | 401 |
| `event` do corpo, quando vem, igual ao `X-Honga-Event` | 400 |
| `event` no corpo para `user.updated`, `user.deleted`, `session.revoked`, `user.bloqueado`, `user.desbloqueado` | 400 |

- Responde-se 4xx e não 5xx: na central, um 5xx conta para o disjuntor do destino e atrasa os outros avisos do
  mesmo serviço, também os de pagamento.
- O `X-Honga-Timestamp` e os outros cabeçalhos não entram na assinatura. Por isso o `event` e o `event_id` do
  corpo mandam sobre os cabeçalhos.
- Um aviso que falhe a ser tratado (4xx ou 5xx) não fica marcado como tratado.
