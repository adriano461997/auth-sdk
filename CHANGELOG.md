# Changelog

## [1.6.0] — por publicar

### Adicionado

- Bloqueio da conta Honga Yetu: a `ContaHongaBloqueadaException` (o 401 `conta_honga_bloqueada` no `validate`,
  no `refresh` e na troca do código), os eventos `user.bloqueado` e `user.desbloqueado`, o middleware
  `honga.conta`, a tabela `honga_contas_bloqueadas` e os eventos Laravel `ContaHongaBloqueada` e
  `ContaHongaDesbloqueada`. O contrato está em `docs/webhooks.md`.

### Ao actualizar

- Publicar a tabela do bloqueio: `php artisan vendor:publish --tag=honga-auth-bloqueio` e `php artisan migrate`.
- Nas rotas `web`, quem estiver bloqueado passa a ser recusado sozinho.
- **Obrigatório nas rotas de API e nos painéis Filament:** pôr o middleware `honga.conta`. Sem ele, o bloqueio
  não fecha as aplicações móveis (`docs/webhooks.md`).
- Sem a tabela nada se parte, mas as sessões em `redis`, `file` ou `cookie` não fecham.

## [1.5.2] — 2026-12-23

### Segurança

- **O webhook aceitava avisos sem assinatura.** A assinatura só se conferia quando o cabeçalho vinha e havia
  segredo: quem soubesse o endereço podia desligar contas (`user.deleted`), terminar sessões e mudar perfis.
  Agora recusa sem assinatura, com assinatura errada, sem segredo e um aviso velho; o `event` e o `event_id` do
  corpo assinado mandam sobre os cabeçalhos.

### Adicionado

- Suporte a Laravel 13 (`illuminate ^13.0`).
- Testes (`composer test`).

### Corrigido

- Um aviso que falhava ficava marcado como tratado, e a repetição da central era ignorada.

### Ao actualizar

- **`HONGA_WEBHOOK_SECRET` passa a ser obrigatório**, igual ao segredo dos avisos do projecto na central. Sem
  ele, todos os avisos são recusados (401).
- O `X-Honga-Timestamp` passa a ser exigido (a central sempre o mandou). Os testes da aplicação que simulam
  avisos têm de o pôr.
- Com a configuração em cache, voltar a correr `php artisan config:cache` e recarregar os processos PHP.

## [1.5.0] — 2026-08-19

### Adicionado

- **Confirmação do número de telefone pela central.** Dois métodos novos no
  `HongaAuthClient`:
  - `pedirCodigoTelefone(int $hongaUserId, string $telefone): array`
  - `confirmarCodigoTelefone(int $hongaUserId, string $pedido, string $codigo): array`

  Até aqui, quem se registava numa app escrevia um número num campo e o backend
  gravava-o: ninguém provava que o número era seu, o mesmo número podia ficar em
  várias contas, e a conta Honga Yetu — que é a identidade — continuava sem
  telefone nenhum. Quem manda o SMS passa a ser a central, que é quem tem o
  gateway e é a dona do número.

  Quando a conta **já tem** número, o `pedirCodigoTelefone` responde
  `ja_tem: true` e não sai SMS nenhum — o registo segue directo.

- **Autenticação server-to-server por `client_id` + `client_secret`.** Os dois
  métodos usam os cabeçalhos `X-Client-Id`/`X-Client-Secret` com as credenciais
  que o projecto já tem configuradas. Não há token novo para emitir no painel
  nem para colar no `.env`: um passo manual que, por dar, não dá erro nenhum —
  dá uma funcionalidade que não responde.

### Notas

- As respostas vêm tal como a central as devolve, incluindo os `estado: 'erro'`,
  mais um `http` com o código de estado. É de propósito: o backend precisa de
  distinguir "código errado" (422) de "este código já não existe" (410) para
  dizer "tenta de novo" ou "pede outro", e só ele sabe em que ecrã está quem
  vai ler a frase.
- Falha de rede devolve `{estado: 'erro', texto: …, http: 0}` em vez de lançar.

### Requer

- Central com os endpoints `POST /api/v1/sso/telefone/{codigo,confirmar}`
  (>= 2026-08-19).
