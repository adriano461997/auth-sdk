<?php

namespace HongaYetu\AuthSDK\Http\Controllers;

use HongaYetu\AuthSDK\Events\ContaHongaBloqueada;
use HongaYetu\AuthSDK\Events\ContaHongaDesbloqueada;
use HongaYetu\AuthSDK\Exceptions\ContaHongaBloqueadaException;
use HongaYetu\AuthSDK\HongaAuthClient;
use HongaYetu\AuthSDK\Support\ContasBloqueadas;
use HongaYetu\AuthSDK\Support\HongaLogger;
use HongaYetu\AuthSDK\Support\SessoesLocais;
use Illuminate\Database\QueryException;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Illuminate\Support\Carbon;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;

class WebhookController extends Controller
{
    protected HongaAuthClient $client;

    public function __construct(HongaAuthClient $client)
    {
        $this->client = $client;
    }

    /**
     * Os eventos que mexem na conta de alguém: o tipo tem de vir no corpo assinado, o cabeçalho não o escolhe.
     */
    private const EVENTOS_SO_PELO_CORPO = [
        'user.updated', 'user.deleted', 'session.revoked', 'user.bloqueado', 'user.desbloqueado',
    ];

    /**
     * O estado mais novo ganha pelo `timestamp`, por isso estes não têm idade máxima: um bloqueio que demorou
     * dias a chegar continua a valer.
     */
    private const EVENTOS_DO_BLOQUEIO = ['user.bloqueado', 'user.desbloqueado'];

    /** Sem a tabela só se fecham as sessões: o aviso não fica como tratado, para se poder repetir depois. */
    private const SEM_TABELA = 'sem_tabela';

    /**
     * Handle incoming webhook from Honga Yetu.
     *
     * Só entra o que a central assinou: HMAC-SHA256 do corpo cru com o segredo dos avisos.
     */
    public function handle(Request $request): JsonResponse
    {
        $payload = $request->getContent();
        $signature = (string) $request->header('X-Honga-Signature');

        HongaLogger::debug('Webhook received', [
            'event' => $request->header('X-Honga-Event'),
            'event_id' => $request->header('X-Honga-Event-Id'),
            'has_signature' => $signature !== '',
        ]);

        $webhookSecret = (string) config('honga-auth.webhook_secret');

        // 401 e não 5xx: na central, um 5xx conta para o disjuntor do destino e atrasava os outros avisos.
        if (trim($webhookSecret) === '') {
            Log::error('Aviso da Honga Yetu recusado: falta o HONGA_WEBHOOK_SECRET.');

            return response()->json(['error' => 'Webhook secret not configured'], 401);
        }

        if ($signature === '' || ! $this->client->validateWebhookSignature($payload, $signature, $webhookSecret)) {
            return $this->recusar($request, $signature === '' ? 'sem assinatura' : 'assinatura errada', 'Invalid signature', 401);
        }

        $data = json_decode($payload, true);

        if (! is_array($data)) {
            return $this->recusar($request, 'corpo ilegível', 'Invalid payload', 400);
        }

        $semIdade = in_array($data['event'] ?? null, self::EVENTOS_DO_BLOQUEIO, true);

        if (! $this->enviadoHaPouco($request) || (! $semIdade && ! $this->corpoRecente($data))) {
            return $this->recusar($request, 'aviso velho', 'Stale webhook', 401);
        }

        // A assinatura cobre o corpo, não os cabeçalhos: manda o corpo, e o cabeçalho só o pode confirmar.
        $noCorpo = is_string($data['event'] ?? null) ? $data['event'] : '';
        $noCabecalho = (string) $request->header('X-Honga-Event');

        if ($noCorpo !== '' && $noCabecalho !== '' && $noCorpo !== $noCabecalho) {
            return $this->recusar($request, 'o evento do cabeçalho não é o do corpo', 'Event mismatch', 400);
        }

        if ($noCorpo === '' && in_array($noCabecalho, self::EVENTOS_SO_PELO_CORPO, true)) {
            return $this->recusar($request, 'o corpo assinado não diz o evento', 'Missing event', 400);
        }

        $eventType = $noCorpo ?: $noCabecalho;
        $eventId = (string) (($data['event_id'] ?? null) ?: $request->header('X-Honga-Event-Id'));

        // Os do bloqueio fazem sair pessoas: tudo o que os define vem assinado.
        if (in_array($eventType, self::EVENTOS_DO_BLOQUEIO, true)
            && (empty($data['event_id']) || $this->momento($data) === null)) {
            return $this->recusar($request, 'bloqueio sem event_id ou timestamp', 'Invalid payload', 400);
        }

        // Um momento no futuro ganhava a todos os avisos seguintes, e ninguém voltava a mudar o estado da conta.
        if (in_array($eventType, self::EVENTOS_DO_BLOQUEIO, true) && $this->noFuturo($data)) {
            return $this->recusar($request, 'bloqueio com um momento no futuro', 'Invalid timestamp', 401);
        }

        HongaLogger::info('Processing webhook', [
            'event' => $eventType,
            'event_id' => $eventId,
            'honga_user_id' => $data['honga_user_id'] ?? null,
        ]);

        // Idempotency guard: if we have already processed this event_id, return 200
        // immediately so the central marks the delivery as delivered and does not
        // retry. Requires the publishable migration create_webhook_honga_sso_processados.
        // Os do bloqueio só se marcam no fim: se o processo morresse a meio, a repetição não fazia nada e a pessoa
        // continuava dentro. Repeti-los não estraga, porque o momento do aviso manda.
        $marcarNoFim = in_array($eventType, self::EVENTOS_DO_BLOQUEIO, true);

        if ($eventId !== '' && ($marcarNoFim ? $this->jaTratado($eventId) : $this->markEventAsProcessed($eventId, $eventType, $data))) {
            HongaLogger::info('Webhook duplicate ignored', ['event_id' => $eventId]);

            return response()->json(['status' => 'duplicate']);
        }

        // Um aviso que falhou não fica como tratado: a repetição da central tem de o voltar a fazer.
        try {
            $resposta = match ($eventType) {
                'user.updated' => $this->handleUserUpdated($data),
                'user.deleted' => $this->handleUserDeleted($data),
                'user.logout' => $this->handleUserLogout($data),
                'user.bloqueado' => $this->handleUserBloqueado($data),
                'user.desbloqueado' => $this->handleUserDesbloqueado($data),
                'session.revoked' => $this->handleSessionRevoked($data),
                default => response()->json(['status' => 'ignored']),
            };
        } catch (\Throwable $e) {
            $this->forgetEvent($eventId);

            throw $e;
        }

        if ($resposta->getStatusCode() >= 400) {
            $this->forgetEvent($eventId);
        } elseif ($marcarNoFim && ($resposta->getData(true)['status'] ?? null) !== self::SEM_TABELA) {
            $this->markEventAsProcessed($eventId, $eventType, $data);
        }

        return $resposta;
    }

    protected function recusar(Request $request, string $motivo, string $erro, int $estado): JsonResponse
    {
        Log::warning('Aviso da Honga Yetu recusado: '.$motivo.'.', [
            'evento' => $request->header('X-Honga-Event'),
            'ip' => $request->ip(),
        ]);

        return response()->json(['error' => $erro], $estado);
    }

    protected function noFuturo(array $data): bool
    {
        $folga = (int) config('honga-auth.webhook_tolerance') ?: 300;

        return intdiv((int) $this->momento($data), 1_000_000) > now()->timestamp + $folga;
    }

    protected function jaTratado(string $eventId): bool
    {
        return Schema::hasTable('webhook_honga_sso_processados')
            && DB::table('webhook_honga_sso_processados')->where('event_id', $eventId)->exists();
    }

    /** O `X-Honga-Timestamp` é o desta tentativa (a central põe um novo em cada uma). */
    protected function enviadoHaPouco(Request $request): bool
    {
        $marca = (string) $request->header('X-Honga-Timestamp');
        // Uma variável vazia no `.env` chega como '' e não pode valer 0.
        $folga = (int) config('honga-auth.webhook_tolerance') ?: 300;

        return ctype_digit($marca) && abs(now()->timestamp - (int) $marca) <= $folga;
    }

    /**
     * O `X-Honga-Timestamp` não é assinado; o `timestamp` do corpo é. A folga é larga por causa das repetições,
     * que levam o mesmo corpo. Os avisos sem `timestamp` (`user.logout`, `logigate.*`) passam.
     */
    protected function corpoRecente(array $data): bool
    {
        if (! array_key_exists('timestamp', $data)) {
            return true;
        }

        $momento = $this->momento($data);
        $idadeMaxima = (int) config('honga-auth.webhook_max_age') ?: 259200;

        return $momento !== null && now()->timestamp - intdiv($momento, 1_000_000) <= $idadeMaxima;
    }

    /** O `timestamp` do corpo em microssegundos. */
    protected function momento(array $data): ?int
    {
        $valor = $data['timestamp'] ?? null;

        if (! is_string($valor) || $valor === '') {
            return null;
        }

        try {
            return (int) Carbon::parse($valor)->format('Uu');
        } catch (\Throwable) {
            return null;
        }
    }

    protected function forgetEvent(string $eventId): void
    {
        if ($eventId !== '' && Schema::hasTable('webhook_honga_sso_processados')) {
            DB::table('webhook_honga_sso_processados')->where('event_id', $eventId)->delete();
        }
    }

    protected function handleUserBloqueado(array $data): JsonResponse
    {
        $hongaUserId = (int) ($data['honga_user_id'] ?? 0);

        if ($hongaUserId <= 0) {
            return response()->json(['error' => 'Missing honga_user_id'], 400);
        }

        $motivo = is_string($data['motivo'] ?? null) ? $data['motivo'] : '';
        $contacto = is_string($data['contacto'] ?? null) ? $data['contacto'] : ContaHongaBloqueadaException::CONTACTO;

        $aplicado = app(ContasBloqueadas::class)->aplicar($hongaUserId, true, (int) $this->momento($data), $motivo, $contacto);

        if ($aplicado === false) {
            return response()->json(['status' => 'ignored']);
        }

        $utilizadores = $this->utilizadores($hongaUserId);

        if ($utilizadores === null) {
            return response()->json(['error' => 'User model not configured'], 500);
        }

        $sessoes = app(SessoesLocais::class);
        $utilizadores->each(fn ($user) => $sessoes->terminar($user));

        event(new ContaHongaBloqueada($hongaUserId, $motivo, $contacto, $utilizadores));

        return response()->json(['status' => $aplicado === null ? self::SEM_TABELA : 'ok']);
    }

    protected function handleUserDesbloqueado(array $data): JsonResponse
    {
        $hongaUserId = (int) ($data['honga_user_id'] ?? 0);

        if ($hongaUserId <= 0) {
            return response()->json(['error' => 'Missing honga_user_id'], 400);
        }

        $aplicado = app(ContasBloqueadas::class)->aplicar($hongaUserId, false, (int) $this->momento($data));

        if ($aplicado === false) {
            return response()->json(['status' => 'ignored']);
        }

        event(new ContaHongaDesbloqueada($hongaUserId, $this->utilizadores($hongaUserId) ?? collect()));

        return response()->json(['status' => $aplicado === null ? self::SEM_TABELA : 'ok']);
    }

    /** `null` quando o modelo dos utilizadores não está configurado. */
    protected function utilizadores(int $hongaUserId): ?Collection
    {
        $userModel = config('honga-auth.user_model');

        if (! $userModel || ! class_exists($userModel)) {
            HongaLogger::error('User model not configured');

            return null;
        }

        return collect($userModel::where('honga_user_id', $hongaUserId)->get()->all());
    }

    /**
     * Tries to record the event_id. Returns true if the event was already processed
     * before (duplicate), false otherwise (first time we see it).
     *
     * If the dedup table does not exist yet (migration not published), behaves as
     * a no-op so the SDK keeps working before consumers run the new migration.
     */
    protected function markEventAsProcessed(string $eventId, string $eventType, array $data): bool
    {
        if (! Schema::hasTable('webhook_honga_sso_processados')) {
            return false;
        }

        try {
            DB::table('webhook_honga_sso_processados')->insert([
                'event_id' => $eventId,
                'event_type' => $eventType,
                'honga_user_id' => $data['honga_user_id'] ?? null,
                'processed_at' => now(),
            ]);

            return false;
        } catch (QueryException $e) {
            // PK já existe = evento duplicado. O SQLSTATE varia por driver:
            // MySQL agrega tudo em 23000; PostgreSQL usa 23505 (unique_violation).
            // Só com 23000, cada redelivery em Postgres rebentava com 500 e a
            // central reentregava para sempre — o oposto do que o guard promete.
            $sqlstate = $e->errorInfo[0] ?? $e->getCode();
            if (in_array((string) $sqlstate, ['23000', '23505'], true)) {
                return true;
            }
            throw $e;
        }
    }

    /**
     * Handle user.updated event
     */
    protected function handleUserUpdated(array $data): JsonResponse
    {
        $hongaUserId = $data['honga_user_id'] ?? null;

        HongaLogger::debug('Handling user.updated event', [
            'honga_user_id' => $hongaUserId,
        ]);

        if (! $hongaUserId) {
            HongaLogger::warning('user.updated missing honga_user_id');

            return response()->json(['error' => 'Missing honga_user_id'], 400);
        }

        $userModel = config('honga-auth.user_model');

        if (! $userModel || ! class_exists($userModel)) {
            HongaLogger::error('User model not configured');

            return response()->json(['error' => 'User model not configured'], 500);
        }

        $user = $userModel::where('honga_user_id', $hongaUserId)->first();

        if (! $user) {
            HongaLogger::info('User not found for sync', ['honga_user_id' => $hongaUserId]);

            return response()->json(['status' => 'user_not_found']);
        }

        $profileVersion = isset($data['profile_version']) ? (int) $data['profile_version'] : null;

        if (method_exists($user, 'syncFromHonga')) {
            $user->syncFromHonga($data['data'] ?? [], $profileVersion);
        }

        HongaLogger::info('User synced successfully', [
            'local_user_id' => $user->id,
            'honga_user_id' => $hongaUserId,
            'profile_version' => $profileVersion,
        ]);

        return response()->json(['status' => 'ok']);
    }

    /**
     * Handle user.deleted event
     */
    protected function handleUserDeleted(array $data): JsonResponse
    {
        $hongaUserId = $data['honga_user_id'] ?? null;

        HongaLogger::debug('Handling user.deleted event', [
            'honga_user_id' => $hongaUserId,
        ]);

        if (! $hongaUserId) {
            HongaLogger::warning('user.deleted missing honga_user_id');

            return response()->json(['error' => 'Missing honga_user_id'], 400);
        }

        $userModel = config('honga-auth.user_model');

        if (! $userModel || ! class_exists($userModel)) {
            HongaLogger::error('User model not configured');

            return response()->json(['error' => 'User model not configured'], 500);
        }

        $user = $userModel::where('honga_user_id', $hongaUserId)->first();

        if ($user && method_exists($user, 'unlinkFromHonga')) {
            $user->unlinkFromHonga();
        }

        HongaLogger::info('User unlinked due to deletion', [
            'honga_user_id' => $hongaUserId,
        ]);

        return response()->json(['status' => 'ok']);
    }

    /**
     * Handle user.logout event - SSO logout
     */
    protected function handleUserLogout(array $data): JsonResponse
    {
        $clientSessionId = $data['client_session_id'] ?? null;
        $hongaUserId = $data['honga_user_id'] ?? null;

        HongaLogger::debug('Handling user.logout event (SSO logout)', [
            'honga_user_id' => $hongaUserId,
            'client_session_id' => $clientSessionId,
        ]);

        if (! $clientSessionId) {
            HongaLogger::warning('SSO logout missing session ID');

            return response()->json(['error' => 'Missing session ID'], 400);
        }

        try {
            // Destroy the session
            $sessionHandler = app('session')->getHandler();
            $sessionHandler->destroy($clientSessionId);

            HongaLogger::info('Session destroyed via SSO logout', [
                'honga_user_id' => $hongaUserId,
                'client_session_id' => $clientSessionId,
            ]);

            return response()->json(['status' => 'ok']);
        } catch (\Exception $e) {
            HongaLogger::error('Failed to destroy session', [
                'error' => $e->getMessage(),
                'client_session_id' => $clientSessionId,
            ]);

            return response()->json(['error' => 'Failed to destroy session'], 500);
        }
    }

    /**
     * Handle session.revoked event
     */
    protected function handleSessionRevoked(array $data): JsonResponse
    {
        $hongaUserId = $data['honga_user_id'] ?? null;

        HongaLogger::info('Session revoked', [
            'honga_user_id' => $hongaUserId,
            'reason' => $data['reason'] ?? 'unknown',
        ]);

        return response()->json(['status' => 'ok']);
    }
}
