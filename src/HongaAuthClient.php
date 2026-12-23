<?php

namespace HongaYetu\AuthSDK;

use HongaYetu\AuthSDK\Exceptions\ContaHongaBloqueadaException;
use HongaYetu\AuthSDK\Exceptions\HongaAuthException;
use HongaYetu\AuthSDK\Exceptions\InvalidTokenException;
use HongaYetu\AuthSDK\Support\ContasBloqueadas;
use HongaYetu\AuthSDK\Support\HongaLogger;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;

class HongaAuthClient
{
    protected string $clientId;

    protected string $clientSecret;

    protected string $baseUrl;

    protected int $cacheMinutes = 5;

    public function __construct(string $clientId, string $clientSecret, string $baseUrl)
    {
        $this->clientId = $clientId;
        $this->clientSecret = $clientSecret;
        $this->baseUrl = rtrim($baseUrl, '/');
    }

    /**
     * Get the authorization URL for redirect
     */
    public function getAuthorizationUrl(string $redirectUri, ?string $state = null): string
    {
        $params = [
            'client_id' => $this->clientId,
            'redirect_uri' => $redirectUri,
            'response_type' => 'code',
        ];

        if ($state) {
            $params['state'] = $state;
        }

        $url = $this->baseUrl.'/oauth/authorize?'.http_build_query($params);

        HongaLogger::debug('Generated authorization URL', [
            'redirect_uri' => $redirectUri,
            'state' => $state,
            'url' => $url,
        ]);

        return $url;
    }

    /**
     * Exchange authorization code for access token
     *
     * @throws HongaAuthException
     */
    public function exchangeCodeForToken(string $code, string $redirectUri): array
    {
        HongaLogger::debug('Exchanging code for token', [
            'code' => substr($code, 0, 10).'...',
            'redirect_uri' => $redirectUri,
        ]);

        // Um bloqueio que chegue enquanto se espera pela resposta é mais novo do que ela e fica.
        $inicio = (int) now()->format('Uu');

        $response = Http::post($this->baseUrl.'/oauth/token', [
            'grant_type' => 'authorization_code',
            'code' => $code,
            'client_id' => $this->clientId,
            'client_secret' => $this->clientSecret,
            'redirect_uri' => $redirectUri,
        ]);

        if (! $response->successful()) {
            $error = $response->json();

            if ($bloqueada = ContaHongaBloqueadaException::daResposta($response->status(), $error)) {
                throw $bloqueada;
            }

            HongaLogger::error('Token exchange failed', [
                'status' => $response->status(),
                'error' => $error,
            ]);
            throw new HongaAuthException(
                $error['error_description'] ?? 'Erro ao trocar código por token',
                $response->status()
            );
        }

        $data = $response->json();

        HongaLogger::info('Token exchange successful', [
            'has_access_token' => isset($data['access_token']),
            'has_user' => isset($data['user']),
            'has_honga_session_id' => isset($data['honga_session_id']),
            'expires_in' => $data['expires_in'] ?? null,
        ]);

        if (($hongaUserId = (int) ($data['user']['id'] ?? 0)) > 0) {
            app(ContasBloqueadas::class)->esquecer($hongaUserId, $inicio);
        }

        return $data;
    }

    /**
     * Validate access token and get user data
     *
     * @throws InvalidTokenException
     * @throws ContaHongaBloqueadaException a conta está bloqueada (é também uma `InvalidTokenException`)
     */
    public function validateToken(string $token): array
    {
        $cacheKey = 'honga_token:'.hash('sha256', $token);

        HongaLogger::debug('Validating token', [
            'cache_key' => $cacheKey,
        ]);

        $data = Cache::remember($cacheKey, now()->addMinutes($this->cacheMinutes), function () use ($token) {
            HongaLogger::debug('Token not in cache, calling API');

            $response = Http::withToken($token)
                ->post($this->baseUrl.'/api/v1/auth/validate');

            if (! $response->successful()) {
                HongaLogger::warning('Token validation failed', [
                    'status' => $response->status(),
                ]);

                if ($bloqueada = ContaHongaBloqueadaException::daResposta($response->status(), $response->json())) {
                    throw $bloqueada;
                }

                throw new InvalidTokenException('Token inválido ou expirado');
            }

            $data = $response->json();

            if (! ($data['valid'] ?? false)) {
                HongaLogger::warning('Token marked as invalid');
                throw new InvalidTokenException('Token inválido');
            }

            HongaLogger::info('Token validated successfully', [
                'user_id' => $data['user']['id'] ?? null,
            ]);

            return $data;
        });

        // A resposta em cache pode ser de antes do bloqueio.
        $hongaUserId = (int) ($data['user']['id'] ?? 0);
        $bloqueio = $hongaUserId > 0 ? app(ContasBloqueadas::class)->bloqueio($hongaUserId) : null;

        if ($bloqueio !== null) {
            throw new ContaHongaBloqueadaException($bloqueio['motivo'], $bloqueio['contacto']);
        }

        return $data;
    }

    /**
     * Refresh access token
     *
     * @throws HongaAuthException
     */
    public function refreshToken(string $token): array
    {
        $response = Http::withToken($token)
            ->post($this->baseUrl.'/api/v1/auth/refresh');

        if (! $response->successful()) {
            if ($bloqueada = ContaHongaBloqueadaException::daResposta($response->status(), $response->json())) {
                $this->invalidateTokenCache($token);

                throw $bloqueada;
            }

            throw new HongaAuthException('Erro ao renovar token', $response->status());
        }

        $this->invalidateTokenCache($token);

        return $response->json();
    }

    /**
     * Revoke access token
     */
    public function revokeToken(string $token): bool
    {
        $response = Http::withToken($token)
            ->post($this->baseUrl.'/api/v1/auth/revoke');

        $this->invalidateTokenCache($token);

        return $response->successful();
    }

    /**
     * Get user info from token
     *
     * @throws InvalidTokenException
     */
    public function getUser(string $token): array
    {
        $data = $this->validateToken($token);

        return $data['user'] ?? [];
    }

    /**
     * Validate webhook signature
     */
    public function validateWebhookSignature(string $payload, string $signature, string $secret): bool
    {
        $expectedSignature = hash_hmac('sha256', $payload, $secret);

        return hash_equals($expectedSignature, $signature);
    }

    /**
     * Invalidate token cache
     */
    protected function invalidateTokenCache(string $token): void
    {
        $cacheKey = 'honga_token:'.hash('sha256', $token);
        Cache::forget($cacheKey);
    }

    /**
     * Set cache duration in minutes
     */
    public function setCacheMinutes(int $minutes): self
    {
        $this->cacheMinutes = $minutes;

        return $this;
    }

    /**
     * Get the base URL
     */
    public function getBaseUrl(): string
    {
        return $this->baseUrl;
    }

    /**
     * Get client ID
     */
    public function getClientId(): string
    {
        return $this->clientId;
    }

    /**
     * Get the SSO logout URL with continue parameter
     *
     * @param  string|null  $continueUrl  URL to redirect after logout (defaults to login route)
     * @return string The SSO logout URL
     */
    public function getSsoLogoutUrl(?string $continueUrl = null): string
    {
        // Usar /sair (mesmo endpoint que logout interno)
        $logoutUrl = config('honga-auth.logout_url', $this->baseUrl.'/sair');

        if (! $continueUrl) {
            // Usar logout_redirect_url se definido, senão usa a rota de login
            $logoutRedirectUrl = config('honga-auth.routes.logout_redirect_url');
            $continueUrl = $logoutRedirectUrl ?: route('login');
        }

        // Obter honga_session_id da sessão (guardado durante OAuth callback)
        $hongaSessionId = session('honga_session_id');

        $params = ['continue' => $continueUrl];
        if ($hongaSessionId) {
            $params['session'] = $hongaSessionId;
        }

        $url = $logoutUrl.'?'.http_build_query($params);

        HongaLogger::debug('Generated SSO logout URL', [
            'logout_url' => $logoutUrl,
            'continue_url' => $continueUrl,
            'has_session' => ! empty($hongaSessionId),
        ]);

        return $url;
    }

    /**
     * Register client session for SSO logout tracking
     *
     * @param  string  $accessToken  The access token from OAuth flow
     * @param  string  $hongaSessionId  The session ID from Honga Yetu
     * @param  string  $clientSessionId  The local session ID
     */
    public function registerSession(string $accessToken, string $hongaSessionId, string $clientSessionId): bool
    {
        HongaLogger::debug('Registering session for SSO logout', [
            'honga_session_id' => $hongaSessionId,
            'client_session_id' => $clientSessionId,
        ]);

        try {
            $response = Http::withToken($accessToken)
                ->post($this->baseUrl.'/api/v1/auth/sessions', [
                    'honga_session_id' => $hongaSessionId,
                    'client_session_id' => $clientSessionId,
                ]);

            if ($response->successful()) {
                HongaLogger::info('Session registered successfully', [
                    'honga_session_id' => $hongaSessionId,
                    'client_session_id' => $clientSessionId,
                ]);

                return true;
            }

            HongaLogger::warning('Session registration failed', [
                'status' => $response->status(),
                'response' => $response->json(),
            ]);

            return false;
        } catch (\Exception $e) {
            HongaLogger::error('Session registration exception', [
                'error' => $e->getMessage(),
            ]);

            return false;
        }
    }

    /**
     * Pede à central que envie um código SMS para confirmar um número.
     *
     * Um backend de app não tem como provar que um número é de quem o escreveu
     * — quem manda o SMS é a central, que também é a dona da identidade. Sem
     * isto, o telefone que entra no registo é apenas texto que alguém escreveu
     * num campo.
     *
     * Quando a conta já tem número, a resposta vem com `ja_tem: true` e **não**
     * sai SMS nenhum: o registo segue directo.
     *
     * Devolve o corpo tal como veio, incluindo os `estado: 'erro'` — quem
     * decide o que dizer ao utilizador é o backend, que é o único que sabe em
     * que ecrã ele está.
     *
     * @return array{estado: string, ja_tem?: bool, telefone?: string, pedido?: string, expira_em?: string, reenviar_em?: int, telefone_mascarado?: string, texto?: string, http: int}
     */
    public function pedirCodigoTelefone(int $hongaUserId, string $telefone): array
    {
        return $this->pedidoDeProjecto('/api/v1/sso/telefone/codigo', [
            'honga_user_id' => $hongaUserId,
            'telefone' => $telefone,
        ]);
    }

    /**
     * Confirma o código e grava o número na conta Honga Yetu.
     *
     * Em caso de êxito devolve `estado: 'ok'` e o `telefone` gravado — é esse,
     * e não o que a app escreveu, que o backend deve guardar localmente.
     *
     * @return array{estado: string, telefone?: string, profile_version?: int, texto?: string, tentativas_restantes?: int|null, http: int}
     */
    public function confirmarCodigoTelefone(int $hongaUserId, string $pedido, string $codigo): array
    {
        return $this->pedidoDeProjecto('/api/v1/sso/telefone/confirmar', [
            'honga_user_id' => $hongaUserId,
            'pedido' => $pedido,
            'codigo' => $codigo,
        ]);
    }

    /**
     * Chamada server-to-server autenticada como este projecto ligado.
     *
     * As credenciais vão em cabeçalho e não em corpo: são as mesmas que já
     * fazem o `POST /oauth/token`, portanto não há segredo novo para emitir nem
     * para distribuir. Um token emitido à mão no painel é mais um passo que,
     * por dar, não dá erro nenhum — dá uma funcionalidade que não responde.
     *
     * A falha de rede não rebenta: devolve um envelope de erro com a razão, para
     * o backend a poder mostrar. Um `catch` que devolvesse `null` obrigava quem
     * chama a inventar o que tinha acontecido.
     */
    protected function pedidoDeProjecto(string $caminho, array $corpo): array
    {
        try {
            $response = Http::withHeaders([
                'X-Client-Id' => $this->clientId,
                'X-Client-Secret' => $this->clientSecret,
                'Accept' => 'application/json',
            ])->post($this->baseUrl.$caminho, $corpo);
        } catch (\Exception $e) {
            HongaLogger::error('Pedido de projecto falhou', [
                'caminho' => $caminho,
                'error' => $e->getMessage(),
            ]);

            return [
                'estado' => 'erro',
                'texto' => 'Não foi possível falar com a Honga Yetu. Tenta de novo.',
                'http' => 0,
            ];
        }

        $data = $response->json();

        if (! is_array($data)) {
            HongaLogger::error('Resposta ilegível da central', [
                'caminho' => $caminho,
                'status' => $response->status(),
            ]);

            return [
                'estado' => 'erro',
                'texto' => 'Resposta inesperada da Honga Yetu.',
                'http' => $response->status(),
            ];
        }

        // O código HTTP viaja no corpo para o backend poder distinguir "código
        // errado" (422) de "este código já não existe" (410) sem ter de olhar
        // para o objecto Response.
        $data['http'] = $response->status();

        return $data;
    }
}
