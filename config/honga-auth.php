<?php

return [
    /*
    |--------------------------------------------------------------------------
    | Honga Yetu Authentication Configuration
    |--------------------------------------------------------------------------
    |
    | Configuration for connecting to the Honga Yetu central authentication
    | system. These credentials are provided when you register your project.
    |
    */

    'client_id' => env('HONGA_AUTH_CLIENT_ID'),

    'client_secret' => env('HONGA_AUTH_CLIENT_SECRET'),

    'base_url' => env('HONGA_AUTH_URL', 'https://conta.hongayetu.com'),

    /*
    |--------------------------------------------------------------------------
    | Webhook Secret
    |--------------------------------------------------------------------------
    |
    | The secret key used to verify webhook signatures from Honga Yetu.
    | This ensures that webhook requests are authentic.
    |
    */

    'webhook_secret' => env('HONGA_WEBHOOK_SECRET'),

    // Segundos de folga no `X-Honga-Timestamp` (relógio e fila). Vazio ou 0: 300.
    'webhook_tolerance' => env('HONGA_WEBHOOK_TOLERANCE') ?: 300,

    // Idade máxima do `timestamp` assinado do corpo, que as repetições mantêm. Vazio ou 0: 72 horas.
    'webhook_max_age' => env('HONGA_WEBHOOK_MAX_AGE') ?: 259200,

    /*
    |--------------------------------------------------------------------------
    | Bloqueio da conta Honga Yetu
    |--------------------------------------------------------------------------
    |
    | `web`: recusar sozinho, nas rotas `web`, quem a central bloqueou (nas de
    | API e nos painéis Filament põe-se o middleware `honga.conta`).
    | `apagar_tokens`: apagar os tokens locais da pessoa quando o aviso chega.
    | `cache`: onde se lembra que a tabela existe. Não uses a base de dados.
    | Uma variável vazia conta como ligada.
    |
    */

    'bloqueio' => [
        'web' => env('HONGA_BLOQUEIO_WEB', true),
        'apagar_tokens' => env('HONGA_BLOQUEIO_APAGAR_TOKENS', true),
        'cache' => env('HONGA_BLOQUEIO_CACHE') ?: 'file',
    ],

    /*
    |--------------------------------------------------------------------------
    | Webhook Idempotency & Versioning
    |--------------------------------------------------------------------------
    |
    | Since v1.4, incoming webhooks carry an `event_id` (UUID) and a
    | `profile_version` (monotonic counter). To enable idempotency and
    | out-of-order protection, publish the migrations and run them:
    |
    |   php artisan vendor:publish --tag=honga-auth-migrations
    |   php artisan migrate
    |
    | This adds the `webhook_honga_sso_processados` table and the
    | `honga_profile_version` column on `users`. Without the migrations the
    | SDK still works (legacy mode) but loses idempotency guarantees.
    |
    */

    /*
    |--------------------------------------------------------------------------
    | User Model
    |--------------------------------------------------------------------------
    |
    | The Eloquent model class that represents users in your application.
    | This model should use the HasHongaUser trait.
    |
    */

    'user_model' => env('HONGA_USER_MODEL', \App\Models\User::class),

    /*
    |--------------------------------------------------------------------------
    | Syncable Fields Mapping
    |--------------------------------------------------------------------------
    |
    | Fields mapping from Honga Yetu to your local user model.
    | Format: 'honga_field' => 'local_field'
    | These fields will be synced on login and when webhooks are received.
    |
    */

    'sync_fields' => [
        'nome' => 'name',
        'email' => 'email',
        'telefone' => 'telefone',
        'foto_link' => 'avatar',
        'aniversario' => 'data_nascimento',
        'genero' => 'genero',
    ],

    /*
    |--------------------------------------------------------------------------
    | Force Honga Authentication
    |--------------------------------------------------------------------------
    |
    | When enabled, users can only authenticate via Honga Yetu.
    | Traditional email/password login will be disabled.
    |
    */

    'force_honga_auth' => env('HONGA_FORCE_AUTH', false),

    /*
    |--------------------------------------------------------------------------
    | Cache Configuration
    |--------------------------------------------------------------------------
    |
    | Token validation results are cached to reduce API calls.
    | Configure the cache duration in minutes.
    |
    */

    'cache' => [
        'enabled' => env('HONGA_CACHE_ENABLED', true),
        'minutes' => env('HONGA_CACHE_MINUTES', 5),
    ],

    /*
    |--------------------------------------------------------------------------
    | Routes Configuration
    |--------------------------------------------------------------------------
    |
    | Configure the routes for OAuth callback and webhooks.
    |
    */

    'routes' => [
        'prefix' => 'honga-auth',
        'middleware' => ['web'],
        'webhook_middleware' => ['api'],
        'login_route' => 'login',
        'register_route' => 'register',
        'home_route' => '/',
        'logout_redirect_url' => env('HONGA_LOGOUT_REDIRECT_URL'),
        'registration_url' => env('HONGA_REGISTRATION_URL'),
    ],

    /*
    |--------------------------------------------------------------------------
    | SSO Logout URL
    |--------------------------------------------------------------------------
    |
    | The URL to redirect users for SSO logout.
    | When users click "Logout" in your app, they will be redirected to
    | HongaYetu to perform a centralized logout across all connected apps.
    |
    */

    'logout_url' => env('HONGA_AUTH_LOGOUT_URL', 'https://conta.hongayetu.com/sair'),

    /*
    |--------------------------------------------------------------------------
    | Debug Configuration
    |--------------------------------------------------------------------------
    |
    | When enabled, detailed debug logs will be written to a separate log file.
    | This is useful for troubleshooting authentication issues.
    | The log file will be created at storage/logs/honga-auth.log
    |
    */

    'debug' => env('HONGA_AUTH_DEBUG', false),
];
