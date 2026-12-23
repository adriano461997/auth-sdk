<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        if (Schema::hasTable('honga_contas_bloqueadas')) {
            return;
        }

        Schema::create('honga_contas_bloqueadas', function (Blueprint $table) {
            $table->unsignedBigInteger('honga_user_id')->primary();
            $table->boolean('bloqueada');
            $table->text('motivo')->nullable();
            $table->string('contacto')->nullable();
            // O momento na central, em microssegundos.
            $table->unsignedBigInteger('evento_em');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('honga_contas_bloqueadas');
    }
};
