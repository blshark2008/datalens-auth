import type {Knex} from 'knex';

/**
 * Добавляет поддержку двухфакторной аутентификации (TOTP) для пользователей.
 *
 * - two_factor_enabled — персональный переключатель пользователя, по умолчанию выключен.
 * - two_factor_secret — активный (подтверждённый) TOTP-секрет. Пока он не задан,
 *   второй фактор при входе не запрашивается, чтобы не заблокировать пользователя.
 * - two_factor_pending_secret — секрет, сгенерированный на этапе настройки и
 *   ожидающий подтверждения кодом из приложения-аутентификатора.
 */
export async function up(knex: Knex): Promise<void> {
    return knex.raw(`
        ALTER TABLE auth_users
            ADD COLUMN two_factor_enabled BOOLEAN NOT NULL DEFAULT FALSE,
            ADD COLUMN two_factor_secret TEXT,
            ADD COLUMN two_factor_pending_secret TEXT;
    `);
}

export async function down(knex: Knex): Promise<void> {
    return knex.raw(`
        ALTER TABLE auth_users
            DROP COLUMN two_factor_pending_secret,
            DROP COLUMN two_factor_secret,
            DROP COLUMN two_factor_enabled;
    `);
}
