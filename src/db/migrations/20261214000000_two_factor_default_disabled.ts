import type {Knex} from 'knex';

/**
 * Меняет поведение 2FA по умолчанию на «выключено».
 *
 * Раньше колонка `two_factor_enabled` создавалась со значением по умолчанию TRUE,
 * из-за чего все существующие пользователи автоматически получали требование
 * второго фактора при входе (хотя приложение ещё не было привязано).
 *
 * Здесь:
 * - меняем значение по умолчанию колонки на FALSE;
 * - выключаем 2FA у пользователей, которые её не настраивали (нет подтверждённого
 *   секрета). Те, кто реально привязал приложение-аутентификатор, сохраняют 2FA.
 */
export async function up(knex: Knex): Promise<void> {
    await knex.raw(`
        ALTER TABLE auth_users
            ALTER COLUMN two_factor_enabled SET DEFAULT FALSE;
    `);

    await knex.raw(`
        UPDATE auth_users
        SET two_factor_enabled = FALSE
        WHERE two_factor_secret IS NULL;
    `);
}

export async function down(knex: Knex): Promise<void> {
    await knex.raw(`
        ALTER TABLE auth_users
            ALTER COLUMN two_factor_enabled SET DEFAULT TRUE;
    `);
}
