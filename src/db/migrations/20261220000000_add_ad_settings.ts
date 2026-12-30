import type {Knex} from 'knex';

/**
 * Таблица с настройками авторизации через Active Directory / LDAP (в т.ч. LDAPS).
 *
 * Настройки редактируются администратором через UI и хранятся на сервере (в БД auth).
 * Сервис `datalens-auth` читает их во время входа, поэтому включение/выключение
 * AD-авторизации и изменение параметров подключения применяются без перезапуска.
 *
 * Таблица содержит одну строку (id = 1).
 */
export async function up(knex: Knex): Promise<void> {
    return knex.raw(`
        CREATE TABLE IF NOT EXISTS auth_ad_settings (
            id SMALLINT NOT NULL PRIMARY KEY DEFAULT 1,
            enabled BOOLEAN NOT NULL DEFAULT FALSE,
            url TEXT,
            bind_dn TEXT,
            bind_password TEXT,
            search_base TEXT,
            search_filter TEXT,
            search_attributes TEXT,
            tls_enabled BOOLEAN NOT NULL DEFAULT FALSE,
            ca_cert TEXT,
            login_attribute TEXT,
            email_attribute TEXT,
            first_name_attribute TEXT,
            last_name_attribute TEXT,
            id_attribute TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            CONSTRAINT auth_ad_settings_single_row CHECK (id = 1)
        );
    `);
}

export async function down(knex: Knex): Promise<void> {
    return knex.raw(`
        DROP TABLE auth_ad_settings;
    `);
}
