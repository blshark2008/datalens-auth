import {transaction} from 'objection';

import {AdSettingsModel, AdSettingsModelColumn} from '../../db/models/ad-settings';
import {getPrimary} from '../../db/utils/db';
import {setCurrentTime} from '../../db/utils/query';
import type {LdapConfig, PlatformAppConfig} from '../../types/nodekit';
import type {ServiceArgs} from '../../types/service';
import type {Nullable} from '../../utils/utility-types';

const SINGLE_ROW_ID = 1;

const splitAttributes = (value: Nullable<string>): string[] =>
    (value ?? '')
        .split(',')
        .map((attribute) => attribute.trim())
        .filter(Boolean);

/**
 * Настройки AD/LDAP, как они хранятся в БД (сырые значения).
 */
export interface AdSettingsRow {
    enabled: boolean;
    url: Nullable<string>;
    bindDn: Nullable<string>;
    bindPassword: Nullable<string>;
    searchBase: Nullable<string>;
    searchFilter: Nullable<string>;
    searchAttributes: Nullable<string>;
    tlsEnabled: boolean;
    caCert: Nullable<string>;
    loginAttribute: Nullable<string>;
    emailAttribute: Nullable<string>;
    firstNameAttribute: Nullable<string>;
    lastNameAttribute: Nullable<string>;
    idAttribute: Nullable<string>;
}

/**
 * Частичное обновление настроек AD. Непереданные поля не изменяются.
 * Чтобы очистить поле — передайте `null` или пустую строку.
 */
export interface UpdateAdSettingsInput {
    enabled?: boolean;
    url?: Nullable<string>;
    bindDn?: Nullable<string>;
    bindPassword?: Nullable<string>;
    searchBase?: Nullable<string>;
    searchFilter?: Nullable<string>;
    searchAttributes?: Nullable<string>;
    tlsEnabled?: boolean;
    caCert?: Nullable<string>;
    loginAttribute?: Nullable<string>;
    emailAttribute?: Nullable<string>;
    firstNameAttribute?: Nullable<string>;
    lastNameAttribute?: Nullable<string>;
    idAttribute?: Nullable<string>;
}

const rowToSettings = (row: AdSettingsModel): AdSettingsRow => ({
    enabled: Boolean(row.enabled),
    url: row.url ?? null,
    bindDn: row.bindDn ?? null,
    bindPassword: row.bindPassword ?? null,
    searchBase: row.searchBase ?? null,
    searchFilter: row.searchFilter ?? null,
    searchAttributes: row.searchAttributes ?? null,
    tlsEnabled: Boolean(row.tlsEnabled),
    caCert: row.caCert ?? null,
    loginAttribute: row.loginAttribute ?? null,
    emailAttribute: row.emailAttribute ?? null,
    firstNameAttribute: row.firstNameAttribute ?? null,
    lastNameAttribute: row.lastNameAttribute ?? null,
    idAttribute: row.idAttribute ?? null,
});

/**
 * Читает строку настроек AD из БД (или null, если она не задана).
 *
 * Используется primary-подключение, чтобы включение/выключение AD-авторизации
 * и изменение параметров применялись сразу после сохранения.
 */
export const getAdSettingsRow = async ({trx}: ServiceArgs): Promise<AdSettingsRow | null> => {
    const row = await AdSettingsModel.query(getPrimary(trx))
        .findById(SINGLE_ROW_ID)
        .timeout(AdSettingsModel.DEFAULT_QUERY_TIMEOUT);

    return row ? rowToSettings(row) : null;
};

/**
 * Возвращает эффективный LDAP-конфиг для стратегии входа:
 * значения из БД (если заданы) переопределяют значения из переменных окружения.
 */
export const getEffectiveLdapConfig = async ({ctx, trx}: ServiceArgs): Promise<LdapConfig> => {
    const envConfig = (ctx.config as PlatformAppConfig).ldap;
    const row = await getAdSettingsRow({ctx, trx});

    if (!row) {
        // Настроек в БД нет — используем конфигурацию из переменных окружения.
        return envConfig;
    }

    const url = row.url ?? envConfig.url;

    return {
        enabled: row.enabled && Boolean(url),
        url: url ?? undefined,
        bindDN: row.bindDn ?? envConfig.bindDN,
        bindCredentials: row.bindPassword ?? envConfig.bindCredentials,
        searchBase: row.searchBase ?? envConfig.searchBase,
        searchFilter: row.searchFilter || envConfig.searchFilter,
        searchAttributes: row.searchAttributes
            ? splitAttributes(row.searchAttributes)
            : envConfig.searchAttributes,
        tlsEnabled: row.tlsEnabled,
        caCert: row.caCert ?? envConfig.caCert,
        loginAttribute: row.loginAttribute || envConfig.loginAttribute,
        emailAttribute: row.emailAttribute || envConfig.emailAttribute,
        firstNameAttribute: row.firstNameAttribute || envConfig.firstNameAttribute,
        lastNameAttribute: row.lastNameAttribute || envConfig.lastNameAttribute,
        idAttribute: row.idAttribute || envConfig.idAttribute,
    };
};

/**
 * Сохраняет настройки AD (upsert единственной строки) и возвращает итоговое состояние.
 */
export const updateAdSettings = async (
    {ctx, trx}: ServiceArgs,
    input: UpdateAdSettingsInput,
): Promise<AdSettingsRow> => {
    const patch: Record<string, unknown> = {
        [AdSettingsModelColumn.UpdatedAt]: setCurrentTime(),
    };

    const assign = (column: string, value: unknown) => {
        if (value !== undefined) {
            patch[column] = value === '' ? null : value;
        }
    };

    assign(AdSettingsModelColumn.Enabled, input.enabled);
    assign(AdSettingsModelColumn.Url, input.url);
    assign(AdSettingsModelColumn.BindDn, input.bindDn);
    assign(AdSettingsModelColumn.BindPassword, input.bindPassword);
    assign(AdSettingsModelColumn.SearchBase, input.searchBase);
    assign(AdSettingsModelColumn.SearchFilter, input.searchFilter);
    assign(AdSettingsModelColumn.SearchAttributes, input.searchAttributes);
    assign(AdSettingsModelColumn.TlsEnabled, input.tlsEnabled);
    assign(AdSettingsModelColumn.CaCert, input.caCert);
    assign(AdSettingsModelColumn.LoginAttribute, input.loginAttribute);
    assign(AdSettingsModelColumn.EmailAttribute, input.emailAttribute);
    assign(AdSettingsModelColumn.FirstNameAttribute, input.firstNameAttribute);
    assign(AdSettingsModelColumn.LastNameAttribute, input.lastNameAttribute);
    assign(AdSettingsModelColumn.IdAttribute, input.idAttribute);

    await transaction(getPrimary(trx), async (transactionTrx) => {
        const existing = await AdSettingsModel.query(transactionTrx)
            .findById(SINGLE_ROW_ID)
            .timeout(AdSettingsModel.DEFAULT_QUERY_TIMEOUT);

        if (existing) {
            await AdSettingsModel.query(transactionTrx)
                .where(AdSettingsModelColumn.Id, SINGLE_ROW_ID)
                .patch(patch)
                .timeout(AdSettingsModel.DEFAULT_QUERY_TIMEOUT);
        } else {
            await AdSettingsModel.query(transactionTrx)
                .insert({[AdSettingsModelColumn.Id]: SINGLE_ROW_ID, ...patch})
                .timeout(AdSettingsModel.DEFAULT_QUERY_TIMEOUT);
        }
    });

    ctx.log('UPDATE_AD_SETTINGS');

    const row = await getAdSettingsRow({ctx});

    // row не может быть null сразу после успешного upsert.
    return row as AdSettingsRow;
};
