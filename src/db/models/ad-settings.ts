import type {ValuesType} from 'utility-types';

import {Model} from '../';
import type {Nullable} from '../../utils/utility-types';

export const AdSettingsModelColumn = {
    Id: 'id',
    Enabled: 'enabled',
    Url: 'url',
    BindDn: 'bindDn',
    BindPassword: 'bindPassword',
    SearchBase: 'searchBase',
    SearchFilter: 'searchFilter',
    SearchAttributes: 'searchAttributes',
    TlsEnabled: 'tlsEnabled',
    CaCert: 'caCert',
    LoginAttribute: 'loginAttribute',
    EmailAttribute: 'emailAttribute',
    FirstNameAttribute: 'firstNameAttribute',
    LastNameAttribute: 'lastNameAttribute',
    IdAttribute: 'idAttribute',
    CreatedAt: 'createdAt',
    UpdatedAt: 'updatedAt',
} as const;

type AdSettingsModelColumnValues = ValuesType<typeof AdSettingsModelColumn>;

export type AdSettingsModelFields = Pick<AdSettingsModel, AdSettingsModelColumnValues>;

/**
 * Настройки авторизации через AD/LDAP. В таблице всегда одна строка (id = 1).
 * Модель служит источником данных для сервиса, который читается во время входа.
 */
export class AdSettingsModel
    extends Model
    implements Record<AdSettingsModelColumnValues, unknown>
{
    static get tableName() {
        return 'auth_ad_settings';
    }

    static get idColumn() {
        return AdSettingsModelColumn.Id;
    }

    id!: number;
    enabled!: boolean;
    url!: Nullable<string>;
    bindDn!: Nullable<string>;
    bindPassword!: Nullable<string>;
    searchBase!: Nullable<string>;
    searchFilter!: Nullable<string>;
    searchAttributes!: Nullable<string>;
    tlsEnabled!: boolean;
    caCert!: Nullable<string>;
    loginAttribute!: Nullable<string>;
    emailAttribute!: Nullable<string>;
    firstNameAttribute!: Nullable<string>;
    lastNameAttribute!: Nullable<string>;
    idAttribute!: Nullable<string>;
    createdAt!: string;
    updatedAt!: string;
}
