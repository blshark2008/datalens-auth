import type {Request} from '@gravity-ui/expresskit';
import LdapStrategy from 'passport-ldapauth';
import requestIp from 'request-ip';

import {USER_AGENT_HEADER} from '../constants/header';
import {getEffectiveLdapConfig} from '../services/settings/ad-settings';
import {ldapSignin, type LdapUserProfile} from '../services/auth/ldap-signin';
import type {LdapConfig} from '../types/nodekit';
import type {PlatformAuthorizedUser} from '../types/user';

export const LDAP_STRATEGY_NAME = 'ldapauth';

type LdapEntry = Record<string, unknown> & {dn?: string};

type LdapVerifyCallback = (error: unknown, user?: PlatformAuthorizedUser | false) => void;

type LdapOptionsCallback = (
    error: unknown,
    configuration?: Record<string, unknown>,
) => void;

// Конфиг LDAP, использованный для текущего запроса. Складывается в req во время
// получения опций стратегии, чтобы verify-колбэк мог разобрать запись LDAP с теми
// же настройками (имена атрибутов и т.п.).
const LDAP_CONFIG_KEY = '__adLdapConfig';

const getFirstValue = (entry: LdapEntry, attribute: string): string | undefined => {
    const value = entry[attribute];

    if (Array.isArray(value)) {
        const first = value.find((item) => item !== null && item !== undefined);
        return first === undefined ? undefined : String(first);
    }

    return value === null || value === undefined ? undefined : String(value);
};

/**
 * Преобразует запись LDAP в профиль пользователя платформы.
 * Имена атрибутов настраиваются в настройках AD/LDAP.
 */
export const mapLdapEntryToProfile = (entry: LdapEntry, config: LdapConfig): LdapUserProfile => {
    const login = getFirstValue(entry, config.loginAttribute) ?? getFirstValue(entry, 'uid');
    const idpUserId = getFirstValue(entry, config.idAttribute) ?? entry.dn ?? login ?? '';

    return {
        login: login ?? '',
        idpUserId: String(idpUserId),
        email: getFirstValue(entry, config.emailAttribute),
        firstName: getFirstValue(entry, config.firstNameAttribute),
        lastName: getFirstValue(entry, config.lastNameAttribute),
    };
};

/**
 * Создаёт LDAP-стратегию, которая читает настройки из БД на каждый запрос входа.
 * Благодаря этому администратор может включать/выключать AD-авторизацию и менять
 * параметры подключения (в т.ч. LDAPS) без перезапуска сервиса.
 *
 * Если AD-авторизация выключена, стратегия завершает аутентификацию неуспехом.
 */
export const makeLdapStrategy = () => {
    const verify = async (
        req: Request,
        user: LdapEntry,
        done: LdapVerifyCallback,
    ): Promise<void> => {
        try {
            const config = (req as unknown as Record<string, LdapConfig>)[LDAP_CONFIG_KEY];
            const profile = mapLdapEntryToProfile(user, config);

            if (!profile.login) {
                throw new Error('LDAP user has no login attribute');
            }

            const {userId, accessToken, refreshToken} = await ldapSignin(
                {ctx: req.ctx},
                {
                    profile,
                    userAgent: req.headers[USER_AGENT_HEADER],
                    userIp: requestIp.getClientIp(req),
                },
            );

            done(null, {userId, accessToken, refreshToken});
        } catch (err) {
            req.ctx.logError('AUTH_ERROR', err);
            done(null, false);
        }
    };

    const getOptions = (req: Request, callback: LdapOptionsCallback): void => {
        getEffectiveLdapConfig({ctx: req.ctx})
            .then((config) => {
                if (!config.enabled || !config.url) {
                    // AD-авторизация выключена — стратегия завершает вход неуспехом,
                    // чтобы passport перешёл к следующей стратегии / вернул ошибку.
                    callback(new Error('LDAP authentication is disabled'));
                    return;
                }

                (req as unknown as Record<string, LdapConfig>)[LDAP_CONFIG_KEY] = config;

                callback(null, {
                    server: {
                        url: config.url,
                        bindDN: config.bindDN,
                        bindCredentials: config.bindCredentials,
                        searchBase: config.searchBase,
                        searchFilter: config.searchFilter,
                        searchAttributes: config.searchAttributes,
                        tlsOptions: config.tlsEnabled
                            ? {ca: config.caCert ? [config.caCert] : undefined}
                            : undefined,
                    },
                    usernameField: 'login',
                    passwordField: 'password',
                    passReqToCallback: true,
                });
            })
            .catch((err) => {
                req.ctx.logError('AUTH_ERROR', err);
                callback(err);
            });
    };

    return new LdapStrategy(getOptions as any, verify as any);
};
