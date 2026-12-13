import type {Request} from '@gravity-ui/expresskit';
import LdapStrategy from 'passport-ldapauth';
import requestIp from 'request-ip';

import {USER_AGENT_HEADER} from '../constants/header';
import {ldapSignin, type LdapUserProfile} from '../services/auth/ldap-signin';
import type {LdapConfig} from '../types/nodekit';
import type {PlatformAuthorizedUser} from '../types/user';

export const LDAP_STRATEGY_NAME = 'ldapauth';

type LdapEntry = Record<string, unknown> & {dn?: string};

type LdapVerifyCallback = (error: unknown, user?: PlatformAuthorizedUser | false) => void;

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
 * Имена атрибутов настраиваются через AUTH_LDAP_*_ATTRIBUTE.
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

export const makeLdapStrategy = (config: LdapConfig) => {
    const verify = async (
        req: Request,
        user: LdapEntry,
        done: LdapVerifyCallback,
    ): Promise<void> => {
        try {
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

    return new LdapStrategy(
        {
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
            } as any,
            usernameField: 'login',
            passwordField: 'password',
            passReqToCallback: true,
        },
        verify as any,
    );
};
