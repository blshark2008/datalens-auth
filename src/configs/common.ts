import {AuthPolicy} from '@gravity-ui/expresskit';
import type {AppConfig} from '@gravity-ui/nodekit';

import {Feature, FeaturesConfig} from '../components/features/types';
import {MASTER_TOKEN_HEADER} from '../constants/header';
import {UserRole} from '../constants/role';
import type {AuthType} from '../types/nodekit';
import {getEnvCert, getEnvTokenVariable, getEnvVariable, isTrueArg} from '../utils/env-utils';

export const features: FeaturesConfig = {
    [Feature.ReadOnlyMode]: false,
    [Feature.UseIpV6]: false,
};

const appSensitiveKeys = [MASTER_TOKEN_HEADER];

const ACCESS_TOKEN_TTL = 60 * 15; // 15 min

export default {
    appName: 'datalens-auth',

    appSocket: 'dist/run/server.sock',

    expressTrustProxyNumber: 3,
    expressBodyParserJSONConfig: {
        limit: '50mb',
    },
    expressBodyParserURLEncodedConfig: {
        limit: '50mb',
        extended: false,
    },

    appAuthPolicy: AuthPolicy.required,

    defaultRole: UserRole.Viewer,

    uiAppEndpoint: getEnvVariable('UI_APP_ENDPOINT'),
    authCookieEndpoint: getEnvVariable('AUTH_COOKIE_ENDPOINT'),
    authCookieName: getEnvVariable('AUTH_COOKIE_NAME'),
    disableWildcardCookie: isTrueArg(getEnvVariable('DISABLE_WILDCARD_COOKIE')),
    cookieSameSiteMode: getEnvVariable('COOKIE_SAME_SITE_MODE'),

    accessTokenTTL: ACCESS_TOKEN_TTL,
    refreshTokenTTL: 60 * 60 * 24 * 10, // 10 days
    sessionTTL: 60 * 60 * 24 * 30, // 30 days
    serviceAccountAccessTokenTTL: ACCESS_TOKEN_TTL,
    maxServiceAccountClientJwtTTL: 600, // 10 minutes

    tokenPrivateKey: getEnvCert(process.env.TOKEN_PRIVATE_KEY as string),
    tokenPublicKey: getEnvCert(process.env.TOKEN_PUBLIC_KEY as string),

    appSensitiveKeys: appSensitiveKeys,
    appSensitiveHeaders: appSensitiveKeys,

    masterToken: getEnvTokenVariable('MASTER_TOKEN'),

    swaggerEnabled: isTrueArg(getEnvVariable('SWAGGER_ENABLED')),

    manageLocalUsersDisabled: isTrueArg(getEnvVariable('AUTH_MANAGE_LOCAL_USERS_DISABLED')),
    signupDisabled: isTrueArg(getEnvVariable('AUTH_SIGNUP_DISABLED')),

    authType: (getEnvVariable('AUTH_TYPE') || 'NATIVE').toUpperCase() as AuthType,

    twoFactorIssuer: getEnvVariable('AUTH_TWO_FACTOR_ISSUER') || 'DataLens',
    twoFactorEnabled: !isTrueArg(getEnvVariable('AUTH_TWO_FACTOR_DISABLED')),

    ldap: {
        enabled:
            (getEnvVariable('AUTH_TYPE') || 'NATIVE').toUpperCase() === 'LDAP' &&
            Boolean(getEnvVariable('AUTH_LDAP_URL')),
        url: getEnvVariable('AUTH_LDAP_URL'),
        bindDN: getEnvVariable('AUTH_LDAP_BIND_DN'),
        bindCredentials: getEnvVariable('AUTH_LDAP_BIND_PASSWORD'),
        searchBase: getEnvVariable('AUTH_LDAP_SEARCH_BASE'),
        searchFilter: getEnvVariable('AUTH_LDAP_SEARCH_FILTER') || '(uid={{username}})',
        searchAttributes: (getEnvVariable('AUTH_LDAP_SEARCH_ATTRIBUTES') || '')
            .split(',')
            .map((attribute) => attribute.trim())
            .filter(Boolean),
        tlsEnabled: isTrueArg(getEnvVariable('AUTH_LDAP_TLS_ENABLED')),
        caCert: getEnvVariable('AUTH_LDAP_TLS_CA_CERT'),
        loginAttribute: getEnvVariable('AUTH_LDAP_LOGIN_ATTRIBUTE') || 'uid',
        emailAttribute: getEnvVariable('AUTH_LDAP_EMAIL_ATTRIBUTE') || 'mail',
        firstNameAttribute: getEnvVariable('AUTH_LDAP_FIRST_NAME_ATTRIBUTE') || 'givenName',
        lastNameAttribute: getEnvVariable('AUTH_LDAP_LAST_NAME_ATTRIBUTE') || 'sn',
        idAttribute: getEnvVariable('AUTH_LDAP_ID_ATTRIBUTE') || 'dn',
    },

    features,
} satisfies Partial<AppConfig>;
