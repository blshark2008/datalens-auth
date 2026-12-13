import type {FeaturesConfig} from '../components/features/types';
import type {UserRole} from '../constants/role';
import type {Registry} from '../registry';

import type {PlatformCtxInfo, PlatformCtxSubject} from './ctx';

export type AuthType = 'NATIVE' | 'LDAP';

export interface LdapConfig {
    enabled: boolean;
    url?: string;
    bindDN?: string;
    bindCredentials?: string;
    searchBase?: string;
    searchFilter?: string;
    searchAttributes?: string[];
    tlsEnabled: boolean;
    caCert?: string;
    loginAttribute: string;
    emailAttribute: string;
    firstNameAttribute: string;
    lastNameAttribute: string;
    idAttribute: string;
}

export interface PlatformAppConfig {
    features: FeaturesConfig;
    dynamicFeaturesEndpoint?: string;
    masterToken: string[];

    uiAppEndpoint: string;
    authCookieEndpoint?: string;

    authCookieName?: string;
    disableWildcardCookie?: boolean;
    cookieSameSiteMode?: string;

    accessTokenTTL: number;
    refreshTokenTTL: number;
    sessionTTL: number;
    serviceAccountAccessTokenTTL: number;
    maxServiceAccountClientJwtTTL?: number;

    tokenPrivateKey: string;
    tokenPublicKey: string;

    defaultRole: `${UserRole}`;

    swaggerEnabled: boolean;

    manageLocalUsersDisabled: boolean;
    signupDisabled: boolean;

    authType: AuthType;
    ldap: LdapConfig;

    twoFactorIssuer: string;
    twoFactorEnabled: boolean;
}

export interface PlatformAppDynamicConfig {
    features?: FeaturesConfig;
}

export interface PlatformAppContextParams {
    info: PlatformCtxInfo;
    registry: Registry;
    subject: PlatformCtxSubject;
}
