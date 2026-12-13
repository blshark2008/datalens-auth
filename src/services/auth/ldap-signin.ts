import {transaction} from 'objection';

import {startSession} from '../../components/jwt-auth';
import {UserRole} from '../../constants/role';
import {USER_TYPE} from '../../constants/user';
import {UserModel, UserModelColumn} from '../../db/models/user';
import type {BigIntId} from '../../db/types/id';
import {getPrimary, getReplica} from '../../db/utils/db';
import {lowerEqual, setCurrentTime} from '../../db/utils/query';
import {insertRoles} from '../../db/utils/roles';
import {ServiceArgs} from '../../types/service';
import {Nullable, Optional} from '../../utils/utility-types';

export const LDAP_IDP_SLUG = 'ldap';

export interface LdapUserProfile {
    login: string;
    idpUserId: string;
    email: Optional<string>;
    firstName: Optional<string>;
    lastName: Optional<string>;
}

export interface LdapSigninArgs {
    profile: LdapUserProfile;
    userAgent: Optional<string>;
    userIp: Nullable<string>;
}

export interface LdapSigninResult {
    userId: BigIntId;
    accessToken: string;
    refreshToken: string;
}

/**
 * Авторизация пользователя, прошедшего проверку в LDAP.
 *
 * Если пользователь с таким idp_user_id/idp_slug (или логином) ещё не заведён в
 * auth_users — он создаётся и ему выдаётся роль по умолчанию. Благодаря этому
 * LDAP-пользователь получает внутренний user_id и становится доступен для выдачи
 * прав на дашборды (dashboard_permissions) наравне с локальными пользователями.
 */
export const ldapSignin = async (
    {ctx, trx}: ServiceArgs,
    args: LdapSigninArgs,
): Promise<LdapSigninResult> => {
    const {profile, userAgent, userIp} = args;

    const registry = ctx.get('registry');
    const {getId} = registry.getDbInstance();

    ctx.log('LDAP_SIGNIN', {login: profile.login});

    const existingUser = await UserModel.query(getReplica(trx))
        .select(UserModelColumn.UserId)
        .where(UserModelColumn.IdpType, LDAP_IDP_SLUG)
        .where((builder) =>
            builder
                .where(UserModelColumn.IdpUserId, profile.idpUserId)
                .orWhere(lowerEqual({column: UserModelColumn.Login, value: profile.login})),
        )
        .first()
        .timeout(UserModel.DEFAULT_QUERY_TIMEOUT);

    const result = await transaction(getPrimary(trx), async (transactionTrx) => {
        let userId: BigIntId;

        if (existingUser) {
            userId = existingUser.userId;

            await UserModel.query(transactionTrx)
                .where(UserModelColumn.UserId, userId)
                .patch({
                    [UserModelColumn.Login]: profile.login,
                    [UserModelColumn.Email]: profile.email ?? null,
                    [UserModelColumn.FirstName]: profile.firstName ?? null,
                    [UserModelColumn.LastName]: profile.lastName ?? null,
                    [UserModelColumn.IdpUserId]: profile.idpUserId,
                    [UserModelColumn.IdpType]: LDAP_IDP_SLUG,
                    [UserModelColumn.IdpSlug]: LDAP_IDP_SLUG,
                    [UserModelColumn.UpdatedAt]: setCurrentTime(),
                })
                .timeout(UserModel.DEFAULT_QUERY_TIMEOUT);
        } else {
            userId = await getId();

            await UserModel.query(transactionTrx)
                .insert({
                    [UserModelColumn.UserId]: userId,
                    [UserModelColumn.Login]: profile.login,
                    [UserModelColumn.Email]: profile.email,
                    [UserModelColumn.FirstName]: profile.firstName,
                    [UserModelColumn.LastName]: profile.lastName,
                    [UserModelColumn.IdpType]: LDAP_IDP_SLUG,
                    [UserModelColumn.IdpSlug]: LDAP_IDP_SLUG,
                    [UserModelColumn.IdpUserId]: profile.idpUserId,
                    [UserModelColumn.Type]: USER_TYPE.USER,
                })
                .timeout(UserModel.DEFAULT_QUERY_TIMEOUT);

            await insertRoles({
                trx: transactionTrx,
                userId,
                defaultRole: ctx.config.defaultRole as UserRole,
            });
        }

        const {accessToken, refreshToken} = await startSession(
            {ctx, trx: transactionTrx},
            {
                userId,
                userAgent,
                userIp,
            },
        );

        return {userId, accessToken, refreshToken};
    });

    const {signinSuccess} = registry.common.functions.get();
    await signinSuccess({
        ctx,
        userId: result.userId,
    });

    ctx.log('LDAP_SIGNIN_SUCCESS', {userId: result.userId});

    return result;
};
