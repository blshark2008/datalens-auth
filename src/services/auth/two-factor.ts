import {AppError} from '@gravity-ui/nodekit';
import QRCode from 'qrcode';

import {startSession} from '../../components/jwt-auth';
import {buildOtpauthUri, generateTotpSecret, verifyTotpCode} from '../../components/two-factor';
import {AUTH_ERROR} from '../../constants/error-constants';
import {UserModel, UserModelColumn} from '../../db/models/user';
import type {BigIntId} from '../../db/types/id';
import {getPrimary, getReplica} from '../../db/utils/db';
import {setCurrentTime} from '../../db/utils/query';
import {ServiceArgs} from '../../types/service';
import type {Nullable} from '../../utils/utility-types';

export interface TwoFactorStatus {
    enabled: boolean;
    configured: boolean;
}

export interface TwoFactorSetup {
    secret: string;
    otpauthUri: string;
    qrCodeDataUrl: string;
}

const getTwoFactorUser = async (
    {trx}: ServiceArgs,
    userId: BigIntId,
): Promise<{
    userId: BigIntId;
    login: Nullable<string>;
    email: Nullable<string>;
    twoFactorEnabled: boolean;
    twoFactorSecret: Nullable<string>;
    twoFactorPendingSecret: Nullable<string>;
}> => {
    const user = await UserModel.query(getReplica(trx))
        .select([
            UserModelColumn.UserId,
            UserModelColumn.Login,
            UserModelColumn.Email,
            UserModelColumn.TwoFactorEnabled,
            UserModelColumn.TwoFactorSecret,
            UserModelColumn.TwoFactorPendingSecret,
        ])
        .where(UserModelColumn.UserId, userId)
        .first()
        .timeout(UserModel.DEFAULT_QUERY_TIMEOUT);

    if (!user) {
        throw new AppError(AUTH_ERROR.USER_NOT_EXISTS, {code: AUTH_ERROR.USER_NOT_EXISTS});
    }

    return {
        userId: user.userId,
        login: user.login,
        email: user.email,
        twoFactorEnabled: Boolean(user.twoFactorEnabled),
        twoFactorSecret: user.twoFactorSecret,
        twoFactorPendingSecret: user.twoFactorPendingSecret,
    };
};

export const getTwoFactorStatus = async (
    {ctx, trx}: ServiceArgs,
    {userId}: {userId: BigIntId},
): Promise<TwoFactorStatus> => {
    ctx.log('GET_TWO_FACTOR_STATUS', {userId});

    const user = await getTwoFactorUser({ctx, trx}, userId);

    return {
        enabled: user.twoFactorEnabled,
        configured: Boolean(user.twoFactorSecret),
    };
};

/**
 * Включает 2FA для пользователя (без секрета). Привязка приложения-аутентификатора
 * (генерация секрета и подтверждение кодом) выполняется при первом входе после включения.
 */
export const enableTwoFactor = async (
    {ctx, trx}: ServiceArgs,
    {userId}: {userId: BigIntId},
): Promise<void> => {
    ctx.log('ENABLE_TWO_FACTOR', {userId});

    await getTwoFactorUser({ctx, trx}, userId);

    await UserModel.query(getPrimary(trx))
        .patch({
            [UserModelColumn.TwoFactorEnabled]: true,
            [UserModelColumn.TwoFactorPendingSecret]: null,
            [UserModelColumn.UpdatedAt]: setCurrentTime(),
        })
        .where({[UserModelColumn.UserId]: userId})
        .timeout(UserModel.DEFAULT_QUERY_TIMEOUT);

    ctx.log('ENABLE_TWO_FACTOR_SUCCESS', {userId});
};

/**
 * Начинает привязку приложения-аутентификатора: генерирует секрет, сохраняет его как
 * pending и возвращает QR-код и otpauth-ссылку. Вызывается на шаге входа.
 */
export const beginTwoFactorSetup = async (
    {ctx, trx}: ServiceArgs,
    {userId}: {userId: BigIntId},
): Promise<TwoFactorSetup> => {
    ctx.log('BEGIN_TWO_FACTOR_SETUP', {userId});

    const user = await getTwoFactorUser({ctx, trx}, userId);

    const secret = generateTotpSecret();

    await UserModel.query(getPrimary(trx))
        .patch({
            [UserModelColumn.TwoFactorPendingSecret]: secret,
            [UserModelColumn.UpdatedAt]: setCurrentTime(),
        })
        .where({[UserModelColumn.UserId]: userId})
        .timeout(UserModel.DEFAULT_QUERY_TIMEOUT);

    const accountName = user.login || user.email || String(userId);
    const otpauthUri = buildOtpauthUri({
        secret,
        accountName,
        issuer: ctx.config.twoFactorIssuer,
    });

    // Готовим QR-код для интеграции с приложением-аутентификатором,
    // чтобы пользователю не вводить секрет вручную.
    const qrCodeDataUrl = await QRCode.toDataURL(otpauthUri, {
        errorCorrectionLevel: 'M',
        margin: 1,
        width: 220,
    });

    ctx.log('BEGIN_TWO_FACTOR_SETUP_SUCCESS', {userId});

    return {secret, otpauthUri, qrCodeDataUrl};
};

export const confirmTwoFactorSetup = async (
    {ctx, trx}: ServiceArgs,
    {userId, code}: {userId: BigIntId; code: string},
): Promise<void> => {
    ctx.log('CONFIRM_TWO_FACTOR_SETUP', {userId});

    const user = await getTwoFactorUser({ctx, trx}, userId);

    if (!user.twoFactorPendingSecret) {
        throw new AppError(AUTH_ERROR.TWO_FACTOR_SETUP_NOT_STARTED, {
            code: AUTH_ERROR.TWO_FACTOR_SETUP_NOT_STARTED,
        });
    }

    if (!verifyTotpCode(user.twoFactorPendingSecret, code)) {
        throw new AppError(AUTH_ERROR.TWO_FACTOR_INVALID_CODE, {
            code: AUTH_ERROR.TWO_FACTOR_INVALID_CODE,
        });
    }

    await UserModel.query(getPrimary(trx))
        .patch({
            [UserModelColumn.TwoFactorEnabled]: true,
            [UserModelColumn.TwoFactorSecret]: user.twoFactorPendingSecret,
            [UserModelColumn.TwoFactorPendingSecret]: null,
            [UserModelColumn.UpdatedAt]: setCurrentTime(),
        })
        .where({[UserModelColumn.UserId]: userId})
        .timeout(UserModel.DEFAULT_QUERY_TIMEOUT);

    ctx.log('CONFIRM_TWO_FACTOR_SETUP_SUCCESS', {userId});
};

export const disableTwoFactor = async (
    {ctx, trx}: ServiceArgs,
    {userId}: {userId: BigIntId},
): Promise<void> => {
    ctx.log('DISABLE_TWO_FACTOR', {userId});

    await getTwoFactorUser({ctx, trx}, userId);

    await UserModel.query(getPrimary(trx))
        .patch({
            [UserModelColumn.TwoFactorEnabled]: false,
            [UserModelColumn.TwoFactorSecret]: null,
            [UserModelColumn.TwoFactorPendingSecret]: null,
            [UserModelColumn.UpdatedAt]: setCurrentTime(),
        })
        .where({[UserModelColumn.UserId]: userId})
        .timeout(UserModel.DEFAULT_QUERY_TIMEOUT);

    ctx.log('DISABLE_TWO_FACTOR_SUCCESS', {userId});
};

/**
 * Проверяет второй фактор при входе и, в случае успеха, открывает сессию.
 */
export const verifyTwoFactorSignIn = async (
    {ctx, trx}: ServiceArgs,
    {
        userId,
        code,
        userAgent,
        userIp,
    }: {
        userId: BigIntId;
        code: string;
        userAgent?: string;
        userIp: Nullable<string>;
    },
): Promise<{accessToken: string; refreshToken: string; sessionId: BigIntId}> => {
    ctx.log('VERIFY_TWO_FACTOR_SIGNIN', {userId});

    const user = await getTwoFactorUser({ctx, trx}, userId);

    if (!user.twoFactorEnabled || !user.twoFactorSecret) {
        throw new AppError(AUTH_ERROR.TWO_FACTOR_NOT_CONFIGURED, {
            code: AUTH_ERROR.TWO_FACTOR_NOT_CONFIGURED,
        });
    }

    if (!verifyTotpCode(user.twoFactorSecret, code)) {
        throw new AppError(AUTH_ERROR.TWO_FACTOR_INVALID_CODE, {
            code: AUTH_ERROR.TWO_FACTOR_INVALID_CODE,
        });
    }

    const tokens = await startSession({ctx, trx}, {userId, userAgent, userIp});

    ctx.log('VERIFY_TWO_FACTOR_SIGNIN_SUCCESS', {userId});

    return tokens;
};
