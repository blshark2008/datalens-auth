import type {AppContext} from '@gravity-ui/nodekit';
import jwt from 'jsonwebtoken';

import type {BigIntId} from '../../db/types/id';
import {TwoFactorTokenPayload, VerifiedTwoFactorTokenPayload} from '../../types/token';
import {decodeId, encodeId} from '../../utils/ids';
import {SIGNATURE_ALGORITHM} from '../jwt-auth/constants';

export const TWO_FACTOR_TOKEN_TTL_SECONDS = 5 * 60; // 5 минут

/**
 * Выдаёт короткоживущий токен, подтверждающий успешную проверку пароля,
 * но ещё не завершённый второй фактор.
 */
export const createTwoFactorToken = ({ctx}: {ctx: AppContext}, {userId}: {userId: BigIntId}) => {
    const payload: TwoFactorTokenPayload = {
        userId: encodeId(userId),
    };

    return jwt.sign(payload, ctx.config.tokenPrivateKey, {
        algorithm: SIGNATURE_ALGORITHM,
        expiresIn: `${TWO_FACTOR_TOKEN_TTL_SECONDS}s`,
    });
};

export const verifyTwoFactorToken = ({
    ctx,
    token,
}: {
    ctx: AppContext;
    token: string;
}): {userId: BigIntId} => {
    const result = jwt.verify(token, ctx.config.tokenPublicKey, {
        algorithms: [SIGNATURE_ALGORITHM],
    }) as VerifiedTwoFactorTokenPayload;

    return {userId: decodeId(result.userId)};
};
