import type {ValuesType} from 'utility-types';

import {USER_TYPE} from '../constants/user';
import type {BigIntId} from '../db/types/id';

export type UserType = ValuesType<typeof USER_TYPE>;
export interface PlatformAuthorizedUser {
    userId: BigIntId;
    accessToken: string;
    refreshToken: string;
}

/**
 * Пользователь, успешно прошедший проверку пароля, но ещё не завершивший
 * второй фактор аутентификации. Токены на этом этапе не выдаются.
 */
export interface PlatformTwoFactorRequiredUser {
    userId: BigIntId;
    twoFactorRequired: true;
    twoFactorConfigured: boolean;
}

export type PlatformPassportUser = PlatformAuthorizedUser | PlatformTwoFactorRequiredUser;

export const isTwoFactorRequiredUser = (
    user: PlatformPassportUser | undefined,
): user is PlatformTwoFactorRequiredUser =>
    Boolean(user && 'twoFactorRequired' in user && user.twoFactorRequired);
