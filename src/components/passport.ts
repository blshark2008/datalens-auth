import passport from 'passport';
import {Strategy as LocalStrategy} from 'passport-local';
import requestIp from 'request-ip';

import {startSession} from '../components/jwt-auth';
import {USER_AGENT_HEADER} from '../constants/header';
import {UserModel, UserModelColumn} from '../db/models/user';
import {getReplica} from '../db/utils/db';
import type {PlatformAppConfig} from '../types/nodekit';
import type {PlatformAuthorizedUser} from '../types/user';

import {LDAP_STRATEGY_NAME, makeLdapStrategy} from './ldap';
import {comparePasswords} from './passwords';
import {makeParser, z} from './zod';

const parseRequest = makeParser(
    z.strictObject({
        login: z.string().min(1),
        password: z.string().min(1),
    }),
);

export const initPassport = (config: PlatformAppConfig) => {
    passport.serializeUser((user, cb) => {
        process.nextTick(() => {
            cb(null, {
                userId: user.userId,
                accessToken: user.accessToken,
                refreshToken: user.refreshToken,
            });
        });
    });

    passport.deserializeUser((user: PlatformAuthorizedUser, cb) => {
        process.nextTick(() => {
            cb(null, user);
        });
    });

    const usernameField = 'login';

    passport.use(
        'local',
        new LocalStrategy(
            {usernameField, passReqToCallback: true},
            async (req, username, password, done) => {
                try {
                    const parsedRequest = await parseRequest({login: username, password});

                    const user = await UserModel.query(getReplica())
                        .select([
                            UserModelColumn.UserId,
                            UserModelColumn.Password,
                            UserModelColumn.TwoFactorEnabled,
                            UserModelColumn.TwoFactorSecret,
                        ])
                        .where({
                            [UserModelColumn.Login]: parsedRequest.login,
                            [UserModelColumn.IdpType]: null,
                        })
                        .first()
                        .timeout(UserModel.DEFAULT_QUERY_TIMEOUT);

                    if (!user) {
                        throw new Error('No local user');
                    }

                    if (!user.password) {
                        throw new Error('No password for local user');
                    }

                    const authResult = await comparePasswords({
                        inputPassword: parsedRequest.password,
                        storedPasswordHash: user.password,
                    });

                    if (authResult) {
                        // Если у пользователя включён и настроен второй фактор —
                        // не выдаём токены, а переводим вход в стадию 2FA.
                        // Второй фактор требуется, если 2FA включена. Если секрет ещё не настроен —
                        // вход переходит в режим привязки приложения-аутентификатора.
                        if (config.twoFactorEnabled && Boolean(user.twoFactorEnabled)) {
                            done(null, {
                                userId: user.userId,
                                twoFactorRequired: true,
                                twoFactorConfigured: Boolean(user.twoFactorSecret),
                            } as unknown as PlatformAuthorizedUser);
                            return;
                        }

                        const {accessToken, refreshToken} = await startSession(
                            {ctx: req.ctx},
                            {
                                userId: user.userId,
                                userAgent: req.headers[USER_AGENT_HEADER],
                                userIp: requestIp.getClientIp(req),
                            },
                        );
                        done(null, {
                            userId: user.userId,
                            accessToken,
                            refreshToken,
                        });
                        return;
                    } else {
                        throw new Error('Incorrect password');
                    }
                } catch (err) {
                    req.ctx.logError('AUTH_ERROR', err);
                    done(null, false);
                    return;
                }
            },
        ),
    );

    // LDAP-стратегия регистрируется всегда. Включение/выключение AD-авторизации и
    // параметры подключения читаются из БД на каждый запрос входа (см. components/ldap.ts),
    // поэтому их можно менять через настройки администратора без перезапуска сервиса.
    passport.use(LDAP_STRATEGY_NAME, makeLdapStrategy());
};
