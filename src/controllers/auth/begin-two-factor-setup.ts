import {AppRouteHandler, Response} from '@gravity-ui/expresskit';

import {ApiTag} from '../../components/api-docs';
import {verifyTwoFactorToken} from '../../components/two-factor';
import {makeReqParser, z} from '../../components/zod';
import {CONTENT_TYPE_JSON} from '../../constants/content-type';
import {beginTwoFactorSetup} from '../../services/auth/two-factor';
import {
    ErrorResponseModel,
    TwoFactorSetupResponseModel,
    errorModel,
    twoFactorSetupModel,
} from '../response-models';

const requestSchema = {
    body: z.object({
        twoFactorToken: z.string().min(1),
    }),
};

const parseReq = makeReqParser(requestSchema);

/**
 * Шаг привязки приложения-аутентификатора при входе: возвращает секрет, otpauth-ссылку
 * и QR-код для добавления аккаунта в приложение.
 */
export const beginTwoFactorSetupController: AppRouteHandler = async (
    req,
    res: Response<TwoFactorSetupResponseModel | ErrorResponseModel>,
) => {
    const {body} = await parseReq(req);

    const {userId} = verifyTwoFactorToken({ctx: req.ctx, token: body.twoFactorToken});

    const setup = await beginTwoFactorSetup({ctx: req.ctx}, {userId});

    res.status(200).send(twoFactorSetupModel.format(setup));
};

beginTwoFactorSetupController.api = {
    summary: 'Begin two-factor authentication setup at sign in',
    tags: [ApiTag.Auth],
    request: {
        body: {
            content: {
                [CONTENT_TYPE_JSON]: {
                    schema: requestSchema.body,
                },
            },
        },
    },
    responses: {
        200: {
            description: twoFactorSetupModel.schema.description ?? '',
            content: {
                [CONTENT_TYPE_JSON]: {
                    schema: twoFactorSetupModel.schema,
                },
            },
        },
        401: {
            description: 'Invalid two-factor token',
            content: {
                [CONTENT_TYPE_JSON]: {
                    schema: errorModel.schema,
                },
            },
        },
    },
};
