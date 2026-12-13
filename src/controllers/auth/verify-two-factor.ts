import {AppRouteHandler, Response} from '@gravity-ui/expresskit';
import requestIp from 'request-ip';

import {ApiTag} from '../../components/api-docs';
import {setAuthCookie} from '../../components/cookies';
import {verifyTwoFactorToken} from '../../components/two-factor';
import {makeReqParser, z} from '../../components/zod';
import {CONTENT_TYPE_JSON} from '../../constants/content-type';
import {USER_AGENT_HEADER} from '../../constants/header';
import {verifyTwoFactorSignIn} from '../../services/auth/two-factor';
import {
    ErrorResponseModel,
    SuccessResponseModel,
    errorModel,
    setCookieHeaderSchema,
    successModel,
} from '../response-models';

const requestSchema = {
    body: z.object({
        twoFactorToken: z.string().min(1),
        code: z
            .string()
            .regex(/^\d{6}$/, {message: 'The code must contain 6 digits'}),
    }),
};

const parseReq = makeReqParser(requestSchema);

export const verifyTwoFactorController: AppRouteHandler = async (
    req,
    res: Response<SuccessResponseModel | ErrorResponseModel>,
) => {
    const {body} = await parseReq(req);

    const {userId} = verifyTwoFactorToken({ctx: req.ctx, token: body.twoFactorToken});

    const tokens = await verifyTwoFactorSignIn(
        {ctx: req.ctx},
        {
            userId,
            code: body.code,
            userAgent: req.headers[USER_AGENT_HEADER],
            userIp: requestIp.getClientIp(req),
        },
    );

    setAuthCookie({req, res, tokens});

    const registry = req.ctx.get('registry');
    const {signinSuccess} = registry.common.functions.get();

    await signinSuccess({
        ctx: req.ctx,
        userId,
    });

    res.status(200).send(successModel.format());
};

verifyTwoFactorController.api = {
    summary: 'Verify two-factor authentication code',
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
            description: 'Auth success',
            content: {
                [CONTENT_TYPE_JSON]: {
                    schema: successModel.schema,
                },
            },
            headers: setCookieHeaderSchema,
        },
        401: {
            description: 'Invalid two-factor code or token',
            content: {
                [CONTENT_TYPE_JSON]: {
                    schema: errorModel.schema,
                },
            },
        },
    },
};
