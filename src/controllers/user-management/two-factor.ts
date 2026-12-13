import {AppRouteHandler, Response} from '@gravity-ui/expresskit';

import {ApiTag} from '../../components/api-docs';
import {makeReqParser, z, zc} from '../../components/zod';
import {CONTENT_TYPE_JSON} from '../../constants/content-type';
import {
    disableTwoFactor,
    enableTwoFactor,
    getTwoFactorStatus,
} from '../../services/auth/two-factor';
import {
    SuccessResponseModel,
    TwoFactorStatusResponseModel,
    successModel,
    twoFactorStatusModel,
} from '../response-models';

const requestSchema = {
    params: z.object({
        userId: zc.decodeId(),
    }),
};

const parseReq = makeReqParser(requestSchema);

export const getUserTwoFactorStatusController: AppRouteHandler = async (
    req,
    res: Response<TwoFactorStatusResponseModel>,
) => {
    const {params} = await parseReq(req);

    const status = await getTwoFactorStatus({ctx: req.ctx}, {userId: params.userId});

    res.status(200).send(twoFactorStatusModel.format(status));
};

getUserTwoFactorStatusController.api = {
    summary: 'Get a user two-factor authentication status',
    tags: [ApiTag.Management],
    request: {
        params: requestSchema.params,
    },
    responses: {
        200: {
            description: twoFactorStatusModel.schema.description ?? '',
            content: {
                [CONTENT_TYPE_JSON]: {
                    schema: twoFactorStatusModel.schema,
                },
            },
        },
    },
};

export const enableUserTwoFactorController: AppRouteHandler = async (
    req,
    res: Response<SuccessResponseModel>,
) => {
    const {params} = await parseReq(req);

    await enableTwoFactor({ctx: req.ctx}, {userId: params.userId});

    res.status(200).send(successModel.format());
};

enableUserTwoFactorController.api = {
    summary: 'Enable two-factor authentication for a user',
    tags: [ApiTag.Management],
    request: {
        params: requestSchema.params,
    },
    responses: {
        200: {
            description: successModel.schema.description ?? '',
            content: {
                [CONTENT_TYPE_JSON]: {
                    schema: successModel.schema,
                },
            },
        },
    },
};

export const disableUserTwoFactorController: AppRouteHandler = async (
    req,
    res: Response<SuccessResponseModel>,
) => {
    const {params} = await parseReq(req);

    await disableTwoFactor({ctx: req.ctx}, {userId: params.userId});

    res.status(200).send(successModel.format());
};

disableUserTwoFactorController.api = {
    summary: 'Disable two-factor authentication for a user',
    tags: [ApiTag.Management],
    request: {
        params: requestSchema.params,
    },
    responses: {
        200: {
            description: successModel.schema.description ?? '',
            content: {
                [CONTENT_TYPE_JSON]: {
                    schema: successModel.schema,
                },
            },
        },
    },
};
