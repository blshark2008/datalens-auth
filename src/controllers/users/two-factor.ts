import {AppRouteHandler, Response} from '@gravity-ui/expresskit';

import {ApiTag} from '../../components/api-docs';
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

export const getTwoFactorStatusController: AppRouteHandler = async (
    req,
    res: Response<TwoFactorStatusResponseModel>,
) => {
    const status = await getTwoFactorStatus(
        {ctx: req.ctx},
        {userId: req.ctx.get('subject').subjectId},
    );

    res.status(200).send(twoFactorStatusModel.format(status));
};

getTwoFactorStatusController.api = {
    summary: 'Get current user two-factor authentication status',
    tags: [ApiTag.Users],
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

export const enableTwoFactorController: AppRouteHandler = async (
    req,
    res: Response<SuccessResponseModel>,
) => {
    await enableTwoFactor({ctx: req.ctx}, {userId: req.ctx.get('subject').subjectId});

    res.status(200).send(successModel.format());
};

enableTwoFactorController.api = {
    summary: 'Enable two-factor authentication for current user',
    tags: [ApiTag.Users],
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

export const disableTwoFactorController: AppRouteHandler = async (
    req,
    res: Response<SuccessResponseModel>,
) => {
    await disableTwoFactor({ctx: req.ctx}, {userId: req.ctx.get('subject').subjectId});

    res.status(200).send(successModel.format());
};

disableTwoFactorController.api = {
    summary: 'Disable two-factor authentication',
    tags: [ApiTag.Users],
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
