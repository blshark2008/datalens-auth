import {z} from '../../components/zod';

const schema = z
    .object({
        twoFactorRequired: z.boolean(),
        twoFactorConfigured: z.boolean(),
        twoFactorToken: z.string(),
    })
    .describe('Two-factor authentication challenge response');

export type TwoFactorChallengeResponseModel = z.infer<typeof schema>;

const format = (data: {
    twoFactorConfigured: boolean;
    twoFactorToken: string;
}): TwoFactorChallengeResponseModel => ({
    twoFactorRequired: true,
    twoFactorConfigured: data.twoFactorConfigured,
    twoFactorToken: data.twoFactorToken,
});

export const twoFactorChallengeModel = {
    schema,
    format,
};
