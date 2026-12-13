import {z} from '../../components/zod';

const schema = z
    .object({
        enabled: z.boolean(),
        configured: z.boolean(),
    })
    .describe('Two-factor authentication status');

export type TwoFactorStatusResponseModel = z.infer<typeof schema>;

const format = (data: {
    enabled: boolean;
    configured: boolean;
}): TwoFactorStatusResponseModel => ({
    enabled: data.enabled,
    configured: data.configured,
});

export const twoFactorStatusModel = {
    schema,
    format,
};
