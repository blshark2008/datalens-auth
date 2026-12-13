import {z} from '../../components/zod';

const schema = z
    .object({
        secret: z.string(),
        otpauthUri: z.string(),
        qrCodeDataUrl: z.string(),
    })
    .describe('Two-factor authentication setup payload');

export type TwoFactorSetupResponseModel = z.infer<typeof schema>;

const format = (data: {
    secret: string;
    otpauthUri: string;
    qrCodeDataUrl: string;
}): TwoFactorSetupResponseModel => ({
    secret: data.secret,
    otpauthUri: data.otpauthUri,
    qrCodeDataUrl: data.qrCodeDataUrl,
});

export const twoFactorSetupModel = {
    schema,
    format,
};
