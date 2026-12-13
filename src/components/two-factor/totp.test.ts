import {randomBytes} from 'node:crypto';

import {
    base32Decode,
    base32Encode,
    buildOtpauthUri,
    generateTotpCode,
    generateTotpSecret,
    verifyTotpCode,
} from './totp';

// Секрет из RFC 6238 (ASCII "12345678901234567890"), закодированный в base32.
const RFC_SECRET = base32Encode(Buffer.from('12345678901234567890', 'ascii'));

describe('totp', () => {
    test('base32: encode/decode roundtrip', () => {
        const buffer = randomBytes(20);
        const encoded = base32Encode(buffer);

        expect(base32Decode(encoded).equals(buffer)).toBe(true);
    });

    test('base32: generated secret is decodable', () => {
        const secret = generateTotpSecret();

        expect(secret.length).toBeGreaterThan(0);
        expect(base32Decode(secret).length).toBe(20);
    });

    test('generateTotpCode: RFC 6238 test vectors (SHA1, 8 digits)', () => {
        const vectors: [number, string][] = [
            [59, '94287082'],
            [1111111109, '07081804'],
            [1111111111, '14050471'],
            [1234567890, '89005924'],
            [2000000000, '69279037'],
            [20000000000, '65353130'],
        ];

        for (const [timestampSeconds, expectedCode] of vectors) {
            expect(
                generateTotpCode(RFC_SECRET, {timestamp: timestampSeconds * 1000, digits: 8}),
            ).toBe(expectedCode);
        }
    });

    test('verifyTotpCode: accepts valid code and window, rejects invalid', () => {
        const secret = generateTotpSecret();
        const timestamp = Date.now();
        const code = generateTotpCode(secret, {timestamp});

        expect(verifyTotpCode(secret, code, {timestamp})).toBe(true);
        // Код из соседнего временного окна допускается.
        expect(verifyTotpCode(secret, code, {timestamp: timestamp + 30 * 1000})).toBe(true);
        // Слишком далеко — уже нет.
        expect(verifyTotpCode(secret, code, {timestamp: timestamp + 10 * 30 * 1000})).toBe(false);
        expect(verifyTotpCode(secret, '000000', {timestamp})).toBe(false);
        expect(verifyTotpCode(secret, 'abcdef', {timestamp})).toBe(false);
    });

    test('buildOtpauthUri: builds valid URI', () => {
        const uri = buildOtpauthUri({
            secret: 'ABCDEF',
            accountName: 'user@example.com',
            issuer: 'DataLens',
        });

        expect(uri.startsWith('otpauth://totp/DataLens:user%40example.com?')).toBe(true);
        expect(uri).toContain('secret=ABCDEF');
        expect(uri).toContain('issuer=DataLens');
    });
});
