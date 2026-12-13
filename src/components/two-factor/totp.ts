import {createHmac, randomBytes} from 'node:crypto';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

const DEFAULT_STEP_SECONDS = 30;
const DEFAULT_DIGITS = 6;
const DEFAULT_WINDOW = 1;

/**
 * Кодирует буфер в base32 (RFC 4648) без выравнивающих символов '='.
 */
export const base32Encode = (buffer: Buffer): string => {
    let bits = 0;
    let value = 0;
    let output = '';

    for (const byte of buffer) {
        value = (value << 8) | byte;
        bits += 8;

        while (bits >= 5) {
            output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
            bits -= 5;
        }
    }

    if (bits > 0) {
        output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
    }

    return output;
};

/**
 * Декодирует base32-строку в буфер.
 */
export const base32Decode = (input: string): Buffer => {
    const normalized = input.replace(/=+$/, '').replace(/\s+/g, '').toUpperCase();

    let bits = 0;
    let value = 0;
    const output: number[] = [];

    for (const char of normalized) {
        const index = BASE32_ALPHABET.indexOf(char);

        if (index === -1) {
            throw new Error('Invalid base32 character');
        }

        value = (value << 5) | index;
        bits += 5;

        if (bits >= 8) {
            output.push((value >>> (bits - 8)) & 0xff);
            bits -= 8;
        }
    }

    return Buffer.from(output);
};

/**
 * Генерирует случайный TOTP-секрет (20 байт, как рекомендует RFC 4226) в base32.
 */
export const generateTotpSecret = (): string => base32Encode(randomBytes(20));

const hotp = (key: Buffer, counter: number, digits = DEFAULT_DIGITS): string => {
    const counterBuffer = Buffer.alloc(8);
    counterBuffer.writeBigUInt64BE(BigInt(counter));

    const digest = createHmac('sha1', key).update(counterBuffer).digest();

    const offset = digest[digest.length - 1] & 0x0f;
    const binary =
        ((digest[offset] & 0x7f) << 24) |
        ((digest[offset + 1] & 0xff) << 16) |
        ((digest[offset + 2] & 0xff) << 8) |
        (digest[offset + 3] & 0xff);

    const otp = binary % 10 ** digits;

    return otp.toString().padStart(digits, '0');
};

/**
 * Возвращает текущий TOTP-код для секрета.
 */
export const generateTotpCode = (
    secret: string,
    {
        timestamp = Date.now(),
        step = DEFAULT_STEP_SECONDS,
        digits = DEFAULT_DIGITS,
    }: {timestamp?: number; step?: number; digits?: number} = {},
): string => {
    const key = base32Decode(secret);
    const counter = Math.floor(timestamp / 1000 / step);

    return hotp(key, counter, digits);
};

/**
 * Проверяет TOTP-код с учётом допустимого окна рассинхронизации времени.
 */
export const verifyTotpCode = (
    secret: string,
    code: string,
    {
        timestamp = Date.now(),
        step = DEFAULT_STEP_SECONDS,
        digits = DEFAULT_DIGITS,
        window = DEFAULT_WINDOW,
    }: {timestamp?: number; step?: number; digits?: number; window?: number} = {},
): boolean => {
    const normalizedCode = code.replace(/\s+/g, '');

    if (!new RegExp(`^\\d{${digits}}$`).test(normalizedCode)) {
        return false;
    }

    const key = base32Decode(secret);
    const counter = Math.floor(timestamp / 1000 / step);

    for (let offset = -window; offset <= window; offset++) {
        if (hotp(key, counter + offset, digits) === normalizedCode) {
            return true;
        }
    }

    return false;
};

/**
 * Формирует otpauth:// URI для добавления секрета в приложение-аутентификатор.
 */
export const buildOtpauthUri = ({
    secret,
    accountName,
    issuer,
    step = DEFAULT_STEP_SECONDS,
    digits = DEFAULT_DIGITS,
}: {
    secret: string;
    accountName: string;
    issuer: string;
    step?: number;
    digits?: number;
}): string => {
    const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(accountName)}`;
    const params = new URLSearchParams({
        secret,
        issuer,
        algorithm: 'SHA1',
        digits: String(digits),
        period: String(step),
    });

    return `otpauth://totp/${label}?${params.toString()}`;
};
