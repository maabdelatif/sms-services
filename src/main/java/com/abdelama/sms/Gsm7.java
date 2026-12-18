package com.abdelama.sms;

import java.io.ByteArrayOutputStream;

/**
 * The GSM 03.38 default alphabet, including its extension table ({@code ^ { } \ [ ~ ] | €} and form feed).
 *
 * <p>Characters are encoded one per byte ("unpacked"), which is how SMPP carries the default alphabet; the SMSC packs
 * them into septets. Extension characters take two bytes: an escape ({@code 0x1B}) and their code.
 */
public final class Gsm7 {

    static final byte ESCAPE = 0x1B;

    private static final String BASIC =
            "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\u001BÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?"
                    + "¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà";

    /** Extension characters and their codes. */
    private static final String EXTENSION_CHARS = "\f^{}\\[~]|€";
    private static final byte[] EXTENSION_CODES = {0x0A, 0x14, 0x28, 0x29, 0x2F, 0x3C, 0x3D, 0x3E, 0x40, 0x65};

    private static final short[] ENCODE = new short[0x10000];

    static {
        java.util.Arrays.fill(ENCODE, (short) -1);
        for (int i = 0; i < BASIC.length(); i++) {
            if (i != ESCAPE) {
                ENCODE[BASIC.charAt(i)] = (short) i;
            }
        }
        for (int i = 0; i < EXTENSION_CHARS.length(); i++) {
            ENCODE[EXTENSION_CHARS.charAt(i)] = (short) (0x100 | EXTENSION_CODES[i]);
        }
    }

    private Gsm7() {
    }

    /** Whether every character of the text is in the GSM default alphabet or its extension table. */
    public static boolean canEncode(CharSequence text) {
        for (int i = 0; i < text.length(); i++) {
            if (ENCODE[text.charAt(i)] < 0) {
                return false;
            }
        }
        return true;
    }

    /** Number of septets the text takes (extension characters count twice). */
    public static int septetCount(CharSequence text) {
        int count = 0;
        for (int i = 0; i < text.length(); i++) {
            count += isExtension(text.charAt(i)) ? 2 : 1;
        }
        return count;
    }

    static boolean isExtension(char c) {
        return ENCODE[c] > 0xFF;
    }

    /**
     * Encode text, one septet per byte.
     *
     * @throws IllegalArgumentException if a character is not in the GSM alphabet
     */
    public static byte[] encode(CharSequence text) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            int code = ENCODE[c];
            if (code < 0) {
                throw new IllegalArgumentException(
                        "Character '" + c + "' (U+" + String.format("%04X", (int) c) + ") is not in the GSM alphabet");
            }
            if (code > 0xFF) {
                out.write(ESCAPE);
            }
            out.write(code & 0x7F);
        }
        return out.toByteArray();
    }

    /** Decode unpacked septets. Unknown escape codes decode as a space, as GSM 03.38 recommends. */
    public static String decode(byte[] septets) {
        StringBuilder text = new StringBuilder(septets.length);
        for (int i = 0; i < septets.length; i++) {
            int code = septets[i] & 0x7F;
            if (code == ESCAPE && i + 1 < septets.length) {
                int ext = septets[++i] & 0x7F;
                int index = -1;
                for (int j = 0; j < EXTENSION_CODES.length; j++) {
                    if (EXTENSION_CODES[j] == ext) {
                        index = j;
                    }
                }
                text.append(index >= 0 ? EXTENSION_CHARS.charAt(index) : ' ');
            } else {
                text.append(BASIC.charAt(code));
            }
        }
        return text.toString();
    }
}
