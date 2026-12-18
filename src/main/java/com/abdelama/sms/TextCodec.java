package com.abdelama.sms;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Decodes the text of incoming messages from their {@code data_coding}. */
final class TextCodec {

    private TextCodec() {
    }

    /**
     * Decode a {@code short_message}, skipping its user data header if the ESM class says there is one.
     *
     * @return the text, or an empty string for 8-bit (binary) data
     */
    static String decode(byte[] data, byte dataCoding, byte esmClass) {
        byte[] body = data;
        if ((esmClass & Sms.ESM_UDHI) != 0 && data.length > 0) {
            int headerLength = 1 + (data[0] & 0xFF);
            body = headerLength <= data.length ? Arrays.copyOfRange(data, headerLength, data.length) : new byte[0];
        }
        int dc = dataCoding & 0xFF;
        return switch (alphabet(dc)) {
            case GSM7 -> Gsm7.decode(body);
            case UCS2 -> new String(body, StandardCharsets.UTF_16BE);
            case LATIN1 -> new String(body, StandardCharsets.ISO_8859_1);
            case ASCII -> new String(body, StandardCharsets.US_ASCII);
            case BINARY -> "";
        };
    }

    private enum Alphabet { GSM7, UCS2, LATIN1, ASCII, BINARY }

    private static Alphabet alphabet(int dc) {
        // SMPP-specific values first
        switch (dc) {
            case 0x00:
                return Alphabet.GSM7;
            case 0x01:
                return Alphabet.ASCII;
            case 0x03:
                return Alphabet.LATIN1;
            case 0x08:
                return Alphabet.UCS2;
            default:
                break;
        }
        int group = dc & 0xF0;
        if ((dc & 0xC0) == 0x00) {
            // General data coding: bits 3-2 give the alphabet
            return switch ((dc >> 2) & 0x03) {
                case 0 -> Alphabet.GSM7;
                case 2 -> Alphabet.UCS2;
                default -> Alphabet.BINARY;
            };
        }
        if (group == 0xC0 || group == 0xD0) {
            return Alphabet.GSM7;
        }
        if (group == 0xE0) {
            return Alphabet.UCS2;
        }
        if (group == 0xF0) {
            return (dc & 0x04) == 0 ? Alphabet.GSM7 : Alphabet.BINARY;
        }
        return Alphabet.BINARY;
    }
}
