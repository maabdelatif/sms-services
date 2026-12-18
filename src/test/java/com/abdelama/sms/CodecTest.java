package com.abdelama.sms;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;

/** GSM 7-bit alphabet and incoming-text decoding. */
class CodecTest {

    /** Every character of the GSM default alphabet and its extension table (what ExtendedChars used to send). */
    private static final String ALL_GSM = "@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?"
            + "¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§¿abcdefghijklmnopqrstuvwxyzäöñüà\f^{}\\[~]|€";

    @Test
    void wholeAlphabetRoundTrips() {
        assertTrue(Gsm7.canEncode(ALL_GSM));
        byte[] encoded = Gsm7.encode(ALL_GSM);
        assertEquals(127 + 2 * 10, encoded.length, "127 basic characters, 10 two-byte extension characters");
        assertEquals(ALL_GSM, Gsm7.decode(encoded));
        assertEquals(encoded.length, Gsm7.septetCount(ALL_GSM));
    }

    @Test
    void knownCodes() {
        assertArrayEquals(HexFormat.of().parseHex("00011b651b14"), Gsm7.encode("@£€^"));
    }

    @Test
    void rejectsCharactersOutsideTheAlphabet() {
        assertFalse(Gsm7.canEncode("ç"));       // lower-case c-cedilla is not in GSM 03.38
        assertFalse(Gsm7.canEncode("😀"));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> Gsm7.encode("aЖ"));
        assertTrue(e.getMessage().contains("U+0416"), e.getMessage());
    }

    @Test
    void decodesIncomingText() {
        assertEquals("Hi €", TextCodec.decode(Gsm7.encode("Hi €"), (byte) 0x00, (byte) 0));
        assertEquals("Привет", TextCodec.decode("Привет".getBytes(StandardCharsets.UTF_16BE), (byte) 0x08, (byte) 0));
        assertEquals("café", TextCodec.decode("café".getBytes(StandardCharsets.ISO_8859_1), (byte) 0x03, (byte) 0));
        assertEquals("Flash", TextCodec.decode(Gsm7.encode("Flash"), (byte) 0xF0, (byte) 0));
        assertEquals("", TextCodec.decode(new byte[] {1, 2, 3}, (byte) 0xF5, (byte) 0));
    }

    @Test
    void skipsTheUserDataHeader() {
        byte[] part = Sms.text("x".repeat(161)).parts().get(1);
        assertEquals("xxxxxxxx", TextCodec.decode(part, (byte) 0, (byte) 0x40));
    }
}
