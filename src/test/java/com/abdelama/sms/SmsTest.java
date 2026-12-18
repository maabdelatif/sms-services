package com.abdelama.sms;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import org.junit.jupiter.api.Test;

class SmsTest {

    private static final HexFormat HEX = HexFormat.of();

    @Test
    void shortGsmTextIsOnePlainPart() {
        Sms sms = Sms.text("Hello €");

        assertEquals(Sms.Encoding.GSM7, sms.encoding());
        assertEquals(0x00, sms.dataCoding());
        assertEquals(0x00, sms.esmClass());
        assertEquals(1, sms.parts().size());
        assertArrayEquals(HEX.parseHex("48656c6c6f201b65"), sms.parts().get(0));
    }

    @Test
    void gsmTextOver160CharactersIsConcatenated() {
        assertEquals(1, Sms.text("a".repeat(160)).parts().size());

        Sms sms = Sms.text("a".repeat(161));
        List<byte[]> parts = sms.parts();

        assertEquals(0x40, sms.esmClass(), "UDH indicator");
        assertEquals(2, parts.size());
        byte[] first = parts.get(0);
        byte[] second = parts.get(1);
        assertEquals(6 + 153, first.length);
        assertEquals(6 + 8, second.length);
        // 05 00 03 <ref> <total> <seq>
        assertArrayEquals(new byte[] {5, 0, 3}, Arrays.copyOf(first, 3));
        assertEquals(first[3], second[3], "same reference in every part");
        assertEquals(2, first[4]);
        assertEquals(1, first[5]);
        assertEquals(2, second[5]);
    }

    @Test
    void extensionCharacterIsNeverSplitAcrossParts() {
        byte[] first = Sms.text("a".repeat(152) + "€" + "b".repeat(10)).parts().get(0);
        assertNotEquals(Gsm7.ESCAPE, first[first.length - 1]);
        assertEquals(6 + 152, first.length);
    }

    @Test
    void nonGsmTextUsesUcs2() {
        Sms sms = Sms.text("Привет");
        assertEquals(Sms.Encoding.UCS2, sms.encoding());
        assertEquals(0x08, sms.dataCoding());
        assertArrayEquals("Привет".getBytes(StandardCharsets.UTF_16BE), sms.parts().get(0));

        assertEquals(1, Sms.text("Ж".repeat(70)).parts().size());
        List<byte[]> parts = Sms.text("Ж".repeat(71)).parts();
        assertEquals(2, parts.size());
        assertEquals(6 + 134, parts.get(0).length);
    }

    @Test
    void surrogatePairIsNeverSplitAcrossParts() {
        List<byte[]> parts = Sms.text("Ж".repeat(66) + "😀" + "Ж".repeat(3)).parts();
        assertEquals(2, parts.size());
        assertEquals(6 + 132, parts.get(0).length);
    }

    @Test
    void flashUsesMessageClass0() {
        assertEquals((byte) 0xF0, Sms.flash("Hi").dataCoding());
        assertEquals(0x18, Sms.flash("Привет").dataCoding());
        assertEquals(Sms.Type.FLASH, Sms.flash("Hi").type());
    }

    @Test
    void silentUsesDiscardMessageCoding() {
        Sms sms = Sms.silent("");
        assertEquals((byte) 0xC0, sms.dataCoding());
        assertEquals(1, sms.parts().size());
        assertEquals(0, sms.parts().get(0).length);
        assertThrows(IllegalArgumentException.class, () -> Sms.silent("Привет"));
    }

    @Test
    void contactCardGoesToTheVcardPort() {
        Sms sms = Sms.contactCard("Surname;Name", "+27812341111");

        assertEquals(0x40, sms.esmClass());
        assertEquals((byte) 0xF5, sms.dataCoding());
        byte[] part = sms.parts().get(0);
        // UDH: length 6, port addressing IE 05 04, destination 9204 (0x23F4), source 0
        assertArrayEquals(HEX.parseHex("06050423f40000"), Arrays.copyOf(part, 7));
        assertEquals("BEGIN:VCARD\r\nVERSION:2.1\r\nN:Surname;Name\r\nTEL;PREF:+27812341111\r\nEND:VCARD\r\n",
                new String(part, 7, part.length - 7, StandardCharsets.UTF_8));
    }

    @Test
    void longVcardIsConcatenatedKeepingThePortHeader() {
        List<byte[]> parts = Sms.vCard("X".repeat(200)).parts();

        assertEquals(2, parts.size());
        for (byte[] part : parts) {
            assertEquals(11, part[0], "UDH length: concatenation (5) + ports (6)");
            assertArrayEquals(HEX.parseHex("050423f40000"), Arrays.copyOfRange(part, 6, 12));
        }
        assertEquals(12 + 128, parts.get(0).length);
        assertEquals(12 + 72, parts.get(1).length);
    }

    @Test
    void wapPushEncodesAServiceIndication() {
        Sms sms = Sms.wapPush("http://www.smppserver.org", "smppserver");
        byte[] part = sms.parts().get(0);

        assertEquals(Sms.Type.WAP_PUSH, sms.type());
        assertEquals(0x40, sms.esmClass());
        // UDH: ports 2948 (0x0B84) from 9200 (0x23F0)
        assertArrayEquals(HEX.parseHex("0605040b8423f0"), Arrays.copyOf(part, 7));
        // part[7] is the random WSP transaction ID; the rest is the PDU the old WAPPushSender meant to send
        assertArrayEquals(HEX.parseHex("0601ae02056a0045c60c037777772e736d70707365727665722e6f7267000103"
                        + "736d7070736572766572000101"),
                Arrays.copyOfRange(part, 8, part.length));
    }

    @Test
    void wapPushWithoutTextOrWithHttps() {
        byte[] pdu = WapPush.serviceIndication("https://example.com", "", (byte) 1);
        assertEquals((byte) 0x86, pdu[9], "indication without content");
        assertEquals(0x0E, pdu[10], "href=\"https://");
        assertThrows(IllegalArgumentException.class, () -> Sms.wapPush(" ", "x"));
    }

    @Test
    void limits() {
        assertThrows(IllegalArgumentException.class, () -> Sms.text("a".repeat(153 * 255 + 1)));
        assertEquals(255, Sms.text("a".repeat(153 * 255)).parts().size());
        assertThrows(IllegalArgumentException.class, () -> Sms.binary(70000, 0, new byte[1]));
    }

    @Test
    void describeShowsTheCodingAndHex() {
        String d = Sms.flash("Hi").describe();
        assertTrue(d.contains("data_coding=0xF0"), d);
        assertTrue(d.contains("part 1: 4869"), d);
    }
}
