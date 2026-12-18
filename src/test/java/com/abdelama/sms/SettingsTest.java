package com.abdelama.sms;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Properties;
import org.junit.jupiter.api.Test;

/** Settings, addresses and delivery report matching. */
class SettingsTest {

    @Test
    void exampleSettingsFileLoads() throws IOException {
        Properties p = new Properties();
        try (InputStream in = Files.newInputStream(Path.of("smppsender.example.cfg"))) {
            p.load(in);
        }
        SmppConfig c = SmppConfig.fromProperties(p);

        assertEquals("127.0.0.1", c.host());
        assertEquals(5020, c.port());
        assertEquals(SmppConfig.BindMode.TRANSCEIVER, c.bindMode());
        assertEquals(new SmsAddress((byte) 1, (byte) 1, "0811609910"), c.sourceAddress());
        assertEquals(Duration.ofSeconds(10), c.responseTimeout());
        assertEquals(SmppConfig.DEFAULT_VALIDITY_PERIOD, c.validityPeriod());
        assertTrue(c.registeredDelivery());
    }

    @Test
    void readsOptionalSettings() {
        Properties p = new Properties();
        p.setProperty("ip-address", "smsc.example.com");
        p.setProperty("port", "2775");
        p.setProperty("bind-mode", "transciever"); // the old spelling
        p.setProperty("receive-timeout", "-1");
        p.setProperty("registered-delivery", "false");
        p.setProperty("validity-period", "");
        p.setProperty("query-id-hex-to-decimal", "yes");

        SmppConfig c = SmppConfig.fromProperties(p);

        assertEquals(SmppConfig.BindMode.TRANSCEIVER, c.bindMode());
        assertEquals(Duration.ofDays(1), c.responseTimeout());
        assertFalse(c.registeredDelivery());
        assertEquals("", c.validityPeriod());
        assertTrue(c.queryIdHexToDecimal());
        assertNull(c.sourceAddress());
    }

    @Test
    void rejectsBadSettings() {
        assertThrows(IllegalArgumentException.class, () -> SmppConfig.fromProperties(new Properties()));
        Properties p = new Properties();
        p.setProperty("ip-address", "h");
        p.setProperty("port", "abc");
        assertThrows(IllegalArgumentException.class, () -> SmppConfig.fromProperties(p));
        p.setProperty("port", "2775");
        p.setProperty("bind-mode", "x");
        assertThrows(IllegalArgumentException.class, () -> SmppConfig.fromProperties(p));
        p.setProperty("bind-mode", "t");
        p.setProperty("source-ton", "300");
        assertThrows(IllegalArgumentException.class, () -> SmppConfig.fromProperties(p));
    }

    @Test
    void toStringHidesThePassword() {
        assertFalse(SmppConfig.builder("h", 1).credentials("id", "hunter2").build().toString().contains("hunter2"));
    }

    @Test
    void parsesAddresses() {
        assertEquals(new SmsAddress((byte) 1, (byte) 1, "447700900123"), SmsAddress.parse(" +447700900123 ", (byte) 2, (byte) 0));
        assertEquals(new SmsAddress((byte) 2, (byte) 0, "07700900123"), SmsAddress.parse("07700900123", (byte) 2, (byte) 0));
        assertEquals(new SmsAddress((byte) 5, (byte) 0, "MyShop"), SmsAddress.parse("MyShop", (byte) 1, (byte) 1));
        assertThrows(IllegalArgumentException.class, () -> SmsAddress.parse("TwelveLetter", (byte) 1, (byte) 1));
        assertThrows(IllegalArgumentException.class, () -> SmsAddress.parse(" ", (byte) 1, (byte) 1));
    }

    @Test
    void matchesReportsToSubmittedIds() {
        assertTrue(report("0000abc").isAbout("ABC"));
        // submit_sm_resp gave 0x1A2B, the receipt gives it in decimal
        assertTrue(report("6699").isAbout("1a2b"));
        assertTrue(report("1a2b").isAbout("6699"));
        assertFalse(report("6698").isAbout("1a2b"));
        assertFalse(report(null).isAbout("1"));
    }

    private static DeliveryReport report(String id) {
        return new DeliveryReport(id, "DELIVRD", "000", null, null, null, null, "");
    }
}
