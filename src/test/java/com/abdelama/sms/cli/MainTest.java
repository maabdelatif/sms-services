package com.abdelama.sms.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import com.abdelama.sms.FakeSmsc;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class MainTest {

    @TempDir
    Path dir;

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();

    private int run(Map<String, String> env, String... args) {
        return new Main(new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8), env).run(args);
    }

    private int run(String... args) {
        return run(Map.of(), args);
    }

    private String out() {
        return out.toString(StandardCharsets.UTF_8);
    }

    private String err() {
        return err.toString(StandardCharsets.UTF_8);
    }

    private Path config(String content) throws IOException {
        return Files.writeString(dir.resolve("smpp.cfg"), content);
    }

    @Test
    void helpAndNoArguments() {
        assertEquals(Main.OK, run("--help"));
        assertTrue(out().contains("sms wap-push"));
        assertEquals(Main.USAGE, run());
    }

    @Test
    void dryRunPrintsEachMessageType() throws IOException {
        String cfg = config("source-address=12345\n").toString();

        assertEquals(Main.OK, run("text", "-c", cfg, "--dry-run", "--to", "+447700900123,+447700900124",
                "--text", "Hello"), err());
        assertTrue(out().contains("To:   447700900123 (ton=1, npi=1)"), out());
        assertTrue(out().contains("To:   447700900124"), out());
        assertTrue(out().contains("From: 12345"), out());
        assertTrue(out().contains("type=TEXT encoding=GSM7 data_coding=0x00"), out());

        assertEquals(Main.OK, run("flash", "-c", cfg, "--dry-run", "--to", "1", "--text=Hi"), err());
        assertTrue(out().contains("data_coding=0xF0"), out());

        assertEquals(Main.OK, run("silent", "-c", cfg, "--dry-run", "--to", "1"), err());
        assertTrue(out().contains("data_coding=0xC0"), out());

        assertEquals(Main.OK, run("vcard", "-c", cfg, "--dry-run", "--to", "1", "--name", "Doe;Jane",
                "--phone", "+27812341111"), err());
        assertTrue(out().contains("type=VCARD"), out());

        assertEquals(Main.OK, run("wap-push", "-c", cfg, "--dry-run", "--to", "1", "--url", "http://example.com",
                "--from", "MyShop"), err());
        assertTrue(out().contains("type=WAP_PUSH"), out());
        assertTrue(out().contains("From: MyShop (ton=5, npi=0)"), out());
    }

    @Test
    void vcardFromAFile() throws IOException {
        Path card = Files.writeString(dir.resolve("c.vcf"), "BEGIN:VCARD\r\nEND:VCARD\r\n");
        assertEquals(Main.OK, run("vcard", "--dry-run", "--to", "1", "--file", card.toString()), err());
        assertTrue(out().contains("424547494E3A5643415244"), out()); // "BEGIN:VCARD" in hex
    }

    @Test
    void environmentOverridesTheSettingsFile() throws IOException {
        String cfg = config("source-address=12345\ndestination-address=999\n").toString();
        assertEquals(Main.OK, run(Map.of("SMPP_SOURCE_ADDRESS", "777"), "text", "-c", cfg, "--dry-run", "-t", "x"),
                err());
        assertTrue(out().contains("From: 777"), out());
        assertTrue(out().contains("To:   999"), out());
    }

    @Test
    void usageErrors() throws IOException {
        assertEquals(Main.USAGE, run("launch"));
        assertTrue(err().contains("Unknown command: launch"), err());

        assertEquals(Main.USAGE, run("text", "--frobnicate"));
        assertTrue(err().contains("Unknown option: --frobnicate"), err());

        assertEquals(Main.USAGE, run("text", "--to"));
        assertTrue(err().contains("Missing value for --to"), err());

        assertEquals(Main.USAGE, run("text", "--dry-run", "--to", "1"));
        assertTrue(err().contains("Missing --text"), err());

        assertEquals(Main.USAGE, run("text", "--dry-run", "-t", "x"));
        assertTrue(err().contains("No recipient"), err());

        assertEquals(Main.USAGE, run("text", "--dry-run", "-t", "x", "--to", "1", "--from", "WayTooLongSender"));
        assertTrue(err().contains("longer than 11"), err());

        assertEquals(Main.USAGE, run("vcard", "--dry-run", "--to", "1", "--name", "x"));
        assertTrue(err().contains("--phone"), err());

        assertEquals(Main.USAGE, run("text", "-c", dir.resolve("none.cfg").toString(), "-t", "x"));
        assertTrue(err().contains("Settings file not found"), err());

        assertEquals(Main.USAGE, run("text", "-c", config("port=1\n").toString(), "-t", "x", "--to", "1"));
        assertTrue(err().contains("ip-address is not set"), err());

        assertEquals(Main.USAGE, run("text", "--wait", "soon"));
        assertTrue(err().contains("--wait needs a number"), err());
    }

    @Test
    void sendsAndWaitsForTheDeliveryReport() throws Exception {
        try (FakeSmsc smsc = new FakeSmsc()) {
            smsc.autoReceiptState = "DELIVRD";
            String cfg = config("ip-address=127.0.0.1\nport=" + smsc.port + "\nsystem-id=t\npassword="
                    + FakeSmsc.PASSWORD + "\nsource-address=12345\n").toString();

            int code = run("text", "-c", cfg, "--to", "+447700900123", "-t", "Hello", "--wait", "5");

            assertEquals(Main.OK, code, err());
            assertTrue(out().contains("Sent text SMS to 447700900123: message ID 1a2b"), out());
            assertTrue(out().contains("Delivery report for 447700900123: DELIVRD (error 000)"), out());
        }
    }

    @Test
    void queriesTheStatusWhenNoReportArrives() throws Exception {
        try (FakeSmsc smsc = new FakeSmsc()) {
            String cfg = config("ip-address=127.0.0.1\nport=" + smsc.port + "\npassword=" + FakeSmsc.PASSWORD
                    + "\n").toString();

            int code = run("silent", "-c", cfg, "--to", "+447700900123", "--wait", "1");

            assertEquals(Main.OK, code, err());
            assertTrue(out().contains("No delivery report for 447700900123; SMSC says: DELIVERED"), out());
        }
    }

    @Test
    void undeliveredMessageFails() throws Exception {
        try (FakeSmsc smsc = new FakeSmsc()) {
            smsc.autoReceiptState = "UNDELIV";
            String cfg = config("ip-address=127.0.0.1\nport=" + smsc.port + "\npassword=" + FakeSmsc.PASSWORD
                    + "\n").toString();
            assertEquals(Main.FAILED, run("flash", "-c", cfg, "--to", "+1", "-t", "x", "--wait", "5"), err());
        }
    }

    @Test
    void wrongPasswordFails() throws Exception {
        try (FakeSmsc smsc = new FakeSmsc()) {
            String cfg = config("ip-address=127.0.0.1\nport=" + smsc.port + "\npassword=wrong\n").toString();
            assertEquals(Main.FAILED, run("text", "-c", cfg, "--to", "+1", "-t", "x"));
            assertTrue(err().contains("Could not bind"), err());
        }
    }
}
