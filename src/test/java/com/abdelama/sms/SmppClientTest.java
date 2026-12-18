package com.abdelama.sms;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import org.jsmpp.SMPPConstant;
import org.jsmpp.bean.SubmitSm;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class SmppClientTest {

    private FakeSmsc smsc;
    private final BlockingQueue<DeliveryReport> reports = new LinkedBlockingQueue<>();
    private final BlockingQueue<IncomingMessage> messages = new LinkedBlockingQueue<>();
    private final SmppListener listener = new SmppListener() {
        @Override
        public void onDeliveryReport(DeliveryReport report) {
            reports.add(report);
        }

        @Override
        public void onMessage(IncomingMessage message) {
            messages.add(message);
        }
    };

    @BeforeEach
    void setUp() throws Exception {
        smsc = new FakeSmsc();
    }

    @AfterEach
    void tearDown() throws Exception {
        smsc.close();
    }

    private SmppClient connect() throws SmppException {
        return SmppClient.connect(smsc.config()
                .sourceAddress(new SmsAddress((byte) 1, (byte) 1, "27820001111"))
                .build(), listener);
    }

    @Test
    void sendsEveryPartWithTheMessageSettings() throws Exception {
        try (SmppClient client = connect()) {
            assertTrue(client.isBound());
            SendResult result = client.send("+447700900123", Sms.text("x".repeat(200)));

            assertEquals(2, result.messageIds().size());
            assertEquals(List.of("1a2b", "1a2c"), result.messageIds());
        }

        assertEquals(2, smsc.submitted.size());
        SubmitSm first = smsc.submitted.get(0);
        assertEquals("447700900123", first.getDestAddress());
        assertEquals(1, first.getDestAddrTon());
        assertEquals(1, first.getDestAddrNpi());
        assertEquals("27820001111", first.getSourceAddr());
        assertEquals(0x40, first.getEsmClass());
        assertEquals(0x00, first.getDataCoding());
        assertEquals(1, first.getRegisteredDelivery());
        assertEquals(SmppConfig.DEFAULT_VALIDITY_PERIOD, first.getValidityPeriod());
        byte[] body = java.util.Arrays.copyOfRange(first.getShortMessage(), 6, first.getShortMessage().length);
        assertArrayEquals("x".repeat(153).getBytes(StandardCharsets.US_ASCII), body);
    }

    @Test
    void sendsFromAnAlphanumericSender() throws Exception {
        try (SmppClient client = connect()) {
            client.send(SmsAddress.parse("MyShop", (byte) 1, (byte) 1), SmsAddress.parse("+1", (byte) 1, (byte) 1),
                    Sms.flash("Hi"));
        }
        SubmitSm s = smsc.submitted.get(0);
        assertEquals("MyShop", s.getSourceAddr());
        assertEquals(5, s.getSourceAddrTon());
        assertEquals((byte) 0xF0, s.getDataCoding());
    }

    @Test
    void passesDeliveryReportsAndIncomingMessagesToTheListener() throws Exception {
        try (SmppClient client = connect()) {
            String id = client.send("+447700900123", Sms.silent("")).messageIds().get(0);

            smsc.sendReceipt("447700900123", "27820001111", Long.toString(Long.parseLong(id, 16)), "DELIVRD");
            DeliveryReport report = reports.poll(5, TimeUnit.SECONDS);
            assertNotNull(report);
            assertEquals("DELIVRD", report.state());
            assertEquals("000", report.error());
            assertTrue(report.isDelivered());
            assertTrue(report.isFinal());
            assertTrue(report.isAbout(id), "decimal receipt ID matches hex submit ID");
            assertEquals("447700900123", report.from().address());
            assertNotNull(report.doneDate());

            smsc.sendMessage("447700900123", "27820001111", (byte) 0x08,
                    "Привет".getBytes(StandardCharsets.UTF_16BE));
            IncomingMessage message = messages.poll(5, TimeUnit.SECONDS);
            assertNotNull(message);
            assertEquals("Привет", message.text());
            assertEquals("447700900123", message.from().address());
        }
    }

    @Test
    void queriesMessageStatus() throws Exception {
        try (SmppClient client = connect()) {
            MessageStatus status = client.query("1a2b");
            assertEquals("DELIVERED", status.state());
            assertEquals("1a2b", smsc.queries.get(0).getMessageId());
            assertEquals("27820001111", smsc.queries.get(0).getSourceAddr());
        }

        try (SmppClient client = SmppClient.connect(smsc.config().queryIdHexToDecimal(true).build(),
                SmppListener.NONE)) {
            client.query("1a2b");
            assertEquals("6699", smsc.queries.get(1).getMessageId());
        }
    }

    @Test
    void rejectedSubmitReportsTheStatus() throws Exception {
        smsc.rejectSubmitsWith = SMPPConstant.STAT_ESME_RINVDSTADR;
        try (SmppClient client = connect()) {
            SmppException e = assertThrows(SmppException.class, () -> client.send("+1", Sms.text("x")));
            assertEquals(0x0B, e.commandStatus());
            assertTrue(e.getMessage().contains("invalid destination address"), e.getMessage());
        }
    }

    @Test
    void wrongPasswordFailsToBind() {
        SmppConfig config = smsc.config().credentials("tester", "wrong").build();
        assertThrows(SmppException.class, () -> SmppClient.connect(config, SmppListener.NONE));
    }

    @Test
    void receiverCannotSend() throws Exception {
        try (SmppClient client = SmppClient.connect(
                smsc.config().bindMode(SmppConfig.BindMode.RECEIVER).build(), SmppListener.NONE)) {
            assertThrows(IllegalStateException.class, () -> client.send("+1", Sms.text("x")));
        }
    }
}
