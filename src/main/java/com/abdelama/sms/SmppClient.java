package com.abdelama.sms;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Objects;
import org.jsmpp.InvalidResponseException;
import org.jsmpp.PDUException;
import org.jsmpp.SMPPConstant;
import org.jsmpp.bean.AlertNotification;
import org.jsmpp.bean.BindType;
import org.jsmpp.bean.DataSm;
import org.jsmpp.bean.DeliverSm;
import org.jsmpp.bean.DeliveryReceipt;
import org.jsmpp.bean.ESMClass;
import org.jsmpp.bean.MessageType;
import org.jsmpp.bean.NumberingPlanIndicator;
import org.jsmpp.bean.OptionalParameter;
import org.jsmpp.bean.RawDataCoding;
import org.jsmpp.bean.RegisteredDelivery;
import org.jsmpp.bean.TypeOfNumber;
import org.jsmpp.extra.NegativeResponseException;
import org.jsmpp.extra.ProcessRequestException;
import org.jsmpp.extra.ResponseTimeoutException;
import org.jsmpp.session.BindParameter;
import org.jsmpp.session.DataSmResult;
import org.jsmpp.session.MessageReceiverListener;
import org.jsmpp.session.QuerySmResult;
import org.jsmpp.session.SMPPSession;
import org.jsmpp.session.Session;
import org.jsmpp.session.SubmitSmResult;
import org.jsmpp.util.InvalidDeliveryReceiptException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * A connection (bind) to an SMSC for sending SMS and receiving delivery reports.
 *
 * <pre>{@code
 * SmppConfig config = SmppConfig.builder("smsc.example.com", 2775).credentials("account", "secret").build();
 * try (SmppClient client = SmppClient.connect(config, new SmppListener() {
 *     public void onDeliveryReport(DeliveryReport report) {
 *         System.out.println(report.messageId() + " " + report.state());
 *     }
 * })) {
 *     SendResult result = client.send("+447700900123", Sms.text("Hello"));
 * }
 * }</pre>
 *
 * <p>The connection is kept alive with {@code enquire_link} until {@link #close()} unbinds. Sending is thread-safe.
 */
public final class SmppClient implements AutoCloseable {

    private static final Logger LOG = LoggerFactory.getLogger(SmppClient.class);

    private final SmppConfig config;
    private final SMPPSession session;

    private SmppClient(SmppConfig config, SMPPSession session) {
        this.config = config;
        this.session = session;
    }

    /**
     * Connect and bind to the SMSC.
     *
     * @param listener receives delivery reports and incoming messages; use {@link SmppListener#NONE} to ignore them
     * @throws SmppException if the SMSC cannot be reached or refuses the bind
     */
    public static SmppClient connect(SmppConfig config, SmppListener listener) throws SmppException {
        Objects.requireNonNull(config, "config");
        Objects.requireNonNull(listener, "listener");
        SMPPSession session = new SMPPSession();
        session.setTransactionTimer(config.responseTimeout().toMillis());
        session.setEnquireLinkTimer((int) Math.min(Integer.MAX_VALUE, config.enquireLinkInterval().toMillis()));
        session.setMessageReceiverListener(new Receiver(listener));

        BindType bindType = switch (config.bindMode()) {
            case TRANSMITTER -> BindType.BIND_TX;
            case RECEIVER -> BindType.BIND_RX;
            case TRANSCEIVER -> BindType.BIND_TRX;
        };
        try {
            LOG.debug("Binding to {}:{} as {} ({})", config.host(), config.port(), config.systemId(), bindType);
            session.connectAndBind(config.host(), config.port(), new BindParameter(bindType, config.systemId(),
                    config.password(), config.systemType(), ton(config.addressRangeTon()),
                    npi(config.addressRangeNpi()), config.addressRange()), config.responseTimeout().toMillis());
        } catch (IOException e) {
            session.close();
            throw new SmppException("Could not bind to " + config.host() + ":" + config.port() + ": "
                    + e.getMessage(), e);
        }
        return new SmppClient(config, session);
    }

    public SmppConfig config() {
        return config;
    }

    /** Whether the connection is still bound. */
    public boolean isBound() {
        return session.getSessionState().isBound();
    }

    /**
     * Send a message from the configured source address.
     *
     * @param to a phone number; {@code +} marks an international number, otherwise the configured destination TON
     *           and NPI are used
     */
    public SendResult send(String to, Sms sms) throws SmppException {
        return send(config.sourceAddress(), destination(to), sms);
    }

    /**
     * Send a message.
     *
     * @param from the sender, or {@code null} to let the SMSC fill it in
     * @return the SMSC's message IDs, one per part
     * @throws SmppException if the SMSC refuses a part or does not answer; parts sent before it stay sent
     */
    public SendResult send(SmsAddress from, SmsAddress to, Sms sms) throws SmppException {
        Objects.requireNonNull(to, "to");
        Objects.requireNonNull(sms, "sms");
        if (!config.bindMode().canSend()) {
            throw new IllegalStateException("Bound as a receiver: cannot send messages");
        }
        List<byte[]> parts = sms.parts();
        List<String> ids = new ArrayList<>(parts.size());
        for (int i = 0; i < parts.size(); i++) {
            String what = "part " + (i + 1) + "/" + parts.size() + " to " + to.address();
            try {
                SubmitSmResult result = session.submitShortMessage(
                        config.serviceType(),
                        from == null ? TypeOfNumber.UNKNOWN : ton(from.ton()),
                        from == null ? NumberingPlanIndicator.UNKNOWN : npi(from.npi()),
                        from == null ? "" : from.address(),
                        ton(to.ton()), npi(to.npi()), to.address(),
                        new ESMClass(sms.esmClass()),
                        sms.protocolId(),
                        (byte) 0,
                        null,
                        config.validityPeriod().isEmpty() ? null : config.validityPeriod(),
                        new RegisteredDelivery(config.registeredDelivery() ? 1 : 0),
                        (byte) 0,
                        new RawDataCoding(sms.dataCoding()),
                        (byte) 0,
                        parts.get(i));
                LOG.debug("Submitted {} ({}): message ID {}", what, sms, result.getMessageId());
                ids.add(result.getMessageId());
            } catch (PDUException | ResponseTimeoutException | InvalidResponseException
                     | NegativeResponseException | IOException e) {
                throw failure("Could not send " + what, e);
            }
        }
        return new SendResult(to, ids);
    }

    /** Ask the SMSC for the state of a message sent from the configured source address. */
    public MessageStatus query(String messageId) throws SmppException {
        return query(messageId, config.sourceAddress());
    }

    /**
     * Ask the SMSC for the state of a message ({@code query_sm}).
     *
     * @param source the address the message was sent from, or {@code null} if the SMSC filled it in
     */
    public MessageStatus query(String messageId, SmsAddress source) throws SmppException {
        Objects.requireNonNull(messageId, "messageId");
        String id = messageId;
        if (config.queryIdHexToDecimal()) {
            try {
                id = new BigInteger(messageId.trim(), 16).toString();
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Message ID is not hexadecimal: " + messageId, e);
            }
        }
        try {
            QuerySmResult result = session.queryShortMessage(id,
                    source == null ? TypeOfNumber.UNKNOWN : ton(source.ton()),
                    source == null ? NumberingPlanIndicator.UNKNOWN : npi(source.npi()),
                    source == null ? "" : source.address());
            return new MessageStatus(messageId, result.getMessageState().name(), result.getErrorCode() & 0xFF,
                    Objects.requireNonNullElse(result.getFinalDate(), ""));
        } catch (PDUException | ResponseTimeoutException | InvalidResponseException
                 | NegativeResponseException | IOException e) {
            throw failure("Could not query message " + messageId, e);
        }
    }

    /** Unbind and disconnect. */
    @Override
    public void close() {
        session.unbindAndClose();
    }

    private SmsAddress destination(String to) {
        return SmsAddress.parse(to, config.destinationTon(), config.destinationNpi());
    }

    private SmppException failure(String what, Exception e) {
        if (e instanceof NegativeResponseException n) {
            return new SmppException(String.format("%s: SMSC answered with status 0x%08X (%s)", what,
                    n.getCommandStatus(), SmppStatus.describe(n.getCommandStatus())), n.getCommandStatus(), e);
        }
        if (e instanceof ResponseTimeoutException) {
            return new SmppException(what + ": no answer from the SMSC within " + config.responseTimeout().toSeconds()
                    + " s", e);
        }
        return new SmppException(what + ": " + e.getMessage(), e);
    }

    private static TypeOfNumber ton(byte value) {
        return TypeOfNumber.valueOf(value);
    }

    private static NumberingPlanIndicator npi(byte value) {
        return NumberingPlanIndicator.valueOf(value);
    }

    /** Turns incoming PDUs into {@link DeliveryReport}s and {@link IncomingMessage}s. */
    private static final class Receiver implements MessageReceiverListener {
        private final SmppListener listener;

        Receiver(SmppListener listener) {
            this.listener = listener;
        }

        @Override
        public void onAcceptDeliverSm(DeliverSm deliverSm) {
            SmsAddress from = new SmsAddress(deliverSm.getSourceAddrTon(), deliverSm.getSourceAddrNpi(),
                    Objects.requireNonNullElse(deliverSm.getSourceAddr(), ""));
            SmsAddress to = new SmsAddress(deliverSm.getDestAddrTon(), deliverSm.getDestAddrNpi(),
                    Objects.requireNonNullElse(deliverSm.getDestAddress(), ""));
            byte[] data = Objects.requireNonNullElse(deliverSm.getShortMessage(), new byte[0]);
            try {
                if (MessageType.SMSC_DEL_RECEIPT.containedIn(deliverSm.getEsmClass())) {
                    DeliveryReport report = toReport(deliverSm, from, to, data);
                    LOG.debug("Delivery report: {}", report);
                    listener.onDeliveryReport(report);
                } else {
                    IncomingMessage message = new IncomingMessage(from, to,
                            TextCodec.decode(data, deliverSm.getDataCoding(), deliverSm.getEsmClass()),
                            deliverSm.getDataCoding(), data);
                    LOG.debug("Incoming message from {}: {}", from, message.text());
                    listener.onMessage(message);
                }
            } catch (RuntimeException e) {
                LOG.warn("Listener failed to handle a deliver_sm", e);
            }
        }

        private static DeliveryReport toReport(DeliverSm deliverSm, SmsAddress from, SmsAddress to, byte[] data) {
            String raw = new String(data, StandardCharsets.ISO_8859_1);
            String id = null;
            String state = null;
            String error = null;
            Instant submitted = null;
            Instant done = null;
            try {
                DeliveryReceipt receipt = deliverSm.getShortMessageAsDeliveryReceipt();
                id = receipt.getId();
                state = receipt.getFinalStatus() == null ? null : receipt.getFinalStatus().name();
                error = receipt.getError();
                submitted = instant(receipt.getSubmitDate());
                done = instant(receipt.getDoneDate());
            } catch (InvalidDeliveryReceiptException | RuntimeException e) {
                LOG.debug("Delivery report text is not in the usual format: {}", raw);
            }
            // The receipted_message_id TLV, where present, is more reliable than the text
            OptionalParameter tlv = deliverSm.getOptionalParameter(OptionalParameter.Tag.RECEIPTED_MESSAGE_ID);
            if (tlv instanceof OptionalParameter.COctetString s && !s.getValueAsString().isBlank()) {
                id = s.getValueAsString().trim();
            }
            return new DeliveryReport(id, state, error, submitted, done, from, to, raw);
        }

        private static Instant instant(Date date) {
            return date == null ? null : date.toInstant();
        }

        @Override
        public void onAcceptAlertNotification(AlertNotification alertNotification) {
            LOG.debug("Ignoring alert_notification for {}", alertNotification.getSourceAddr());
        }

        @Override
        public DataSmResult onAcceptDataSm(DataSm dataSm, Session source) throws ProcessRequestException {
            LOG.debug("Rejecting data_sm: not supported");
            throw new ProcessRequestException("data_sm is not supported", SMPPConstant.STAT_ESME_RINVCMDID);
        }
    }

    @Override
    public String toString() {
        return "SmppClient[" + config.host() + ":" + config.port() + ", " + session.getSessionState() + "]";
    }
}
