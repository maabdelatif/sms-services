package com.abdelama.sms;

import java.io.IOException;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.jsmpp.PDUStringException;
import org.jsmpp.SMPPConstant;
import org.jsmpp.bean.BroadcastSm;
import org.jsmpp.bean.CancelBroadcastSm;
import org.jsmpp.bean.CancelSm;
import org.jsmpp.bean.DataSm;
import org.jsmpp.bean.ESMClass;
import org.jsmpp.bean.MessageState;
import org.jsmpp.bean.NumberingPlanIndicator;
import org.jsmpp.bean.OptionalParameter;
import org.jsmpp.bean.QueryBroadcastSm;
import org.jsmpp.bean.QuerySm;
import org.jsmpp.bean.RawDataCoding;
import org.jsmpp.bean.RegisteredDelivery;
import org.jsmpp.bean.ReplaceSm;
import org.jsmpp.bean.SubmitMulti;
import org.jsmpp.bean.SubmitSm;
import org.jsmpp.bean.TypeOfNumber;
import org.jsmpp.extra.ProcessRequestException;
import org.jsmpp.session.BindRequest;
import org.jsmpp.session.BroadcastSmResult;
import org.jsmpp.session.DataSmResult;
import org.jsmpp.session.QueryBroadcastSmResult;
import org.jsmpp.session.QuerySmResult;
import org.jsmpp.session.SMPPServerSession;
import org.jsmpp.session.SMPPServerSessionListener;
import org.jsmpp.session.ServerMessageReceiverListener;
import org.jsmpp.session.Session;
import org.jsmpp.session.SubmitMultiResult;
import org.jsmpp.session.SubmitSmResult;
import org.jsmpp.util.MessageId;

/** A minimal SMSC for tests: accepts binds and submits, answers queries, and can send deliver_sm. */
public final class FakeSmsc implements AutoCloseable, ServerMessageReceiverListener {

    public static final String PASSWORD = "secret";

    public final int port;
    final List<SubmitSm> submitted = new CopyOnWriteArrayList<>();
    final List<QuerySm> queries = new CopyOnWriteArrayList<>();
    volatile int rejectSubmitsWith;
    /** If set, every accepted submit is followed by a delivery receipt with this state. */
    public volatile String autoReceiptState;

    private final SMPPServerSessionListener listener;
    private final AtomicInteger nextId = new AtomicInteger(0x1A2B);
    private final CountDownLatch bound = new CountDownLatch(1);
    private volatile SMPPServerSession session;
    private volatile boolean closed;

    public FakeSmsc() throws IOException {
        try (ServerSocket probe = new ServerSocket(0)) {
            port = probe.getLocalPort();
        }
        listener = new SMPPServerSessionListener(port);
        listener.setMessageReceiverListener(this);
        Thread acceptor = new Thread(this::acceptLoop, "fake-smsc");
        acceptor.setDaemon(true);
        acceptor.start();
    }

    SmppConfig.Builder config() {
        return SmppConfig.builder("127.0.0.1", port).credentials("tester", PASSWORD);
    }

    private void acceptLoop() {
        while (!closed) {
            try {
                SMPPServerSession s = listener.accept();
                BindRequest request = s.waitForBind(5000);
                if (PASSWORD.equals(request.getPassword())) {
                    request.accept("fake-smsc");
                    session = s;
                    bound.countDown();
                } else {
                    request.reject(SMPPConstant.STAT_ESME_RINVPASWD);
                }
            } catch (Exception e) {
                if (!closed) {
                    e.printStackTrace();
                }
            }
        }
    }

    /** Send a delivery receipt in the usual text format. */
    void sendReceipt(String phone, String ours, String messageId, String state) throws Exception {
        String text = "id:" + messageId + " sub:001 dlvrd:001 submit date:2612181200 done date:2612181201 stat:"
                + state + " err:000 text:Hello";
        awaitBind().deliverShortMessage("", TypeOfNumber.INTERNATIONAL, NumberingPlanIndicator.ISDN, phone,
                TypeOfNumber.INTERNATIONAL, NumberingPlanIndicator.ISDN, ours, new ESMClass((byte) 0x04),
                (byte) 0, (byte) 0, new RegisteredDelivery(0), new RawDataCoding((byte) 0),
                text.getBytes(StandardCharsets.ISO_8859_1));
    }

    /** Send a message from a phone. */
    void sendMessage(String phone, String ours, byte dataCoding, byte[] data) throws Exception {
        awaitBind().deliverShortMessage("", TypeOfNumber.INTERNATIONAL, NumberingPlanIndicator.ISDN, phone,
                TypeOfNumber.INTERNATIONAL, NumberingPlanIndicator.ISDN, ours, new ESMClass((byte) 0),
                (byte) 0, (byte) 0, new RegisteredDelivery(0), new RawDataCoding(dataCoding), data);
    }

    private SMPPServerSession awaitBind() throws InterruptedException {
        if (!bound.await(5, TimeUnit.SECONDS)) {
            throw new IllegalStateException("Nobody bound");
        }
        return session;
    }

    @Override
    public void close() throws IOException {
        closed = true;
        if (session != null) {
            session.close();
        }
        listener.close();
    }

    @Override
    public SubmitSmResult onAcceptSubmitSm(SubmitSm submitSm, SMPPServerSession source)
            throws ProcessRequestException {
        if (rejectSubmitsWith != 0) {
            throw new ProcessRequestException("rejected", rejectSubmitsWith);
        }
        submitted.add(submitSm);
        String id = Integer.toHexString(nextId.getAndIncrement());
        String state = autoReceiptState;
        if (state != null) {
            Thread sender = new Thread(() -> {
                try {
                    Thread.sleep(100);
                    sendReceipt(submitSm.getDestAddress(), submitSm.getSourceAddr(), id, state);
                } catch (Exception e) {
                    e.printStackTrace();
                }
            });
            sender.setDaemon(true);
            sender.start();
        }
        try {
            return new SubmitSmResult(new MessageId(id), new OptionalParameter[0]);
        } catch (PDUStringException e) {
            throw new ProcessRequestException("bad id", SMPPConstant.STAT_ESME_RSYSERR, e);
        }
    }

    @Override
    public QuerySmResult onAcceptQuerySm(QuerySm querySm, SMPPServerSession source) {
        queries.add(querySm);
        return new QuerySmResult("", MessageState.DELIVERED, (byte) 0);
    }

    @Override
    public SubmitMultiResult onAcceptSubmitMulti(SubmitMulti submitMulti, SMPPServerSession source)
            throws ProcessRequestException {
        throw unsupported();
    }

    @Override
    public void onAcceptReplaceSm(ReplaceSm replaceSm, SMPPServerSession source) throws ProcessRequestException {
        throw unsupported();
    }

    @Override
    public void onAcceptCancelSm(CancelSm cancelSm, SMPPServerSession source) throws ProcessRequestException {
        throw unsupported();
    }

    @Override
    public BroadcastSmResult onAcceptBroadcastSm(BroadcastSm broadcastSm, SMPPServerSession source)
            throws ProcessRequestException {
        throw unsupported();
    }

    @Override
    public void onAcceptCancelBroadcastSm(CancelBroadcastSm cancelBroadcastSm, SMPPServerSession source)
            throws ProcessRequestException {
        throw unsupported();
    }

    @Override
    public QueryBroadcastSmResult onAcceptQueryBroadcastSm(QueryBroadcastSm queryBroadcastSm,
                                                           SMPPServerSession source) throws ProcessRequestException {
        throw unsupported();
    }

    @Override
    public DataSmResult onAcceptDataSm(DataSm dataSm, Session source) throws ProcessRequestException {
        throw unsupported();
    }

    private static ProcessRequestException unsupported() {
        return new ProcessRequestException("unsupported", SMPPConstant.STAT_ESME_RINVCMDID);
    }
}
