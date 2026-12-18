package com.abdelama.sms;

/**
 * Receives what the SMSC sends: delivery reports and messages from phones. Both methods do nothing by default.
 *
 * <p>Methods are called on the SMPP library's threads; keep them quick. If one throws, the error is logged and the
 * SMSC still gets a positive response.
 */
public interface SmppListener {

    /** Ignores everything. */
    SmppListener NONE = new SmppListener() {
    };

    default void onDeliveryReport(DeliveryReport report) {
    }

    default void onMessage(IncomingMessage message) {
    }
}
