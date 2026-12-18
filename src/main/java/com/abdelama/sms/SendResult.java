package com.abdelama.sms;

import java.util.List;

/**
 * The SMSC accepted a message.
 *
 * @param destination who it was sent to
 * @param messageIds  the SMSC's message ID for each part, in order
 */
public record SendResult(SmsAddress destination, List<String> messageIds) {

    public SendResult {
        messageIds = List.copyOf(messageIds);
    }
}
