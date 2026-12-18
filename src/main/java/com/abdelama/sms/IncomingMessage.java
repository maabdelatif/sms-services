package com.abdelama.sms;

/**
 * A message sent to us by a phone ({@code deliver_sm} that is not a delivery report).
 *
 * @param from       sender
 * @param to         the number it was sent to
 * @param text       the decoded text (empty for binary messages)
 * @param dataCoding SMPP {@code data_coding}
 * @param data       the raw {@code short_message}, including any user data header
 */
public record IncomingMessage(SmsAddress from, SmsAddress to, String text, byte dataCoding, byte[] data) {
}
