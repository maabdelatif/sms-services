package com.abdelama.sms;

/**
 * The answer to a status query ({@code query_sm}).
 *
 * @param messageId the message asked about
 * @param state     SMPP message state, e.g. {@code ENROUTE}, {@code DELIVERED}, {@code EXPIRED}, {@code UNDELIVERABLE}
 * @param errorCode network-specific error code, 0 if none
 * @param finalDate when the message reached its final state, in SMPP time format, or empty
 */
public record MessageStatus(String messageId, String state, int errorCode, String finalDate) {
}
