package com.abdelama.sms;

import java.math.BigInteger;
import java.time.Instant;
import java.util.Locale;
import java.util.Set;

/**
 * A delivery report (receipt) from the SMSC about a message we sent.
 *
 * @param messageId  the SMSC's ID of the message it is about
 * @param state      final state as the SMSC reports it, e.g. {@code DELIVRD}, {@code EXPIRED}, {@code UNDELIV},
 *                   {@code REJECTD}; or {@code null} if the report could not be read
 * @param error      network-specific error code, e.g. {@code 000}
 * @param submitDate when the message was submitted, or {@code null}
 * @param doneDate   when it reached this state, or {@code null}
 * @param from       the phone the report is about
 * @param to         our address
 * @param rawText    the report as sent by the SMSC
 */
public record DeliveryReport(
        String messageId,
        String state,
        String error,
        Instant submitDate,
        Instant doneDate,
        SmsAddress from,
        SmsAddress to,
        String rawText) {

    private static final Set<String> FINAL_STATES = Set.of("DELIVRD", "EXPIRED", "DELETED", "UNDELIV", "REJECTD");

    /** Whether the message reached the phone. */
    public boolean isDelivered() {
        return "DELIVRD".equals(state);
    }

    /** Whether the state will not change any more (delivered, expired, deleted, undeliverable or rejected). */
    public boolean isFinal() {
        return state != null && FINAL_STATES.contains(state);
    }

    /**
     * Whether this report is about the message the SMSC gave this ID when it was submitted. Leading zeros and case
     * are ignored, and an ID that was handed out in hexadecimal matches a report that gives it in decimal (or the
     * other way round), as some SMSCs do.
     */
    public boolean isAbout(String submittedId) {
        if (messageId == null || submittedId == null) {
            return false;
        }
        String a = normalise(messageId);
        String b = normalise(submittedId);
        if (a.equals(b)) {
            return true;
        }
        BigInteger reportHex = parse(a, 16);
        BigInteger reportDec = parse(a, 10);
        BigInteger sentHex = parse(b, 16);
        BigInteger sentDec = parse(b, 10);
        return (sentHex != null && sentHex.equals(reportDec)) || (reportHex != null && reportHex.equals(sentDec));
    }

    private static String normalise(String id) {
        String s = id.trim().toLowerCase(Locale.ROOT).replaceFirst("^0+(?=.)", "");
        return s;
    }

    private static BigInteger parse(String s, int radix) {
        try {
            return new BigInteger(s, radix);
        } catch (NumberFormatException e) {
            return null;
        }
    }
}
