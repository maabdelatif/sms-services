package com.abdelama.sms;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ThreadLocalRandom;

/**
 * A short message ready to submit: its encoded parts plus the data coding and ESM class to send them with.
 *
 * <p>Create one with a factory method:
 *
 * <ul>
 *   <li>{@link #text(String)}: a normal SMS
 *   <li>{@link #flash(String)}: shown immediately on screen and not stored (message class 0)
 *   <li>{@link #silent(String)}: acknowledged by the phone but not shown to the user
 *   <li>{@link #vCard(String)} / {@link #contactCard(String, String)}: a contact card
 *   <li>{@link #wapPush(String, String)}: a WAP Push service indication (a link)
 *   <li>{@link #binary(int, int, byte[])}: arbitrary data to an application port
 * </ul>
 *
 * <p>Text uses the GSM 7-bit alphabet when every character fits, and UCS-2 otherwise. Content longer than one SMS is
 * split into concatenated parts (at most 255).
 */
public final class Sms {

    /** The kind of message, for display. */
    public enum Type { TEXT, FLASH, SILENT, VCARD, WAP_PUSH, BINARY }

    /** How the payload is encoded. */
    public enum Encoding { GSM7, UCS2, BINARY }

    /** WAP port that phones deliver vCards to. */
    public static final int VCARD_PORT = 9204;
    /** WAP port that phones deliver WAP Push messages to. */
    public static final int WAP_PUSH_PORT = 2948;
    /** Connectionless WSP port used as the source of WAP Push messages. */
    public static final int WSP_PORT = 9200;

    /** ESM class bit saying the message starts with a user data header. */
    static final byte ESM_UDHI = 0x40;

    private static final int MAX_PARTS = 255;

    private final Type type;
    private final Encoding encoding;
    private final byte dataCoding;
    private final byte protocolId;
    private final boolean hasUdh;
    private final List<byte[]> parts;

    private Sms(Type type, Encoding encoding, int dataCoding, int protocolId, Segmented segmented) {
        this.type = type;
        this.encoding = encoding;
        this.dataCoding = (byte) dataCoding;
        this.protocolId = (byte) protocolId;
        this.hasUdh = segmented.hasUdh;
        this.parts = segmented.parts;
    }

    /** A normal SMS. */
    public static Sms text(String text) {
        Encoding encoding = textEncoding(text);
        return new Sms(Type.TEXT, encoding, encoding == Encoding.GSM7 ? 0x00 : 0x08, 0,
                segmentText(text, encoding));
    }

    /** A flash SMS (message class 0): displayed straight away and not saved to the inbox. */
    public static Sms flash(String text) {
        Encoding encoding = textEncoding(text);
        // 0xF0: class 0, GSM 7-bit. 0x18: class 0, UCS-2.
        return new Sms(Type.FLASH, encoding, encoding == Encoding.GSM7 ? 0xF0 : 0x18, 0,
                segmentText(text, encoding));
    }

    /**
     * A silent SMS: the phone acknowledges it (so a delivery report comes back) but does not show or store it. Uses the
     * "message waiting indication: discard message" data coding ({@code 0xC0}), which only allows GSM 7-bit text.
     *
     * @param text usually empty
     * @throws IllegalArgumentException if the text is not in the GSM 7-bit alphabet
     */
    public static Sms silent(String text) {
        Objects.requireNonNull(text, "text");
        if (!Gsm7.canEncode(text)) {
            throw new IllegalArgumentException("A silent SMS can only contain GSM 7-bit characters");
        }
        return new Sms(Type.SILENT, Encoding.GSM7, 0xC0, 0, segmentText(text, Encoding.GSM7));
    }

    /** A vCard (contact) sent to the phone's vCard port. The text should be a complete vCard 2.1. */
    public static Sms vCard(String vCard) {
        Objects.requireNonNull(vCard, "vCard");
        return binary(Type.VCARD, VCARD_PORT, 0, vCard.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * A vCard with just a name and a phone number.
     *
     * @param name  as vCard wants it, {@code Surname;Given name}
     * @param phone the number, e.g. {@code +447700900123}
     */
    public static Sms contactCard(String name, String phone) {
        boolean ascii = StandardCharsets.US_ASCII.newEncoder().canEncode(name + phone);
        String charset = ascii ? "" : ";CHARSET=UTF-8";
        return vCard("BEGIN:VCARD\r\nVERSION:2.1\r\nN" + charset + ":" + oneLine(name) + "\r\n"
                + "TEL;PREF:" + oneLine(phone) + "\r\nEND:VCARD\r\n");
    }

    /**
     * A WAP Push service indication: the phone shows the text with a link to open the URL.
     *
     * @param url  the link
     * @param text the message shown with it; may be empty
     */
    public static Sms wapPush(String url, String text) {
        byte transactionId = (byte) ThreadLocalRandom.current().nextInt(256);
        return binary(Type.WAP_PUSH, WAP_PUSH_PORT, WSP_PORT, WapPush.serviceIndication(url, text, transactionId));
    }

    /** Arbitrary 8-bit data addressed to an application port on the phone. */
    public static Sms binary(int destinationPort, int sourcePort, byte[] data) {
        return binary(Type.BINARY, destinationPort, sourcePort, data);
    }

    private static Sms binary(Type type, int destinationPort, int sourcePort, byte[] data) {
        if (destinationPort < 0 || destinationPort > 0xFFFF || sourcePort < 0 || sourcePort > 0xFFFF) {
            throw new IllegalArgumentException("Ports must be between 0 and 65535");
        }
        byte[] portIe = {0x05, 0x04, (byte) (destinationPort >> 8), (byte) destinationPort,
                (byte) (sourcePort >> 8), (byte) sourcePort};
        List<byte[]> units = new ArrayList<>(data.length);
        for (byte b : data) {
            units.add(new byte[] {b});
        }
        // 0xF5: 8-bit data, message class 1 (store on the phone)
        return new Sms(type, Encoding.BINARY, 0xF5, 0, segment(units, false, portIe));
    }

    public Type type() {
        return type;
    }

    public Encoding encoding() {
        return encoding;
    }

    /** SMPP {@code data_coding}. */
    public byte dataCoding() {
        return dataCoding;
    }

    /** SMPP {@code esm_class}: {@code 0x40} (UDH indicator) when the parts start with a user data header. */
    public byte esmClass() {
        return hasUdh ? ESM_UDHI : 0;
    }

    /** SMPP {@code protocol_id}. */
    public byte protocolId() {
        return protocolId;
    }

    /** The {@code short_message} of each part, in order. */
    public List<byte[]> parts() {
        return parts.stream().map(byte[]::clone).toList();
    }

    /** A readable description of what will be sent, for logs and dry runs. */
    public String describe() {
        StringBuilder s = new StringBuilder()
                .append("type=").append(type)
                .append(" encoding=").append(encoding)
                .append(String.format(" data_coding=0x%02X esm_class=0x%02X protocol_id=0x%02X", dataCoding,
                        esmClass(), protocolId))
                .append(" parts=").append(parts.size());
        HexFormat hex = HexFormat.of().withUpperCase();
        for (int i = 0; i < parts.size(); i++) {
            s.append(System.lineSeparator()).append("  part ").append(i + 1).append(": ")
                    .append(hex.formatHex(parts.get(i)));
        }
        return s.toString();
    }

    @Override
    public String toString() {
        return "Sms[type=" + type + ", encoding=" + encoding + ", parts=" + parts.size() + "]";
    }

    // ---- encoding and segmentation -------------------------------------------------------------------------------

    private static Encoding textEncoding(String text) {
        Objects.requireNonNull(text, "text");
        return Gsm7.canEncode(text) ? Encoding.GSM7 : Encoding.UCS2;
    }

    private static Segmented segmentText(String text, Encoding encoding) {
        List<byte[]> units = new ArrayList<>(text.length());
        if (encoding == Encoding.GSM7) {
            // One unit per character, so an escape sequence is never split across parts
            for (int i = 0; i < text.length(); i++) {
                units.add(Gsm7.encode(text.substring(i, i + 1)));
            }
        } else {
            // One unit per code point, so a surrogate pair is never split across parts
            text.codePoints().forEach(cp -> units.add(new String(Character.toChars(cp))
                    .getBytes(StandardCharsets.UTF_16BE)));
        }
        return segment(units, encoding == Encoding.GSM7, null);
    }

    private record Segmented(List<byte[]> parts, boolean hasUdh) {
    }

    /**
     * Split units into parts that fit one SMS each, adding a concatenation header when more than one is needed.
     *
     * @param gsm7   whether the units are GSM septets (160 per SMS) rather than octets (140 per SMS)
     * @param portIe an application port information element to put in every part's header, or {@code null}
     */
    private static Segmented segment(List<byte[]> units, boolean gsm7, byte[] portIe) {
        int capacity = gsm7 ? 160 : 140;
        int portLength = portIe == null ? 0 : portIe.length;
        int total = units.stream().mapToInt(u -> u.length).sum();

        int singleUdh = portIe == null ? 0 : 1 + portLength;
        if (total <= capacity - headerCost(singleUdh, gsm7)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            if (portIe != null) {
                out.write(portLength);
                out.writeBytes(portIe);
            }
            units.forEach(out::writeBytes);
            return new Segmented(List.of(out.toByteArray()), portIe != null);
        }

        int partCapacity = capacity - headerCost(1 + 5 + portLength, gsm7);
        List<ByteArrayOutputStream> chunks = new ArrayList<>();
        ByteArrayOutputStream chunk = new ByteArrayOutputStream();
        for (byte[] unit : units) {
            if (chunk.size() + unit.length > partCapacity) {
                chunks.add(chunk);
                chunk = new ByteArrayOutputStream();
            }
            chunk.writeBytes(unit);
        }
        chunks.add(chunk);
        if (chunks.size() > MAX_PARTS) {
            throw new IllegalArgumentException("Message is too long: it needs " + chunks.size()
                    + " parts and at most " + MAX_PARTS + " are allowed");
        }

        byte reference = (byte) ThreadLocalRandom.current().nextInt(256);
        List<byte[]> parts = new ArrayList<>(chunks.size());
        for (int i = 0; i < chunks.size(); i++) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            out.write(5 + portLength);
            // Concatenated short message, 8-bit reference
            out.writeBytes(new byte[] {0x00, 0x03, reference, (byte) chunks.size(), (byte) (i + 1)});
            if (portIe != null) {
                out.writeBytes(portIe);
            }
            out.writeBytes(chunks.get(i).toByteArray());
            parts.add(out.toByteArray());
        }
        return new Segmented(List.copyOf(parts), true);
    }

    /** Space a user data header of this many octets takes, in septets for GSM 7-bit text (with fill bits). */
    private static int headerCost(int udhOctets, boolean gsm7) {
        return gsm7 ? (udhOctets * 8 + 6) / 7 : udhOctets;
    }

    private static String oneLine(String s) {
        return s.replaceAll("[\\r\\n]+", " ");
    }
}
