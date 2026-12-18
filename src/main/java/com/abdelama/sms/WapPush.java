package com.abdelama.sms;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/** Encodes WAP Push Service Indication (SI) messages: a WSP push header followed by WBXML. */
final class WapPush {

    private WapPush() {
    }

    /**
     * Build a connectionless WSP push PDU carrying a service indication.
     *
     * @param url           the link the phone offers to open
     * @param text          text shown with the link; may be empty
     * @param transactionId WSP transaction ID
     */
    static byte[] serviceIndication(String url, String text, byte transactionId) {
        Objects.requireNonNull(url, "url");
        Objects.requireNonNull(text, "text");
        if (url.isBlank()) {
            throw new IllegalArgumentException("A WAP Push needs a URL");
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();

        // WSP header
        out.write(transactionId);
        out.write(0x06);             // PDU type: Push
        out.write(0x01);             // headers length
        out.write(0xAE);             // content type: application/vnd.wap.sic (0x2E | 0x80)

        // WBXML
        out.write(0x02);             // WBXML version 1.2
        out.write(0x05);             // public ID: SI 1.0
        out.write(0x6A);             // charset: UTF-8
        out.write(0x00);             // string table length
        out.write(0x45);             // <si> with content
        boolean hasText = !text.isEmpty();
        out.write(hasText ? 0xC6 : 0x86); // <indication> with attributes (and content)

        String rest = url;
        if (url.startsWith("https://")) {
            out.write(0x0E);         // href="https://
            rest = url.substring("https://".length());
        } else if (url.startsWith("http://")) {
            out.write(0x0C);         // href="http://
            rest = url.substring("http://".length());
        } else {
            out.write(0x0B);         // href="
        }
        inlineString(out, rest);
        out.write(0x01);             // end of attributes

        if (hasText) {
            inlineString(out, text);
            out.write(0x01);         // </indication>
        }
        out.write(0x01);             // </si>
        return out.toByteArray();
    }

    private static void inlineString(ByteArrayOutputStream out, String s) {
        out.write(0x03);
        out.writeBytes(s.getBytes(StandardCharsets.UTF_8));
        out.write(0x00);
    }
}
