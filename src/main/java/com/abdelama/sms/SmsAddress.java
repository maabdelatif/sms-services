package com.abdelama.sms;

import java.util.Objects;

/**
 * An SMPP address: type of number (TON), numbering plan (NPI) and the address itself.
 *
 * @param ton     type of number, e.g. {@link #TON_INTERNATIONAL}
 * @param npi     numbering plan indicator, e.g. {@link #NPI_ISDN}
 * @param address digits, or up to 11 characters for an alphanumeric sender
 */
public record SmsAddress(byte ton, byte npi, String address) {

    public static final byte TON_UNKNOWN = 0;
    public static final byte TON_INTERNATIONAL = 1;
    public static final byte TON_NATIONAL = 2;
    public static final byte TON_ALPHANUMERIC = 5;
    public static final byte NPI_UNKNOWN = 0;
    public static final byte NPI_ISDN = 1;

    /** Longest alphanumeric sender ID that phones display. */
    public static final int MAX_ALPHANUMERIC_LENGTH = 11;

    public SmsAddress {
        Objects.requireNonNull(address, "address");
    }

    /**
     * Work out an address from what a person would type:
     *
     * <ul>
     *   <li>{@code +447700900123}: international number (TON 1, NPI 1), sent without the {@code +}
     *   <li>{@code 447700900123}: digits, with the given default TON and NPI
     *   <li>{@code MyShop}: alphanumeric sender ID (TON 5, NPI 0), at most 11 characters
     * </ul>
     *
     * @throws IllegalArgumentException if the value is blank or an alphanumeric ID is too long
     */
    public static SmsAddress parse(String value, byte defaultTon, byte defaultNpi) {
        String v = value == null ? "" : value.trim();
        if (v.isEmpty()) {
            throw new IllegalArgumentException("Address is empty");
        }
        if (v.matches("\\+\\d+")) {
            return new SmsAddress(TON_INTERNATIONAL, NPI_ISDN, v.substring(1));
        }
        if (v.matches("\\d+")) {
            return new SmsAddress(defaultTon, defaultNpi, v);
        }
        if (v.length() > MAX_ALPHANUMERIC_LENGTH) {
            throw new IllegalArgumentException("Alphanumeric sender '" + v + "' is longer than "
                    + MAX_ALPHANUMERIC_LENGTH + " characters");
        }
        return new SmsAddress(TON_ALPHANUMERIC, NPI_UNKNOWN, v);
    }

    @Override
    public String toString() {
        return address + " (ton=" + ton + ", npi=" + npi + ")";
    }
}
