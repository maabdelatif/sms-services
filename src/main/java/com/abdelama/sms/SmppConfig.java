package com.abdelama.sms;

import java.time.Duration;
import java.util.Locale;
import java.util.Objects;
import java.util.Properties;

/**
 * Settings for connecting to an SMSC and submitting messages.
 *
 * <p>Build one with {@link #builder(String, int)} or load one with {@link #fromProperties(Properties)}.
 *
 * @param host                SMSC host name or IP address
 * @param port                SMSC port
 * @param systemId            ESME account name
 * @param password            ESME password
 * @param systemType          {@code system_type} sent when binding; usually empty
 * @param bindMode            how to bind; sending needs a transmitter or transceiver, delivery reports need a receiver
 *                            or transceiver
 * @param addressRangeTon     {@code addr_ton} sent when binding
 * @param addressRangeNpi     {@code addr_npi} sent when binding
 * @param addressRange        {@code address_range} sent when binding; usually empty
 * @param sourceAddress       default sender, or {@code null} to leave it to the SMSC
 * @param destinationTon      TON for destination numbers given without a {@code +}
 * @param destinationNpi      NPI for destination numbers given without a {@code +}
 * @param serviceType         {@code service_type}; usually empty
 * @param validityPeriod      {@code validity_period} in SMPP time format, or empty for the SMSC default
 * @param registeredDelivery  whether to ask for delivery reports
 * @param responseTimeout     how long to wait for the SMSC to answer a request
 * @param enquireLinkInterval how often to check the connection is alive
 * @param queryIdHexToDecimal whether to convert the message ID from hexadecimal to decimal before a
 *                            {@code query_sm}; some SMSCs hand out IDs in one form and expect the other
 */
public record SmppConfig(
        String host,
        int port,
        String systemId,
        String password,
        String systemType,
        BindMode bindMode,
        byte addressRangeTon,
        byte addressRangeNpi,
        String addressRange,
        SmsAddress sourceAddress,
        byte destinationTon,
        byte destinationNpi,
        String serviceType,
        String validityPeriod,
        boolean registeredDelivery,
        Duration responseTimeout,
        Duration enquireLinkInterval,
        boolean queryIdHexToDecimal) {

    /** How to bind to the SMSC. */
    public enum BindMode {
        TRANSMITTER, RECEIVER, TRANSCEIVER;

        /** Parse {@code t}, {@code r}, {@code tr} or the full name (also the old spelling {@code transciever}). */
        public static BindMode parse(String value) {
            return switch (value.trim().toLowerCase(Locale.ROOT)) {
                case "t", "transmitter" -> TRANSMITTER;
                case "r", "receiver" -> RECEIVER;
                case "tr", "trx", "transceiver", "transciever" -> TRANSCEIVER;
                default -> throw new IllegalArgumentException(
                        "bind-mode must be t, r or tr (transmitter, receiver, transceiver), got: " + value);
            };
        }

        public boolean canSend() {
            return this != RECEIVER;
        }

        public boolean canReceive() {
            return this != TRANSMITTER;
        }
    }

    /** Ten minutes from submission, relative. */
    public static final String DEFAULT_VALIDITY_PERIOD = "000000001000000R";
    public static final Duration DEFAULT_RESPONSE_TIMEOUT = Duration.ofSeconds(10);
    public static final Duration DEFAULT_ENQUIRE_LINK_INTERVAL = Duration.ofSeconds(30);

    public SmppConfig {
        Objects.requireNonNull(host, "host");
        Objects.requireNonNull(bindMode, "bindMode");
        Objects.requireNonNull(responseTimeout, "responseTimeout");
        Objects.requireNonNull(enquireLinkInterval, "enquireLinkInterval");
        if (host.isBlank()) {
            throw new IllegalArgumentException("SMSC host is not set");
        }
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("SMSC port must be between 1 and 65535, got: " + port);
        }
        systemId = Objects.requireNonNullElse(systemId, "");
        password = Objects.requireNonNullElse(password, "");
        systemType = Objects.requireNonNullElse(systemType, "");
        addressRange = Objects.requireNonNullElse(addressRange, "");
        serviceType = Objects.requireNonNullElse(serviceType, "");
        validityPeriod = Objects.requireNonNullElse(validityPeriod, "");
    }

    /** Hide the password from logs and exception messages. */
    @Override
    public String toString() {
        return "SmppConfig[host=" + host + ", port=" + port + ", systemId=" + systemId + ", password=****"
                + ", systemType=" + systemType + ", bindMode=" + bindMode + ", sourceAddress=" + sourceAddress
                + ", serviceType=" + serviceType + ", validityPeriod=" + validityPeriod
                + ", registeredDelivery=" + registeredDelivery + ", responseTimeout=" + responseTimeout + "]";
    }

    public static Builder builder(String host, int port) {
        return new Builder(host, port);
    }

    /**
     * Read settings from properties, using the keys of {@code smppsender.cfg}:
     *
     * <pre>
     * ip-address, port, system-id, password, system-type, bind-mode, addr-ton, addr-npi, address-range,
     * source-ton, source-npi, source-address, destination-ton, destination-npi, service-type,
     * validity-period, registered-delivery, receive-timeout, enquire-link-interval, query-id-hex-to-decimal
     * </pre>
     *
     * <p>{@code ip-address} and {@code port} are required. {@code receive-timeout} is in seconds; {@code -1} waits
     * for ever.
     *
     * @throws IllegalArgumentException if a required setting is missing or a value is malformed
     */
    public static SmppConfig fromProperties(Properties p) {
        String host = text(p, "ip-address");
        if (host == null) {
            throw new IllegalArgumentException("ip-address is not set");
        }
        Integer port = integer(p, "port");
        if (port == null) {
            throw new IllegalArgumentException("port is not set");
        }
        Builder b = builder(host, port)
                .credentials(text(p, "system-id"), raw(p, "password"))
                .systemType(text(p, "system-type"))
                .serviceType(text(p, "service-type"));

        String bindMode = text(p, "bind-mode");
        if (bindMode != null) {
            b.bindMode(BindMode.parse(bindMode));
        }
        b.addressRange(byteValue(p, "addr-ton", (byte) 0), byteValue(p, "addr-npi", (byte) 0),
                text(p, "address-range"));

        byte sourceTon = byteValue(p, "source-ton", SmsAddress.TON_INTERNATIONAL);
        byte sourceNpi = byteValue(p, "source-npi", SmsAddress.NPI_ISDN);
        String source = text(p, "source-address");
        if (source != null) {
            b.sourceAddress(new SmsAddress(sourceTon, sourceNpi, source));
        }
        b.destinationNumbering(byteValue(p, "destination-ton", SmsAddress.TON_INTERNATIONAL),
                byteValue(p, "destination-npi", SmsAddress.NPI_ISDN));

        if (p.getProperty("validity-period") != null) {
            b.validityPeriod(p.getProperty("validity-period").trim());
        }
        b.registeredDelivery(bool(p, "registered-delivery", true));
        b.queryIdHexToDecimal(bool(p, "query-id-hex-to-decimal", false));

        Integer timeout = integer(p, "receive-timeout");
        if (timeout != null) {
            b.responseTimeout(timeout < 0 ? Duration.ofDays(1) : Duration.ofSeconds(timeout));
        }
        Integer enquire = integer(p, "enquire-link-interval");
        if (enquire != null) {
            b.enquireLinkInterval(Duration.ofSeconds(enquire));
        }
        return b.build();
    }

    private static String raw(Properties p, String key) {
        return p.getProperty(key);
    }

    private static String text(Properties p, String key) {
        String v = p.getProperty(key);
        return v == null || v.isBlank() ? null : v.trim();
    }

    private static Integer integer(Properties p, String key) {
        String v = text(p, key);
        if (v == null) {
            return null;
        }
        try {
            return Integer.parseInt(v);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(key + " must be a whole number, got: " + v, e);
        }
    }

    private static byte byteValue(Properties p, String key, byte defaultValue) {
        Integer v = integer(p, key);
        if (v == null) {
            return defaultValue;
        }
        if (v < 0 || v > 255) {
            throw new IllegalArgumentException(key + " must be between 0 and 255, got: " + v);
        }
        return v.byteValue();
    }

    private static boolean bool(Properties p, String key, boolean defaultValue) {
        String v = text(p, key);
        if (v == null) {
            return defaultValue;
        }
        return switch (v.toLowerCase(Locale.ROOT)) {
            case "true", "yes", "1" -> true;
            case "false", "no", "0" -> false;
            default -> throw new IllegalArgumentException(key + " must be true or false, got: " + v);
        };
    }

    /** Builder for {@link SmppConfig}. */
    public static final class Builder {
        private final String host;
        private final int port;
        private String systemId;
        private String password;
        private String systemType;
        private BindMode bindMode = BindMode.TRANSCEIVER;
        private byte addressRangeTon;
        private byte addressRangeNpi;
        private String addressRange;
        private SmsAddress sourceAddress;
        private byte destinationTon = SmsAddress.TON_INTERNATIONAL;
        private byte destinationNpi = SmsAddress.NPI_ISDN;
        private String serviceType;
        private String validityPeriod = DEFAULT_VALIDITY_PERIOD;
        private boolean registeredDelivery = true;
        private Duration responseTimeout = DEFAULT_RESPONSE_TIMEOUT;
        private Duration enquireLinkInterval = DEFAULT_ENQUIRE_LINK_INTERVAL;
        private boolean queryIdHexToDecimal;

        private Builder(String host, int port) {
            this.host = host;
            this.port = port;
        }

        public Builder credentials(String systemId, String password) {
            this.systemId = systemId;
            this.password = password;
            return this;
        }

        public Builder systemType(String systemType) {
            this.systemType = systemType;
            return this;
        }

        public Builder bindMode(BindMode bindMode) {
            this.bindMode = bindMode;
            return this;
        }

        public Builder addressRange(byte ton, byte npi, String range) {
            this.addressRangeTon = ton;
            this.addressRangeNpi = npi;
            this.addressRange = range;
            return this;
        }

        public Builder sourceAddress(SmsAddress sourceAddress) {
            this.sourceAddress = sourceAddress;
            return this;
        }

        public Builder destinationNumbering(byte ton, byte npi) {
            this.destinationTon = ton;
            this.destinationNpi = npi;
            return this;
        }

        public Builder serviceType(String serviceType) {
            this.serviceType = serviceType;
            return this;
        }

        public Builder validityPeriod(String validityPeriod) {
            this.validityPeriod = validityPeriod;
            return this;
        }

        public Builder registeredDelivery(boolean registeredDelivery) {
            this.registeredDelivery = registeredDelivery;
            return this;
        }

        public Builder responseTimeout(Duration responseTimeout) {
            this.responseTimeout = responseTimeout;
            return this;
        }

        public Builder enquireLinkInterval(Duration enquireLinkInterval) {
            this.enquireLinkInterval = enquireLinkInterval;
            return this;
        }

        public Builder queryIdHexToDecimal(boolean queryIdHexToDecimal) {
            this.queryIdHexToDecimal = queryIdHexToDecimal;
            return this;
        }

        public SmppConfig build() {
            return new SmppConfig(host, port, systemId, password, systemType, bindMode, addressRangeTon,
                    addressRangeNpi, addressRange, sourceAddress, destinationTon, destinationNpi, serviceType,
                    validityPeriod, registeredDelivery, responseTimeout, enquireLinkInterval, queryIdHexToDecimal);
        }
    }
}
