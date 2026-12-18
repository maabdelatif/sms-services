package com.abdelama.sms.cli;

import com.abdelama.sms.DeliveryReport;
import com.abdelama.sms.IncomingMessage;
import com.abdelama.sms.MessageStatus;
import com.abdelama.sms.SendResult;
import com.abdelama.sms.SmppClient;
import com.abdelama.sms.SmppConfig;
import com.abdelama.sms.SmppException;
import com.abdelama.sms.SmppListener;
import com.abdelama.sms.Sms;
import com.abdelama.sms.SmsAddress;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/** Command-line entry point: {@code sms text|flash|silent|vcard|wap-push|listen ...}. */
public final class Main {

    static final int OK = 0;
    static final int FAILED = 1;
    static final int USAGE = 2;

    private static final String DEFAULT_CONFIG = "smppsender.cfg";
    private static final String ENV_PREFIX = "SMPP_";
    private static final Set<String> SEND_COMMANDS = Set.of("text", "flash", "silent", "vcard", "wap-push");

    private static final String USAGE_TEXT = """
            Usage:
              sms text     --to NUMBER --text TEXT          Normal SMS
              sms flash    --to NUMBER --text TEXT          Flash SMS (shown at once, not saved)
              sms silent   --to NUMBER [--text TEXT]        Silent SMS (not shown; still gives a delivery report)
              sms vcard    --to NUMBER (--file FILE | --name "Surname;Given" --phone NUMBER)
                                                            Contact card
              sms wap-push --to NUMBER --url URL [--text TEXT]
                                                            WAP Push link
              sms listen                                    Print delivery reports and incoming messages

            Common options:
              -c, --config FILE      Settings file (default: smppsender.cfg)
              -v, --verbose          Log SMPP traffic to stderr
              -h, --help             Show this help

            Sending options:
                  --to NUMBER        Recipient; repeatable or comma separated. A leading + marks an
                                     international number. (default: "destination-address" from the settings)
                  --from SENDER      Sender number, or an alphanumeric name of up to 11 characters
                                     (default: "source-address" from the settings)
                  --wait SECONDS     Wait this long for delivery reports, then ask the SMSC (query_sm) about
                                     any message that has none
                  --dry-run          Print the encoded message instead of sending it

            Text longer than one SMS is sent as several parts. Text that does not fit the GSM alphabet is
            sent as UCS-2 (70 characters per SMS instead of 160).

            Any setting can also be given as an environment variable named SMPP_ followed by the setting
            name in upper case with "-" replaced by "_", for example SMPP_PASSWORD.
            """;

    private final PrintStream out;
    private final PrintStream err;
    private final Map<String, String> env;

    Main(PrintStream out, PrintStream err, Map<String, String> env) {
        this.out = out;
        this.err = err;
        this.env = env;
    }

    public static void main(String[] args) {
        boolean verbose = Arrays.stream(args).anyMatch(a -> a.equals("-v") || a.equals("--verbose"));
        // Must be set before the first logger is created
        System.setProperty("org.slf4j.simpleLogger.defaultLogLevel", verbose ? "debug" : "warn");
        if (!verbose) {
            // jSMPP logs failures (e.g. a refused bind) with stack traces; our own messages cover them
            System.setProperty("org.slf4j.simpleLogger.log.org.jsmpp", "off");
        }
        System.setProperty("org.slf4j.simpleLogger.showDateTime", "true");
        System.setProperty("org.slf4j.simpleLogger.dateTimeFormat", "HH:mm:ss.SSS");
        System.exit(new Main(System.out, System.err, System.getenv()).run(args));
    }

    int run(String[] args) {
        if (args.length == 0 || isHelp(args[0])) {
            out.print(USAGE_TEXT);
            return args.length == 0 ? USAGE : OK;
        }
        String command = args[0];
        try {
            Options options = Options.parse(Arrays.copyOfRange(args, 1, args.length));
            if (options.help) {
                out.print(USAGE_TEXT);
                return OK;
            }
            if (SEND_COMMANDS.contains(command)) {
                return send(command, options);
            }
            if (command.equals("listen")) {
                return listen(options);
            }
            throw new UsageException("Unknown command: " + command);
        } catch (UsageException e) {
            err.println("sms: " + e.getMessage());
            err.println("Run 'sms --help' for usage.");
            return USAGE;
        }
    }

    // ---- sending -------------------------------------------------------------------------------------------------

    private int send(String command, Options options) throws UsageException {
        Properties settings = loadSettings(options);
        Sms sms = buildSms(command, options);

        if (options.dryRun) {
            settings.putIfAbsent("ip-address", "localhost");
            settings.putIfAbsent("port", "2775");
        }
        SmppConfig config = config(settings);
        SmsAddress from = options.from != null ? parse(options.from, config) : config.sourceAddress();
        List<SmsAddress> recipients = recipients(options, settings, config);

        if (options.dryRun) {
            for (SmsAddress to : recipients) {
                out.println("From: " + (from == null ? "(SMSC default)" : from));
                out.println("To:   " + to);
                out.println(sms.describe());
            }
            return OK;
        }
        if (!config.bindMode().canSend()) {
            throw new UsageException("bind-mode is r (receiver), which cannot send: use t or tr");
        }
        if (options.wait != null && !config.bindMode().canReceive()) {
            err.println("sms: bind-mode is t (transmitter), so delivery reports cannot be received;"
                    + " the status will be queried instead");
        }

        BlockingQueue<DeliveryReport> reports = new LinkedBlockingQueue<>();
        int exitCode = OK;
        try (SmppClient client = SmppClient.connect(config, new SmppListener() {
            @Override
            public void onDeliveryReport(DeliveryReport report) {
                reports.add(report);
            }
        })) {
            // Message ID -> recipient, for every part that was accepted
            Map<String, SmsAddress> pending = new LinkedHashMap<>();
            for (SmsAddress to : recipients) {
                try {
                    SendResult result = client.send(from, to, sms);
                    out.println("Sent " + describe(sms) + " to " + to.address() + ": message ID "
                            + String.join(", ", result.messageIds()));
                    result.messageIds().forEach(id -> pending.put(id, to));
                } catch (SmppException e) {
                    err.println("sms: " + e.getMessage());
                    exitCode = FAILED;
                }
            }
            if (options.wait != null && !pending.isEmpty()) {
                if (!awaitReports(client, from, pending, reports, Duration.ofSeconds(options.wait))) {
                    exitCode = FAILED;
                }
            }
        } catch (SmppException e) {
            err.println("sms: " + e.getMessage());
            return FAILED;
        }
        return exitCode;
    }

    /**
     * Print delivery reports as they arrive until every message has a final one or time runs out, then query the
     * rest.
     *
     * @return false if any message ended up not delivered
     */
    private boolean awaitReports(SmppClient client, SmsAddress from, Map<String, SmsAddress> pending,
                                 BlockingQueue<DeliveryReport> reports, Duration wait) {
        boolean allGood = true;
        Instant deadline = Instant.now().plus(wait);
        out.println("Waiting up to " + wait.toSeconds() + " s for delivery reports...");
        while (!pending.isEmpty()) {
            long remaining = Duration.between(Instant.now(), deadline).toMillis();
            if (remaining <= 0) {
                break;
            }
            DeliveryReport report;
            try {
                report = reports.poll(remaining, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
            if (report == null) {
                break;
            }
            String id = pending.keySet().stream().filter(report::isAbout).findFirst().orElse(null);
            out.println("Delivery report" + (id == null ? "" : " for " + pending.get(id).address()) + ": "
                    + (report.state() == null ? report.rawText() : report.state() + " (error " + report.error() + ")")
                    + ", message ID " + report.messageId());
            if (id != null && report.isFinal()) {
                pending.remove(id);
                allGood &= report.isDelivered();
            }
        }
        for (Map.Entry<String, SmsAddress> e : pending.entrySet()) {
            try {
                MessageStatus status = client.query(e.getKey(), from);
                out.println("No delivery report for " + e.getValue().address() + "; SMSC says: " + status.state()
                        + " (error " + status.errorCode() + "), message ID " + e.getKey());
                allGood &= !Set.of("EXPIRED", "DELETED", "UNDELIVERABLE", "REJECTED").contains(status.state());
            } catch (SmppException ex) {
                err.println("sms: " + ex.getMessage());
            }
        }
        return allGood;
    }

    private Sms buildSms(String command, Options o) throws UsageException {
        try {
            return switch (command) {
                case "text" -> Sms.text(require(o.text, "--text"));
                case "flash" -> Sms.flash(require(o.text, "--text"));
                case "silent" -> Sms.silent(o.text == null ? "" : o.text);
                case "wap-push" -> Sms.wapPush(require(o.url, "--url"), o.text == null ? "" : o.text);
                case "vcard" -> vCard(o);
                default -> throw new IllegalStateException(command);
            };
        } catch (IllegalArgumentException e) {
            throw new UsageException(e.getMessage());
        }
    }

    private static Sms vCard(Options o) throws UsageException {
        if (o.file != null) {
            try {
                return Sms.vCard(Files.readString(o.file, StandardCharsets.UTF_8));
            } catch (NoSuchFileException e) {
                throw new UsageException("vCard file not found: " + o.file);
            } catch (IOException e) {
                throw new UsageException("Could not read " + o.file + ": " + e.getMessage());
            }
        }
        if (o.name == null || o.phone == null) {
            throw new UsageException("vcard needs --file, or both --name and --phone");
        }
        return Sms.contactCard(o.name, o.phone);
    }

    private static String require(String value, String option) throws UsageException {
        if (value == null) {
            throw new UsageException("Missing " + option);
        }
        return value;
    }

    private static List<SmsAddress> recipients(Options o, Properties settings, SmppConfig config)
            throws UsageException {
        List<String> values = new ArrayList<>(o.to);
        if (values.isEmpty() && settings.getProperty("destination-address") != null) {
            values.add(settings.getProperty("destination-address"));
        }
        List<SmsAddress> recipients = new ArrayList<>();
        for (String value : values) {
            for (String number : value.split(",")) {
                if (!number.isBlank()) {
                    recipients.add(parse(number, config));
                }
            }
        }
        if (recipients.isEmpty()) {
            throw new UsageException("No recipient: use --to, or set destination-address in the settings file");
        }
        return recipients;
    }

    private static SmsAddress parse(String value, SmppConfig config) throws UsageException {
        try {
            return SmsAddress.parse(value, config.destinationTon(), config.destinationNpi());
        } catch (IllegalArgumentException e) {
            throw new UsageException(e.getMessage());
        }
    }

    private static String describe(Sms sms) {
        String type = sms.type().name().toLowerCase(Locale.ROOT).replace('_', ' ');
        return sms.parts().size() == 1 ? type + " SMS" : type + " SMS (" + sms.parts().size() + " parts)";
    }

    // ---- listening -----------------------------------------------------------------------------------------------

    private int listen(Options options) throws UsageException {
        SmppConfig config = config(loadSettings(options));
        if (!config.bindMode().canReceive()) {
            throw new UsageException("bind-mode is t (transmitter), which cannot receive: use r or tr");
        }
        CountDownLatch stopped = new CountDownLatch(1);
        try (SmppClient client = SmppClient.connect(config, new SmppListener() {
            @Override
            public void onDeliveryReport(DeliveryReport r) {
                print("delivery report from " + r.from().address() + ": message ID " + r.messageId() + " "
                        + (r.state() == null ? r.rawText() : r.state() + " (error " + r.error() + ")"));
            }

            @Override
            public void onMessage(IncomingMessage m) {
                print("message from " + m.from().address() + " to " + m.to().address() + ": "
                        + (m.text().isEmpty() ? "(" + m.data().length + " bytes of binary data)" : m.text()));
            }
        })) {
            Runtime.getRuntime().addShutdownHook(new Thread(stopped::countDown));
            out.println("Bound to " + client.config().host() + ":" + client.config().port()
                    + "; listening (Ctrl+C to stop)");
            stopped.await();
        } catch (SmppException e) {
            err.println("sms: " + e.getMessage());
            return FAILED;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        return OK;
    }

    private void print(String line) {
        synchronized (out) {
            out.println(LocalTime.now().truncatedTo(ChronoUnit.SECONDS) + " " + line);
        }
    }

    // ---- settings ------------------------------------------------------------------------------------------------

    /** Settings from the file (if any), overridden by SMPP_* environment variables. */
    Properties loadSettings(Options options) throws UsageException {
        Properties settings = new Properties();
        Path file = Path.of(options.config != null ? options.config : DEFAULT_CONFIG);
        if (Files.exists(file)) {
            try (InputStream in = Files.newInputStream(file)) {
                settings.load(in);
            } catch (IOException e) {
                throw new UsageException("Could not read " + file + ": " + e.getMessage());
            }
        } else if (options.config != null) {
            throw new UsageException("Settings file not found: " + file);
        }
        env.forEach((name, value) -> {
            if (name.startsWith(ENV_PREFIX) && name.length() > ENV_PREFIX.length()) {
                settings.setProperty(name.substring(ENV_PREFIX.length()).toLowerCase(Locale.ROOT).replace('_', '-'),
                        value);
            }
        });
        return settings;
    }

    private static SmppConfig config(Properties settings) throws UsageException {
        try {
            return SmppConfig.fromProperties(settings);
        } catch (IllegalArgumentException e) {
            throw new UsageException("Bad settings: " + e.getMessage());
        }
    }

    private static boolean isHelp(String arg) {
        return arg.equals("-h") || arg.equals("--help") || arg.equals("help");
    }

    /** Parsed command-line options. */
    static final class Options {
        String config;
        boolean help;
        boolean dryRun;
        final List<String> to = new ArrayList<>();
        String from;
        String text;
        String url;
        Path file;
        String name;
        String phone;
        Integer wait;

        static Options parse(String[] args) throws UsageException {
            Options o = new Options();
            for (int i = 0; i < args.length; i++) {
                String arg = args[i];
                String inlineValue = null;
                if (arg.startsWith("--") && arg.contains("=")) {
                    inlineValue = arg.substring(arg.indexOf('=') + 1);
                    arg = arg.substring(0, arg.indexOf('='));
                }
                switch (arg) {
                    case "-h", "--help" -> o.help = true;
                    case "-v", "--verbose" -> { } // handled in main()
                    case "--dry-run" -> o.dryRun = true;
                    case "-c", "--config", "--to", "--from", "-t", "--text", "--url", "--file", "--name", "--phone",
                         "--wait" -> {
                        String value;
                        if (inlineValue != null) {
                            value = inlineValue;
                        } else if (i + 1 < args.length) {
                            value = args[++i];
                        } else {
                            throw new UsageException("Missing value for " + arg);
                        }
                        switch (arg) {
                            case "-c", "--config" -> o.config = value;
                            case "--to" -> o.to.add(value);
                            case "--from" -> o.from = value;
                            case "-t", "--text" -> o.text = value;
                            case "--url" -> o.url = value;
                            case "--file" -> o.file = Path.of(value);
                            case "--name" -> o.name = value;
                            case "--phone" -> o.phone = value;
                            default -> o.wait = seconds(value);
                        }
                    }
                    default -> throw new UsageException(
                            arg.startsWith("-") ? "Unknown option: " + arg : "Unexpected argument: " + arg);
                }
            }
            return o;
        }

        private static int seconds(String value) throws UsageException {
            try {
                int seconds = Integer.parseInt(value);
                if (seconds < 0) {
                    throw new NumberFormatException();
                }
                return seconds;
            } catch (NumberFormatException e) {
                throw new UsageException("--wait needs a number of seconds, got: " + value);
            }
        }
    }

    static final class UsageException extends Exception {
        private static final long serialVersionUID = 1L;

        UsageException(String message) {
            super(message);
        }
    }
}
