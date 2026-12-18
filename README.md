# sms-services

Send different kinds of SMS through an SMSC over **SMPP 3.4**:

- **Text**: normal SMS, GSM 7-bit or UCS-2 (Unicode), split into concatenated parts when long
- **Flash**: shown on screen at once and not saved (message class 0)
- **Silent**: not shown to the user, but the phone still acknowledges it, so you get a delivery report
- **vCard**: a contact card the phone can save
- **WAP Push**: a link with a short description (Service Indication)

It also receives delivery reports and messages sent by phones. Use it as a **command-line tool** or a
**Java library**. It is built on [jSMPP](https://jsmpp.org/).

## Requirements

- Java 17 or newer (a JDK, to build)

Maven is not required: the included `./mvnw` script downloads it.

## Build

```sh
./mvnw verify          # compile, run the tests and build target/sms-services.jar
```

The jar needs the `target/lib/` folder next to it. Copy both if you move it.

## Command line

```sh
cp smppsender.example.cfg smppsender.cfg     # then fill in ip-address, port, system-id, …
export SMPP_PASSWORD='secret'                # keep the password out of the file

alias sms='java -jar target/sms-services.jar'

sms text     --to +447700900123 --text "Hello"
sms flash    --to +447700900123 --text "Shown straight away"
sms silent   --to +447700900123 --wait 120          # is the phone reachable?
sms vcard    --to +447700900123 --name "Doe;Jane" --phone +27812341111
sms vcard    --to +447700900123 --file contact.vcf
sms wap-push --to +447700900123 --url http://example.com/offer --text "50% off today"
sms listen                                          # print delivery reports and incoming messages
```

- `--to` can be repeated or comma separated. A leading `+` marks an international number.
- `--from` sets the sender: a number, or a name of up to 11 letters and digits.
- `--wait SECONDS` waits for delivery reports. If none arrives in time, the tool asks the SMSC for the
  message's status (`query_sm`).
- `--dry-run` prints the encoded message (data coding, ESM class and each part in hex) without connecting.
- `--verbose` logs the SMPP traffic.

Run `sms --help` for everything. The tool exits with `0` on success, `1` if a message was refused or not delivered,
and `2` for a usage error.

### Settings

Settings are read from `smppsender.cfg` in the current folder, or from the file given with `--config`.
[`smppsender.example.cfg`](smppsender.example.cfg) explains each one. `smppsender.cfg` is git-ignored.

Any setting can be overridden with an environment variable: `SMPP_` followed by the key in upper case with `-`
replaced by `_`. For example, `SMPP_PASSWORD` overrides `password`, and `SMPP_IP_ADDRESS` overrides `ip-address`.

## Library

```java
SmppConfig config = SmppConfig.builder("smsc.example.com", 2775)
        .credentials("account", System.getenv("SMPP_PASSWORD"))
        .sourceAddress(SmsAddress.parse("MyShop", SmsAddress.TON_INTERNATIONAL, SmsAddress.NPI_ISDN))
        .build();

try (SmppClient client = SmppClient.connect(config, new SmppListener() {
    @Override
    public void onDeliveryReport(DeliveryReport report) {
        System.out.println(report.messageId() + ": " + report.state());
    }
})) {
    SendResult result = client.send("+447700900123", Sms.text("Hello"));
    System.out.println("Message IDs: " + result.messageIds());
    ...
}
```

`SmppConfig.fromProperties(properties)` reads the same keys as the command line. `Sms` has a factory for each
message type: `text`, `flash`, `silent`, `vCard`, `contactCard`, `wapPush` and `binary`. Each one gives you the
encoded parts, data coding and ESM class, so you can also inspect a message before sending it.

`send` throws `SmppException` if the SMSC refuses a part; `commandStatus()` holds the SMPP error code.
`DeliveryReport.isAbout(id)` matches a report to the ID returned by `send`, even if the SMSC gives one in hex and the
other in decimal.

## How each type is encoded

| Type | data_coding | esm_class | Payload |
|---|---|---|---|
| Text | `0x00` GSM 7-bit, or `0x08` UCS-2 | `0x40` if split | Text; 160 GSM / 70 UCS-2 characters per SMS, 153 / 67 per part when split |
| Flash | `0xF0` (class 0, GSM), or `0x18` (class 0, UCS-2) | as text | Text |
| Silent | `0xC0` (message waiting, discard) | as text | GSM text, usually empty |
| vCard | `0xF5` (8-bit, class 1) | `0x40` | UDH with port 9204, then the vCard |
| WAP Push | `0xF5` (8-bit, class 1) | `0x40` | UDH with ports 2948 ← 9200, then a WSP push of a WBXML Service Indication |

## License

[Apache License 2.0](LICENSE)
