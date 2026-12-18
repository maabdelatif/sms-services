package com.abdelama.sms;

import java.util.Map;

/** Names of the SMPP 3.4 {@code command_status} codes, for error messages. */
public final class SmppStatus {

    private static final Map<Integer, String> NAMES = Map.ofEntries(
            Map.entry(0x00, "ESME_ROK: no error"),
            Map.entry(0x01, "ESME_RINVMSGLEN: message length is invalid"),
            Map.entry(0x02, "ESME_RINVCMDLEN: command length is invalid"),
            Map.entry(0x03, "ESME_RINVCMDID: invalid command ID"),
            Map.entry(0x04, "ESME_RINVBNDSTS: incorrect bind status for this command"),
            Map.entry(0x05, "ESME_RALYBND: already bound"),
            Map.entry(0x06, "ESME_RINVPRTFLG: invalid priority flag"),
            Map.entry(0x07, "ESME_RINVREGDLVFLG: invalid registered delivery flag"),
            Map.entry(0x08, "ESME_RSYSERR: system error"),
            Map.entry(0x0A, "ESME_RINVSRCADR: invalid source address"),
            Map.entry(0x0B, "ESME_RINVDSTADR: invalid destination address"),
            Map.entry(0x0C, "ESME_RINVMSGID: message ID is invalid"),
            Map.entry(0x0D, "ESME_RBINDFAIL: bind failed"),
            Map.entry(0x0E, "ESME_RINVPASWD: invalid password"),
            Map.entry(0x0F, "ESME_RINVSYSID: invalid system ID"),
            Map.entry(0x11, "ESME_RCANCELFAIL: cancel failed"),
            Map.entry(0x13, "ESME_RREPLACEFAIL: replace failed"),
            Map.entry(0x14, "ESME_RMSGQFUL: message queue full"),
            Map.entry(0x15, "ESME_RINVSERTYP: invalid service type"),
            Map.entry(0x33, "ESME_RINVNUMDESTS: invalid number of destinations"),
            Map.entry(0x34, "ESME_RINVDLNAME: invalid distribution list name"),
            Map.entry(0x40, "ESME_RINVDESTFLAG: invalid destination flag"),
            Map.entry(0x42, "ESME_RINVSUBREP: invalid submit with replace request"),
            Map.entry(0x43, "ESME_RINVESMCLASS: invalid esm_class"),
            Map.entry(0x44, "ESME_RCNTSUBDL: cannot submit to distribution list"),
            Map.entry(0x45, "ESME_RSUBMITFAIL: submit failed"),
            Map.entry(0x48, "ESME_RINVSRCTON: invalid source address TON"),
            Map.entry(0x49, "ESME_RINVSRCNPI: invalid source address NPI"),
            Map.entry(0x50, "ESME_RINVDSTTON: invalid destination address TON"),
            Map.entry(0x51, "ESME_RINVDSTNPI: invalid destination address NPI"),
            Map.entry(0x53, "ESME_RINVSYSTYP: invalid system type"),
            Map.entry(0x54, "ESME_RINVREPFLAG: invalid replace_if_present flag"),
            Map.entry(0x55, "ESME_RINVNUMMSGS: invalid number of messages"),
            Map.entry(0x58, "ESME_RTHROTTLED: throttling error, sending too fast"),
            Map.entry(0x61, "ESME_RINVSCHED: invalid scheduled delivery time"),
            Map.entry(0x62, "ESME_RINVEXPIRY: invalid validity period"),
            Map.entry(0x63, "ESME_RINVDFTMSGID: predefined message not found"),
            Map.entry(0x64, "ESME_RX_T_APPN: receiver temporary error"),
            Map.entry(0x65, "ESME_RX_P_APPN: receiver permanent error"),
            Map.entry(0x66, "ESME_RX_R_APPN: receiver rejected message"),
            Map.entry(0x67, "ESME_RQUERYFAIL: query_sm failed"),
            Map.entry(0xC0, "ESME_RINVOPTPARSTREAM: error in the optional part of the PDU"),
            Map.entry(0xC1, "ESME_ROPTPARNOTALLWD: optional parameter not allowed"),
            Map.entry(0xC2, "ESME_RINVPARLEN: invalid parameter length"),
            Map.entry(0xC3, "ESME_RMISSINGOPTPARAM: expected optional parameter missing"),
            Map.entry(0xC4, "ESME_RINVOPTPARAMVAL: invalid optional parameter value"),
            Map.entry(0xFE, "ESME_RDELIVERYFAILURE: delivery failure"),
            Map.entry(0xFF, "ESME_RUNKNOWNERR: unknown error"));

    private SmppStatus() {
    }

    /** A short description of a {@code command_status}, e.g. {@code ESME_RINVDSTADR: invalid destination address}. */
    public static String describe(int commandStatus) {
        String name = NAMES.get(commandStatus);
        if (name != null) {
            return name;
        }
        return commandStatus >= 0x400 && commandStatus <= 0x4FF ? "SMSC vendor-specific error" : "unknown status";
    }
}
