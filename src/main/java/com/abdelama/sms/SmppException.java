package com.abdelama.sms;

/** The SMSC could not be reached, refused a request, or did not answer in time. */
public class SmppException extends Exception {

    private static final long serialVersionUID = 1L;

    private final int commandStatus;

    public SmppException(String message, Throwable cause) {
        this(message, -1, cause);
    }

    public SmppException(String message, int commandStatus, Throwable cause) {
        super(message, cause);
        this.commandStatus = commandStatus;
    }

    /** The SMPP {@code command_status} the SMSC answered with, or {@code -1} if it did not answer. */
    public int commandStatus() {
        return commandStatus;
    }
}
