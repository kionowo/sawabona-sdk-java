package dev.sawabona.sdk.billing;

import dev.sawabona.sdk.SawabonaException;

/**
 * The engine declined a billing call: any non-2xx answer.
 *
 * <p>A separate type from a transport failure on purpose. A refusal is the
 * engine's decision — sending the same request again gets the same answer —
 * while a network error says nothing about the subscription and may well
 * succeed on a second try. {@link BillingClient} throws this for the first and
 * a plain {@link SawabonaException}, with the {@code IOException} as its cause,
 * for the second; catch this one first.
 *
 * <p>{@link #reason()} is what a caller branches on: the engine's stable machine
 * code, never reworded once published. {@link #getMessage()} is what it shows.
 */
public class BillingRefusedException extends SawabonaException {
    private final int status;
    private final String reason;

    public BillingRefusedException(int status, String reason, String message) {
        super(message);
        this.status = status;
        this.reason = reason;
    }

    /**
     * HTTP status: 400, 402, 404, 409, 501, 502 or 503 from the engine, anything
     * else from whatever answered in its place.
     */
    public int status() { return status; }

    /**
     * The engine's stable machine code; null when the answer carried none, as a
     * proxy's own error page does, and as the engine's authentication refusal
     * (401) does.
     */
    public String reason() { return reason; }
}
