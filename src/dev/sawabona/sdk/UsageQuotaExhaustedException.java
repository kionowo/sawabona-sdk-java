package dev.sawabona.sdk;

/**
 * The plan's usage allowance for the current billing period is used up.
 *
 * Thrown by {@link Client#trackUsage} when the engine answers {@code 429} with
 * {@code reason: "quota_exhausted"}. Nothing was counted, and the event is NOT
 * buffered: sent again in this period it is refused again, and sent after
 * {@link #resetsAt()} it would be charged to a period it was never part of.
 *
 * A {@code 429} without a reason is the engine's request throttle, which is
 * temporary; that one is not this exception.
 */
public final class UsageQuotaExhaustedException extends SawabonaException {
    private final String reason;
    private final String resetsAt;

    public UsageQuotaExhaustedException(String message, String reason, String resetsAt) {
        super(message);
        this.reason = reason;
        this.resetsAt = resetsAt;
    }

    /** Always 429. */
    public int statusCode() { return 429; }

    /** The engine's stable code: {@code "quota_exhausted"}. */
    public String reason() { return reason; }

    /** RFC 3339 start of the next billing period as the engine sent it; null if absent. */
    public String resetsAt() { return resetsAt; }
}
