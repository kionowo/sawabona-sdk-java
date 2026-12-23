package dev.sawabona.sdk;

/**
 * A refused offline token. {@link #getReason()} is one of
 * {@link OfflineToken#REFUSALS}, a stable code never reworded once published;
 * {@link #getDetail()} is the sentence to show.
 */
public final class OfflineTokenRefused extends SawabonaException {
    private final String reason;
    private final String detail;

    public OfflineTokenRefused(String reason, String detail) {
        super(detail + " (" + reason + ")");
        this.reason = reason;
        this.detail = detail;
    }

    /** The stable machine code, for branching. */
    public String getReason() { return reason; }

    /** The human sentence, for display. */
    public String getDetail() { return detail; }
}
