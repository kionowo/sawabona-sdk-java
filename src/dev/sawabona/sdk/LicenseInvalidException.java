package dev.sawabona.sdk;

/**
 * Authoritative license rejection (HTTP 400/401/403/404). Not retryable; the
 * token cache is invalidated when this is thrown.
 *
 * A refusal a customer can act on has to say WHICH refusal it is. The engine
 * answers an error envelope carrying `status`, a human `message`, and `reason` —
 * a stable machine code, lowercase with underscores, never reworded once
 * published. Collapsing the three into one opaque string is how "Activation limit
 * reached (3/3). Deactivate a device first." — actionable — reached a customer as
 * "Invalid license key", which is not.
 *
 * `reason` is what a caller branches on; `message` is what it shows. Both are
 * absent when the refusal did not arrive in the envelope, so a caller must
 * tolerate their absence rather than assume them.
 */
public class LicenseInvalidException extends SawabonaException {
    private final Integer statusCode;
    private final String detail;
    private final String reason;

    public LicenseInvalidException(String message) { this(message, null, null, null); }

    public LicenseInvalidException(String message, Integer statusCode, String detail, String reason) {
        super(message);
        this.statusCode = statusCode;
        this.detail = detail;
        this.reason = reason;
    }

    /** HTTP status of the refusal; null when it did not arrive in the envelope. */
    public Integer statusCode() { return statusCode; }

    /** The engine's own sentence, for display. */
    public String detail() { return detail; }

    /** Stable machine code, for branching. Null means nobody has named this one. */
    public String reason() { return reason; }
}
