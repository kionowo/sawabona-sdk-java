package dev.sawabona.sdk;

/**
 * The engine speaks a version of the proof exchange this client does not
 * implement.
 *
 * <p>It is NOT a licence refusal: the licence may be perfectly good, and
 * treating it as one would invalidate a cache that is still correct. It is also
 * not transient, which is what it used to be — the mismatch raised a plain
 * {@link SawabonaException}, so {@code validate()} retried it, and then SERVED
 * THE CACHE. A client too old to speak the protocol went on working, and the one
 * action an operator could take — upgrade the SDK — was the thing the fallback
 * hid.
 */
public class UpgradeRequiredException extends SawabonaException {

    /** What the engine advertised. */
    public final int serverVersion;
    /** What this build implements. */
    public final int clientVersion;

    public UpgradeRequiredException(String message, int serverVersion, int clientVersion) {
        super(message);
        this.serverVersion = serverVersion;
        this.clientVersion = clientVersion;
    }
}
