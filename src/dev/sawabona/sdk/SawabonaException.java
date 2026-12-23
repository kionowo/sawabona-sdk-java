package dev.sawabona.sdk;

import java.io.IOException;

/** Base type for all SDK failures (transport, server, protocol). */
public class SawabonaException extends RuntimeException {
    private transient IOException cacheCleanupError;

    public SawabonaException(String message) { super(message); }

    /** With the cause kept: a native lookup that fails says nothing on its own. */
    public SawabonaException(String message, Throwable cause) { super(message, cause); }

    /**
     * Set when the SDK refused a licence, then failed to remove the cached
     * licence files; null otherwise.
     *
     * The refusal is still what is thrown: a cleanup failure must never replace
     * it, or a revoked licence would surface as a disk error. The client has
     * already dropped the licence from memory and will not read that cache
     * again until an online validation succeeds, so the files left behind grant
     * nothing to this client. They are worth reporting because another process,
     * or the next start, could still find them. It is also attached as a
     * suppressed exception, so a logged stack trace shows it.
     */
    public IOException cacheCleanupError() { return cacheCleanupError; }

    void attachCacheCleanupError(IOException failure) {
        this.cacheCleanupError = failure;
        addSuppressed(failure);
    }
}
