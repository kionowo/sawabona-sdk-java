package dev.sawabona.sdk;

import com.sun.net.httpserver.HttpServer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Usage is authenticated with the token the validation RETURNED, not with
 * whatever the token file holds at the moment of the call.
 *
 * <p>{@code trackUsage} re-read the cached entry for its Bearer token on every
 * call. Two ordinary situations then sent usage unauthenticated after an
 * online validation the engine had just granted: a cache directory that
 * cannot be written (the validation is best-effort about the cache, and
 * succeeds), and a token file removed underneath the process. The server
 * answered 401 to a client holding a perfectly good token.
 */
public final class TokenInMemoryTest {
    static int fails = 0;
    static void check(boolean cond, String msg) {
        if (cond) System.out.println("  ok: " + msg);
        else { System.out.println("  FAIL: " + msg); fails++; }
    }

    static final String EXPECTED = "Bearer " + RevocationTest.TOKEN;

    public static void main(String[] args) throws Exception {
        usageStaysAuthenticatedWhenTheTokenCacheCannotBeWritten();
        usageStaysAuthenticatedAfterTheTokenFileIsRemoved();
        aRefusalClearsTheTokenWithTheGrant();
        if (fails > 0) { System.out.println("FAILED (" + fails + ")"); System.exit(1); }
        System.out.println("all passed");
    }

    record Fixture(HttpServer server, List<OutageTest.Sent> sent, SignedEnvelopes signer) {}

    static Fixture fixture() throws Exception {
        SignedEnvelopes signer = new SignedEnvelopes("ed25519-token-1");
        long now = System.currentTimeMillis() / 1000L;
        Map<String,Object> valid = RevocationTest.envelope(signer, now - 60, now + 3600);
        AtomicReference<OutageTest.State> state = new AtomicReference<>(OutageTest.State.ONLINE);
        List<OutageTest.Sent> sent = Collections.synchronizedList(new ArrayList<>());
        return new Fixture(OutageTest.server(state, valid, sent), sent, signer);
    }

    static String lastBearer(List<OutageTest.Sent> sent, int before) {
        if (sent.size() != before + 1) return "(" + sent.size() + " request(s), expected " + (before + 1) + ")";
        return sent.get(before).bearer();
    }

    static void usageStaysAuthenticatedWhenTheTokenCacheCannotBeWritten() throws Exception {
        System.out.println("usageStaysAuthenticatedWhenTheTokenCacheCannotBeWritten:");
        Fixture f = fixture();
        Path notADir = Files.createTempFile("sawabona-java-token", ".notadir");
        try {
            Client c = OutageTest.clientFor(f.server(), notADir, f.signer());
            Client.Validation v = c.validate();
            check(v.valid() && "online".equals(v.source()), "the validation is granted although the cache cannot be written");
            int before = f.sent().size();
            Client.Usage u = c.trackUsage("api_call", 1, null);
            check("ok".equals(u.status()), "the usage is accepted");
            String bearer = lastBearer(f.sent(), before);
            check(EXPECTED.equals(bearer), "the usage carried the validated token (" + bearer + ")");
        } finally {
            f.server().stop(0);
            Files.deleteIfExists(notADir);
        }
    }

    static void usageStaysAuthenticatedAfterTheTokenFileIsRemoved() throws Exception {
        System.out.println("usageStaysAuthenticatedAfterTheTokenFileIsRemoved:");
        Fixture f = fixture();
        Path dir = Files.createTempDirectory("sawabona-java-token");
        try {
            Client c = OutageTest.clientFor(f.server(), dir, f.signer());
            check(c.validate().valid(), "online validation");
            Path entry = RevocationTest.entryFile(dir, ".json");
            check(Files.deleteIfExists(entry), "the token file existed and was removed");
            int before = f.sent().size();
            Client.Usage u = c.trackUsage("api_call", 1, null);
            check("ok".equals(u.status()), "the usage is accepted");
            String bearer = lastBearer(f.sent(), before);
            check(EXPECTED.equals(bearer), "the usage carried the validated token (" + bearer + ")");
        } finally {
            f.server().stop(0);
        }
    }

    static void aRefusalClearsTheTokenWithTheGrant() throws Exception {
        System.out.println("aRefusalClearsTheTokenWithTheGrant:");
        Fixture f = fixture();
        Path dir = Files.createTempDirectory("sawabona-java-token");
        try {
            Client c = OutageTest.clientFor(f.server(), dir, f.signer());
            check(c.validate().valid(), "online validation");
            c.invalidateCache();
            int beforeBearer = 0;
            synchronized (f.sent()) {
                for (OutageTest.Sent s : f.sent()) if (s.bearer() != null) beforeBearer++;
            }
            try { c.trackUsage("api_call", 1, null); } catch (SawabonaException ignored) { }
            int afterBearer = 0;
            synchronized (f.sent()) {
                for (OutageTest.Sent s : f.sent()) if (s.bearer() != null) afterBearer++;
            }
            check(afterBearer == beforeBearer, "usage after a refusal carries no revoked token");
        } finally {
            f.server().stop(0);
        }
    }
}
