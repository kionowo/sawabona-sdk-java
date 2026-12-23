package dev.sawabona.sdk;

import java.nio.file.Files;
import java.nio.file.Path;

/**
 * {@code plan} and {@code tier} are two different facts, on every path.
 *
 * <p>Sawabona stores both on the plan row: {@code slug} identifies the PRODUCT's
 * plan ({@code kk_harmony}), {@code tier} is the commercial level
 * ({@code tier2}) that every product shares at that rank — widget_harmony,
 * litatoli_harmony and pimatika_harmony are all tier2. A consumer keyed by slug
 * cannot work from the level alone: it sees {@code tier2} and cannot tell which
 * product's plan the licence holds.
 *
 * <p>This SDK resolves a licence on FOUR paths, and the level must appear on
 * all of them; wiring one would produce a client whose tier appears or vanishes
 * depending on connectivity, which is harder to diagnose than the bug it
 * replaces:
 *
 * <pre>
 *   online  + signed entitlement (preferred)
 *   online  + JWT fallback (no pinned key / server not signing yet)
 *   offline + cache
 *   offline + cached signed entitlement
 * </pre>
 *
 * <p>Standalone: no native kernel needed.
 */
public class PlanTierSeparationTest {

    static int failures = 0;

    static void ok(boolean cond, String what) {
        if (cond) System.out.println("  ok: " + what);
        else { System.out.println("  FAIL: " + what); failures++; }
    }

    static void mustContain(String src, String needle, String why) {
        ok(src.contains(needle), why);
    }

    public static void main(String[] args) throws Exception {
        System.out.println("sawabona-sdk-java plan/tier separation test:");

        // The two dimensions stay apart on the public result type.
        Client.Validation v = new Client.Validation(
                true, "success", "t", java.util.List.of(), "online",
                "kk_harmony", "tier2", "Kumbukumbu HARMONY", -1, -1);
        ok("kk_harmony".equals(v.plan()) && "tier2".equals(v.tier()),
                "plan and tier are carried independently");
        ok(!v.plan().equals(v.tier()),
                "collapsing the two loses the product dimension");

        // An unknown level reads as unknown — never guessed from the slug.
        Client.Validation u = new Client.Validation(
                true, "success", "t", java.util.List.of(), "online",
                "kk_harmony", null, "Kumbukumbu HARMONY", -1, -1);
        ok(u.tier() == null, "an absent tier is null (unknown), not inferred");

        // Signed claims parse the field, and tolerate its absence on envelopes
        // signed before it existed.
        Entitlement.Claims withTier = new Entitlement.Claims(
                1, "entitlement_v1", "k", "lid", "tid", "kumbukumbu",
                "kk_harmony", "tier2", "Kumbukumbu HARMONY",
                java.util.List.of("tier2"), null, null, null, "jti", 0, 0, 4102444800L, null);
        ok("tier2".equals(withTier.tier()), "signed claims carry the tier");

        Entitlement.Claims legacy = new Entitlement.Claims(
                1, "entitlement_v1", "k", "lid", "tid", "kumbukumbu",
                "tier2", null, "Kumbukumbu HARMONY",
                java.util.List.of("tier2"), null, null, null, "jti", 0, 0, 4102444800L, null);
        ok(legacy.tier() == null && "tier2".equals(legacy.plan()),
                "an envelope signed before the field existed still loads");

        // Guard against wiring some paths and forgetting others.
        String client = Files.readString(Path.of("src/dev/sawabona/sdk/Client.java"));
        mustContain(client, "tier = signed.tier();",
                "the online signed-envelope path must carry the tier");
        mustContain(client, "tier = (String) claims.get(\"tier\");",
                "the online JWT-fallback path must carry the tier");
        mustContain(client, "String tier = (String) e.get(\"tier\");",
                "the offline plain-cache path must carry the tier");
        mustContain(client, "tier = claims.tier();",
                "the offline cached-signed-envelope path must carry the tier");
        mustContain(client, "inner.put(\"tier\", tier)",
                "the tier must be persisted so it survives going offline");

        String ent = Files.readString(Path.of("src/dev/sawabona/sdk/Entitlement.java"));
        mustContain(ent, "p.get(\"tier\")",
                "the envelope parser must read the tier");

        if (failures > 0) {
            System.out.println(failures + " FAILED");
            System.exit(1);
        }
        System.out.println("all passed");
    }
}
