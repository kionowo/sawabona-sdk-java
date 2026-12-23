package dev.sawabona.sdk;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * The payload of an offline licence token that {@link OfflineToken#verifyOfflineToken}
 * accepted.
 *
 * @param kid            the key that signed it
 * @param licenseKeyHash SHA-256 hex of the licence key, for a product that also holds the key
 * @param scope          what of the product the licence covers, in the vendor's words;
 *                       null means all of it, and the product decides what a word opens
 * @param metadata       the vendor's own entries, string to string; empty when the token carries none
 * @param quantity       how many of the licensed unit the token grants, at least 1; null when it names none
 * @param maxActivations how many machines the licence may run on, the engine's "Max activations",
 *                       at least 1; null when the token states no ceiling, as every token issued
 *                       before the field did. The SDK counts nothing against it; the product does.
 */
public record OfflineLicence(String kid, String licenseId, String licenseKeyHash,
                             String tenantId, String productSlug, String planSlug, String tier,
                             Instant issuedAt, Instant expiresAt, List<String> scope,
                             Map<String, String> metadata, Integer quantity, Integer maxActivations) {
    public OfflineLicence {
        scope = scope == null ? null : List.copyOf(scope);
        metadata = metadata == null ? Map.of() : java.util.Collections.unmodifiableMap(new java.util.LinkedHashMap<>(metadata));
    }

    /** The record as it was before {@code maxActivations}: kept so code that builds one still compiles. */
    public OfflineLicence(String kid, String licenseId, String licenseKeyHash,
                          String tenantId, String productSlug, String planSlug, String tier,
                          Instant issuedAt, Instant expiresAt, List<String> scope,
                          Map<String, String> metadata, Integer quantity) {
        this(kid, licenseId, licenseKeyHash, tenantId, productSlug, planSlug, tier,
                issuedAt, expiresAt, scope, metadata, quantity, null);
    }
}
