package com.magrathea.trustengine.infrastructure.kms.custody;

import java.util.Map;
import java.util.Set;

/** Bounded protocol and assurance declaration for restricted plaintext custody. */
public record RestrictedPlaintextCustodyDeclaration(
        int typedMaterialSchemaVersion,
        Map<Integer, String> schemaThreeRecordTypes,
        Map<String, String> schemaThreeMaterialSuffixes,
        Map<Integer, String> legacyMaterialMeanings,
        Set<NonClaim> nonClaims) {
    public RestrictedPlaintextCustodyDeclaration {
        schemaThreeRecordTypes = Map.copyOf(schemaThreeRecordTypes);
        schemaThreeMaterialSuffixes = Map.copyOf(schemaThreeMaterialSuffixes);
        legacyMaterialMeanings = Map.copyOf(legacyMaterialMeanings);
        nonClaims = Set.copyOf(nonClaims);
    }

    /** Security properties that this restricted adapter explicitly does not claim. */
    public enum NonClaim {
        ENCRYPTED_SOFTWARE_CUSTODY,
        PRODUCTION_CUSTODY,
        HSM_BACKING,
        ROLLBACK_PROTECTION,
        PHYSICAL_ERASURE,
        REGULATORY_CONFORMITY,
        COMPLIANCE
    }
}
