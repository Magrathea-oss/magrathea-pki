package com.magrathea.trustengine.application.kms.destruction;

import java.util.List;
import java.util.Objects;
/**
 * Provider-neutral, non-secret report of achieved destruction assurance and explicit non-claims.
 *
 * <p>This report is descriptive evidence, not a standards-compliance validator or certification.
 * Operator guidance identifies separate policy needs without asserting that those policies or
 * processes exist.</p>
 */
public record DestructionAssuranceReport(
        String providerIdentity,
        String assuranceScope,
        List<AchievedAssurance> achievedAssurances,
        List<NonClaim> nonClaims,
        List<OperatorGuidance> operatorGuidance) {

    public DestructionAssuranceReport {
        Objects.requireNonNull(providerIdentity, "providerIdentity");
        Objects.requireNonNull(assuranceScope, "assuranceScope");
        achievedAssurances = List.copyOf(achievedAssurances);
        nonClaims = List.copyOf(nonClaims);
        operatorGuidance = List.copyOf(operatorGuidance);
        if (providerIdentity.isBlank() || assuranceScope.isBlank()) {
            throw new IllegalArgumentException("destruction assurance identity and scope must not be blank");
        }
    }

    /** Builds the bounded report for completed restricted plaintext provider destruction. */
    public static DestructionAssuranceReport forRestrictedPlaintextCompletion(
            String providerIdentity, String assuranceScope) {
        return new DestructionAssuranceReport(
                providerIdentity,
                assuranceScope,
                List.of(
                        AchievedAssurance.LOGICAL_KMS_DESTRUCTION,
                        AchievedAssurance.RESTRICTED_PLAINTEXT_FINAL_PKCS8_NAMESPACE_UNLINK,
                        AchievedAssurance.RESTRICTED_PLAINTEXT_CUSTODY_DIRECTORY_FSYNC),
                List.of(NonClaim.values()),
                List.of(
                        OperatorGuidance.SEPARATE_MEDIA_SANITIZATION_POLICY,
                        OperatorGuidance.SEPARATE_MANAGED_COPY_DISPOSITION_POLICY));
    }

    /** Bounded outcomes established by the completed restricted plaintext destruction path. */
    public enum AchievedAssurance {
        LOGICAL_KMS_DESTRUCTION(
                "logical-kms-destruction",
                "logical KMS destruction"),
        RESTRICTED_PLAINTEXT_FINAL_PKCS8_NAMESPACE_UNLINK(
                "restricted-plaintext-final-pkcs8-namespace-unlink",
                "restricted plaintext final PKCS#8 namespace unlink"),
        RESTRICTED_PLAINTEXT_CUSTODY_DIRECTORY_FSYNC(
                "restricted-plaintext-custody-directory-fsync",
                "restricted plaintext custody-directory fsync");

        private final String identifier;
        private final String wording;

        AchievedAssurance(String identifier, String wording) {
            this.identifier = identifier;
            this.wording = wording;
        }

        public String identifier() {
            return identifier;
        }

        public String wording() {
            return wording;
        }
    }

    /** Explicit claims that this bounded report does not make. */
    public enum NonClaim {
        NIST_SP_800_88_CLEAR(
                "nist-sp-800-88-clear",
                "NIST SP 800-88 clear"),
        NIST_SP_800_88_PURGE(
                "nist-sp-800-88-purge",
                "NIST SP 800-88 purge"),
        NIST_SP_800_88_DESTROY(
                "nist-sp-800-88-destroy",
                "NIST SP 800-88 destroy"),
        NIST_SP_800_88_CRYPTOGRAPHIC_ERASE(
                "nist-sp-800-88-cryptographic-erase",
                "NIST SP 800-88 cryptographic erase"),
        NIST_SP_800_57_ALL_PHYSICAL_OR_ELECTRONIC_TRACES(
                "nist-sp-800-57-all-physical-or-electronic-traces",
                "NIST SP 800-57 removal of all physical or electronic traces"),
        FIPS_140_3_VALIDATED_ZEROIZATION(
                "fips-140-3-validated-zeroization",
                "FIPS 140-3 validated zeroization"),
        ETSI_CONFORMITY(
                "etsi-conformity",
                "ETSI conformity"),
        FORENSIC_IRRECOVERABILITY(
                "forensic-irrecoverability",
                "forensic irrecoverability"),
        FILESYSTEM_JOURNALS(
                "filesystem-journals",
                "removal from filesystem journals"),
        REMAPPED_STORAGE_CELLS(
                "remapped-storage-cells",
                "removal from remapped storage cells"),
        OVERPROVISIONED_STORAGE_CELLS(
                "overprovisioned-storage-cells",
                "removal from overprovisioned storage cells"),
        SNAPSHOTS(
                "snapshots",
                "removal from snapshots"),
        REPLICAS(
                "replicas",
                "removal from replicas"),
        BACKUPS(
                "backups",
                "removal from backups"),
        ESCROW(
                "escrow",
                "removal from escrow"),
        SWAP(
                "swap",
                "removal from swap"),
        CRASH_DUMPS(
                "crash-dumps",
                "removal from crash dumps"),
        PROCESS_MEMORY(
                "process-memory",
                "removal from process memory");

        private final String identifier;
        private final String wording;

        NonClaim(String identifier, String wording) {
            this.identifier = identifier;
            this.wording = wording;
        }

        public String identifier() {
            return identifier;
        }

        public String wording() {
            return wording;
        }
    }

    /** Guidance only; each entry expressly avoids claiming the named policy or process exists. */
    public enum OperatorGuidance {
        SEPARATE_MEDIA_SANITIZATION_POLICY(
                "separate-media-sanitization-policy",
                "Use a separate media-sanitization policy; this report does not claim that such a policy or process exists."),
        SEPARATE_MANAGED_COPY_DISPOSITION_POLICY(
                "separate-managed-copy-disposition-policy",
                "Use a separate managed-copy disposition policy; this report does not claim that such a policy or process exists.");

        private final String identifier;
        private final String wording;

        OperatorGuidance(String identifier, String wording) {
            this.identifier = identifier;
            this.wording = wording;
        }

        public String identifier() {
            return identifier;
        }

        public String wording() {
            return wording;
        }
    }
}
