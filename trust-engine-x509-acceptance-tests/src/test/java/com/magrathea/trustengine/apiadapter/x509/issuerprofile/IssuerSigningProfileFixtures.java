package com.magrathea.trustengine.apiadapter.x509.issuerprofile;

import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningPolicyPort;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningProfile;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.SelectIssuerSigningProfileUseCase;
import com.magrathea.trustengine.infrastructure.x509.deployment.policy.SnakeYamlDeploymentPolicyAdmissionAdapter;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicyId;
import com.magrathea.trustengine.infrastructure.x509.certificate.issuance.profile.SnakeYamlIssuerSigningProfileCatalog;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import reactor.core.publisher.Mono;

public final class IssuerSigningProfileFixtures {
    private static final byte[] ECDSA = """
            schemaVersion: x509-issuer-signing-v1
            signatureSuite: SHA-256-with-ECDSA
            """.getBytes(StandardCharsets.UTF_8);

    static final Instant EVALUATION_TIME = Instant.parse("2026-10-01T00:00:00Z");
    static final Clock CLOCK = Clock.fixed(EVALUATION_TIME, ZoneOffset.UTC);
    public static final DeploymentPolicyId POLICY_ID = new SnakeYamlDeploymentPolicyAdmissionAdapter().admit("""
            schemaVersion: deployment-policy-v1
            catalogVersion: validator-catalog-v1
            validators: [validator-algorithm-eligibility]
            rules:
              - action: admit
                validatorId: validator-algorithm-eligibility
            """.getBytes(StandardCharsets.UTF_8)).snapshot().orElseThrow().policyId();

    private IssuerSigningProfileFixtures() {
    }

    public static Mono<IssuerSigningProfile> admittedFor(SigningKeyReference key) {
        return new SnakeYamlIssuerSigningProfileCatalog(Map.of(key, ECDSA)).findFor(key);
    }

    public static SelectIssuerSigningProfileUseCase profileSelection() {
        return new SelectIssuerSigningProfileUseCase(IssuerSigningProfileFixtures::admittedFor,
                (key, operation, profile, instant) -> Mono.just(new IssuerSigningPolicyPort.Decision(POLICY_ID, true)),
                CLOCK);
    }

    public static SelectIssuerSigningProfileUseCase.Selection approvedProfile(SigningKeyReference key) {
        return profileSelection().select(key, IssuerSigningPolicyPort.Operation.CERTIFICATE_ISSUANCE).block();
    }
}
