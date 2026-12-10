package spec.com.magrathea.trustengine.x509.certificate.authority;

import com.magrathea.trustengine.x509.certificate.authority.Certificate;
import com.magrathea.trustengine.x509.certificate.authority.CertificateEvent;
import com.magrathea.trustengine.x509.certificate.authority.CertificateIssued;
import com.magrathea.trustengine.x509.certificate.authority.IssueCertificateCommand;
import com.magrathea.trustengine.x509.certificate.authority.CertificateStatus;
import com.magrathea.trustengine.x509.certificate.authority.CertificateLifecycleVersion;
import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.ca.authority.CaKeyGenerationId;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

public class CertificateSpec extends CertificateSpecSupport {

    // --- CertificateEvent sealed interface ---

    public void it_is_a_sealed_interface_permitting_certificate_issued() {
        shouldEqual(CertificateEvent.class.getPermittedSubclasses().length, 1);
        shouldEqual(CertificateEvent.class.getPermittedSubclasses()[0], CertificateIssued.class);
    }

    // --- CertificateIssued record ---

    public void it_has_certificate_issued_as_record() {
        shouldEqual(java.lang.Record.class.isAssignableFrom(CertificateIssued.class), true);
    }

    public void it_has_certificate_issued_with_all_components() {
        CaId caId = new CaId(UUID.randomUUID());
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        CertificateId certId = CertificateId.of(caId, new java.math.BigInteger("1"));
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
        Instant issuedAt = Instant.parse("2026-01-15T10:15:30Z");
        Instant timestamp = Instant.parse("2026-01-15T10:15:30.123Z");
        CertificateIssued event = new CertificateIssued(certId, caId, keyGenId, profileId, issuedAt, timestamp);
        shouldEqual(event.certificateId(), certId);
        shouldEqual(event.caId(), caId);
        shouldEqual(event.caKeyGenerationId(), keyGenId);
        shouldEqual(event.profileId(), profileId);
        shouldEqual(event.issuedAt(), issuedAt);
        shouldEqual(event.timestamp(), timestamp);
    }

    public void it_rejects_certificate_issued_when_ca_does_not_match_certificate_issuer() {
        CaId issuer = CaId.random();
        CaId differentCa = CaId.random();
        CertificateId certId = CertificateId.of(issuer, new java.math.BigInteger("1"));
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
        Instant issuedAt = Instant.parse("2026-01-15T10:15:30Z");

        shouldThrow(IllegalArgumentException.class)
                .during(() -> new CertificateIssued(certId, differentCa, keyGenId, profileId, issuedAt, issuedAt));
    }

    public void it_rejects_certificate_issued_with_null_certificate_id() {
        CaId caId = new CaId(UUID.randomUUID());
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
        Instant issuedAt = Instant.parse("2026-01-15T10:15:30Z");
        Instant timestamp = Instant.parse("2026-01-15T10:15:30.123Z");
        shouldThrow(NullPointerException.class)
                .during(() -> new CertificateIssued(null, caId, keyGenId, profileId, issuedAt, timestamp));
    }

    public void it_rejects_certificate_issued_with_null_ca_id() {
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        CertificateId certId = CertificateId.of(new CaId(UUID.randomUUID()), new java.math.BigInteger("1"));
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
        Instant issuedAt = Instant.parse("2026-01-15T10:15:30Z");
        Instant timestamp = Instant.parse("2026-01-15T10:15:30.123Z");
        shouldThrow(NullPointerException.class)
                .during(() -> new CertificateIssued(certId, null, keyGenId, profileId, issuedAt, timestamp));
    }

    public void it_rejects_certificate_issued_with_null_key_generation_id() {
        CaId caId = new CaId(UUID.randomUUID());
        CertificateId certId = CertificateId.of(caId, new java.math.BigInteger("1"));
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
        Instant issuedAt = Instant.parse("2026-01-15T10:15:30Z");
        Instant timestamp = Instant.parse("2026-01-15T10:15:30.123Z");
        shouldThrow(NullPointerException.class)
                .during(() -> new CertificateIssued(certId, caId, null, profileId, issuedAt, timestamp));
    }

    public void it_rejects_certificate_issued_with_null_profile_id() {
        CaId caId = new CaId(UUID.randomUUID());
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        CertificateId certId = CertificateId.of(caId, new java.math.BigInteger("1"));
        Instant issuedAt = Instant.parse("2026-01-15T10:15:30Z");
        Instant timestamp = Instant.parse("2026-01-15T10:15:30.123Z");
        shouldThrow(NullPointerException.class)
                .during(() -> new CertificateIssued(certId, caId, keyGenId, null, issuedAt, timestamp));
    }

    public void it_rejects_certificate_issued_with_null_issued_at() {
        CaId caId = new CaId(UUID.randomUUID());
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        CertificateId certId = CertificateId.of(caId, new java.math.BigInteger("1"));
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
        Instant timestamp = Instant.parse("2026-01-15T10:15:30.123Z");
        shouldThrow(NullPointerException.class)
                .during(() -> new CertificateIssued(certId, caId, keyGenId, profileId, null, timestamp));
    }

    public void it_rejects_certificate_issued_with_null_timestamp() {
        CaId caId = new CaId(UUID.randomUUID());
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        CertificateId certId = CertificateId.of(caId, new java.math.BigInteger("1"));
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
        Instant issuedAt = Instant.parse("2026-01-15T10:15:30Z");
        shouldThrow(NullPointerException.class)
                .during(() -> new CertificateIssued(certId, caId, keyGenId, profileId, issuedAt, null));
    }

    // --- IssueCertificateCommand record ---

    public void it_has_issue_certificate_command_as_record() {
        shouldEqual(java.lang.Record.class.isAssignableFrom(IssueCertificateCommand.class), true);
    }

    public void it_has_issue_certificate_command_with_all_components() {
        CaId caId = new CaId(UUID.randomUUID());
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        CertificateId certId = CertificateId.of(caId, new java.math.BigInteger("1"));
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
        Instant issuedAt = Instant.parse("2026-01-15T10:15:30Z");
        IssueCertificateCommand cmd = new IssueCertificateCommand(certId, caId, keyGenId, profileId, issuedAt);
        shouldEqual(cmd.certificateId(), certId);
        shouldEqual(cmd.caId(), caId);
        shouldEqual(cmd.caKeyGenerationId(), keyGenId);
        shouldEqual(cmd.profileId(), profileId);
        shouldEqual(cmd.issuedAt(), issuedAt);
    }

    public void it_rejects_issue_command_when_ca_does_not_match_certificate_issuer() {
        CaId issuer = CaId.random();
        CaId differentCa = CaId.random();
        CertificateId certId = CertificateId.of(issuer, new java.math.BigInteger("1"));
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
        Instant issuedAt = Instant.parse("2026-01-15T10:15:30Z");

        shouldThrow(IllegalArgumentException.class)
                .during(() -> new IssueCertificateCommand(certId, differentCa, keyGenId, profileId, issuedAt));
    }

    public void it_rejects_command_with_null_certificate_id() {
        CaId caId = new CaId(UUID.randomUUID());
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
        Instant issuedAt = Instant.parse("2026-01-15T10:15:30Z");
        shouldThrow(NullPointerException.class)
                .during(() -> new IssueCertificateCommand(null, caId, keyGenId, profileId, issuedAt));
    }

    public void it_rejects_command_with_null_ca_id() {
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        CertificateId certId = CertificateId.of(new CaId(UUID.randomUUID()), new java.math.BigInteger("1"));
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
        Instant issuedAt = Instant.parse("2026-01-15T10:15:30Z");
        shouldThrow(NullPointerException.class)
                .during(() -> new IssueCertificateCommand(certId, null, keyGenId, profileId, issuedAt));
    }

    public void it_rejects_command_with_null_key_generation_id() {
        CaId caId = new CaId(UUID.randomUUID());
        CertificateId certId = CertificateId.of(caId, new java.math.BigInteger("1"));
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
        Instant issuedAt = Instant.parse("2026-01-15T10:15:30Z");
        shouldThrow(NullPointerException.class)
                .during(() -> new IssueCertificateCommand(certId, caId, null, profileId, issuedAt));
    }

    public void it_rejects_command_with_null_profile_id() {
        CaId caId = new CaId(UUID.randomUUID());
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        CertificateId certId = CertificateId.of(caId, new java.math.BigInteger("1"));
        Instant issuedAt = Instant.parse("2026-01-15T10:15:30Z");
        shouldThrow(NullPointerException.class)
                .during(() -> new IssueCertificateCommand(certId, caId, keyGenId, null, issuedAt));
    }

    public void it_rejects_command_with_null_issued_at() {
        CaId caId = new CaId(UUID.randomUUID());
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        CertificateId certId = CertificateId.of(caId, new java.math.BigInteger("1"));
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
        shouldThrow(NullPointerException.class)
                .during(() -> new IssueCertificateCommand(certId, caId, keyGenId, profileId, null));
    }

    // --- Certificate is a final class ---

    public void it_is_a_final_class() {
        shouldBeAFinalClass();
    }

    // --- fold: CertificateIssued from null state ---

    public void it_folds_issued_event_from_null_to_issued_certificate() {
        CaId caId = new CaId(UUID.randomUUID());
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        CertificateId certId = CertificateId.of(caId, new java.math.BigInteger("1"));
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
        Instant issuedAt = Instant.parse("2026-01-15T10:15:30Z");
        Instant timestamp = Instant.parse("2026-01-15T10:15:30.123Z");
        CertificateIssued event = new CertificateIssued(certId, caId, keyGenId, profileId, issuedAt, timestamp);

        Certificate result = Certificate.fold(null, event);

        shouldEqual(result.certificateId(), certId);
        shouldEqual(result.caId(), caId);
        shouldEqual(result.caKeyGenerationId(), keyGenId);
        shouldEqual(result.profileId(), profileId);
        shouldEqual(result.issuedAt(), issuedAt);
        shouldEqual(result.timestamp(), timestamp);
        shouldEqual(result.status(), CertificateStatus.ISSUED);
        shouldEqual(result.version(), new CertificateLifecycleVersion(1L));
    }

    public void it_rejects_fold_with_null_event() {
        shouldThrow(NullPointerException.class)
                .during(() -> Certificate.fold(null, null));
    }

    public void it_rejects_fold_issued_on_non_null_state() {
        CaId caId = new CaId(UUID.randomUUID());
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        CertificateId certId = CertificateId.of(caId, new java.math.BigInteger("1"));
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
        Instant issuedAt = Instant.parse("2026-01-15T10:15:30Z");
        Instant timestamp = Instant.parse("2026-01-15T10:15:30.123Z");
        CertificateIssued event = new CertificateIssued(certId, caId, keyGenId, profileId, issuedAt, timestamp);
        Certificate state = Certificate.fold(null, event);

        shouldThrow(IllegalArgumentException.class)
                .during(() -> Certificate.fold(state, event));
    }

    // --- decide: IssueCertificateCommand ---

    public void it_decides_issue_command_to_issued_event() {
        CaId caId = new CaId(UUID.randomUUID());
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        CertificateId certId = CertificateId.of(caId, new java.math.BigInteger("1"));
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
        Instant issuedAt = Instant.parse("2026-01-15T10:15:30Z");
        IssueCertificateCommand command = new IssueCertificateCommand(certId, caId, keyGenId, profileId, issuedAt);

        List<CertificateEvent> events = Certificate.decide(command);

        shouldEqual(events.size(), 1);
        CertificateIssued issued = (CertificateIssued) events.get(0);
        shouldEqual(issued.certificateId(), certId);
        shouldEqual(issued.caId(), caId);
        shouldEqual(issued.caKeyGenerationId(), keyGenId);
        shouldEqual(issued.profileId(), profileId);
        shouldEqual(issued.issuedAt(), issuedAt);
        shouldEqual(issued.timestamp(), issuedAt);
    }

    public void it_rejects_decide_with_null_command() {
        shouldThrow(NullPointerException.class)
                .during(() -> Certificate.decide(null));
    }

    // --- replay: fold after decide ---

    public void it_replays_issuance_to_reconstruct_certificate() {
        CaId caId = new CaId(UUID.randomUUID());
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        CertificateId certId = CertificateId.of(caId, new java.math.BigInteger("1"));
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
        Instant issuedAt = Instant.parse("2026-01-15T10:15:30Z");
        IssueCertificateCommand command = new IssueCertificateCommand(certId, caId, keyGenId, profileId, issuedAt);

        List<CertificateEvent> events = Certificate.decide(command);
        CertificateIssued issued = (CertificateIssued) events.get(0);
        Certificate state = Certificate.fold(null, issued);

        shouldEqual(state.certificateId(), certId);
        shouldEqual(state.caId(), caId);
        shouldEqual(state.caKeyGenerationId(), keyGenId);
        shouldEqual(state.profileId(), profileId);
        shouldEqual(state.issuedAt(), issuedAt);
        shouldEqual(state.status(), CertificateStatus.ISSUED);
        shouldEqual(state.version(), new CertificateLifecycleVersion(1L));
    }
}
