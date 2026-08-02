package spec.com.magrathea.trustengine.x509.profile.lifecycle;

import com.magrathea.trustengine.x509.profile.lifecycle.CertificateProfileLifecycle;
import com.magrathea.trustengine.x509.profile.lifecycle.CertificateProfileLifecycleEvent;
import com.magrathea.trustengine.x509.profile.lifecycle.CertificateProfileRegistered;
import com.magrathea.trustengine.x509.profile.lifecycle.RegisterCertificateProfile;
import com.magrathea.trustengine.x509.profile.lifecycle.ProfileLifecycleId;
import com.magrathea.trustengine.x509.profile.lifecycle.CertificateProfileLifecycleState;
import com.magrathea.trustengine.x509.profile.lifecycle.ProfileLifecycleVersion;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import java.time.Instant;
import java.util.List;

public class CertificateProfileLifecycleSpec extends CertificateProfileLifecycleSpecSupport {

    public void it_is_a_final_class() {
        shouldBeAFinalClass();
    }

    // --- fold: CertificateProfileRegistered from null state ---

    public void it_folds_registered_event_from_null_to_registered_lifecycle() {
        ProfileLifecycleId id = ProfileLifecycleId.of("x509-profile/tls-server");
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
        Instant registeredAt = Instant.parse("2026-01-15T10:15:30Z");
        String reason = "Initial registration";
        CertificateProfileRegistered event = new CertificateProfileRegistered(id, profileId, registeredAt, reason);

        CertificateProfileLifecycle result = CertificateProfileLifecycle.fold(null, event);

        shouldEqual(result.id(), id);
        shouldEqual(result.profileId(), profileId);
        shouldEqual(result.state(), CertificateProfileLifecycleState.REGISTERED);
        shouldEqual(result.registeredAt(), registeredAt);
        shouldEqual(result.reason(), reason);
        shouldEqual(result.version(), new ProfileLifecycleVersion(1L));
    }

    public void it_rejects_fold_with_null_event() {
        shouldThrow(NullPointerException.class)
                .during(() -> CertificateProfileLifecycle.fold(null, null));
    }

    public void it_rejects_fold_registered_on_non_null_state() {
        ProfileLifecycleId id = ProfileLifecycleId.of("x509-profile/tls-server");
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
        Instant registeredAt = Instant.parse("2026-01-15T10:15:30Z");
        CertificateProfileRegistered event = new CertificateProfileRegistered(id, profileId, registeredAt, "test");
        CertificateProfileLifecycle state = CertificateProfileLifecycle.fold(null, event);

        shouldThrow(IllegalArgumentException.class)
                .during(() -> CertificateProfileLifecycle.fold(state, event));
    }

    // --- decide: RegisterCertificateProfile ---

    public void it_decides_register_command_to_registered_event() {
        ProfileLifecycleId id = ProfileLifecycleId.of("x509-profile/tls-server");
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
        Instant registeredAt = Instant.parse("2026-01-15T10:15:30Z");
        String reason = "Initial registration";
        RegisterCertificateProfile command = new RegisterCertificateProfile(id, profileId, registeredAt, reason);

        List<CertificateProfileLifecycleEvent> events = CertificateProfileLifecycle.decide(command);

        shouldEqual(events.size(), 1);
        CertificateProfileRegistered registered = (CertificateProfileRegistered) events.get(0);
        shouldEqual(registered.id(), id);
        shouldEqual(registered.profileId(), profileId);
        shouldEqual(registered.registeredAt(), registeredAt);
        shouldEqual(registered.reason(), reason);
    }

    public void it_rejects_decide_with_null_id() {
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
        Instant registeredAt = Instant.parse("2026-01-15T10:15:30Z");
        shouldThrow(NullPointerException.class)
                .during(() -> CertificateProfileLifecycle.decide(
                        new RegisterCertificateProfile(null, profileId, registeredAt, "test")));
    }

    public void it_rejects_decide_with_null_profile_id() {
        ProfileLifecycleId id = ProfileLifecycleId.of("x509-profile/tls-server");
        Instant registeredAt = Instant.parse("2026-01-15T10:15:30Z");
        shouldThrow(NullPointerException.class)
                .during(() -> CertificateProfileLifecycle.decide(
                        new RegisterCertificateProfile(id, null, registeredAt, "test")));
    }

    public void it_rejects_decide_with_null_registered_at() {
        ProfileLifecycleId id = ProfileLifecycleId.of("x509-profile/tls-server");
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
        shouldThrow(NullPointerException.class)
                .during(() -> CertificateProfileLifecycle.decide(
                        new RegisterCertificateProfile(id, profileId, null, "test")));
    }

    public void it_rejects_decide_with_blank_reason() {
        ProfileLifecycleId id = ProfileLifecycleId.of("x509-profile/tls-server");
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
        Instant registeredAt = Instant.parse("2026-01-15T10:15:30Z");
        shouldThrow(IllegalArgumentException.class)
                .during(() -> CertificateProfileLifecycle.decide(
                        new RegisterCertificateProfile(id, profileId, registeredAt, "")));
    }

    public void it_rejects_decide_with_blank_reason_whitespace() {
        ProfileLifecycleId id = ProfileLifecycleId.of("x509-profile/tls-server");
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
        Instant registeredAt = Instant.parse("2026-01-15T10:15:30Z");
        shouldThrow(IllegalArgumentException.class)
                .during(() -> CertificateProfileLifecycle.decide(
                        new RegisterCertificateProfile(id, profileId, registeredAt, "   ")));
    }

    // --- replay: fold after decide ---

    public void it_replays_registration_to_reconstruct_lifecycle() {
        ProfileLifecycleId id = ProfileLifecycleId.of("x509-profile/tls-server");
        CertificateProfileId profileId = new CertificateProfileId(
                "x509-profile-v1-sha256-0000000000000000000000000000000000000000000000000000000000000000");
        Instant registeredAt = Instant.parse("2026-01-15T10:15:30Z");
        String reason = "Initial registration";

        CertificateProfileRegistered event = new CertificateProfileRegistered(id, profileId, registeredAt, reason);
        CertificateProfileLifecycle state = CertificateProfileLifecycle.fold(null, event);

        shouldEqual(state.id(), id);
        shouldEqual(state.profileId(), profileId);
        shouldEqual(state.state(), CertificateProfileLifecycleState.REGISTERED);
        shouldEqual(state.registeredAt(), registeredAt);
        shouldEqual(state.reason(), reason);
        shouldEqual(state.version(), new ProfileLifecycleVersion(1L));
    }

    // --- CertificateProfileLifecycleEvent is sealed ---

    public void it_has_sealed_event_hierarchy() {
        shouldEqual(CertificateProfileLifecycleEvent.class.getPermittedSubclasses().length > 0, true);
    }

    // --- CertificateProfileRegistered is a record ---

    public void it_has_registered_event_as_record() {
        shouldEqual(java.lang.Record.class.isAssignableFrom(CertificateProfileRegistered.class), true);
    }

    // --- RegisterCertificateProfile is a record ---

    public void it_has_register_command_as_record() {
        shouldEqual(java.lang.Record.class.isAssignableFrom(RegisterCertificateProfile.class), true);
    }
}
