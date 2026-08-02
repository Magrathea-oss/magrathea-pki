package spec.com.magrathea.trustengine.x509.ca.authority;

import com.magrathea.trustengine.x509.ca.authority.CertificationAuthority;
import com.magrathea.trustengine.x509.ca.authority.CaStatus;
import com.magrathea.trustengine.x509.ca.authority.CaEvent;
import com.magrathea.trustengine.x509.ca.authority.CaCreated;
import com.magrathea.trustengine.x509.ca.authority.CaStatusChanged;
import com.magrathea.trustengine.x509.ca.authority.CreateCaCommand;
import com.magrathea.trustengine.x509.ca.authority.CaKeyGenerationId;
import com.magrathea.trustengine.x509.ca.authority.CaKeyGenerationBound;
import com.magrathea.trustengine.x509.ca.authority.CaInitialCertificateAttached;
import com.magrathea.trustengine.x509.ca.authority.CaActivated;
import com.magrathea.trustengine.x509.ca.authority.BindKeyGenerationCommand;
import com.magrathea.trustengine.x509.ca.authority.AttachInitialCertificateCommand;
import com.magrathea.trustengine.x509.ca.authority.ActivateCaCommand;
import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.ca.hierarchy.CaType;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import java.time.Instant;
import java.util.UUID;
import java.util.List;

public class CertificationAuthoritySpec extends CertificationAuthoritySpecSupport {

    public void it_is_a_final_class() {
        shouldBeAFinalClass();
    }

    // --- Root CA factory (new API without SigningKeyReference) ---

    public void it_creates_root_ca_with_valid_params() {
        CaId id = CaId.random();
        int pathLength = 0;
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");

        CertificationAuthority ca = CertificationAuthority.createRoot(id, pathLength, createdAt);

        shouldEqual(ca.id(), id);
        shouldEqual(ca.type(), CaType.ROOT);
        shouldEqual(ca.parentCaId(), (CaId) null);
        shouldEqual(ca.pathLength(), pathLength);
        shouldEqual(ca.status(), CaStatus.PROVISIONING);
        shouldEqual(ca.createdAt(), createdAt);
    }

    public void it_rejects_null_ca_id_for_root() {
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        shouldThrow(IllegalArgumentException.class).during(() -> CertificationAuthority.createRoot((CaId) null, 0, createdAt));
    }

    public void it_rejects_null_created_at_for_root() {
        CaId id = CaId.random();
        shouldThrow(IllegalArgumentException.class).during(() -> CertificationAuthority.createRoot(id, 0, (Instant) null));
    }

    public void it_rejects_negative_path_length_for_root() {
        CaId id = CaId.random();
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        shouldThrow(IllegalArgumentException.class).during(() -> CertificationAuthority.createRoot(id, -1, createdAt));
    }

    public void it_has_null_parent_ca_id_for_root() {
        CaId id = CaId.random();
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        CertificationAuthority ca = CertificationAuthority.createRoot(id, 0, createdAt);
        shouldEqual(ca.parentCaId(), (CaId) null);
    }

    // --- Intermediate CA factory (new API without SigningKeyReference) ---

    public void it_creates_intermediate_ca_with_valid_params() {
        CaId id = CaId.random();
        CaId parentId = CaId.random();
        int pathLength = 1;
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");

        CertificationAuthority ca = CertificationAuthority.createIntermediate(id, parentId, pathLength, createdAt);

        shouldEqual(ca.id(), id);
        shouldEqual(ca.type(), CaType.INTERMEDIATE);
        shouldEqual(ca.parentCaId(), parentId);
        shouldEqual(ca.pathLength(), pathLength);
        shouldEqual(ca.status(), CaStatus.PROVISIONING);
        shouldEqual(ca.createdAt(), createdAt);
    }

    public void it_rejects_null_parent_ca_id_for_intermediate() {
        CaId id = CaId.random();
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        shouldThrow(IllegalArgumentException.class).during(() -> CertificationAuthority.createIntermediate(id, (CaId) null, 1, createdAt));
    }

    public void it_rejects_null_ca_id_for_intermediate() {
        CaId parentId = CaId.random();
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        shouldThrow(IllegalArgumentException.class).during(() -> CertificationAuthority.createIntermediate((CaId) null, parentId, 1, createdAt));
    }

    // --- CaStatus enum values ---

    public void it_has_five_status_values() {
        shouldEqual(CaStatus.values().length, 5);
    }

    public void it_has_provisioning_status_value() {
        boolean found = false;
        for (CaStatus s : CaStatus.values()) {
            if (s.name().equals("PROVISIONING")) found = true;
        }
        shouldEqual(found, true);
    }

    public void it_has_retiring_status_value() {
        boolean found = false;
        for (CaStatus s : CaStatus.values()) {
            if (s.name().equals("RETIRING")) found = true;
        }
        shouldEqual(found, true);
    }

    // --- withStatus transitions ---

    public void it_transitions_status_with_withStatus() {
        CaId id = CaId.random();
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        CertificationAuthority ca = CertificationAuthority.createRoot(id, 0, createdAt);

        CertificationAuthority updated = ca.withStatus(CaStatus.SUSPENDED);

        shouldEqual(updated.status(), CaStatus.SUSPENDED);
        shouldEqual(updated.id(), id);
    }

    public void it_rejects_null_status_in_withStatus() {
        CaId id = CaId.random();
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        CertificationAuthority ca = CertificationAuthority.createRoot(id, 0, createdAt);

        shouldThrow(IllegalArgumentException.class).during(() -> ca.withStatus(null));
    }

    // --- Identity-based equality ---

    public void it_does_not_match_different_instances_with_same_fields() {
        CaId id1 = CaId.random();
        CaId id2 = CaId.random();
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");

        CertificationAuthority ca1 = CertificationAuthority.createRoot(id1, 0, createdAt);
        CertificationAuthority ca2 = CertificationAuthority.createRoot(id2, 0, createdAt);

        shouldNotEqual(ca1, ca2);
    }

    public void it_matches_same_instance_with_identity() {
        CaId id = CaId.random();
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");

        CertificationAuthority ca = CertificationAuthority.createRoot(id, 0, createdAt);

        shouldEqual(ca, ca);
    }

    // --- Event sourcing: fold ---

    public void it_folds_ca_created_from_null_to_provisioning_ca() {
        CaId id = CaId.random();
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        CaCreated event = new CaCreated(id, CaType.ROOT, null, 0, createdAt);

        CertificationAuthority result = CertificationAuthority.fold(null, event);

        shouldEqual(result.id(), id);
        shouldEqual(result.type(), CaType.ROOT);
        shouldEqual(result.parentCaId(), (CaId) null);
        shouldEqual(result.pathLength(), 0);
        shouldEqual(result.status(), CaStatus.PROVISIONING);
        shouldEqual(result.createdAt(), createdAt);
    }

    public void it_rejects_ca_created_on_non_null_state() {
        CaId id = CaId.random();
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        CaCreated event = new CaCreated(id, CaType.ROOT, null, 0, createdAt);
        CertificationAuthority existing = CertificationAuthority.createRoot(id, 0, createdAt);

        shouldThrow(IllegalArgumentException.class).during(() -> CertificationAuthority.fold(existing, event));
    }

    public void it_rejects_ca_status_changed_on_null_state() {
        CaId id = CaId.random();
        Instant changedAt = Instant.parse("2026-06-01T00:00:00Z");
        CaStatusChanged event = new CaStatusChanged(id, CaStatus.PROVISIONING, CaStatus.SUSPENDED, changedAt);

        shouldThrow(IllegalArgumentException.class).during(() -> CertificationAuthority.fold(null, event));
    }

    public void it_folds_ca_status_changed_on_valid_ca() {
        CaId id = CaId.random();
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        CaCreated createEvent = new CaCreated(id, CaType.ROOT, null, 0, createdAt);
        Instant changedAt = Instant.parse("2026-06-01T00:00:00Z");
        CaStatusChanged statusEvent = new CaStatusChanged(id, CaStatus.PROVISIONING, CaStatus.SUSPENDED, changedAt);

        CertificationAuthority created = CertificationAuthority.fold(null, createEvent);
        CertificationAuthority result = CertificationAuthority.fold(created, statusEvent);

        shouldEqual(result.id(), id);
        shouldEqual(result.status(), CaStatus.SUSPENDED);
    }

    public void it_rejects_ca_status_changed_with_null_new_status() {
        CaId id = CaId.random();
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        CaCreated createEvent = new CaCreated(id, CaType.ROOT, null, 0, createdAt);
        Instant changedAt = Instant.parse("2026-06-01T00:00:00Z");
        CaStatusChanged event = new CaStatusChanged(id, CaStatus.PROVISIONING, null, changedAt);

        CertificationAuthority created = CertificationAuthority.fold(null, createEvent);

        shouldThrow(IllegalArgumentException.class).during(() -> CertificationAuthority.fold(created, event));
    }

    // --- Event sourcing: decide ---

    public void it_decides_create_ca_command_to_ca_created() {
        CaId id = CaId.random();
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        CreateCaCommand command = new CreateCaCommand(id, CaType.ROOT, null, 0, createdAt);

        List<CaEvent> events = CertificationAuthority.decide(command);

        shouldEqual(events.size(), 1);
        shouldEqual(events.get(0) instanceof CaCreated, true);
        CaCreated created = (CaCreated) events.get(0);
        shouldEqual(created.id(), id);
        shouldEqual(created.type(), CaType.ROOT);
        shouldEqual(created.parentCaId(), (CaId) null);
        shouldEqual(created.pathLength(), 0);
        shouldEqual(created.createdAt(), createdAt);
    }

    public void it_rejects_decide_with_null_ca_id() {
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        CreateCaCommand command = new CreateCaCommand(null, CaType.ROOT, null, 0, createdAt);

        shouldThrow(IllegalArgumentException.class).during(() -> CertificationAuthority.decide(command));
    }

    public void it_rejects_decide_with_negative_path_length() {
        CaId id = CaId.random();
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        CreateCaCommand command = new CreateCaCommand(id, CaType.ROOT, null, -1, createdAt);

        shouldThrow(IllegalArgumentException.class).during(() -> CertificationAuthority.decide(command));
    }

    public void it_rejects_decide_with_type_parent_mismatch() {
        CaId id = CaId.random();
        CaId parentId = CaId.random();
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        CreateCaCommand command = new CreateCaCommand(id, CaType.ROOT, parentId, 0, createdAt);

        shouldThrow(IllegalArgumentException.class).during(() -> CertificationAuthority.decide(command));
    }

    public void it_rejects_decide_with_null_type() {
        CaId id = CaId.random();
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        CreateCaCommand command = new CreateCaCommand(id, null, null, 0, createdAt);

        shouldThrow(IllegalArgumentException.class).during(() -> CertificationAuthority.decide(command));
    }

    // --- Event sourcing: replay ---

    public void it_replays_events_to_reconstruct_ca() {
        CaId id = CaId.random();
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        Instant changedAt = Instant.parse("2026-06-01T00:00:00Z");

        CaCreated created = new CaCreated(id, CaType.ROOT, null, 0, createdAt);
        CaStatusChanged changed = new CaStatusChanged(id, CaStatus.PROVISIONING, CaStatus.SUSPENDED, changedAt);

        CertificationAuthority state = CertificationAuthority.fold(null, created);
        state = CertificationAuthority.fold(state, changed);

        shouldEqual(state.id(), id);
        shouldEqual(state.status(), CaStatus.SUSPENDED);
        shouldEqual(state.createdAt(), createdAt);
    }

    // --- CaKeyGenerationId ---

    public void it_creates_ca_key_generation_id_from_uuid() {
        UUID uuid = UUID.randomUUID();
        CaKeyGenerationId keyGenId = new CaKeyGenerationId(uuid);
        shouldEqual(keyGenId.id(), uuid);
    }

    public void it_rejects_null_uuid_for_ca_key_generation_id() {
        shouldThrow(IllegalArgumentException.class).during(() -> new CaKeyGenerationId(null));
    }

    public void it_generates_random_ca_key_generation_id() {
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        shouldEqual(keyGenId.id() != null, true);
    }

    public void it_parses_ca_key_generation_id_from_string() {
        String uuidString = UUID.randomUUID().toString();
        CaKeyGenerationId keyGenId = CaKeyGenerationId.fromString(uuidString);
        shouldEqual(keyGenId.id().toString(), uuidString);
    }

    public void it_rejects_null_string_for_ca_key_generation_id() {
        shouldThrow(IllegalArgumentException.class).during(() -> CaKeyGenerationId.fromString(null));
    }

    public void it_rejects_invalid_uuid_string_for_ca_key_generation_id() {
        shouldThrow(IllegalArgumentException.class).during(() -> CaKeyGenerationId.fromString("not-a-uuid"));
    }

    // --- CaEvent subtypes ---

    public void it_creates_ca_key_generation_bound_event() {
        CaId caId = CaId.random();
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        CaKeyGenerationBound event = new CaKeyGenerationBound(caId, keyGenId, keyRef);
        shouldEqual(event.caId(), caId);
        shouldEqual(event.keyGenerationId(), keyGenId);
        shouldEqual(event.signingKey(), keyRef);
        shouldEqual(event instanceof CaEvent, true);
    }

    public void it_rejects_null_ca_id_in_key_generation_bound() {
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        shouldThrow(IllegalArgumentException.class).during(() -> new CaKeyGenerationBound(null, keyGenId, keyRef));
    }

    public void it_rejects_null_key_generation_id_in_key_generation_bound() {
        CaId caId = CaId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        shouldThrow(IllegalArgumentException.class).during(() -> new CaKeyGenerationBound(caId, null, keyRef));
    }

    public void it_rejects_null_signing_key_in_key_generation_bound() {
        CaId caId = CaId.random();
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        shouldThrow(IllegalArgumentException.class).during(() -> new CaKeyGenerationBound(caId, keyGenId, null));
    }

    public void it_creates_ca_initial_certificate_attached_event() {
        CaId caId = CaId.random();
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        Instant attachedAt = Instant.parse("2026-01-01T00:00:00Z");
        CaInitialCertificateAttached event = new CaInitialCertificateAttached(caId, keyGenId, attachedAt);
        shouldEqual(event.caId(), caId);
        shouldEqual(event.keyGenerationId(), keyGenId);
        shouldEqual(event.attachedAt(), attachedAt);
        shouldEqual(event instanceof CaEvent, true);
    }

    public void it_rejects_null_ca_id_in_initial_certificate_attached() {
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        Instant attachedAt = Instant.parse("2026-01-01T00:00:00Z");
        shouldThrow(IllegalArgumentException.class).during(() -> new CaInitialCertificateAttached(null, keyGenId, attachedAt));
    }

    public void it_creates_ca_activated_event() {
        CaId caId = CaId.random();
        Instant activatedAt = Instant.parse("2026-01-01T00:00:00Z");
        CaActivated event = new CaActivated(caId, activatedAt);
        shouldEqual(event.caId(), caId);
        shouldEqual(event.activatedAt(), activatedAt);
        shouldEqual(event instanceof CaEvent, true);
    }

    public void it_rejects_null_ca_id_in_ca_activated() {
        Instant activatedAt = Instant.parse("2026-01-01T00:00:00Z");
        shouldThrow(IllegalArgumentException.class).during(() -> new CaActivated(null, activatedAt));
    }

    public void it_rejects_null_activated_at_in_ca_activated() {
        CaId caId = CaId.random();
        shouldThrow(IllegalArgumentException.class).during(() -> new CaActivated(caId, null));
    }

    // --- Commands ---

    public void it_creates_bind_key_generation_command() {
        CaId caId = CaId.random();
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        BindKeyGenerationCommand cmd = new BindKeyGenerationCommand(caId, keyGenId, keyRef);
        shouldEqual(cmd.caId(), caId);
        shouldEqual(cmd.keyGenerationId(), keyGenId);
        shouldEqual(cmd.signingKey(), keyRef);
    }

    public void it_rejects_null_ca_id_in_bind_key_generation_command() {
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        shouldThrow(IllegalArgumentException.class).during(() -> new BindKeyGenerationCommand(null, keyGenId, keyRef));
    }

    public void it_rejects_null_key_generation_id_in_bind_command() {
        CaId caId = CaId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        shouldThrow(IllegalArgumentException.class).during(() -> new BindKeyGenerationCommand(caId, null, keyRef));
    }

    public void it_rejects_null_signing_key_in_bind_command() {
        CaId caId = CaId.random();
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        shouldThrow(IllegalArgumentException.class).during(() -> new BindKeyGenerationCommand(caId, keyGenId, null));
    }

    public void it_creates_attach_initial_certificate_command() {
        CaId caId = CaId.random();
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        Instant attachedAt = Instant.parse("2026-01-01T00:00:00Z");
        AttachInitialCertificateCommand cmd = new AttachInitialCertificateCommand(caId, keyGenId, attachedAt);
        shouldEqual(cmd.caId(), caId);
        shouldEqual(cmd.keyGenerationId(), keyGenId);
        shouldEqual(cmd.attachedAt(), attachedAt);
    }

    public void it_rejects_null_ca_id_in_attach_command() {
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        Instant attachedAt = Instant.parse("2026-01-01T00:00:00Z");
        shouldThrow(IllegalArgumentException.class).during(() -> new AttachInitialCertificateCommand(null, keyGenId, attachedAt));
    }

    public void it_creates_activate_ca_command() {
        CaId caId = CaId.random();
        Instant activatedAt = Instant.parse("2026-01-01T00:00:00Z");
        ActivateCaCommand cmd = new ActivateCaCommand(caId, activatedAt);
        shouldEqual(cmd.caId(), caId);
        shouldEqual(cmd.activatedAt(), activatedAt);
    }

    public void it_rejects_null_ca_id_in_activate_command() {
        Instant activatedAt = Instant.parse("2026-01-01T00:00:00Z");
        shouldThrow(IllegalArgumentException.class).during(() -> new ActivateCaCommand(null, activatedAt));
    }

    public void it_rejects_null_activated_at_in_activate_command() {
        CaId caId = CaId.random();
        shouldThrow(IllegalArgumentException.class).during(() -> new ActivateCaCommand(caId, null));
    }

    // --- New fold: CaKeyGenerationBound (no aggregate state change) ---

    public void it_folds_ca_key_generation_bound_on_provisioning_ca() {
        CaId id = CaId.random();
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        CaCreated createEvent = new CaCreated(id, CaType.ROOT, null, 0, createdAt);
        CertificationAuthority provisioned = CertificationAuthority.fold(null, createEvent);

        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        CaKeyGenerationBound boundEvent = new CaKeyGenerationBound(id, keyGenId, keyRef);

        CertificationAuthority result = CertificationAuthority.fold(provisioned, boundEvent);

        shouldEqual(result.id(), id);
        shouldEqual(result.status(), CaStatus.PROVISIONING);
    }

    public void it_rejects_ca_key_generation_bound_on_null_state() {
        CaId id = CaId.random();
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        CaKeyGenerationBound event = new CaKeyGenerationBound(id, keyGenId, keyRef);

        shouldThrow(IllegalArgumentException.class).during(() -> CertificationAuthority.fold(null, event));
    }

    // --- New fold: CaInitialCertificateAttached (no aggregate state change) ---

    public void it_folds_ca_initial_certificate_attached_on_provisioning_ca() {
        CaId id = CaId.random();
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        CaCreated createEvent = new CaCreated(id, CaType.ROOT, null, 0, createdAt);
        CertificationAuthority provisioned = CertificationAuthority.fold(null, createEvent);

        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        CaKeyGenerationBound boundEvent = new CaKeyGenerationBound(id, keyGenId, keyRef);
        CertificationAuthority withBound = CertificationAuthority.fold(provisioned, boundEvent);

        Instant attachedAt = Instant.parse("2026-01-02T00:00:00Z");
        CaInitialCertificateAttached attachEvent = new CaInitialCertificateAttached(id, keyGenId, attachedAt);

        CertificationAuthority result = CertificationAuthority.fold(withBound, attachEvent);

        shouldEqual(result.id(), id);
        shouldEqual(result.status(), CaStatus.PROVISIONING);
    }

    public void it_rejects_ca_initial_certificate_attached_on_null_state() {
        CaId id = CaId.random();
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        Instant attachedAt = Instant.parse("2026-01-02T00:00:00Z");
        CaInitialCertificateAttached event = new CaInitialCertificateAttached(id, keyGenId, attachedAt);

        shouldThrow(IllegalArgumentException.class).during(() -> CertificationAuthority.fold(null, event));
    }

    // --- New fold: CaActivated -> ACTIVE ---

    public void it_folds_ca_activated_to_active_status() {
        CaId id = CaId.random();
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        CaCreated createEvent = new CaCreated(id, CaType.ROOT, null, 0, createdAt);
        CertificationAuthority provisioned = CertificationAuthority.fold(null, createEvent);

        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        CaKeyGenerationBound boundEvent = new CaKeyGenerationBound(id, keyGenId, keyRef);
        CertificationAuthority withBound = CertificationAuthority.fold(provisioned, boundEvent);

        Instant attachedAt = Instant.parse("2026-01-02T00:00:00Z");
        CaInitialCertificateAttached attachEvent = new CaInitialCertificateAttached(id, keyGenId, attachedAt);
        CertificationAuthority withCert = CertificationAuthority.fold(withBound, attachEvent);

        Instant activatedAt = Instant.parse("2026-01-03T00:00:00Z");
        CaActivated activatedEvent = new CaActivated(id, activatedAt);

        CertificationAuthority result = CertificationAuthority.fold(withCert, activatedEvent);

        shouldEqual(result.id(), id);
        shouldEqual(result.status(), CaStatus.ACTIVE);
    }

    public void it_rejects_ca_activated_on_null_state() {
        CaId id = CaId.random();
        Instant activatedAt = Instant.parse("2026-01-03T00:00:00Z");
        CaActivated event = new CaActivated(id, activatedAt);

        shouldThrow(IllegalArgumentException.class).during(() -> CertificationAuthority.fold(null, event));
    }

    // --- New decide: BindKeyGenerationCommand ---

    public void it_decides_bind_key_generation_command_to_key_generation_bound() {
        CaId caId = CaId.random();
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        BindKeyGenerationCommand command = new BindKeyGenerationCommand(caId, keyGenId, keyRef);

        List<CaEvent> events = CertificationAuthority.decide(command);

        shouldEqual(events.size(), 1);
        shouldEqual(events.get(0) instanceof CaKeyGenerationBound, true);
        CaKeyGenerationBound bound = (CaKeyGenerationBound) events.get(0);
        shouldEqual(bound.caId(), caId);
        shouldEqual(bound.keyGenerationId(), keyGenId);
        shouldEqual(bound.signingKey(), keyRef);
    }

    // --- New decide: AttachInitialCertificateCommand ---

    public void it_decides_attach_initial_certificate_command() {
        CaId caId = CaId.random();
        CaKeyGenerationId keyGenId = CaKeyGenerationId.random();
        Instant attachedAt = Instant.parse("2026-01-02T00:00:00Z");
        AttachInitialCertificateCommand command = new AttachInitialCertificateCommand(caId, keyGenId, attachedAt);

        List<CaEvent> events = CertificationAuthority.decide(command);

        shouldEqual(events.size(), 1);
        shouldEqual(events.get(0) instanceof CaInitialCertificateAttached, true);
        CaInitialCertificateAttached attached = (CaInitialCertificateAttached) events.get(0);
        shouldEqual(attached.caId(), caId);
        shouldEqual(attached.keyGenerationId(), keyGenId);
        shouldEqual(attached.attachedAt(), attachedAt);
    }

    // --- New decide: ActivateCaCommand ---

    public void it_decides_activate_ca_command() {
        CaId caId = CaId.random();
        Instant activatedAt = Instant.parse("2026-01-03T00:00:00Z");
        ActivateCaCommand command = new ActivateCaCommand(caId, activatedAt);

        List<CaEvent> events = CertificationAuthority.decide(command);

        shouldEqual(events.size(), 1);
        shouldEqual(events.get(0) instanceof CaActivated, true);
        CaActivated activated = (CaActivated) events.get(0);
        shouldEqual(activated.caId(), caId);
        shouldEqual(activated.activatedAt(), activatedAt);
    }
}
