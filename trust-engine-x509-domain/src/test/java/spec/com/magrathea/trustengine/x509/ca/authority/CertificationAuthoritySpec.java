package spec.com.magrathea.trustengine.x509.ca.authority;

import com.magrathea.trustengine.x509.ca.authority.CertificationAuthority;
import com.magrathea.trustengine.x509.ca.authority.CaStatus;
import com.magrathea.trustengine.x509.ca.authority.CaEvent;
import com.magrathea.trustengine.x509.ca.authority.CaCreated;
import com.magrathea.trustengine.x509.ca.authority.CaStatusChanged;
import com.magrathea.trustengine.x509.ca.authority.CreateCaCommand;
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

    // --- Root CA factory ---

    public void it_creates_root_ca_with_valid_params() {
        CaId id = CaId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        int pathLength = 0;
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");

        beConstructedThrough("createRoot", id, keyRef, pathLength, createdAt);

        shouldEqual(subject().id(), id);
        shouldEqual(subject().signingKey(), keyRef);
        shouldEqual(subject().type(), CaType.ROOT);
        shouldEqual(subject().pathLength(), pathLength);
        shouldEqual(subject().status(), CaStatus.ACTIVE);
        shouldEqual(subject().createdAt(), createdAt);
    }

    public void it_rejects_null_ca_id_for_root() {
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");

        beConstructedThrough("createRoot", (CaId) null, keyRef, 0, createdAt);

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_null_signing_key_reference_for_root() {
        CaId id = CaId.random();
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");

        beConstructedThrough("createRoot", id, (SigningKeyReference) null, 0, createdAt);

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_null_created_at_for_root() {
        CaId id = CaId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");

        beConstructedThrough("createRoot", id, keyRef, 0, (Instant) null);

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_negative_path_length_for_root() {
        CaId id = CaId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");

        beConstructedThrough("createRoot", id, keyRef, -1, createdAt);

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_has_null_parent_ca_id_for_root() {
        CaId id = CaId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");

        beConstructedThrough("createRoot", id, keyRef, 0, createdAt);

        shouldEqual(subject().parentCaId(), (CaId) null);
    }

    // --- Intermediate CA factory ---

    public void it_creates_intermediate_ca_with_valid_params() {
        CaId id = CaId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-2");
        CaId parentId = CaId.random();
        int pathLength = 1;
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");

        beConstructedThrough("createIntermediate", id, keyRef, parentId, pathLength, createdAt);

        shouldEqual(subject().id(), id);
        shouldEqual(subject().signingKey(), keyRef);
        shouldEqual(subject().type(), CaType.INTERMEDIATE);
        shouldEqual(subject().parentCaId(), parentId);
        shouldEqual(subject().pathLength(), pathLength);
        shouldEqual(subject().status(), CaStatus.ACTIVE);
        shouldEqual(subject().createdAt(), createdAt);
    }

    public void it_rejects_null_parent_ca_id_for_intermediate() {
        CaId id = CaId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-2");
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");

        beConstructedThrough("createIntermediate", id, keyRef, (CaId) null, 1, createdAt);

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    // --- withStatus transitions ---

    public void it_transitions_status_with_withStatus() {
        CaId id = CaId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");

        beConstructedThrough("createRoot", id, keyRef, 0, createdAt);

        CertificationAuthority updated = subject().withStatus(CaStatus.SUSPENDED);

        shouldEqual(updated.status(), CaStatus.SUSPENDED);
        shouldEqual(updated.id(), id);
        shouldEqual(updated.signingKey(), keyRef);
    }

    public void it_rejects_null_status_in_withStatus() {
        CaId id = CaId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");

        beConstructedThrough("createRoot", id, keyRef, 0, createdAt);

        shouldThrow(IllegalArgumentException.class).during(() -> subject().withStatus(null));
    }

    // --- Identity-based equality ---

    public void it_does_not_match_different_instances_with_same_fields() {
        CaId id1 = CaId.random();
        CaId id2 = CaId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");

        CertificationAuthority ca1 = CertificationAuthority.createRoot(id1, keyRef, 0, createdAt);
        CertificationAuthority ca2 = CertificationAuthority.createRoot(id2, keyRef, 0, createdAt);

        shouldNotEqual(ca1, ca2);
    }

    public void it_matches_same_instance_with_identity() {
        CaId id = CaId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");

        CertificationAuthority ca = CertificationAuthority.createRoot(id, keyRef, 0, createdAt);

        shouldEqual(ca, ca);
    }

    // --- Event sourcing: fold ---

    public void it_folds_ca_created_from_null_to_valid_ca() {
        CaId id = CaId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        CaCreated event = new CaCreated(id, keyRef, CaType.ROOT, null, 0, createdAt);

        CertificationAuthority result = CertificationAuthority.fold(null, event);

        shouldEqual(result.id(), id);
        shouldEqual(result.signingKey(), keyRef);
        shouldEqual(result.type(), CaType.ROOT);
        shouldEqual(result.parentCaId(), (CaId) null);
        shouldEqual(result.pathLength(), 0);
        shouldEqual(result.status(), CaStatus.ACTIVE);
        shouldEqual(result.createdAt(), createdAt);
    }

    public void it_rejects_ca_created_on_non_null_state() {
        CaId id = CaId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        CaCreated event = new CaCreated(id, keyRef, CaType.ROOT, null, 0, createdAt);
        CertificationAuthority existing = CertificationAuthority.createRoot(id, keyRef, 0, createdAt);

        shouldThrow(IllegalArgumentException.class).during(() -> CertificationAuthority.fold(existing, event));
    }

    public void it_rejects_ca_status_changed_on_null_state() {
        CaId id = CaId.random();
        Instant changedAt = Instant.parse("2026-06-01T00:00:00Z");
        CaStatusChanged event = new CaStatusChanged(id, CaStatus.ACTIVE, CaStatus.SUSPENDED, changedAt);

        shouldThrow(IllegalArgumentException.class).during(() -> CertificationAuthority.fold(null, event));
    }

    public void it_folds_ca_status_changed_on_valid_ca() {
        CaId id = CaId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        CaCreated createEvent = new CaCreated(id, keyRef, CaType.ROOT, null, 0, createdAt);
        Instant changedAt = Instant.parse("2026-06-01T00:00:00Z");
        CaStatusChanged statusEvent = new CaStatusChanged(id, CaStatus.ACTIVE, CaStatus.SUSPENDED, changedAt);

        CertificationAuthority created = CertificationAuthority.fold(null, createEvent);
        CertificationAuthority result = CertificationAuthority.fold(created, statusEvent);

        shouldEqual(result.id(), id);
        shouldEqual(result.signingKey(), keyRef);
        shouldEqual(result.status(), CaStatus.SUSPENDED);
    }

    public void it_rejects_ca_status_changed_with_null_new_status() {
        CaId id = CaId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        CaCreated createEvent = new CaCreated(id, keyRef, CaType.ROOT, null, 0, createdAt);
        Instant changedAt = Instant.parse("2026-06-01T00:00:00Z");
        CaStatusChanged event = new CaStatusChanged(id, CaStatus.ACTIVE, null, changedAt);

        CertificationAuthority created = CertificationAuthority.fold(null, createEvent);

        shouldThrow(IllegalArgumentException.class).during(() -> CertificationAuthority.fold(created, event));
    }

    // --- Event sourcing: decide ---

    public void it_decides_create_ca_command_to_ca_created() {
        CaId id = CaId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        CreateCaCommand command = new CreateCaCommand(id, keyRef, CaType.ROOT, null, 0, createdAt);

        List<CaEvent> events = CertificationAuthority.decide(command);

        shouldEqual(events.size(), 1);
        shouldEqual(events.get(0) instanceof CaCreated, true);
        CaCreated created = (CaCreated) events.get(0);
        shouldEqual(created.id(), id);
        shouldEqual(created.signingKey(), keyRef);
        shouldEqual(created.type(), CaType.ROOT);
        shouldEqual(created.parentCaId(), (CaId) null);
        shouldEqual(created.pathLength(), 0);
        shouldEqual(created.createdAt(), createdAt);
    }

    public void it_rejects_decide_with_null_ca_id() {
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        CreateCaCommand command = new CreateCaCommand(null, keyRef, CaType.ROOT, null, 0, createdAt);

        shouldThrow(IllegalArgumentException.class).during(() -> CertificationAuthority.decide(command));
    }

    public void it_rejects_decide_with_null_signing_key_reference() {
        CaId id = CaId.random();
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        CreateCaCommand command = new CreateCaCommand(id, null, CaType.ROOT, null, 0, createdAt);

        shouldThrow(IllegalArgumentException.class).during(() -> CertificationAuthority.decide(command));
    }

    public void it_rejects_decide_with_negative_path_length() {
        CaId id = CaId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        CreateCaCommand command = new CreateCaCommand(id, keyRef, CaType.ROOT, null, -1, createdAt);

        shouldThrow(IllegalArgumentException.class).during(() -> CertificationAuthority.decide(command));
    }

    public void it_rejects_decide_with_type_parent_mismatch() {
        CaId id = CaId.random();
        CaId parentId = CaId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        CreateCaCommand command = new CreateCaCommand(id, keyRef, CaType.ROOT, parentId, 0, createdAt);

        shouldThrow(IllegalArgumentException.class).during(() -> CertificationAuthority.decide(command));
    }

    public void it_replays_events_to_reconstruct_ca() {
        CaId id = CaId.random();
        SigningKeyReference keyRef = new SigningKeyReference("kms-key-1");
        Instant createdAt = Instant.parse("2026-01-01T00:00:00Z");
        Instant changedAt = Instant.parse("2026-06-01T00:00:00Z");

        CaCreated created = new CaCreated(id, keyRef, CaType.ROOT, null, 0, createdAt);
        CaStatusChanged changed = new CaStatusChanged(id, CaStatus.ACTIVE, CaStatus.SUSPENDED, changedAt);

        CertificationAuthority state = CertificationAuthority.fold(null, created);
        state = CertificationAuthority.fold(state, changed);

        shouldEqual(state.id(), id);
        shouldEqual(state.signingKey(), keyRef);
        shouldEqual(state.status(), CaStatus.SUSPENDED);
        shouldEqual(state.createdAt(), createdAt);
    }
}
