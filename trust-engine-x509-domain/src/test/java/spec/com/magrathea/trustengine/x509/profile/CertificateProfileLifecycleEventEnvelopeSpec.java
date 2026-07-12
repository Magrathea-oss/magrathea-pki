package spec.com.magrathea.trustengine.x509.profile;

import com.magrathea.trustengine.x509.profile.CertificateProfileLifecycleEventEnvelope;
import com.magrathea.trustengine.x509.profile.CertificateProfileLifecycleEventType;
import com.magrathea.trustengine.x509.profile.CertificateProfileLifecycleState;
import com.magrathea.trustengine.x509.profile.CertificateProfileRegisteredPayload;

import java.lang.reflect.Modifier;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;

public class CertificateProfileLifecycleEventEnvelopeSpec extends CertificateProfileLifecycleEventEnvelopeSpecSupport {
    public void it_represents_a_registered_certificate_profile_as_an_immutable_typed_lifecycle_event() {
        String eventId = "event-profile-registered-2026-0001";
        String aggregateId = "x509-profile/tls-server-baseline";
        Instant occurredAt = Instant.parse("2026-01-15T10:15:30Z");
        String actor = "ra-operator@example.test";
        String causationId = "cmd-register-profile-2026-0001";
        String correlationId = "profile-onboarding-2026-0001";
        String schemaVersion = "certificate-profile-lifecycle-event.v1";
        String profileId = "x509-profile-v1-sha256-d40ed2a8c1f61164e3f540e7623608c9a8797a7ad1a657d4dffbb661cd1999ee";
        String profilePath = "profiles/x509/tls-server-baseline.yaml";
        String reason = "Initial registration for TLS server certificate issuance policy";

        shouldEqual(Arrays.asList(CertificateProfileLifecycleEventType.values()),
                List.of(CertificateProfileLifecycleEventType.CERTIFICATE_PROFILE_REGISTERED));
        shouldEqual(CertificateProfileLifecycleEventType.CERTIFICATE_PROFILE_REGISTERED.wireToken(),
                "CERTIFICATE_PROFILE_REGISTERED");

        CertificateProfileRegisteredPayload payload = new CertificateProfileRegisteredPayload(
                profileId, profilePath, CertificateProfileLifecycleState.draft, reason);
        CertificateProfileLifecycleEventEnvelope envelope = new CertificateProfileLifecycleEventEnvelope(
                eventId, aggregateId, 1L,
                CertificateProfileLifecycleEventType.CERTIFICATE_PROFILE_REGISTERED,
                occurredAt, actor, causationId, correlationId, schemaVersion, payload);

        shouldEqual(componentShape(CertificateProfileLifecycleEventEnvelope.class), List.of(
                "eventId:java.lang.String",
                "aggregateId:java.lang.String",
                "aggregateVersion:long",
                "eventType:com.magrathea.trustengine.x509.profile.CertificateProfileLifecycleEventType",
                "occurredAt:java.time.Instant",
                "actor:java.lang.String",
                "causationId:java.lang.String",
                "correlationId:java.lang.String",
                "schemaVersion:java.lang.String",
                "payload:com.magrathea.trustengine.x509.profile.CertificateProfileRegisteredPayload"));
        shouldEqual(componentShape(CertificateProfileRegisteredPayload.class), List.of(
                "profileId:java.lang.String",
                "profilePath:java.lang.String",
                "lifecycleState:com.magrathea.trustengine.x509.profile.CertificateProfileLifecycleState",
                "reason:java.lang.String"));
        shouldEqual(Modifier.isFinal(CertificateProfileLifecycleEventEnvelope.class.getModifiers()), true);
        shouldEqual(Modifier.isFinal(CertificateProfileRegisteredPayload.class.getModifiers()), true);

        shouldEqual(envelope.eventId(), eventId);
        shouldEqual(envelope.aggregateId(), aggregateId);
        shouldEqual(envelope.aggregateVersion(), 1L);
        shouldEqual(envelope.eventType(), CertificateProfileLifecycleEventType.CERTIFICATE_PROFILE_REGISTERED);
        shouldEqual(envelope.occurredAt(), occurredAt);
        shouldEqual(envelope.actor(), actor);
        shouldEqual(envelope.causationId(), causationId);
        shouldEqual(envelope.correlationId(), correlationId);
        shouldEqual(envelope.schemaVersion(), schemaVersion);
        shouldEqual(envelope.payload(), payload);
        shouldEqual(payload.profileId(), profileId);
        shouldEqual(payload.profilePath(), profilePath);
        shouldEqual(payload.lifecycleState(), CertificateProfileLifecycleState.draft);
        shouldEqual(payload.reason(), reason);

        shouldEqual(rejects(() -> new CertificateProfileRegisteredPayload(null, profilePath,
                CertificateProfileLifecycleState.draft, reason)), true);
        shouldEqual(rejects(() -> new CertificateProfileRegisteredPayload(profileId, null,
                CertificateProfileLifecycleState.draft, reason)), true);
        shouldEqual(rejects(() -> new CertificateProfileRegisteredPayload(profileId, profilePath, null, reason)), true);
        shouldEqual(rejects(() -> new CertificateProfileRegisteredPayload(profileId, profilePath,
                CertificateProfileLifecycleState.draft, null)), true);
        for (String blank : List.of("", " ", "\t")) {
            shouldEqual(rejects(() -> new CertificateProfileRegisteredPayload(blank, profilePath,
                    CertificateProfileLifecycleState.draft, reason)), true);
            shouldEqual(rejects(() -> new CertificateProfileRegisteredPayload(profileId, blank,
                    CertificateProfileLifecycleState.draft, reason)), true);
            shouldEqual(rejects(() -> new CertificateProfileRegisteredPayload(profileId, profilePath,
                    CertificateProfileLifecycleState.draft, blank)), true);
        }
        shouldEqual(new CertificateProfileRegisteredPayload(profileId, profilePath,
                CertificateProfileLifecycleState.draft, "  context retained  ").reason(), "  context retained  ");

        shouldEqual(rejects(() -> envelope(null, aggregateId, 1L,
                CertificateProfileLifecycleEventType.CERTIFICATE_PROFILE_REGISTERED, occurredAt, actor,
                causationId, correlationId, schemaVersion, payload)), true);
        shouldEqual(rejects(() -> envelope(eventId, null, 1L,
                CertificateProfileLifecycleEventType.CERTIFICATE_PROFILE_REGISTERED, occurredAt, actor,
                causationId, correlationId, schemaVersion, payload)), true);
        shouldEqual(rejects(() -> envelope(eventId, aggregateId, 1L, null, occurredAt, actor,
                causationId, correlationId, schemaVersion, payload)), true);
        shouldEqual(rejects(() -> envelope(eventId, aggregateId, 1L,
                CertificateProfileLifecycleEventType.CERTIFICATE_PROFILE_REGISTERED, null, actor,
                causationId, correlationId, schemaVersion, payload)), true);
        shouldEqual(rejects(() -> envelope(eventId, aggregateId, 1L,
                CertificateProfileLifecycleEventType.CERTIFICATE_PROFILE_REGISTERED, occurredAt, null,
                causationId, correlationId, schemaVersion, payload)), true);
        shouldEqual(rejects(() -> envelope(eventId, aggregateId, 1L,
                CertificateProfileLifecycleEventType.CERTIFICATE_PROFILE_REGISTERED, occurredAt, actor,
                null, correlationId, schemaVersion, payload)), true);
        shouldEqual(rejects(() -> envelope(eventId, aggregateId, 1L,
                CertificateProfileLifecycleEventType.CERTIFICATE_PROFILE_REGISTERED, occurredAt, actor,
                causationId, null, schemaVersion, payload)), true);
        shouldEqual(rejects(() -> envelope(eventId, aggregateId, 1L,
                CertificateProfileLifecycleEventType.CERTIFICATE_PROFILE_REGISTERED, occurredAt, actor,
                causationId, correlationId, null, payload)), true);
        shouldEqual(rejects(() -> envelope(eventId, aggregateId, 1L,
                CertificateProfileLifecycleEventType.CERTIFICATE_PROFILE_REGISTERED, occurredAt, actor,
                causationId, correlationId, schemaVersion, null)), true);
        for (long invalidVersion : List.of(0L, -1L)) {
            shouldEqual(rejects(() -> envelope(eventId, aggregateId, invalidVersion,
                    CertificateProfileLifecycleEventType.CERTIFICATE_PROFILE_REGISTERED, occurredAt, actor,
                    causationId, correlationId, schemaVersion, payload)), true);
        }
        for (String blank : List.of("", " ", "\t")) {
            shouldEqual(rejects(() -> envelope(blank, aggregateId, 1L,
                    CertificateProfileLifecycleEventType.CERTIFICATE_PROFILE_REGISTERED, occurredAt, actor,
                    causationId, correlationId, schemaVersion, payload)), true);
            shouldEqual(rejects(() -> envelope(eventId, blank, 1L,
                    CertificateProfileLifecycleEventType.CERTIFICATE_PROFILE_REGISTERED, occurredAt, actor,
                    causationId, correlationId, schemaVersion, payload)), true);
            shouldEqual(rejects(() -> envelope(eventId, aggregateId, 1L,
                    CertificateProfileLifecycleEventType.CERTIFICATE_PROFILE_REGISTERED, occurredAt, blank,
                    causationId, correlationId, schemaVersion, payload)), true);
            shouldEqual(rejects(() -> envelope(eventId, aggregateId, 1L,
                    CertificateProfileLifecycleEventType.CERTIFICATE_PROFILE_REGISTERED, occurredAt, actor,
                    blank, correlationId, schemaVersion, payload)), true);
            shouldEqual(rejects(() -> envelope(eventId, aggregateId, 1L,
                    CertificateProfileLifecycleEventType.CERTIFICATE_PROFILE_REGISTERED, occurredAt, actor,
                    causationId, blank, schemaVersion, payload)), true);
            shouldEqual(rejects(() -> envelope(eventId, aggregateId, 1L,
                    CertificateProfileLifecycleEventType.CERTIFICATE_PROFILE_REGISTERED, occurredAt, actor,
                    causationId, correlationId, blank, payload)), true);
        }
        shouldEqual(envelope(eventId, aggregateId, 1L,
                CertificateProfileLifecycleEventType.CERTIFICATE_PROFILE_REGISTERED, occurredAt,
                "  actor retained  ", causationId, correlationId, schemaVersion, payload).actor(),
                "  actor retained  ");
    }

    private static CertificateProfileLifecycleEventEnvelope envelope(
            String eventId, String aggregateId, long aggregateVersion,
            CertificateProfileLifecycleEventType eventType, Instant occurredAt, String actor,
            String causationId, String correlationId, String schemaVersion,
            CertificateProfileRegisteredPayload payload) {
        return new CertificateProfileLifecycleEventEnvelope(eventId, aggregateId, aggregateVersion, eventType,
                occurredAt, actor, causationId, correlationId, schemaVersion, payload);
    }

    private static List<String> componentShape(Class<?> type) {
        return Arrays.stream(type.getRecordComponents())
                .map(component -> component.getName() + ":" + component.getType().getName())
                .toList();
    }

    private static boolean rejects(Runnable construction) {
        try {
            construction.run();
            return false;
        } catch (NullPointerException | IllegalArgumentException expected) {
            return true;
        }
    }
}
