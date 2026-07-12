package com.magrathea.trustengine.apiadapter.lifecycle.x509;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.x509.profile.RegisterCertificateProfileLifecycleChangeCommand;
import com.magrathea.trustengine.application.x509.profile.RegisterCertificateProfileLifecycleChangeUseCase;
import com.magrathea.trustengine.x509.profile.CertificateProfileLifecycleEventEnvelope;
import com.magrathea.trustengine.x509.profile.CertificateProfileLifecycleEventType;
import com.magrathea.trustengine.x509.profile.CertificateProfileLifecycleState;
import com.magrathea.trustengine.x509.profile.CertificateProfileRegisteredPayload;
import io.cucumber.datatable.DataTable;
import io.cucumber.java.en.And;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.lang.reflect.RecordComponent;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

public class CertificateProfileLifecycleSteps {
    private static final Instant EXPECTED_OCCURRED_AT = Instant.parse("2026-01-15T10:15:30Z");

    private final RegisterCertificateProfileLifecycleChangeUseCase useCase;
    private String operator;
    private String aggregateId;
    private Map<String, String> envelopeInputs;
    private Map<String, String> payloadInputs;
    private CertificateProfileLifecycleEventEnvelope envelope;
    private CertificateProfileLifecycleEventEnvelope secondEnvelope;

    public CertificateProfileLifecycleSteps(RegisterCertificateProfileLifecycleChangeUseCase useCase) {
        this.useCase = useCase;
    }

    @Given("a Registration Authority Operator {string} is registering the lifecycle of certificate profile aggregate {string}")
    public void registrationActorAndAggregate(String operator, String aggregateId) {
        this.operator = operator;
        this.aggregateId = aggregateId;
    }

    @And("the lifecycle change has these envelope inputs:")
    public void lifecycleEnvelopeInputs(DataTable table) {
        envelopeInputs = table.asMap(String.class, String.class);
    }

    @And("the lifecycle change payload is:")
    public void lifecyclePayloadInputs(DataTable table) {
        payloadInputs = table.asMap(String.class, String.class);
    }

    @When("Magrathea records the certificate profile lifecycle change as an event envelope")
    public void registerLifecycleChange() {
        RegisterCertificateProfileLifecycleChangeCommand command = new RegisterCertificateProfileLifecycleChangeCommand(
                envelopeInputs.get("aggregateId"),
                Long.parseLong(envelopeInputs.get("aggregateVersion")),
                CertificateProfileLifecycleEventType.valueOf(envelopeInputs.get("eventType")),
                envelopeInputs.get("actor"),
                envelopeInputs.get("causationId"),
                envelopeInputs.get("correlationId"),
                envelopeInputs.get("schemaVersion"),
                payloadInputs.get("profileId"),
                payloadInputs.get("profilePath"),
                CertificateProfileLifecycleState.findByWireToken(payloadInputs.get("lifecycleState")).orElseThrow(),
                payloadInputs.get("reason"));
        envelope = useCase.register(command);
        secondEnvelope = useCase.register(command);
    }

    @Then("the event envelope contains these fields:")
    public void exactEnvelopeFields(DataTable ignoredExpectedFields) {
        assertEquals(List.of(
                "eventId", "aggregateId", "aggregateVersion", "eventType", "occurredAt", "actor",
                "causationId", "correlationId", "schemaVersion", "payload"),
                componentNames(CertificateProfileLifecycleEventEnvelope.class));
        assertEquals(10, ignoredExpectedFields.asMaps().size());
        assertFalse(envelope.eventId().isBlank());
        assertNotEquals(envelope.eventId(), secondEnvelope.eventId());
        assertEquals("x509-profile/tls-server-baseline", envelope.aggregateId());
        assertEquals(aggregateId, envelope.aggregateId());
        assertEquals(1L, envelope.aggregateVersion());
        assertEquals(CertificateProfileLifecycleEventType.CERTIFICATE_PROFILE_REGISTERED, envelope.eventType());
        assertEquals(EXPECTED_OCCURRED_AT, envelope.occurredAt());
        assertTrue(envelope.occurredAt().toString().endsWith("Z"));
        assertEquals("ra-operator@example.test", envelope.actor());
        assertEquals(operator, envelope.actor());
        assertEquals("cmd-register-profile-2026-0001", envelope.causationId());
        assertEquals("profile-onboarding-2026-0001", envelope.correlationId());
        assertEquals("certificate-profile-lifecycle-event.v1", envelope.schemaVersion());
        assertInstanceOf(CertificateProfileRegisteredPayload.class, envelope.payload());
    }

    @And("the payload includes the profile identifier, profile path, lifecycle state, and reason from the lifecycle change")
    public void exactTypedPayload() {
        CertificateProfileRegisteredPayload payload = envelope.payload();
        assertEquals(List.of("profileId", "profilePath", "lifecycleState", "reason"),
                componentNames(CertificateProfileRegisteredPayload.class));
        assertEquals(payloadInputs.get("profileId"), payload.profileId());
        assertEquals(payloadInputs.get("profilePath"), payload.profilePath());
        assertEquals(CertificateProfileLifecycleState.draft, payload.lifecycleState());
        assertEquals(payloadInputs.get("reason"), payload.reason());
    }

    @And("no envelope field is omitted, empty, or represented only as unstructured text")
    public void noOmittedOrUnstructuredFields() throws ReflectiveOperationException {
        for (RecordComponent component : CertificateProfileLifecycleEventEnvelope.class.getRecordComponents()) {
            Object value = component.getAccessor().invoke(envelope);
            assertNotNull(value, component.getName());
            if (value instanceof String text) {
                assertFalse(text.isBlank(), component.getName());
            }
        }
        assertEquals(CertificateProfileLifecycleEventType.class,
                CertificateProfileLifecycleEventEnvelope.class.getRecordComponents()[3].getType());
        assertEquals(Instant.class, CertificateProfileLifecycleEventEnvelope.class.getRecordComponents()[4].getType());
        assertEquals(CertificateProfileRegisteredPayload.class,
                CertificateProfileLifecycleEventEnvelope.class.getRecordComponents()[9].getType());
        assertEquals(CertificateProfileLifecycleState.class,
                CertificateProfileRegisteredPayload.class.getRecordComponents()[2].getType());
    }

    @And("the envelope does not assert persistence, stream placement, publication, projection, read-model availability, replay support, or runtime Git integration")
    public void envelopeHasNoInfrastructureClaims() {
        List<String> fields = componentNames(CertificateProfileLifecycleEventEnvelope.class);
        for (String excluded : List.of(
                "persistence", "stream", "publication", "projection", "readModel", "replay", "git")) {
            assertFalse(fields.contains(excluded));
        }
    }

    private static List<String> componentNames(Class<?> recordType) {
        return Arrays.stream(recordType.getRecordComponents()).map(RecordComponent::getName).toList();
    }
}
