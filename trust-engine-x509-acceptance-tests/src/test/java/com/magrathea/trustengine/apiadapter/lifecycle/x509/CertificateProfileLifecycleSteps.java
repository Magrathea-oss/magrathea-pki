package com.magrathea.trustengine.apiadapter.lifecycle.x509;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.x509.profile.CertificateProfileLifecycleEventEnvelope;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileLifecycleEventType;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileLifecycleStateTokenParserPort;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileRegisteredPayload;
import com.magrathea.trustengine.application.x509.profile.RegisterCertificateProfileLifecycleChangeCommand;
import com.magrathea.trustengine.application.x509.profile.RegisterCertificateProfileLifecycleChangeUseCase;
import com.magrathea.trustengine.x509.profile.CertificateProfileLifecycleState;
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
    private final CertificateProfileLifecycleStateTokenParserPort lifecycleStateTokenParser;
    private String operator;
    private String aggregateId;
    private Map<String, String> envelopeInputs;
    private Map<String, String> payloadInputs;
    private CertificateProfileLifecycleEventEnvelope envelope;
    private CertificateProfileLifecycleEventEnvelope secondEnvelope;
    private boolean constructionRejected;

    public CertificateProfileLifecycleSteps(
            RegisterCertificateProfileLifecycleChangeUseCase useCase,
            CertificateProfileLifecycleStateTokenParserPort lifecycleStateTokenParser) {
        this.useCase = useCase;
        this.lifecycleStateTokenParser = lifecycleStateTokenParser;
    }

    @When("the lifecycle event envelope field {string} has invalid value {string}")
    public void constructEnvelopeWithInvalidField(String field, String value) {
        CertificateProfileRegisteredPayload payload = validPayload();
        try {
            new CertificateProfileLifecycleEventEnvelope(
                    textValue(field, "eventId", value, "event-profile-registered-0001"),
                    textValue(field, "aggregateId", value, "profile-lifecycle-0001"),
                    field.equals("aggregateVersion") ? Long.parseLong(value) : 1L,
                    field.equals("eventType") ? null : CertificateProfileLifecycleEventType.CERTIFICATE_PROFILE_REGISTERED,
                    field.equals("occurredAt") ? null : EXPECTED_OCCURRED_AT,
                    textValue(field, "actor", value, "ra-operator@example.test"),
                    textValue(field, "causationId", value, "command-register-0001"),
                    textValue(field, "correlationId", value, "profile-onboarding-0001"),
                    textValue(field, "schemaVersion", value, "profile-lifecycle-event.v1"),
                    field.equals("payload") ? null : payload);
            constructionRejected = false;
        } catch (NullPointerException | IllegalArgumentException expected) {
            constructionRejected = true;
        }
    }

    @Then("lifecycle event envelope construction is rejected")
    public void lifecycleEventEnvelopeConstructionIsRejected() {
        assertTrue(constructionRejected);
    }

    @When("the registered-profile payload field {string} has invalid value {string}")
    public void constructPayloadWithInvalidField(String field, String value) {
        try {
            new CertificateProfileRegisteredPayload(
                    textValue(field, "profileId", value, "profile-identity-0001"),
                    textValue(field, "profilePath", value, "profiles/x509/server.yaml"),
                    field.equals("lifecycleState") ? null : CertificateProfileLifecycleState.draft,
                    textValue(field, "reason", value, "Initial registration"));
            constructionRejected = false;
        } catch (NullPointerException | IllegalArgumentException expected) {
            constructionRejected = true;
        }
    }

    @Then("registered-profile payload construction is rejected")
    public void registeredProfilePayloadConstructionIsRejected() {
        assertTrue(constructionRejected);
    }

    @When("Magrathea creates a lifecycle envelope preserving significant whitespace")
    public void createEnvelopePreservingWhitespace() {
        RegisterCertificateProfileLifecycleChangeCommand command = new RegisterCertificateProfileLifecycleChangeCommand(
                "profile-lifecycle-0001", 1L, CertificateProfileLifecycleEventType.CERTIFICATE_PROFILE_REGISTERED,
                "  ra-operator@example.test  ", "command-register-0001", "profile-onboarding-0001",
                "profile-lifecycle-event.v1", "profile-identity-0001", "profiles/x509/server.yaml",
                CertificateProfileLifecycleState.draft, "  Initial registration  ");
        envelope = useCase.register(command);
    }

    @Then("the event actor and payload reason preserve their supplied whitespace")
    public void eventMetadataPreservesWhitespace() {
        assertEquals("  ra-operator@example.test  ", envelope.actor());
        assertEquals("  Initial registration  ", envelope.payload().reason());
    }

    private static CertificateProfileRegisteredPayload validPayload() {
        return new CertificateProfileRegisteredPayload(
                "profile-identity-0001", "profiles/x509/server.yaml",
                CertificateProfileLifecycleState.draft, "Initial registration");
    }

    private static String textValue(String field, String selectedField, String value, String defaultValue) {
        if (!field.equals(selectedField)) {
            return defaultValue;
        }
        return switch (value) {
            case "null" -> null;
            case "blank" -> " ";
            case "empty" -> "";
            case "whitespace" -> "\t";
            default -> throw new IllegalArgumentException("Unsupported invalid text value: " + value);
        };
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
                lifecycleStateTokenParser.parse(payloadInputs.get("lifecycleState")).orElseThrow(),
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
        assertEquals("CERTIFICATE_PROFILE_REGISTERED", envelope.eventType().wireToken());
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
