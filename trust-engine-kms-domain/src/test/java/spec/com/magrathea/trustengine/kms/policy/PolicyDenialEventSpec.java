package spec.com.magrathea.trustengine.kms.policy;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.policy.InvalidPolicyDenialEventException;
import com.magrathea.trustengine.kms.policy.PolicyAuditEventType;
import com.magrathea.trustengine.kms.policy.PolicyDenialEvent;
import com.magrathea.trustengine.kms.policy.PolicyDenialOutcome;
import com.magrathea.trustengine.kms.policy.PolicyEvaluationId;
import com.magrathea.trustengine.kms.policy.PolicyId;
import com.magrathea.trustengine.kms.policy.PolicyOperation;
import com.magrathea.trustengine.kms.policy.PolicyRuleId;
import com.magrathea.trustengine.kms.policy.PolicyVersion;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.RecordComponent;
import java.lang.reflect.Type;
import java.nio.ByteBuffer;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

public class PolicyDenialEventSpec extends PolicyDenialEventSpecSupport {
    private static final String INVALID_EVENT_MESSAGE =
            "PolicyDenialEvent requires non-null fields, a nonblank caller identity of at "
                    + "most 512 UTF-8 bytes, and 0 through 64 unique non-null denying rule IDs";

    /**
     * Accepted ADR 0012; REQ-KMS-KEY-AUDIT-004 — features/kms/key-audit.feature
     */
    public void it_preserves_one_canonical_secret_minimized_policy_denial_event() {
        PolicyEvaluationId policyEvaluationId =
                new PolicyEvaluationId("ZXZhbHVhdGlvbi0wMDAwMQ");
        KeyHandle keyHandle = new KeyHandle("a2V5LWhhbmRsZS0wMDAwMQ");
        String callerIdentity = "certificate-service";
        PolicyOperation policyOperation = PolicyOperation.SIGN_CONTENT;
        PolicyId policyId = new PolicyId("cG9saWN5LTAwMDAwMDAwMQ");
        PolicyVersion policyVersion = new PolicyVersion(1L);
        PolicyRuleId firstRuleId = new PolicyRuleId("cnVsZS1kZW55LS0wMDAwMQ");
        PolicyRuleId secondRuleId = new PolicyRuleId("cnVsZS1kZW55LS0wMDAwMg");
        List<PolicyRuleId> suppliedRuleIds =
                new ArrayList<>(List.of(secondRuleId, firstRuleId));
        Instant originalTimestamp = Instant.parse("2026-07-16T10:15:30.123456789Z");

        shouldBeARecord();
        beConstructedWith(
                policyEvaluationId,
                keyHandle,
                callerIdentity,
                policyOperation,
                policyId,
                policyVersion,
                suppliedRuleIds,
                originalTimestamp);
        policyEvaluationId().shouldReturn(policyEvaluationId);
        keyHandle().shouldReturn(keyHandle);
        callerIdentity().shouldReturn(callerIdentity);
        policyOperation().shouldReturn(policyOperation);
        policyId().shouldReturn(policyId);
        policyVersion().shouldReturn(policyVersion);
        denyingRuleIds().shouldReturn(List.of(firstRuleId, secondRuleId));
        originalTimestamp().shouldReturn(originalTimestamp);
        type().shouldReturn(PolicyAuditEventType.POLICY_DENIED_OPERATION);
        outcome().shouldReturn(PolicyDenialOutcome.DENIED);

        PolicyDenialEvent event = new PolicyDenialEvent(
                policyEvaluationId,
                keyHandle,
                callerIdentity,
                policyOperation,
                policyId,
                policyVersion,
                suppliedRuleIds,
                originalTimestamp);
        suppliedRuleIds.clear();
        shouldEqual(event.denyingRuleIds(), List.of(firstRuleId, secondRuleId));
        try {
            event.denyingRuleIds().add(firstRuleId);
            throw new AssertionError("Expected denying rule IDs to be unmodifiable");
        } catch (UnsupportedOperationException expected) {
            shouldEqual(event.denyingRuleIds(), List.of(firstRuleId, secondRuleId));
        }

        PolicyDenialEvent canonicalEquivalent = new PolicyDenialEvent(
                policyEvaluationId,
                keyHandle,
                callerIdentity,
                policyOperation,
                policyId,
                policyVersion,
                List.of(firstRuleId, secondRuleId),
                originalTimestamp);
        shouldEqual(event, canonicalEquivalent);
        shouldEqual(event.hashCode(), canonicalEquivalent.hashCode());
        shouldEqual(
                event.equals(validEvent(
                        callerIdentity,
                        List.of(firstRuleId, secondRuleId),
                        originalTimestamp.plusNanos(1))),
                false);
        shouldEqual(event.originalTimestamp(), originalTimestamp);
        shouldEqual(event.originalTimestamp().getNano(), 123456789);
        shouldEqual(event.type(), PolicyAuditEventType.POLICY_DENIED_OPERATION);
        shouldEqual(event.outcome(), PolicyDenialOutcome.DENIED);

        shouldEqual(
                Set.of(PolicyAuditEventType.values()),
                Set.of(PolicyAuditEventType.POLICY_DENIED_OPERATION));
        shouldEqual(
                Set.of(PolicyDenialOutcome.values()),
                Set.of(PolicyDenialOutcome.DENIED));
        shouldEqual(PolicyDenialEvent.class.getDeclaredClasses().length, 0);
        assertExactPublicSecretMinimizedShape();

        String maximumCallerIdentity = "é".repeat(256);
        shouldEqual(
                validEvent(maximumCallerIdentity, List.of(), originalTimestamp).callerIdentity(),
                maximumCallerIdentity);
        String unnormalizedCallerIdentity = "e\u0301";
        shouldEqual(
                validEvent(unnormalizedCallerIdentity, List.of(), originalTimestamp)
                        .callerIdentity(),
                unnormalizedCallerIdentity);
        shouldEqual(
                validEvent("é", List.of(), originalTimestamp)
                        .equals(validEvent(unnormalizedCallerIdentity, List.of(), originalTimestamp)),
                false);
        shouldEqual(
                validEvent("caller", ruleIds(64), originalTimestamp).denyingRuleIds().size(),
                64);

        assertInvalid(null, keyHandle, callerIdentity, policyOperation, policyId, policyVersion,
                List.of(), originalTimestamp, null);
        assertInvalid(policyEvaluationId, null, callerIdentity, policyOperation, policyId,
                policyVersion, List.of(), originalTimestamp, null);
        assertInvalid(policyEvaluationId, keyHandle, null, policyOperation, policyId, policyVersion,
                List.of(), originalTimestamp, null);
        assertInvalid(policyEvaluationId, keyHandle, "", policyOperation, policyId, policyVersion,
                List.of(), originalTimestamp, null);
        assertInvalid(policyEvaluationId, keyHandle, " \t\n", policyOperation, policyId,
                policyVersion, List.of(), originalTimestamp, " \t\n");
        assertInvalid(policyEvaluationId, keyHandle, maximumCallerIdentity + "a", policyOperation,
                policyId, policyVersion, List.of(), originalTimestamp,
                maximumCallerIdentity + "a");
        assertInvalid(policyEvaluationId, keyHandle, callerIdentity, null, policyId, policyVersion,
                List.of(), originalTimestamp, null);
        assertInvalid(policyEvaluationId, keyHandle, callerIdentity, policyOperation, null,
                policyVersion, List.of(), originalTimestamp, null);
        assertInvalid(policyEvaluationId, keyHandle, callerIdentity, policyOperation, policyId, null,
                List.of(), originalTimestamp, null);
        assertInvalid(policyEvaluationId, keyHandle, callerIdentity, policyOperation, policyId,
                policyVersion, null, originalTimestamp, null);
        ArrayList<PolicyRuleId> withNullRuleId = new ArrayList<>();
        withNullRuleId.add(null);
        assertInvalid(policyEvaluationId, keyHandle, callerIdentity, policyOperation, policyId,
                policyVersion, withNullRuleId, originalTimestamp, null);
        assertInvalid(policyEvaluationId, keyHandle, callerIdentity, policyOperation, policyId,
                policyVersion, List.of(firstRuleId, firstRuleId), originalTimestamp, null);
        assertInvalid(policyEvaluationId, keyHandle, callerIdentity, policyOperation, policyId,
                policyVersion, ruleIds(65), originalTimestamp, null);
        assertInvalid(policyEvaluationId, keyHandle, callerIdentity, policyOperation, policyId,
                policyVersion, List.of(), null, null);
    }

    /**
     * REQ-KMS-KEY-AUDIT-004 — features/kms/key-audit.feature
     */
    public void it_rejects_malformed_utf16_caller_identity_before_strict_utf8_sizing() {
        Instant originalTimestamp = Instant.parse("2026-07-16T10:15:30.123456789Z");
        String unpairedHighSurrogate = "\uD800";
        String unpairedLowSurrogate = "\uDC00";
        String reversedSurrogateSequence = "\uDC00\uD800";

        assertInvalidCallerIdentity(unpairedHighSurrogate, originalTimestamp);
        assertInvalidCallerIdentity(unpairedLowSurrogate, originalTimestamp);
        assertInvalidCallerIdentity(reversedSurrogateSequence, originalTimestamp);

        String maximumSupplementaryCallerIdentity = "\uD83D\uDE80".repeat(128);
        shouldEqual(
                validEvent(maximumSupplementaryCallerIdentity, List.of(), originalTimestamp)
                        .callerIdentity(),
                maximumSupplementaryCallerIdentity);
        assertInvalidCallerIdentity(maximumSupplementaryCallerIdentity + "a", originalTimestamp);
    }

    private void assertInvalidCallerIdentity(
            String callerIdentity,
            Instant originalTimestamp) {
        assertInvalid(
                new PolicyEvaluationId("ZXZhbHVhdGlvbi0wMDAwMQ"),
                new KeyHandle("a2V5LWhhbmRsZS0wMDAwMQ"),
                callerIdentity,
                PolicyOperation.SIGN_CONTENT,
                new PolicyId("cG9saWN5LTAwMDAwMDAwMQ"),
                new PolicyVersion(1L),
                List.of(),
                originalTimestamp,
                callerIdentity);
    }

    private PolicyDenialEvent validEvent(
            String callerIdentity,
            List<PolicyRuleId> denyingRuleIds,
            Instant originalTimestamp) {
        return new PolicyDenialEvent(
                new PolicyEvaluationId("ZXZhbHVhdGlvbi0wMDAwMQ"),
                new KeyHandle("a2V5LWhhbmRsZS0wMDAwMQ"),
                callerIdentity,
                PolicyOperation.SIGN_CONTENT,
                new PolicyId("cG9saWN5LTAwMDAwMDAwMQ"),
                new PolicyVersion(1L),
                denyingRuleIds,
                originalTimestamp);
    }

    private void assertExactPublicSecretMinimizedShape() {
        RecordComponent[] components = PolicyDenialEvent.class.getRecordComponents();
        shouldEqual(components.length, 8);
        shouldEqual(components[0].getName(), "policyEvaluationId");
        shouldEqual(components[0].getType(), PolicyEvaluationId.class);
        shouldEqual(components[1].getName(), "keyHandle");
        shouldEqual(components[1].getType(), KeyHandle.class);
        shouldEqual(components[2].getName(), "callerIdentity");
        shouldEqual(components[2].getType(), String.class);
        shouldEqual(components[3].getName(), "policyOperation");
        shouldEqual(components[3].getType(), PolicyOperation.class);
        shouldEqual(components[4].getName(), "policyId");
        shouldEqual(components[4].getType(), PolicyId.class);
        shouldEqual(components[5].getName(), "policyVersion");
        shouldEqual(components[5].getType(), PolicyVersion.class);
        shouldEqual(components[6].getName(), "denyingRuleIds");
        shouldEqual(
                components[6].getGenericType().getTypeName(),
                "java.util.List<com.magrathea.trustengine.kms.policy.PolicyRuleId>");
        shouldEqual(components[7].getName(), "originalTimestamp");
        shouldEqual(components[7].getType(), Instant.class);
        shouldEqual(PolicyDenialEvent.class.getDeclaredConstructors().length, 1);

        Set<String> publicMethodNames = Arrays.stream(PolicyDenialEvent.class.getDeclaredMethods())
                .filter(method -> Modifier.isPublic(method.getModifiers()))
                .map(Method::getName)
                .collect(Collectors.toSet());
        shouldEqual(
                publicMethodNames,
                Set.of(
                        "callerIdentity",
                        "denyingRuleIds",
                        "equals",
                        "hashCode",
                        "keyHandle",
                        "originalTimestamp",
                        "outcome",
                        "policyEvaluationId",
                        "policyId",
                        "policyOperation",
                        "policyVersion",
                        "toString",
                        "type"));
        shouldEqual(PolicyDenialEvent.class.getFields().length, 0);

        List<String> prohibitedFragments = List.of(
                "content", "digest", "plaintext", "ciphertext", "signature", "result",
                "keymaterial", "private", "secret", "seed", "credential", "token",
                "approval", "signingoperationid", "algorithm", "policyexpression", "ruletext",
                "parser", "configuration", "provider", "backend", "nativecode", "exception",
                "stacktrace", "transport", "network", "traceid", "spanid");
        for (RecordComponent component : components) {
            assertPermittedApi(
                    component.getName(), List.of(component.getGenericType()), prohibitedFragments);
        }
        for (Field field : PolicyDenialEvent.class.getDeclaredFields()) {
            assertPermittedApi(field.getName(), List.of(field.getGenericType()), prohibitedFragments);
        }
        for (Method method : PolicyDenialEvent.class.getDeclaredMethods()) {
            List<Type> apiTypes = new ArrayList<>();
            apiTypes.add(method.getGenericReturnType());
            apiTypes.addAll(List.of(method.getGenericParameterTypes()));
            assertPermittedApi(method.getName(), apiTypes, prohibitedFragments);
        }
    }

    private void assertPermittedApi(
            String name,
            List<Type> types,
            List<String> prohibitedFragments) {
        String apiText = name.toLowerCase();
        for (Type type : types) {
            apiText += " " + type.getTypeName().toLowerCase();
        }
        for (String prohibitedFragment : prohibitedFragments) {
            shouldEqual(apiText.contains(prohibitedFragment), false);
        }
    }

    private List<PolicyRuleId> ruleIds(int count) {
        List<PolicyRuleId> ids = new ArrayList<>();
        for (int index = 0; index < count; index++) {
            byte[] identifier = ByteBuffer.allocate(16).putLong(0L).putLong(index).array();
            String token = Base64.getUrlEncoder().withoutPadding().encodeToString(identifier);
            ids.add(new PolicyRuleId(token));
        }
        return ids;
    }

    private void assertInvalid(
            PolicyEvaluationId policyEvaluationId,
            KeyHandle keyHandle,
            String callerIdentity,
            PolicyOperation policyOperation,
            PolicyId policyId,
            PolicyVersion policyVersion,
            List<PolicyRuleId> denyingRuleIds,
            Instant originalTimestamp,
            String rejectedInput) {
        try {
            new PolicyDenialEvent(
                    policyEvaluationId,
                    keyHandle,
                    callerIdentity,
                    policyOperation,
                    policyId,
                    policyVersion,
                    denyingRuleIds,
                    originalTimestamp);
            throw new AssertionError("Expected an invalid policy denial event to be rejected");
        } catch (InvalidPolicyDenialEventException invalidEvent) {
            shouldEqual(invalidEvent.code(), "INVALID_POLICY_DENIAL_EVENT");
            shouldEqual(invalidEvent.getMessage(), INVALID_EVENT_MESSAGE);
            if (rejectedInput != null) {
                shouldEqual(invalidEvent.getMessage().contains(rejectedInput), false);
            }
        }
    }
}
