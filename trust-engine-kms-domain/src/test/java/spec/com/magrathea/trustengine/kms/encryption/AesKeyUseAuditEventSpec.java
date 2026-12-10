package spec.com.magrathea.trustengine.kms.encryption;

import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditEvent;
import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditEventType;
import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditOutcome;
import com.magrathea.trustengine.kms.encryption.InvalidAesKeyUseAuditEventException;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.policy.PolicyOperation;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.RecordComponent;
import java.lang.reflect.Type;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

public class AesKeyUseAuditEventSpec extends AesKeyUseAuditEventSpecSupport {
    private static final String INVALID_EVENT_MESSAGE =
            "AesKeyUseAuditEvent requires non-null fields, a nonblank caller identity, "
                    + "ENCRYPT or DECRYPT, and AES_256_GCM";

    /**
     * Accepted ADR 0013; REQ-KMS-ENCRYPTION-007 — features/kms/key-encryption.feature
     */
    public void it_preserves_one_canonical_secret_minimized_aes_terminal_key_use_event() {
        KeyHandle keyHandle = new KeyHandle("aes-key-e\u0301");
        String callerIdentity = "certificate-service-e\u0301";
        PolicyOperation policyOperation = PolicyOperation.ENCRYPT;
        KmsEncryptionScheme encryptionScheme = KmsEncryptionScheme.AES_256_GCM;
        Instant timestamp = Instant.parse("2026-07-17T10:15:30.123456789Z");

        shouldBeARecord();
        beConstructedWith(
                keyHandle,
                callerIdentity,
                policyOperation,
                encryptionScheme,
                timestamp);
        keyHandle().shouldReturn(keyHandle);
        callerIdentity().shouldReturn(callerIdentity);
        policyOperation().shouldReturn(policyOperation);
        encryptionScheme().shouldReturn(encryptionScheme);
        timestamp().shouldReturn(timestamp);
        type().shouldReturn(AesKeyUseAuditEventType.KEY_USED_FOR_ENCRYPT);
        outcome().shouldReturn(AesKeyUseAuditOutcome.SUCCESS);

        AesKeyUseAuditEvent encryptEvent = validEvent(
                keyHandle,
                callerIdentity,
                PolicyOperation.ENCRYPT,
                timestamp);
        AesKeyUseAuditEvent equivalentEvent = validEvent(
                new KeyHandle("aes-key-e\u0301"),
                callerIdentity,
                PolicyOperation.ENCRYPT,
                Instant.parse("2026-07-17T10:15:30.123456789Z"));
        AesKeyUseAuditEvent decryptEvent = validEvent(
                keyHandle,
                callerIdentity,
                PolicyOperation.DECRYPT,
                timestamp);

        shouldEqual(encryptEvent, equivalentEvent);
        shouldEqual(encryptEvent.hashCode(), equivalentEvent.hashCode());
        shouldEqual(encryptEvent.equals(decryptEvent), false);
        shouldEqual(encryptEvent.equals(validEvent(
                new KeyHandle("different-key"),
                callerIdentity,
                PolicyOperation.ENCRYPT,
                timestamp)), false);
        shouldEqual(encryptEvent.equals(validEvent(
                keyHandle,
                "different-caller",
                PolicyOperation.ENCRYPT,
                timestamp)), false);
        shouldEqual(encryptEvent.equals(validEvent(
                keyHandle,
                callerIdentity,
                PolicyOperation.ENCRYPT,
                timestamp.plusNanos(1))), false);
        shouldEqual(encryptEvent.timestamp(), timestamp);
        shouldEqual(encryptEvent.timestamp().getNano(), 123456789);
        shouldEqual(encryptEvent.type(), AesKeyUseAuditEventType.KEY_USED_FOR_ENCRYPT);
        shouldEqual(decryptEvent.type(), AesKeyUseAuditEventType.KEY_USED_FOR_DECRYPT);
        shouldEqual(encryptEvent.outcome(), AesKeyUseAuditOutcome.SUCCESS);
        shouldEqual(decryptEvent.outcome(), AesKeyUseAuditOutcome.SUCCESS);

        shouldEqual(
                Set.of(AesKeyUseAuditEventType.values()),
                Set.of(
                        AesKeyUseAuditEventType.KEY_USED_FOR_ENCRYPT,
                        AesKeyUseAuditEventType.KEY_USED_FOR_DECRYPT));
        shouldEqual(
                Set.of(AesKeyUseAuditOutcome.values()),
                Set.of(AesKeyUseAuditOutcome.SUCCESS));
        shouldEqual(AesKeyUseAuditEvent.class.getDeclaredClasses().length, 0);
        assertExactPublicSecretMinimizedShape();

        String maximumCallerIdentity = "é".repeat(256);
        shouldEqual(validEvent(
                keyHandle,
                maximumCallerIdentity,
                PolicyOperation.ENCRYPT,
                timestamp).callerIdentity(), maximumCallerIdentity);
        String unnormalizedCallerIdentity = "e\u0301";
        shouldEqual(validEvent(
                keyHandle,
                unnormalizedCallerIdentity,
                PolicyOperation.ENCRYPT,
                timestamp).callerIdentity(), unnormalizedCallerIdentity);
        shouldEqual(
                validEvent(keyHandle, "é", PolicyOperation.ENCRYPT, timestamp).equals(
                        validEvent(
                                keyHandle,
                                unnormalizedCallerIdentity,
                                PolicyOperation.ENCRYPT,
                                timestamp)),
                false);

        assertInvalid(null, callerIdentity, policyOperation, encryptionScheme, timestamp, null);
        assertInvalid(keyHandle, null, policyOperation, encryptionScheme, timestamp, null);
        assertInvalid(keyHandle, "", policyOperation, encryptionScheme, timestamp, null);
        assertInvalid(keyHandle, " \t\n", policyOperation, encryptionScheme, timestamp, " \t\n");
        assertInvalid(keyHandle, callerIdentity, null, encryptionScheme, timestamp, null);
        assertInvalid(
                keyHandle,
                callerIdentity,
                PolicyOperation.SIGN_CONTENT,
                encryptionScheme,
                timestamp,
                null);
        assertInvalid(
                keyHandle,
                callerIdentity,
                PolicyOperation.SIGN_PREHASHED,
                encryptionScheme,
                timestamp,
                null);
        assertInvalid(keyHandle, callerIdentity, policyOperation, null, timestamp, null);
        assertInvalid(keyHandle, callerIdentity, policyOperation, encryptionScheme, null, null);
    }

    /**
     * REQ-KMS-ENCRYPTION-007 — features/kms/key-encryption.feature
     */
    public void it_preserves_caller_identity_without_calculating_wire_byte_length() {
        KeyHandle keyHandle = new KeyHandle("aes-key");
        Instant timestamp = Instant.parse("2026-07-17T10:15:30.123456789Z");
        List<String> callerIdentities = List.of(
                "é".repeat(256),
                "é".repeat(256) + "a",
                "\uD800",
                "\uDC00",
                "\uDC00\uD800");

        for (String callerIdentity : callerIdentities) {
            AesKeyUseAuditEvent event;
            try {
                event = validEvent(
                        keyHandle, callerIdentity, PolicyOperation.ENCRYPT, timestamp);
            } catch (InvalidAesKeyUseAuditEventException rejectedEncodingConcern) {
                throw new AssertionError(
                        "AesKeyUseAuditEvent must not encode caller identity",
                        rejectedEncodingConcern);
            }
            shouldEqual(event.callerIdentity(), callerIdentity);
        }
    }

    private AesKeyUseAuditEvent validEvent(
            KeyHandle keyHandle,
            String callerIdentity,
            PolicyOperation policyOperation,
            Instant timestamp) {
        return new AesKeyUseAuditEvent(
                keyHandle,
                callerIdentity,
                policyOperation,
                KmsEncryptionScheme.AES_256_GCM,
                timestamp);
    }

    private void assertExactPublicSecretMinimizedShape() {
        RecordComponent[] components = AesKeyUseAuditEvent.class.getRecordComponents();
        shouldEqual(components.length, 5);
        shouldEqual(components[0].getName(), "keyHandle");
        shouldEqual(components[0].getType(), KeyHandle.class);
        shouldEqual(components[1].getName(), "callerIdentity");
        shouldEqual(components[1].getType(), String.class);
        shouldEqual(components[2].getName(), "policyOperation");
        shouldEqual(components[2].getType(), PolicyOperation.class);
        shouldEqual(components[3].getName(), "encryptionScheme");
        shouldEqual(components[3].getType(), KmsEncryptionScheme.class);
        shouldEqual(components[4].getName(), "timestamp");
        shouldEqual(components[4].getType(), Instant.class);
        shouldEqual(AesKeyUseAuditEvent.class.getDeclaredConstructors().length, 1);

        Set<String> publicMethodNames = Arrays.stream(
                        AesKeyUseAuditEvent.class.getDeclaredMethods())
                .filter(method -> Modifier.isPublic(method.getModifiers()))
                .map(Method::getName)
                .collect(Collectors.toSet());
        shouldEqual(
                publicMethodNames,
                Set.of(
                        "callerIdentity",
                        "encryptionScheme",
                        "equals",
                        "hashCode",
                        "keyHandle",
                        "outcome",
                        "policyOperation",
                        "timestamp",
                        "toString",
                        "type"));
        shouldEqual(AesKeyUseAuditEvent.class.getFields().length, 0);

        List<String> prohibitedFragments = List.of(
                "plaintext", "ciphertext", "envelope", "nonce", "tag", "secretkey",
                "keymaterial", "provider", "exception", "credential", "transport",
                "policyevaluationid", "signingoperationid", "operationid", "replayid");
        for (RecordComponent component : components) {
            assertPermittedApi(
                    component.getName(),
                    List.of(component.getGenericType()),
                    prohibitedFragments);
        }
        for (Field field : AesKeyUseAuditEvent.class.getDeclaredFields()) {
            assertPermittedApi(
                    field.getName(),
                    List.of(field.getGenericType()),
                    prohibitedFragments);
        }
        for (Method method : AesKeyUseAuditEvent.class.getDeclaredMethods()) {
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

    private void assertInvalid(
            KeyHandle keyHandle,
            String callerIdentity,
            PolicyOperation policyOperation,
            KmsEncryptionScheme encryptionScheme,
            Instant timestamp,
            String rejectedInput) {
        try {
            new AesKeyUseAuditEvent(
                    keyHandle,
                    callerIdentity,
                    policyOperation,
                    encryptionScheme,
                    timestamp);
            throw new AssertionError("Expected an invalid AES key-use audit event to be rejected");
        } catch (InvalidAesKeyUseAuditEventException invalidEvent) {
            shouldEqual(invalidEvent.code(), "INVALID_AES_KEY_USE_AUDIT_EVENT");
            shouldEqual(invalidEvent.getMessage(), INVALID_EVENT_MESSAGE);
            if (rejectedInput != null) {
                shouldEqual(invalidEvent.getMessage().contains(rejectedInput), false);
            }
        }
    }
}
