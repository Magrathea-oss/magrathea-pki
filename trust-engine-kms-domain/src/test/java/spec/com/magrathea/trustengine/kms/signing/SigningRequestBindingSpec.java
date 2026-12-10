package spec.com.magrathea.trustengine.kms.signing;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.signing.InvalidSigningRequestBindingComparisonException;
import com.magrathea.trustengine.kms.signing.InvalidSigningRequestBindingException;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningOperationKind;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningRequestBindingRelation;
import com.magrathea.trustengine.kms.signing.SigningRequestFingerprint;
import com.magrathea.trustengine.kms.signing.SigningScheme;

import java.nio.charset.StandardCharsets;

public class SigningRequestBindingSpec extends SigningRequestBindingSpecSupport {
    /**
     * ADR 0011; REQ-KMS-KEY-AUDIT-002/007/008/009 — features/kms/key-audit.feature
     */
    public void it_composes_the_exact_complete_logical_audited_sign_content_identity() {
        SigningOperationId operationId = new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ");
        String callerIdentity = "certificate-service";
        KeyHandle keyHandle = new KeyHandle("KH-001");
        SigningOperationKind operationKind = SigningOperationKind.SIGN_CONTENT;
        SigningScheme signingScheme = SigningScheme.SHA_256_WITH_ECDSA;
        SigningRequestFingerprint fingerprint = fingerprintWithFirstByte(1);

        shouldBeARecord();
        beConstructedWith(
                operationId,
                callerIdentity,
                keyHandle,
                operationKind,
                signingScheme,
                fingerprint);
        operationId().shouldReturn(operationId);
        callerIdentity().shouldReturn(callerIdentity);
        keyHandle().shouldReturn(keyHandle);
        operationKind().shouldReturn(operationKind);
        signingScheme().shouldReturn(signingScheme);
        fingerprint().shouldReturn(fingerprint);

        SigningRequestBinding binding = binding(
                operationId, callerIdentity, keyHandle, operationKind, signingScheme, fingerprint);
        SigningRequestBinding sameBinding = binding(
                new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ"),
                callerIdentity,
                new KeyHandle("KH-001"),
                operationKind,
                signingScheme,
                fingerprintWithFirstByte(1));
        shouldEqual(binding, sameBinding);
        shouldEqual(binding.hashCode(), sameBinding.hashCode());

        shouldEqual(binding.equals(binding(
                new SigningOperationId("C2lnbmluZy1vcC0wMDAwMQ"),
                callerIdentity,
                keyHandle,
                operationKind,
                signingScheme,
                fingerprint)), false);
        shouldEqual(binding.equals(binding(
                operationId,
                " certificate-service ",
                keyHandle,
                operationKind,
                signingScheme,
                fingerprint)), false);
        shouldEqual(binding.equals(binding(
                operationId,
                callerIdentity,
                new KeyHandle("KH-002"),
                operationKind,
                signingScheme,
                fingerprint)), false);
        shouldEqual(binding.equals(binding(
                operationId,
                callerIdentity,
                keyHandle,
                operationKind,
                signingScheme,
                fingerprintWithFirstByte(2))), false);

        String maximumCallerIdentity = "é".repeat(256);
        shouldEqual(maximumCallerIdentity.getBytes(StandardCharsets.UTF_8).length, 512);
        shouldEqual(binding(
                operationId,
                maximumCallerIdentity,
                keyHandle,
                operationKind,
                signingScheme,
                fingerprint).callerIdentity(), maximumCallerIdentity);

        assertInvalidBinding(null, callerIdentity, keyHandle, operationKind, signingScheme, fingerprint);
        assertInvalidBinding(operationId, null, keyHandle, operationKind, signingScheme, fingerprint);
        assertInvalidBinding(operationId, "", keyHandle, operationKind, signingScheme, fingerprint);
        assertInvalidBinding(operationId, " \t\n", keyHandle, operationKind, signingScheme, fingerprint);
        assertInvalidBinding(operationId, callerIdentity, null, operationKind, signingScheme, fingerprint);
        assertInvalidBinding(operationId, callerIdentity, keyHandle, null, signingScheme, fingerprint);
        assertInvalidBinding(operationId, callerIdentity, keyHandle, operationKind, null, fingerprint);
        assertInvalidBinding(operationId, callerIdentity, keyHandle, operationKind, signingScheme, null);
    }

    public void it_keeps_the_wire_byte_bound_out_of_domain_signing_identity() {
        SigningOperationId operationId = new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ");
        KeyHandle keyHandle = new KeyHandle("KH-001");
        String oversizedCaller = "a".repeat(513);

        try {
            SigningRequestBinding.validateIdentity(
                    operationId,
                    oversizedCaller,
                    keyHandle,
                    SigningOperationKind.SIGN_CONTENT,
                    SigningScheme.SHA_256_WITH_ECDSA);
        } catch (InvalidSigningRequestBindingException rejectedByDomain) {
            throw new AssertionError(
                    "SigningRequestBinding must not enforce an infrastructure wire bound",
                    rejectedByDomain);
        }
        SigningRequestBinding binding = new SigningRequestBinding(
                operationId,
                oversizedCaller,
                keyHandle,
                SigningOperationKind.SIGN_CONTENT,
                SigningScheme.SHA_256_WITH_ECDSA,
                fingerprintWithFirstByte(1));
        shouldEqual(binding.callerIdentity(), oversizedCaller);
    }

    /**
     * ADR 0011; REQ-KMS-KEY-AUDIT-002/010 — features/kms/key-audit.feature
     */
    public void it_validates_identity_components_before_fingerprint_calculation() {
        SigningOperationId operationId = new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ");
        KeyHandle keyHandle = new KeyHandle("KH-001");
        SigningOperationKind operationKind = SigningOperationKind.SIGN_CONTENT;
        SigningScheme signingScheme = SigningScheme.SHA_256_WITH_ECDSA;

        SigningRequestBinding.validateIdentity(
                operationId, "certificate-service", keyHandle, operationKind, signingScheme);
        assertInvalidIdentity(
                operationId,
                "caller" + (char) 0xd800,
                keyHandle,
                operationKind,
                signingScheme);
    }

    /**
     * ADR 0011; REQ-KMS-KEY-AUDIT-008/009 — features/kms/key-audit.feature
     */
    public void it_classifies_the_exact_symmetric_relation_between_valid_request_bindings() {
        SigningOperationId operationId = new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ");
        SigningRequestBinding binding = binding(
                operationId,
                "certificate-service",
                new KeyHandle("KH-001"),
                SigningOperationKind.SIGN_CONTENT,
                SigningScheme.SHA_256_WITH_ECDSA,
                fingerprintWithFirstByte(1));
        SigningRequestBinding exactBinding = binding(
                new SigningOperationId("c2lnbmluZy1vcC0wMDAwMQ"),
                "certificate-service",
                new KeyHandle("KH-001"),
                SigningOperationKind.SIGN_CONTENT,
                SigningScheme.SHA_256_WITH_ECDSA,
                fingerprintWithFirstByte(1));
        SigningRequestBinding callerConflict = binding(
                operationId,
                " certificate-service ",
                new KeyHandle("KH-001"),
                SigningOperationKind.SIGN_CONTENT,
                SigningScheme.SHA_256_WITH_ECDSA,
                fingerprintWithFirstByte(1));
        SigningRequestBinding keyConflict = binding(
                operationId,
                "certificate-service",
                new KeyHandle("KH-002"),
                SigningOperationKind.SIGN_CONTENT,
                SigningScheme.SHA_256_WITH_ECDSA,
                fingerprintWithFirstByte(1));
        SigningRequestBinding fingerprintConflict = binding(
                operationId,
                "certificate-service",
                new KeyHandle("KH-001"),
                SigningOperationKind.SIGN_CONTENT,
                SigningScheme.SHA_256_WITH_ECDSA,
                fingerprintWithFirstByte(2));
        SigningRequestBinding differentOperation = binding(
                new SigningOperationId("c2lnbmluZy1vcC0wMDAwMg"),
                "another-service",
                new KeyHandle("KH-003"),
                SigningOperationKind.SIGN_CONTENT,
                SigningScheme.SHA_256_WITH_ECDSA,
                fingerprintWithFirstByte(3));

        assertSymmetricRelation(binding, exactBinding, SigningRequestBindingRelation.EXACT_MATCH);
        assertSymmetricRelation(binding, callerConflict, SigningRequestBindingRelation.OPERATION_ID_CONFLICT);
        assertSymmetricRelation(binding, keyConflict, SigningRequestBindingRelation.OPERATION_ID_CONFLICT);
        assertSymmetricRelation(binding, fingerprintConflict, SigningRequestBindingRelation.OPERATION_ID_CONFLICT);
        assertSymmetricRelation(binding, differentOperation, SigningRequestBindingRelation.DIFFERENT_OPERATION);

        try {
            binding.relationTo(null);
            throw new AssertionError("Expected null comparison to fail closed");
        } catch (InvalidSigningRequestBindingComparisonException invalidComparison) {
            shouldEqual(invalidComparison.code(), "INVALID_SIGNING_REQUEST_BINDING_COMPARISON");
            shouldEqual(
                    invalidComparison.getMessage(),
                    "SigningRequestBinding comparison requires a non-null binding");
            shouldEqual(invalidComparison.getMessage().contains(binding.operationId().token()), false);
            shouldEqual(invalidComparison.getMessage().contains(binding.callerIdentity()), false);
            shouldEqual(invalidComparison.getMessage().contains(binding.keyHandle().token()), false);
        }
    }

    private void assertInvalidIdentity(
            SigningOperationId operationId,
            String callerIdentity,
            KeyHandle keyHandle,
            SigningOperationKind operationKind,
            SigningScheme signingScheme) {
        try {
            SigningRequestBinding.validateIdentity(
                    operationId, callerIdentity, keyHandle, operationKind, signingScheme);
            throw new AssertionError("Expected an invalid signing identity to be rejected");
        } catch (InvalidSigningRequestBindingException invalidBinding) {
            shouldEqual(invalidBinding.code(), "INVALID_SIGNING_REQUEST_BINDING");
        }
    }

    private void assertSymmetricRelation(
            SigningRequestBinding left,
            SigningRequestBinding right,
            SigningRequestBindingRelation expectedRelation) {
        shouldEqual(left.relationTo(right), expectedRelation);
        shouldEqual(right.relationTo(left), expectedRelation);
    }

    private SigningRequestBinding binding(
            SigningOperationId operationId,
            String callerIdentity,
            KeyHandle keyHandle,
            SigningOperationKind operationKind,
            SigningScheme signingScheme,
            SigningRequestFingerprint fingerprint) {
        return new SigningRequestBinding(
                operationId,
                callerIdentity,
                keyHandle,
                operationKind,
                signingScheme,
                fingerprint);
    }

    private SigningRequestFingerprint fingerprintWithFirstByte(int firstByte) {
        return new SigningRequestFingerprint(
                ((long) firstByte & 0xffL) << 56, 0L, 0L, 0L);
    }

    private void assertInvalidBinding(
            SigningOperationId operationId,
            String callerIdentity,
            KeyHandle keyHandle,
            SigningOperationKind operationKind,
            SigningScheme signingScheme,
            SigningRequestFingerprint fingerprint) {
        try {
            binding(operationId, callerIdentity, keyHandle, operationKind, signingScheme, fingerprint);
            throw new AssertionError("Expected an invalid signing request binding to be rejected");
        } catch (InvalidSigningRequestBindingException invalidBinding) {
            shouldEqual(invalidBinding.code(), "INVALID_SIGNING_REQUEST_BINDING");
            shouldEqual(
                    invalidBinding.getMessage(),
                    "SigningRequestBinding requires non-null components and a nonblank caller identity of at most 512 UTF-8 bytes");
            if (callerIdentity != null && !callerIdentity.isEmpty()) {
                shouldEqual(invalidBinding.getMessage().contains(callerIdentity), false);
            }
        }
    }
}
