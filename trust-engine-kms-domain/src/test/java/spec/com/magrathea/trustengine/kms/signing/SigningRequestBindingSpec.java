package spec.com.magrathea.trustengine.kms.signing;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.signing.InvalidSigningRequestBindingException;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningOperationKind;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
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
        assertInvalidBinding(operationId, "a".repeat(513), keyHandle, operationKind, signingScheme, fingerprint);
        assertInvalidBinding(operationId, "é".repeat(257), keyHandle, operationKind, signingScheme, fingerprint);
        assertInvalidBinding(operationId, callerIdentity, null, operationKind, signingScheme, fingerprint);
        assertInvalidBinding(operationId, callerIdentity, keyHandle, null, signingScheme, fingerprint);
        assertInvalidBinding(operationId, callerIdentity, keyHandle, operationKind, null, fingerprint);
        assertInvalidBinding(operationId, callerIdentity, keyHandle, operationKind, signingScheme, null);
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
        byte[] bytes = new byte[32];
        bytes[0] = (byte) firstByte;
        return new SigningRequestFingerprint(bytes);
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
