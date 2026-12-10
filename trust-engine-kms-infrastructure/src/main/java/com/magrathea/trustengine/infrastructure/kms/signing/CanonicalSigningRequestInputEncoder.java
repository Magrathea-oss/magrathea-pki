package com.magrathea.trustengine.infrastructure.kms.signing;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningOperationKind;
import com.magrathea.trustengine.kms.signing.SigningScheme;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.util.Objects;

/** Encodes the versioned, length-prefixed signing request fingerprint preimage. */
final class CanonicalSigningRequestInputEncoder {
    private static final int MAX_CALLER_BYTES = 512;
    private static final int MAX_KEY_HANDLE_BYTES = 255;
    private static final byte[] DOMAIN = StrictSigningRequestTextEncoder.ascii(
            "MAG_AUDITED_SIGN_CONTENT_REQUEST_V1");

    // @TODO: replace with proper FORMAT parser/encoder
    byte[] encode(
            SigningOperationId operationId, String callerIdentity, KeyHandle keyHandle,
            KmsKeyAlgorithm algorithm, SigningOperationKind operationKind,
            SigningScheme signingScheme, byte[] content) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream output = new DataOutputStream(bytes)) {
            field(output, DOMAIN);
            field(output, StrictSigningRequestTextEncoder.ascii(operationId.token()));
            field(output, StrictSigningRequestTextEncoder.utf8(callerIdentity, MAX_CALLER_BYTES));
            field(output, StrictSigningRequestTextEncoder.utf8(keyHandle.token(), MAX_KEY_HANDLE_BYTES));
            field(output, StrictSigningRequestTextEncoder.ascii(algorithm.wireToken()));
            field(output, StrictSigningRequestTextEncoder.ascii(operationKind.wireToken()));
            field(output, StrictSigningRequestTextEncoder.ascii(signingScheme.wireToken()));
            field(output, Objects.requireNonNull(content, "content"));
        }
        return bytes.toByteArray();
    }

    private static void field(DataOutputStream output, byte[] value) throws IOException {
        output.writeInt(value.length);
        output.write(value);
    }
}
