package com.magrathea.trustengine.infrastructure.kms.custody.encrypted;

import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;
import tools.jackson.databind.json.JsonMapper;

/** Current-state evidence and PKCS#8 material inside one authenticated envelope. */
record EncryptedSigningKeyRecord(String algorithm, List<String> usages, String label, String lifecycle, String origin,
        String createdAt, byte[] publicKey, byte[] privateKey) implements AutoCloseable {
    private static final JsonMapper MAPPER = JsonMapper.builder().build();

    static EncryptedSigningKeyRecord from(KeyMetadata metadata, byte[] publicKey, byte[] privateKey) {
        return new EncryptedSigningKeyRecord(metadata.algorithm().wireToken(),
                metadata.usages().stream().map(KmsKeyUsage::wireToken).sorted().toList(), metadata.label(),
                metadata.state().wireToken(), metadata.origin().wireToken(), metadata.createdAt().toString(),
                publicKey, privateKey);
    }

    static EncryptedSigningKeyRecord decode(byte[] plaintext) {
        return MAPPER.readValue(plaintext, EncryptedSigningKeyRecord.class);
    }

    byte[] encode() { return MAPPER.writeValueAsBytes(this); }

    KeyMetadata metadata() {
        return new KeyMetadata(KmsKeyAlgorithm.findByWireToken(algorithm).orElseThrow(),
                usages.stream().map(token -> KmsKeyUsage.findByWireToken(token).orElseThrow()).collect(Collectors.toSet()),
                label, KeyLifecycleState.findByWireToken(lifecycle).orElseThrow(),
                KeyOrigin.findByWireToken(origin).orElseThrow(), Instant.parse(createdAt));
    }

    @Override public void close() { Arrays.fill(privateKey, (byte) 0); }
}
