package com.magrathea.trustengine.api.adapter;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import org.springframework.hateoas.Link;

/**
 * Reactive REST response DTO for a KMS key resource with HATEOAS links.
 *
 * <p>Traceability: UC-KMS-GENERATE, UC-KMS-LIST, UC-KMS-GET, UC-KMS-DESTROY,
 * UC-KMS-SIGN, UC-KMS-VERIFY-CONTENT.
 */
public record KeyResponse(
        String keyId,
        String algorithm,
        Set<String> usages,
        String label,
        String state,
        String origin,
        Instant createdAt,
        List<Link> links) {

    public static KeyResponse fromMetadata(KeyHandle keyHandle, KeyMetadata metadata, List<Link> links) {
        return new KeyResponse(
                keyHandle.token(),
                metadata.algorithm().wireToken(),
                metadata.usages().stream().map(KmsKeyUsage::wireToken).collect(
                        java.util.stream.Collectors.toSet()),
                metadata.label(),
                metadata.state().wireToken(),
                metadata.origin().wireToken(),
                metadata.createdAt(),
                List.copyOf(links));
    }

    public static KeyResponse fromKeyHandleAndMetadata(
            KeyHandle keyHandle,
            KeyMetadata metadata,
            List<Link> links) {
        return fromMetadata(keyHandle, metadata, links);
    }
}
