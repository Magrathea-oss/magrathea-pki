package com.magrathea.trustengine.application.kms.lifecycle;

import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import java.util.Set;
public record GenerateKeyCommand(
        String authenticatedCallerIdentity,
        KmsKeyAlgorithm algorithm,
        Set<KmsKeyUsage> usages,
        String label
) {
    public GenerateKeyCommand {
        usages = Set.copyOf(usages);
    }
}
