package com.magrathea.trustengine.kms.key.importing;

import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;

public sealed interface KeyImportParseResult {
    record Success(KmsKeyAlgorithm algorithm) implements KeyImportParseResult {}
    record Failure(KeyImportError error) implements KeyImportParseResult {}
}
