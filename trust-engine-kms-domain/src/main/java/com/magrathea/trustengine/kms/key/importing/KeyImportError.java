package com.magrathea.trustengine.kms.key.importing;

public sealed interface KeyImportError {
    record UnsupportedKeyAlgorithm(String algorithmName) implements KeyImportError {}
    record MalformedKeyStructure(String detail) implements KeyImportError {}
}
