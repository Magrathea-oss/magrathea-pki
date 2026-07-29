package com.magrathea.trustengine.kms.key.importing;

public interface KeyImportParserPort {
    KeyImportParseResult parse(byte[] keyMaterial);
}
