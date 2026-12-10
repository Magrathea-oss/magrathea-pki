package com.magrathea.trustengine.application.kms.key.importing;

public interface KeyImportParserPort {
    KeyImportParseResult parse(byte[] keyMaterial);
}
