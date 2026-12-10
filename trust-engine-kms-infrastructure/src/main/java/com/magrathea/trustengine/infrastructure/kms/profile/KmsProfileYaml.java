package com.magrathea.trustengine.infrastructure.kms.profile;

import java.io.ByteArrayInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Map;
import org.snakeyaml.engine.v2.api.Load;
import org.snakeyaml.engine.v2.api.LoadSettings;
import org.snakeyaml.engine.v2.api.lowlevel.Parse;
import org.snakeyaml.engine.v2.events.NodeEvent;
import org.snakeyaml.engine.v2.schema.JsonSchema;

final class KmsProfileYaml {
    private static final int MAX_BYTES = 4096;
    private static final LoadSettings SETTINGS = LoadSettings.builder().setSchema(new JsonSchema())
            .setCodePointLimit(MAX_BYTES).setAllowDuplicateKeys(false).setAllowRecursiveKeys(false)
            .setMaxAliasesForCollections(0).build();

    static Map<?, ?> read(byte[] document) {
        requireBoundedDocument(document);
        if (!(new Load(SETTINGS).loadFromInputStream(new ByteArrayInputStream(document)) instanceof Map<?, ?> fields)) {
            throw invalid();
        }
        return fields;
    }

    static String revision(byte[] bytes) {
        try {
            return "sha256:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("Required SHA-256 digest unavailable", exception);
        }
    }

    private static void requireBoundedDocument(byte[] document) {
        if (document.length == 0 || document.length > MAX_BYTES) throw invalid();
        int depth = 0;
        int documents = 0;
        for (var event : new Parse(SETTINGS).parseInputStream(new ByteArrayInputStream(document))) {
            if (event instanceof NodeEvent node && node.getAnchor().isPresent()) throw invalid();
            switch (event.getEventId()) {
                case MappingStart, SequenceStart -> {
                    if (++depth > 2) throw invalid();
                }
                case MappingEnd, SequenceEnd -> depth--;
                case Alias -> throw invalid();
                case DocumentStart -> {
                    if (++documents != 1) throw invalid();
                }
                default -> { }
            }
        }
    }
    private static IllegalArgumentException invalid() {
        return new IllegalArgumentException("Invalid YAML profile shape");
    }
}
