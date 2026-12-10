package com.magrathea.trustengine.infrastructure.x509.certificate.issuance.profile;

import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningProfileException;
import java.io.ByteArrayInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;
import java.util.Set;
import org.snakeyaml.engine.v2.api.LoadSettings;
import org.snakeyaml.engine.v2.api.lowlevel.Compose;
import org.snakeyaml.engine.v2.api.lowlevel.Parse;
import org.snakeyaml.engine.v2.events.NodeEvent;
import org.snakeyaml.engine.v2.exceptions.YamlEngineException;
import org.snakeyaml.engine.v2.nodes.MappingNode;
import org.snakeyaml.engine.v2.nodes.Node;
import org.snakeyaml.engine.v2.nodes.ScalarNode;
import org.snakeyaml.engine.v2.nodes.Tag;
import org.snakeyaml.engine.v2.schema.JsonSchema;

final class X509SignatureProfileYaml {
    private static final int MAX_BYTES = 4096;
    private static final LoadSettings SETTINGS = LoadSettings.builder().setSchema(new JsonSchema())
            .setCodePointLimit(MAX_BYTES).setMaxAliasesForCollections(0).build();

    static Map<String, String> read(byte[] document, Set<String> fieldsAllowed) {
        if (document.length == 0 || document.length > MAX_BYTES) throw invalid();
        try {
            requireFlatDocument(document);
            var root = new Compose(SETTINGS).composeInputStream(new ByteArrayInputStream(document))
                    .orElseThrow(X509SignatureProfileYaml::invalid);
            if (!(root instanceof MappingNode mapping) || !Tag.MAP.equals(mapping.getTag())) throw invalid();
            var fields = new HashMap<String, String>();
            for (var pair : mapping.getValue()) {
                String name = scalar(pair.getKeyNode());
                if (!fieldsAllowed.contains(name) || fields.putIfAbsent(name, scalar(pair.getValueNode())) != null) {
                    throw invalid();
                }
            }
            return fields;
        } catch (YamlEngineException exception) {
            throw invalid();
        }
    }

    static String revision(byte[] bytes) {
        try {
            return "sha256:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("Required SHA-256 digest unavailable", exception);
        }
    }

    private static void requireFlatDocument(byte[] document) {
        int mappings = 0;
        for (var event : new Parse(SETTINGS).parseInputStream(new ByteArrayInputStream(document))) {
            if (event instanceof NodeEvent node && node.getAnchor().isPresent()) throw invalid();
            switch (event.getEventId()) {
                case MappingStart -> {
                    if (++mappings != 1) throw invalid();
                }
                case Alias, SequenceStart -> throw invalid();
                default -> { }
            }
        }
    }

    private static String scalar(Node node) {
        if (!(node instanceof ScalarNode scalar) || !Tag.STR.equals(node.getTag())) throw invalid();
        return scalar.getValue();
    }

    private static IssuerSigningProfileException invalid() {
        return new IssuerSigningProfileException(IssuerSigningProfileException.Reason.INVALID_YAML);
    }
}
