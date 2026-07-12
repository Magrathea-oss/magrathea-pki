package com.magrathea.trustengine.infrastructure.x509.profile;

import com.magrathea.trustengine.application.x509.profile.CertificateProfileAdmissionFailure;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileAdmissionFailureCode;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileAdmissionResult;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileYamlAdmissionPort;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileIdentity;
import com.magrathea.trustengine.x509.profile.ExtendedKeyUsage;
import com.magrathea.trustengine.x509.profile.KeyUsage;
import com.magrathea.trustengine.x509.profile.SubjectPublicKeyProfile;
import com.magrathea.trustengine.x509.profile.SubjectTemplate;
import com.magrathea.trustengine.x509.profile.ValidityDays;
import java.io.ByteArrayInputStream;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Predicate;
import org.snakeyaml.engine.v2.api.LoadSettings;
import org.snakeyaml.engine.v2.api.lowlevel.Compose;
import org.snakeyaml.engine.v2.api.lowlevel.Parse;
import org.snakeyaml.engine.v2.events.Event;
import org.snakeyaml.engine.v2.events.NodeEvent;
import org.snakeyaml.engine.v2.events.ScalarEvent;
import org.snakeyaml.engine.v2.nodes.MappingNode;
import org.snakeyaml.engine.v2.nodes.Node;
import org.snakeyaml.engine.v2.nodes.NodeTuple;
import org.snakeyaml.engine.v2.nodes.ScalarNode;
import org.snakeyaml.engine.v2.nodes.SequenceNode;
import org.snakeyaml.engine.v2.nodes.Tag;
import org.snakeyaml.engine.v2.schema.JsonSchema;

/**
 * SnakeYAML Engine 3.0.1 outbound adapter for bounded CertificateProfile YAML admission.
 *
 * <p>The event and composition passes receive fresh streams over the same retained byte array,
 * as required by ADR 0005.
 */
public final class SnakeYamlCertificateProfileAdmissionAdapter implements CertificateProfileYamlAdmissionPort {
    private static final int MAX_INPUT_BYTES = 64 * 1024;
    private static final int MAX_CODE_POINTS = 64 * 1024;
    private static final int MAX_DEPTH = 16;
    private static final int MAX_EVENTS = 1024;
    private static final int MAX_NODES = 1024;
    private static final int MAX_SEQUENCE_MEMBERS = 256;
    private static final int MAX_MAPPING_PAIRS = 128;
    private static final int MAX_SCALAR_CODE_POINTS = 16 * 1024;
    private static final Set<String> V1_FIELDS = Set.of(
            "subjectTemplate",
            "publicKeyAlgorithms",
            "validityDays",
            "keyUsages",
            "extendedKeyUsages",
            "basicConstraints");
    private static final Set<String> DUPLICATE_FREE_SET_FIELDS = Set.of(
            "publicKeyAlgorithms", "keyUsages", "extendedKeyUsages");

    private final LoadSettings settings = LoadSettings.builder()
            .setLabel("CertificateProfile v1")
            .setSchema(new JsonSchema())
            .setAllowDuplicateKeys(false)
            .setAllowRecursiveKeys(false)
            .setAllowNonScalarKeys(false)
            .setMaxAliasesForCollections(0)
            .setCodePointLimit(MAX_CODE_POINTS)
            .build();

    @Override
    public CertificateProfileAdmissionResult admit(byte[] retainedYamlBytes) {
        if (retainedYamlBytes.length > MAX_INPUT_BYTES) {
            return rejected(CertificateProfileAdmissionFailureCode.RESOURCE_LIMIT_EXCEEDED, "input");
        }

        try {
            preflight(retainedYamlBytes);
            Node root = new Compose(settings)
                    .composeInputStream(new ByteArrayInputStream(retainedYamlBytes))
                    .orElseThrow(() -> new AdmissionRejected(
                            CertificateProfileAdmissionFailureCode.INVALID_YAML, "document"));
            inspectComposedNode(root, 1, new NodeCounter());
            rejectUnknownTopLevelFields(root);
            rejectExplicitNulls(root);
            rejectDuplicateSetMembers(root);
            rejectUnknownEnumTokens(root);
            CertificateProfile certificateProfile = mapCertificateProfile(root);
            CertificateProfileIdentity identity = certificateProfile.identity();
            return CertificateProfileAdmissionResult.admitted(certificateProfile, identity);
        } catch (AdmissionRejected rejection) {
            return rejected(rejection.code, rejection.fieldName);
        } catch (RuntimeException parserFailure) {
            return rejected(CertificateProfileAdmissionFailureCode.INVALID_YAML, "document");
        }
    }

    private void preflight(byte[] retainedYamlBytes) {
        int eventCount = 0;
        int documentCount = 0;
        int depth = 0;
        for (Event event : new Parse(settings).parseInputStream(new ByteArrayInputStream(retainedYamlBytes))) {
            if (++eventCount > MAX_EVENTS) {
                throw new AdmissionRejected(CertificateProfileAdmissionFailureCode.RESOURCE_LIMIT_EXCEEDED, "events");
            }
            if (event instanceof NodeEvent nodeEvent && nodeEvent.getAnchor().isPresent()) {
                throw new AdmissionRejected(CertificateProfileAdmissionFailureCode.INVALID_YAML, "anchor");
            }
            if (event instanceof ScalarEvent scalar
                    && scalar.getValue().codePointCount(0, scalar.getValue().length()) > MAX_SCALAR_CODE_POINTS) {
                throw new AdmissionRejected(CertificateProfileAdmissionFailureCode.RESOURCE_LIMIT_EXCEEDED, "scalar");
            }
            switch (event.getEventId()) {
                case Alias -> throw new AdmissionRejected(CertificateProfileAdmissionFailureCode.INVALID_YAML, "alias");
                case DocumentStart -> documentCount++;
                case MappingStart, SequenceStart -> {
                    if (++depth > MAX_DEPTH) {
                        throw new AdmissionRejected(CertificateProfileAdmissionFailureCode.RESOURCE_LIMIT_EXCEEDED, "depth");
                    }
                }
                case MappingEnd, SequenceEnd -> depth--;
                default -> {
                }
            }
        }
        if (documentCount != 1) {
            throw new AdmissionRejected(CertificateProfileAdmissionFailureCode.INVALID_YAML, "document-count");
        }
    }

    private void inspectComposedNode(Node node, int depth, NodeCounter counter) {
        if (depth > MAX_DEPTH || ++counter.value > MAX_NODES) {
            throw new AdmissionRejected(CertificateProfileAdmissionFailureCode.RESOURCE_LIMIT_EXCEEDED, "structure");
        }
        if (node instanceof ScalarNode scalar) {
            if (scalar.getValue().codePointCount(0, scalar.getValue().length()) > MAX_SCALAR_CODE_POINTS) {
                throw new AdmissionRejected(CertificateProfileAdmissionFailureCode.RESOURCE_LIMIT_EXCEEDED, "scalar");
            }
        } else if (node instanceof SequenceNode sequence) {
            if (sequence.getValue().size() > MAX_SEQUENCE_MEMBERS) {
                throw new AdmissionRejected(CertificateProfileAdmissionFailureCode.RESOURCE_LIMIT_EXCEEDED, "sequence");
            }
            sequence.getValue().forEach(child -> inspectComposedNode(child, depth + 1, counter));
        } else if (node instanceof MappingNode mapping) {
            if (mapping.getValue().size() > MAX_MAPPING_PAIRS) {
                throw new AdmissionRejected(CertificateProfileAdmissionFailureCode.RESOURCE_LIMIT_EXCEEDED, "mapping");
            }
            Set<String> keys = new HashSet<>();
            for (NodeTuple pair : mapping.getValue()) {
                if (!(pair.getKeyNode() instanceof ScalarNode key)) {
                    throw new AdmissionRejected(CertificateProfileAdmissionFailureCode.INVALID_YAML, "mapping-key");
                }
                if (!keys.add(key.getValue())) {
                    throw new AdmissionRejected(
                            CertificateProfileAdmissionFailureCode.DUPLICATE_MAPPING_KEY, "mapping-key");
                }
                inspectComposedNode(key, depth + 1, counter);
                inspectComposedNode(pair.getValueNode(), depth + 1, counter);
            }
        }
    }

    private void rejectUnknownTopLevelFields(Node root) {
        if (!(root instanceof MappingNode mapping)) {
            throw new AdmissionRejected(CertificateProfileAdmissionFailureCode.INVALID_YAML, "document");
        }
        for (NodeTuple pair : mapping.getValue()) {
            if (!(pair.getKeyNode() instanceof ScalarNode key)) {
                throw new AdmissionRejected(CertificateProfileAdmissionFailureCode.INVALID_YAML, "field-name");
            }
            if (!V1_FIELDS.contains(key.getValue())) {
                throw new AdmissionRejected(CertificateProfileAdmissionFailureCode.UNKNOWN_FIELD, key.getValue());
            }
        }
    }

    private void rejectDuplicateSetMembers(Node root) {
        MappingNode profile = (MappingNode) root;
        for (NodeTuple pair : profile.getValue()) {
            String fieldName = ((ScalarNode) pair.getKeyNode()).getValue();
            if (!DUPLICATE_FREE_SET_FIELDS.contains(fieldName)
                    || !(pair.getValueNode() instanceof SequenceNode members)) {
                continue;
            }
            Set<String> identities = new HashSet<>();
            for (Node member : members.getValue()) {
                if (!(member instanceof ScalarNode scalar)) {
                    throw new AdmissionRejected(CertificateProfileAdmissionFailureCode.INVALID_YAML, fieldName);
                }
                if (!identities.add(scalar.getValue())) {
                    throw new AdmissionRejected(
                            CertificateProfileAdmissionFailureCode.DUPLICATE_SET_MEMBER,
                            fieldName + "[" + scalar.getValue() + "]");
                }
            }
        }
    }

    private void rejectUnknownEnumTokens(Node root) {
        MappingNode profile = (MappingNode) root;
        for (NodeTuple pair : profile.getValue()) {
            String fieldName = ((ScalarNode) pair.getKeyNode()).getValue();
            Predicate<String> knownToken = tokenFinder(fieldName);
            if (knownToken == null) {
                continue;
            }
            if (!(pair.getValueNode() instanceof SequenceNode members)) {
                throw new AdmissionRejected(CertificateProfileAdmissionFailureCode.INVALID_YAML, fieldName);
            }
            for (Node member : members.getValue()) {
                if (!(member instanceof ScalarNode scalar) || !Tag.STR.equals(member.getTag())) {
                    throw new AdmissionRejected(CertificateProfileAdmissionFailureCode.INVALID_YAML, fieldName);
                }
                if (!knownToken.test(scalar.getValue())) {
                    throw new AdmissionRejected(
                            CertificateProfileAdmissionFailureCode.UNKNOWN_ENUM_TOKEN,
                            fieldName + "[" + scalar.getValue() + "]");
                }
            }
        }
    }

    private Predicate<String> tokenFinder(String fieldName) {
        return switch (fieldName) {
            case "publicKeyAlgorithms" -> token -> SubjectPublicKeyProfile.findByWireToken(token).isPresent();
            case "keyUsages" -> token -> KeyUsage.findByWireToken(token).isPresent();
            case "extendedKeyUsages" -> token -> ExtendedKeyUsage.findByWireToken(token).isPresent();
            default -> null;
        };
    }

    private CertificateProfile mapCertificateProfile(Node root) {
        Map<String, Node> fields = fieldsOf((MappingNode) root);
        SubjectTemplate subjectTemplate = new SubjectTemplate(
                requiredScalar(fields, "subjectTemplate", Tag.STR).getValue());
        List<SubjectPublicKeyProfile> publicKeyAlgorithms = requiredEnumSequence(
                fields, "publicKeyAlgorithms", SubjectPublicKeyProfile::findByWireToken);
        ValidityDays validityDays = new ValidityDays(Integer.parseInt(
                requiredScalar(fields, "validityDays", Tag.INT).getValue()));
        List<KeyUsage> keyUsages = requiredEnumSequence(
                fields, "keyUsages", KeyUsage::findByWireToken);
        List<ExtendedKeyUsage> extendedKeyUsages = fields.containsKey("extendedKeyUsages")
                ? requiredEnumSequence(fields, "extendedKeyUsages", ExtendedKeyUsage::findByWireToken)
                : List.of();
        BasicConstraints basicConstraints = mapBasicConstraints(fields.get("basicConstraints"));
        return new CertificateProfile(
                subjectTemplate,
                publicKeyAlgorithms,
                validityDays,
                keyUsages,
                extendedKeyUsages,
                basicConstraints);
    }

    private Map<String, Node> fieldsOf(MappingNode mapping) {
        Map<String, Node> fields = new HashMap<>();
        for (NodeTuple pair : mapping.getValue()) {
            fields.put(((ScalarNode) pair.getKeyNode()).getValue(), pair.getValueNode());
        }
        return fields;
    }

    private ScalarNode requiredScalar(Map<String, Node> fields, String fieldName, Tag requiredTag) {
        Node value = fields.get(fieldName);
        if (!(value instanceof ScalarNode scalar) || !requiredTag.equals(value.getTag())) {
            throw new AdmissionRejected(CertificateProfileAdmissionFailureCode.INVALID_YAML, fieldName);
        }
        return scalar;
    }

    private <T> List<T> requiredEnumSequence(
            Map<String, Node> fields,
            String fieldName,
            Function<String, Optional<T>> finder) {
        Node value = fields.get(fieldName);
        if (!(value instanceof SequenceNode sequence) || !Tag.SEQ.equals(value.getTag())) {
            throw new AdmissionRejected(CertificateProfileAdmissionFailureCode.INVALID_YAML, fieldName);
        }
        return sequence.getValue().stream()
                .map(member -> mapEnumMember(fieldName, member, finder))
                .toList();
    }

    private <T> T mapEnumMember(
            String fieldName,
            Node member,
            Function<String, Optional<T>> finder) {
        if (!(member instanceof ScalarNode scalar) || !Tag.STR.equals(member.getTag())) {
            throw new AdmissionRejected(CertificateProfileAdmissionFailureCode.INVALID_YAML, fieldName);
        }
        return finder.apply(scalar.getValue()).orElseThrow(() -> new AdmissionRejected(
                CertificateProfileAdmissionFailureCode.UNKNOWN_ENUM_TOKEN,
                fieldName + "[" + scalar.getValue() + "]"));
    }

    private BasicConstraints mapBasicConstraints(Node value) {
        if (value == null) {
            return new BasicConstraints(false);
        }
        if (!(value instanceof MappingNode constraints) || !Tag.MAP.equals(value.getTag())) {
            throw new AdmissionRejected(CertificateProfileAdmissionFailureCode.INVALID_YAML, "basicConstraints");
        }
        Map<String, Node> fields = fieldsOf(constraints);
        for (String fieldName : fields.keySet()) {
            if (!fieldName.equals("ca")) {
                throw new AdmissionRejected(
                        CertificateProfileAdmissionFailureCode.UNKNOWN_FIELD,
                        "basicConstraints." + fieldName);
            }
        }
        if (!fields.containsKey("ca")) {
            return new BasicConstraints(false);
        }
        String certificateAuthority = requiredScalar(fields, "ca", Tag.BOOL).getValue();
        return new BasicConstraints(Boolean.parseBoolean(certificateAuthority));
    }

    private void rejectExplicitNulls(Node root) {
        MappingNode profile = (MappingNode) root;
        for (NodeTuple pair : profile.getValue()) {
            String fieldName = ((ScalarNode) pair.getKeyNode()).getValue();
            if ((fieldName.equals("subjectTemplate") || fieldName.equals("extendedKeyUsages"))
                    && Tag.NULL.equals(pair.getValueNode().getTag())) {
                throw new AdmissionRejected(CertificateProfileAdmissionFailureCode.EXPLICIT_NULL, fieldName);
            }
            if (fieldName.equals("basicConstraints") && pair.getValueNode() instanceof MappingNode constraints) {
                rejectExplicitNullCertificateAuthority(constraints);
            }
        }
    }

    private void rejectExplicitNullCertificateAuthority(MappingNode constraints) {
        for (NodeTuple pair : constraints.getValue()) {
            if (pair.getKeyNode() instanceof ScalarNode key
                    && key.getValue().equals("ca")
                    && Tag.NULL.equals(pair.getValueNode().getTag())) {
                throw new AdmissionRejected(
                        CertificateProfileAdmissionFailureCode.EXPLICIT_NULL, "basicConstraints.ca");
            }
        }
    }

    private CertificateProfileAdmissionResult rejected(
            CertificateProfileAdmissionFailureCode code, String fieldName) {
        return CertificateProfileAdmissionResult.rejected(new CertificateProfileAdmissionFailure(code, fieldName));
    }

    private static final class NodeCounter {
        private int value;
    }

    private static final class AdmissionRejected extends RuntimeException {
        private final CertificateProfileAdmissionFailureCode code;
        private final String fieldName;

        private AdmissionRejected(CertificateProfileAdmissionFailureCode code, String fieldName) {
            this.code = code;
            this.fieldName = fieldName;
        }
    }
}
