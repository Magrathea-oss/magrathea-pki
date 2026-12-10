package com.magrathea.trustengine.infrastructure.x509.profile;

import com.magrathea.trustengine.application.x509.profile.CertificateProfileAdmissionFailure;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileAdmissionFailureCode;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileAdmissionResult;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileEncoderPort;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileIdentity;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileIdentityPort;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileRepositoryPort;
import com.magrathea.trustengine.application.x509.profile.CertificateProfileYamlAdmissionPort;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.profile.ExtendedKeyUsage;
import com.magrathea.trustengine.x509.profile.KeyUsage;
import com.magrathea.trustengine.x509.profile.SubjectPublicKeyProfile;
import com.magrathea.trustengine.x509.profile.SubjectTemplate;
import com.magrathea.trustengine.x509.profile.ValidityDays;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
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
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * SnakeYAML Engine 3.0.1 YAML-backed repository for {@link CertificateProfile} loading.
 *
 * <p>Loads certificate profiles from YAML resources on construction and serves them
 * via the {@link CertificateProfileRepositoryPort} interface. Each YAML resource is
 * strictly validated — rejected resources are skipped with logged warnings.
 *
 * <p>Implements the repository pattern: loads profiles from YAML files and provides
 * read-only access by ID or full listing.
 */
public final class SnakeYamlCertificateProfileAdmissionAdapter implements CertificateProfileRepositoryPort, CertificateProfileYamlAdmissionPort {
    private static final int MAX_INPUT_BYTES = 64 * 1024;
    private static final int MAX_SUBJECT_TEMPLATE_UTF8_BYTES = 1024;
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

    private final Map<CertificateProfileId, CertificateProfile> profiles = new ConcurrentHashMap<>();
    private final CertificateProfileEncoderPort encoderPort;
    private final CertificateProfileIdentityPort identityPort;

    /**
     * Constructs a repository that loads certificate profiles from the given classpath
     * YAML resources. Each resource is strictly validated; invalid resources are skipped.
     *
     * @param encoderPort       the canonical-JSON encoder port
     * @param identityPort      the infrastructure identity-derivation port
     * @param yamlResourcePaths classpath paths to YAML profile definition files
     */
    public SnakeYamlCertificateProfileAdmissionAdapter(
            CertificateProfileEncoderPort encoderPort,
            CertificateProfileIdentityPort identityPort,
            String... yamlResourcePaths) {
        this.encoderPort = Objects.requireNonNull(encoderPort, "encoderPort must not be null");
        this.identityPort = Objects.requireNonNull(identityPort, "identityPort must not be null");
        for (String path : yamlResourcePaths) {
            try {
                byte[] yamlBytes = loadResource(path);
                CertificateProfile profile = parseYaml(yamlBytes);
                CertificateProfileId profileId = identityOf(profile).certificateProfileId();
                profiles.put(profileId, profile);
            } catch (RuntimeException e) {
                // Log and skip invalid YAML resources
                System.Logger logger = System.getLogger(getClass().getName());
                logger.log(System.Logger.Level.WARNING,
                        "Skipping invalid YAML resource: " + path + " — " + e.getMessage());
            }
        }
    }


    @Override
    public Mono<CertificateProfile> findById(CertificateProfileId profileId) {
        return Mono.justOrEmpty(profiles.get(profileId));
    }

    @Override
    public Flux<CertificateProfile> findAll() {
        return Flux.fromIterable(List.copyOf(profiles.values()));
    }

    /**
     * Adds a profile directly from parsed YAML bytes. Used for programmatic loading.
     *
     * @param yamlBytes the YAML bytes to parse and store
     * @return the parsed certificate profile
     * @throws IllegalArgumentException if YAML parsing fails
     */
    @Override
    public CertificateProfileAdmissionResult admit(byte[] yamlBytes) {
        try {
            CertificateProfile profile = parseYaml(yamlBytes);
            String canonicalJson = encoderPort.encodeCanonicalJson(profile);
            CertificateProfileIdentity identity = identityPort.derive(canonicalJson);
            return CertificateProfileAdmissionResult.admitted(
                    profile, encoderPort, identityPort, canonicalJson, identity);
        } catch (RuntimeException e) {
            String message = e.getMessage();
            CertificateProfileAdmissionFailureCode code = mapFailureCode(message);
            String fieldName = extractFieldName(message);
            return CertificateProfileAdmissionResult.rejected(
                    new CertificateProfileAdmissionFailure(code, fieldName));
        }
    }

    public CertificateProfile addFromYaml(byte[] yamlBytes) {
        CertificateProfile profile = parseYaml(yamlBytes);
        CertificateProfileId profileId = identityOf(profile).certificateProfileId();
        profiles.put(profileId, profile);
        return profile;
    }

    private CertificateProfileIdentity identityOf(CertificateProfile profile) {
        return identityPort.derive(encoderPort.encodeCanonicalJson(profile));
    }

    private static CertificateProfileAdmissionFailureCode mapFailureCode(String message) {
        if (message == null) return CertificateProfileAdmissionFailureCode.INVALID_YAML;
        if (message.contains("Unknown field")) return CertificateProfileAdmissionFailureCode.UNKNOWN_FIELD;
        if (message.contains("Explicit null")) return CertificateProfileAdmissionFailureCode.EXPLICIT_NULL;
        if (message.contains("Duplicate mapping key")) return CertificateProfileAdmissionFailureCode.DUPLICATE_MAPPING_KEY;
        if (message.contains("Duplicate set member")) return CertificateProfileAdmissionFailureCode.DUPLICATE_SET_MEMBER;
        if (message.contains("Unknown enum token")) return CertificateProfileAdmissionFailureCode.UNKNOWN_ENUM_TOKEN;
        if (message.contains("Anchor") || message.contains("Alias")) return CertificateProfileAdmissionFailureCode.INVALID_YAML;
        if (message.contains("Resource limit")) return CertificateProfileAdmissionFailureCode.RESOURCE_LIMIT_EXCEEDED;
        return CertificateProfileAdmissionFailureCode.INVALID_YAML;
    }

    private static String extractFieldName(String message) {
        if (message == null) return "";
        // Extract field name from messages like "Unknown field: subjectTemplate"
        int colonIdx = message.indexOf(": ");
        if (colonIdx > 0 && message.contains("Unknown field")) {
            return message.substring(colonIdx + 2).trim();
        }
        if (message.contains("Explicit null")) {
            int idx = message.indexOf(": ");
            return idx > 0 ? message.substring(idx + 2).trim() : "";
        }
        if (message.contains("Duplicate set member")) {
            return ""; // field name is embedded in the message but we return empty for simplicity
        }
        return "";
    }

    private byte[] loadResource(String path) {
        InputStream resource = getClass().getClassLoader().getResourceAsStream(path);
        if (resource == null) {
            throw new IllegalArgumentException("YAML resource not found: " + path);
        }
        try {
            byte[] bytes = resource.readAllBytes();
            if (bytes.length > MAX_INPUT_BYTES) {
                throw new IllegalArgumentException("Resource exceeds max input size: " + path);
            }
            return bytes;
        } catch (java.io.IOException e) {
            throw new RuntimeException("Failed to read YAML resource: " + path, e);
        }
    }

    private CertificateProfile parseYaml(byte[] retainedYamlBytes) {
        preflight(retainedYamlBytes);
        Node root = new Compose(settings)
                .composeInputStream(new ByteArrayInputStream(retainedYamlBytes))
                .orElseThrow(() -> new ParseException("Invalid YAML document"));
        inspectComposedNode(root, 1, new NodeCounter());
        rejectUnknownTopLevelFields(root);
        rejectExplicitNulls(root);
        rejectDuplicateSetMembers(root);
        rejectUnknownEnumTokens(root);
        return mapCertificateProfile(root);
    }

    private void preflight(byte[] retainedYamlBytes) {
        int eventCount = 0;
        int documentCount = 0;
        int depth = 0;
        for (Event event : new Parse(settings).parseInputStream(new ByteArrayInputStream(retainedYamlBytes))) {
            if (++eventCount > MAX_EVENTS) {
                throw new ParseException("Resource limit exceeded: events");
            }
            if (event instanceof NodeEvent nodeEvent && nodeEvent.getAnchor().isPresent()) {
                throw new ParseException("Anchor not allowed");
            }
            if (event instanceof ScalarEvent scalar
                    && scalar.getValue().codePointCount(0, scalar.getValue().length()) > MAX_SCALAR_CODE_POINTS) {
                throw new ParseException("Resource limit exceeded: scalar");
            }
            switch (event.getEventId()) {
                case Alias -> throw new ParseException("Alias not allowed");
                case DocumentStart -> documentCount++;
                case MappingStart, SequenceStart -> {
                    if (++depth > MAX_DEPTH) {
                        throw new ParseException("Resource limit exceeded: depth");
                    }
                }
                case MappingEnd, SequenceEnd -> depth--;
                default -> {
                }
            }
        }
        if (documentCount != 1) {
            throw new ParseException("Single document required");
        }
    }

    private void inspectComposedNode(Node node, int depth, NodeCounter counter) {
        if (depth > MAX_DEPTH || ++counter.value > MAX_NODES) {
            throw new ParseException("Resource limit exceeded: structure");
        }
        if (node instanceof ScalarNode scalar) {
            if (scalar.getValue().codePointCount(0, scalar.getValue().length()) > MAX_SCALAR_CODE_POINTS) {
                throw new ParseException("Resource limit exceeded: scalar");
            }
        } else if (node instanceof SequenceNode sequence) {
            if (sequence.getValue().size() > MAX_SEQUENCE_MEMBERS) {
                throw new ParseException("Resource limit exceeded: sequence");
            }
            sequence.getValue().forEach(child -> inspectComposedNode(child, depth + 1, counter));
        } else if (node instanceof MappingNode mapping) {
            if (mapping.getValue().size() > MAX_MAPPING_PAIRS) {
                throw new ParseException("Resource limit exceeded: mapping");
            }
            Set<String> keys = new HashSet<>();
            for (NodeTuple pair : mapping.getValue()) {
                if (!(pair.getKeyNode() instanceof ScalarNode key)) {
                    throw new ParseException("Mapping key must be scalar");
                }
                if (!keys.add(key.getValue())) {
                    throw new ParseException("Duplicate mapping key");
                }
                inspectComposedNode(key, depth + 1, counter);
                inspectComposedNode(pair.getValueNode(), depth + 1, counter);
            }
        }
    }

    private void rejectUnknownTopLevelFields(Node root) {
        if (!(root instanceof MappingNode mapping)) {
            throw new ParseException("Document must be a mapping");
        }
        for (NodeTuple pair : mapping.getValue()) {
            if (!(pair.getKeyNode() instanceof ScalarNode key)) {
                throw new ParseException("Field name must be scalar");
            }
            if (!V1_FIELDS.contains(key.getValue())) {
                throw new ParseException("Unknown field: " + key.getValue());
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
                    throw new ParseException("Invalid YAML: " + fieldName);
                }
                if (!identities.add(scalar.getValue())) {
                    throw new ParseException(
                            "Duplicate set member: " + fieldName + "[" + scalar.getValue() + "]");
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
                throw new ParseException("Invalid YAML: " + fieldName);
            }
            for (Node member : members.getValue()) {
                if (!(member instanceof ScalarNode scalar) || !Tag.STR.equals(member.getTag())) {
                    throw new ParseException("Invalid YAML: " + fieldName);
                }
                if (!knownToken.test(scalar.getValue())) {
                    throw new ParseException(
                            "Unknown enum token: " + fieldName + "[" + scalar.getValue() + "]");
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
        validateSubjectTemplateUtf8Length(subjectTemplate);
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

    private void validateSubjectTemplateUtf8Length(SubjectTemplate subjectTemplate) {
        int utf8Length = subjectTemplate.value().getBytes(StandardCharsets.UTF_8).length;
        if (utf8Length > MAX_SUBJECT_TEMPLATE_UTF8_BYTES) {
            throw new ParseException(
                    "Subject template must contain at most 1024 UTF-8 bytes after NFC normalization");
        }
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
            throw new ParseException("Invalid YAML: " + fieldName);
        }
        return scalar;
    }

    private <T> List<T> requiredEnumSequence(
            Map<String, Node> fields,
            String fieldName,
            Function<String, Optional<T>> finder) {
        Node value = fields.get(fieldName);
        if (!(value instanceof SequenceNode sequence) || !Tag.SEQ.equals(value.getTag())) {
            throw new ParseException("Invalid YAML: " + fieldName);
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
            throw new ParseException("Invalid YAML: " + fieldName);
        }
        return finder.apply(scalar.getValue()).orElseThrow(() -> new ParseException(
                "Unknown enum token: " + fieldName + "[" + scalar.getValue() + "]"));
    }

    private BasicConstraints mapBasicConstraints(Node value) {
        if (value == null) {
            return new BasicConstraints(false);
        }
        if (!(value instanceof MappingNode constraints) || !Tag.MAP.equals(value.getTag())) {
            throw new ParseException("Invalid YAML: basicConstraints");
        }
        Map<String, Node> fields = fieldsOf(constraints);
        for (String fieldName : fields.keySet()) {
            if (!fieldName.equals("ca") && !fieldName.equals("pathLength")) {
                throw new ParseException("Unknown field: basicConstraints." + fieldName);
            }
        }
        boolean certificateAuthority = fields.containsKey("ca")
                ? Boolean.parseBoolean(requiredScalar(fields, "ca", Tag.BOOL).getValue())
                : false;
        int pathLength = fields.containsKey("pathLength")
                ? Integer.parseInt(requiredScalar(fields, "pathLength", Tag.INT).getValue())
                : 0;
        return new BasicConstraints(certificateAuthority, pathLength);
    }

    private void rejectExplicitNulls(Node root) {
        MappingNode profile = (MappingNode) root;
        for (NodeTuple pair : profile.getValue()) {
            String fieldName = ((ScalarNode) pair.getKeyNode()).getValue();
            if ((fieldName.equals("subjectTemplate") || fieldName.equals("extendedKeyUsages"))
                    && Tag.NULL.equals(pair.getValueNode().getTag())) {
                throw new ParseException("Explicit null: " + fieldName);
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
                throw new ParseException("Explicit null: basicConstraints.ca");
            }
        }
    }

    private static final class NodeCounter {
        private int value;
    }

    private static final class ParseException extends RuntimeException {
        private ParseException(String message) {
            super(message);
        }
    }
}
