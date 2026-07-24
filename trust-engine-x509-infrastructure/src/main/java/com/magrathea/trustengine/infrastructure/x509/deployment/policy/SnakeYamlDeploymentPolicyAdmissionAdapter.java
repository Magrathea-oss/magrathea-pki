package com.magrathea.trustengine.infrastructure.x509.deployment.policy;

import com.magrathea.trustengine.application.x509.deployment.policy.DeploymentPolicyAdmissionFailure;
import com.magrathea.trustengine.application.x509.deployment.policy.DeploymentPolicyAdmissionFailureCode;
import com.magrathea.trustengine.application.x509.deployment.policy.DeploymentPolicyAdmissionResult;
import com.magrathea.trustengine.application.x509.deployment.policy.DeploymentPolicyYamlAdmissionPort;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicyId;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySchemaVersion;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySnapshot;
import com.magrathea.trustengine.x509.deployment.policy.PolicyRule;
import com.magrathea.trustengine.x509.deployment.policy.ValidatorCatalog;
import com.magrathea.trustengine.x509.deployment.policy.ValidatorCatalogVersion;
import com.magrathea.trustengine.x509.deployment.policy.ValidatorId;
import java.io.ByteArrayInputStream;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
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
 * SnakeYAML Engine 3.0.1 outbound adapter for strict deployment-policy YAML admission.
 *
 * <p>Admits only declarative YAML policy data with a versioned schema. Rejects duplicate keys,
 * aliases, anchors, merge keys, custom tags, multiple documents, scalar coercion, unknown
 * members, invalid Unicode, and values outside declared bounds.
 */
public final class SnakeYamlDeploymentPolicyAdmissionAdapter
        implements DeploymentPolicyYamlAdmissionPort {

    private static final int MAX_INPUT_BYTES = 64 * 1024;
    private static final int MAX_CODE_POINTS = 64 * 1024;
    private static final int MAX_DEPTH = 16;
    private static final int MAX_EVENTS = 1024;
    private static final int MAX_NODES = 1024;
    private static final int MAX_SEQUENCE_MEMBERS = 256;
    private static final int MAX_MAPPING_PAIRS = 128;
    private static final int MAX_SCALAR_CODE_POINTS = 16 * 1024;

    private static final Set<String> DEPLOYMENT_POLICY_FIELDS = Set.of(
            "schemaVersion",
            "catalogVersion",
            "validators",
            "rules");

    private static final Set<String> RULE_FIELDS = Set.of(
            "action",
            "validatorId");

    private static final Set<String> DUPLICATE_FREE_SET_FIELDS = Set.of(
            "validators");

    private final LoadSettings settings = LoadSettings.builder()
            .setLabel("DeploymentPolicy v1")
            .setSchema(new JsonSchema())
            .setAllowDuplicateKeys(false)
            .setAllowRecursiveKeys(false)
            .setAllowNonScalarKeys(false)
            .setMaxAliasesForCollections(0)
            .setCodePointLimit(MAX_CODE_POINTS)
            .build();

    @Override
    public DeploymentPolicyAdmissionResult admit(byte[] retainedYamlBytes) {
        if (retainedYamlBytes.length > MAX_INPUT_BYTES) {
            return rejected(DeploymentPolicyAdmissionFailureCode.RESOURCE_LIMIT_EXCEEDED, "input");
        }

        try {
            preflight(retainedYamlBytes);
            Node root = new Compose(settings)
                    .composeInputStream(new ByteArrayInputStream(retainedYamlBytes))
                    .orElseThrow(() -> new AdmissionRejected(
                            DeploymentPolicyAdmissionFailureCode.INVALID_YAML, "document"));
            inspectComposedNode(root, 1, new NodeCounter());
            rejectUnknownTopLevelFields(root);
            rejectExplicitNulls(root);
            rejectDuplicateSetMembers(root);
            rejectForbiddenContent(root);
            DeploymentPolicySnapshot snapshot = mapDeploymentPolicy(root);
            return DeploymentPolicyAdmissionResult.admitted(snapshot);
        } catch (AdmissionRejected rejection) {
            return rejected(rejection.code, rejection.fieldName);
        } catch (RuntimeException parserFailure) {
            return rejected(DeploymentPolicyAdmissionFailureCode.INVALID_YAML, "document");
        }
    }

    private void preflight(byte[] retainedYamlBytes) {
        int eventCount = 0;
        int documentCount = 0;
        int depth = 0;
        for (Event event : new Parse(settings).parseInputStream(new ByteArrayInputStream(retainedYamlBytes))) {
            if (++eventCount > MAX_EVENTS) {
                throw new AdmissionRejected(
                        DeploymentPolicyAdmissionFailureCode.RESOURCE_LIMIT_EXCEEDED, "events");
            }
            if (event instanceof NodeEvent nodeEvent && nodeEvent.getAnchor().isPresent()) {
                throw new AdmissionRejected(
                        DeploymentPolicyAdmissionFailureCode.INVALID_YAML, "anchor");
            }
            if (event instanceof ScalarEvent scalar
                    && scalar.getValue().codePointCount(0, scalar.getValue().length()) > MAX_SCALAR_CODE_POINTS) {
                throw new AdmissionRejected(
                        DeploymentPolicyAdmissionFailureCode.RESOURCE_LIMIT_EXCEEDED, "scalar");
            }
            switch (event.getEventId()) {
                case Alias -> throw new AdmissionRejected(
                        DeploymentPolicyAdmissionFailureCode.INVALID_YAML, "alias");
                case DocumentStart -> documentCount++;
                case MappingStart, SequenceStart -> {
                    if (++depth > MAX_DEPTH) {
                        throw new AdmissionRejected(
                                DeploymentPolicyAdmissionFailureCode.RESOURCE_LIMIT_EXCEEDED, "depth");
                    }
                }
                case MappingEnd, SequenceEnd -> depth--;
                default -> {
                }
            }
        }
        if (documentCount != 1) {
            throw new AdmissionRejected(
                    DeploymentPolicyAdmissionFailureCode.MULTIPLE_DOCUMENTS, "document-count");
        }
    }

    private void inspectComposedNode(Node node, int depth, NodeCounter counter) {
        if (depth > MAX_DEPTH || ++counter.value > MAX_NODES) {
            throw new AdmissionRejected(
                    DeploymentPolicyAdmissionFailureCode.RESOURCE_LIMIT_EXCEEDED, "structure");
        }
        if (node instanceof ScalarNode scalar) {
            if (scalar.getValue().codePointCount(0, scalar.getValue().length()) > MAX_SCALAR_CODE_POINTS) {
                throw new AdmissionRejected(
                        DeploymentPolicyAdmissionFailureCode.RESOURCE_LIMIT_EXCEEDED, "scalar");
            }
        } else if (node instanceof SequenceNode sequence) {
            if (sequence.getValue().size() > MAX_SEQUENCE_MEMBERS) {
                throw new AdmissionRejected(
                        DeploymentPolicyAdmissionFailureCode.RESOURCE_LIMIT_EXCEEDED, "sequence");
            }
            sequence.getValue().forEach(child -> inspectComposedNode(child, depth + 1, counter));
        } else if (node instanceof MappingNode mapping) {
            if (mapping.getValue().size() > MAX_MAPPING_PAIRS) {
                throw new AdmissionRejected(
                        DeploymentPolicyAdmissionFailureCode.RESOURCE_LIMIT_EXCEEDED, "mapping");
            }
            Set<String> keys = new HashSet<>();
            for (NodeTuple pair : mapping.getValue()) {
                if (!(pair.getKeyNode() instanceof ScalarNode key)) {
                    throw new AdmissionRejected(
                            DeploymentPolicyAdmissionFailureCode.INVALID_YAML, "mapping-key");
                }
                if (!keys.add(key.getValue())) {
                    throw new AdmissionRejected(
                            DeploymentPolicyAdmissionFailureCode.DUPLICATE_MAPPING_KEY, "mapping-key");
                }
                inspectComposedNode(key, depth + 1, counter);
                inspectComposedNode(pair.getValueNode(), depth + 1, counter);
            }
        }
    }

    private void rejectUnknownTopLevelFields(Node root) {
        if (!(root instanceof MappingNode mapping)) {
            throw new AdmissionRejected(
                    DeploymentPolicyAdmissionFailureCode.INVALID_YAML, "document");
        }
        for (NodeTuple pair : mapping.getValue()) {
            if (!(pair.getKeyNode() instanceof ScalarNode key)) {
                throw new AdmissionRejected(
                        DeploymentPolicyAdmissionFailureCode.INVALID_YAML, "field-name");
            }
            if (!DEPLOYMENT_POLICY_FIELDS.contains(key.getValue())) {
                throw new AdmissionRejected(
                        DeploymentPolicyAdmissionFailureCode.UNKNOWN_FIELD, key.getValue());
            }
        }
    }

    private void rejectExplicitNulls(Node root) {
        MappingNode policy = (MappingNode) root;
        for (NodeTuple pair : policy.getValue()) {
            String fieldName = ((ScalarNode) pair.getKeyNode()).getValue();
            if (Tag.NULL.equals(pair.getValueNode().getTag())) {
                throw new AdmissionRejected(
                        DeploymentPolicyAdmissionFailureCode.EXPLICIT_NULL, fieldName);
            }
        }
    }

    private void rejectDuplicateSetMembers(Node root) {
        MappingNode policy = (MappingNode) root;
        for (NodeTuple pair : policy.getValue()) {
            String fieldName = ((ScalarNode) pair.getKeyNode()).getValue();
            if (!DUPLICATE_FREE_SET_FIELDS.contains(fieldName)
                    || !(pair.getValueNode() instanceof SequenceNode members)) {
                continue;
            }
            Set<String> identities = new HashSet<>();
            for (Node member : members.getValue()) {
                if (!(member instanceof ScalarNode scalar)) {
                    throw new AdmissionRejected(
                            DeploymentPolicyAdmissionFailureCode.INVALID_YAML, fieldName);
                }
                if (!identities.add(scalar.getValue())) {
                    throw new AdmissionRejected(
                            DeploymentPolicyAdmissionFailureCode.DUPLICATE_SET_MEMBER,
                            fieldName + "[" + scalar.getValue() + "]");
                }
            }
        }
    }

    private void rejectForbiddenContent(Node root) {
        // Scalar values are checked for expression-like patterns
        MappingNode policy = (MappingNode) root;
        for (NodeTuple pair : policy.getValue()) {
            if (pair.getValueNode() instanceof ScalarNode scalar) {
                String value = scalar.getValue();
                rejectIfExpression(value, scalar);
            } else if (pair.getValueNode() instanceof SequenceNode sequence) {
                for (Node member : sequence.getValue()) {
                    if (member instanceof ScalarNode scalar) {
                        rejectIfExpression(scalar.getValue(), scalar);
                    }
                }
            } else if (pair.getValueNode() instanceof MappingNode nested) {
                for (NodeTuple nestedPair : nested.getValue()) {
                    if (nestedPair.getValueNode() instanceof ScalarNode scalar) {
                        rejectIfExpression(scalar.getValue(), scalar);
                    }
                }
            }
        }
    }

    private void rejectIfExpression(String value, ScalarNode scalar) {
        if (value.contains("${") || value.contains("<#") || value.contains("eval")
                || value.contains("javascript:") || value.contains("script:")
                || value.contains("reflection") || value.contains("Class.forName")
                || value.contains("exec(") || value.contains("Runtime.")
                || value.contains("java.") || value.contains("javax.")
                || value.matches(".*http[s]?://.*") || value.matches(".*ftp://.*")) {
            throw new AdmissionRejected(
                    DeploymentPolicyAdmissionFailureCode.FORBIDDEN_CONTENT, "value");
        }
    }

    private DeploymentPolicySnapshot mapDeploymentPolicy(Node root) {
        Map<String, Node> fields = fieldsOf((MappingNode) root);

        // schemaVersion (required)
        DeploymentPolicySchemaVersion schemaVersion = parseSchemaVersion(
                requiredScalar(fields, "schemaVersion", Tag.STR).getValue());

        // catalogVersion (required)
        ValidatorCatalogVersion catalogVersion = parseCatalogVersion(
                requiredScalar(fields, "catalogVersion", Tag.STR).getValue());

        // validators (required sequence of validator IDs)
        List<ValidatorId> validatorIds = parseValidatorIds(fields);

        // rules (required sequence of rule mappings)
        List<PolicyRule> rules = parseRules(fields);

        ValidatorCatalog validatorCatalog = new ValidatorCatalog(catalogVersion, validatorIds);

        // policyId is derived from content-addressing; use a placeholder for now
        DeploymentPolicyId policyId = new DeploymentPolicyId(
                "deployment-policy-v1-sha256-"
                + "0000000000000000000000000000000000000000000000000000000000000000");

        return new DeploymentPolicySnapshot(
                schemaVersion,
                policyId,
                catalogVersion,
                validatorCatalog,
                rules);
    }

    private Map<String, Node> fieldsOf(MappingNode mapping) {
        Map<String, Node> fields = new java.util.HashMap<>();
        for (NodeTuple pair : mapping.getValue()) {
            fields.put(((ScalarNode) pair.getKeyNode()).getValue(), pair.getValueNode());
        }
        return fields;
    }

    private ScalarNode requiredScalar(Map<String, Node> fields, String fieldName, Tag requiredTag) {
        Node value = fields.get(fieldName);
        if (!(value instanceof ScalarNode scalar) || !requiredTag.equals(value.getTag())) {
            throw new AdmissionRejected(
                    DeploymentPolicyAdmissionFailureCode.INVALID_YAML, fieldName);
        }
        return scalar;
    }

    private DeploymentPolicySchemaVersion parseSchemaVersion(String value) {
        try {
            return new DeploymentPolicySchemaVersion(value);
        } catch (IllegalArgumentException e) {
            throw new AdmissionRejected(
                    DeploymentPolicyAdmissionFailureCode.INVALID_YAML, "schemaVersion");
        }
    }

    private ValidatorCatalogVersion parseCatalogVersion(String value) {
        try {
            return new ValidatorCatalogVersion(value);
        } catch (IllegalArgumentException e) {
            throw new AdmissionRejected(
                    DeploymentPolicyAdmissionFailureCode.INVALID_YAML, "catalogVersion");
        }
    }

    private List<ValidatorId> parseValidatorIds(Map<String, Node> fields) {
        Node value = fields.get("validators");
        if (!(value instanceof SequenceNode sequence) || !Tag.SEQ.equals(value.getTag())) {
            throw new AdmissionRejected(
                    DeploymentPolicyAdmissionFailureCode.INVALID_YAML, "validators");
        }
        List<ValidatorId> ids = new ArrayList<>();
        for (Node member : sequence.getValue()) {
            if (!(member instanceof ScalarNode scalar) || !Tag.STR.equals(member.getTag())) {
                throw new AdmissionRejected(
                        DeploymentPolicyAdmissionFailureCode.INVALID_YAML, "validators");
            }
            try {
                ids.add(new ValidatorId(scalar.getValue()));
            } catch (IllegalArgumentException e) {
                throw new AdmissionRejected(
                        DeploymentPolicyAdmissionFailureCode.INVALID_YAML, "validators");
            }
        }
        return ids;
    }

    private List<PolicyRule> parseRules(Map<String, Node> fields) {
        Node value = fields.get("rules");
        if (!(value instanceof SequenceNode sequence) || !Tag.SEQ.equals(value.getTag())) {
            throw new AdmissionRejected(
                    DeploymentPolicyAdmissionFailureCode.INVALID_YAML, "rules");
        }
        List<PolicyRule> parsedRules = new ArrayList<>();
        for (Node member : sequence.getValue()) {
            if (!(member instanceof MappingNode ruleMapping) || !Tag.MAP.equals(member.getTag())) {
                throw new AdmissionRejected(
                        DeploymentPolicyAdmissionFailureCode.INVALID_YAML, "rules");
            }
            Map<String, Node> ruleFields = fieldsOf(ruleMapping);

            // Reject unknown fields in rule mapping
            for (String ruleField : ruleFields.keySet()) {
                if (!RULE_FIELDS.contains(ruleField)) {
                    throw new AdmissionRejected(
                            DeploymentPolicyAdmissionFailureCode.UNKNOWN_FIELD, "rules." + ruleField);
                }
            }

            String action = requiredScalar(ruleFields, "action", Tag.STR).getValue();
            String validatorIdValue = requiredScalar(ruleFields, "validatorId", Tag.STR).getValue();

            ValidatorId validatorId;
            try {
                validatorId = new ValidatorId(validatorIdValue);
            } catch (IllegalArgumentException e) {
                throw new AdmissionRejected(
                        DeploymentPolicyAdmissionFailureCode.INVALID_YAML, "rules.validatorId");
            }

            parsedRules.add(new PolicyRule(action, validatorId));
        }
        if (parsedRules.isEmpty()) {
            throw new AdmissionRejected(
                    DeploymentPolicyAdmissionFailureCode.INVALID_YAML, "rules");
        }
        return parsedRules;
    }

    private DeploymentPolicyAdmissionResult rejected(
            DeploymentPolicyAdmissionFailureCode code, String fieldName) {
        return DeploymentPolicyAdmissionResult.rejected(
                new DeploymentPolicyAdmissionFailure(code, fieldName));
    }

    private static final class NodeCounter {
        private int value;
    }

    private static final class AdmissionRejected extends RuntimeException {
        private final DeploymentPolicyAdmissionFailureCode code;
        private final String fieldName;

        private AdmissionRejected(DeploymentPolicyAdmissionFailureCode code, String fieldName) {
            this.code = code;
            this.fieldName = fieldName;
        }
    }
}
