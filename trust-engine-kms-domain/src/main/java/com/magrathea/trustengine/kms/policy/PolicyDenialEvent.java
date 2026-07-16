package com.magrathea.trustengine.kms.policy;

import com.magrathea.trustengine.kms.key.KeyHandle;

import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public record PolicyDenialEvent(
        PolicyEvaluationId policyEvaluationId,
        KeyHandle keyHandle,
        String callerIdentity,
        PolicyOperation policyOperation,
        PolicyId policyId,
        PolicyVersion policyVersion,
        List<PolicyRuleId> denyingRuleIds,
        Instant originalTimestamp) {
    private static final int MAXIMUM_CALLER_IDENTITY_BYTES = 512;
    private static final int MAXIMUM_DENYING_RULE_ID_COUNT = 64;

    public PolicyDenialEvent {
        if (policyEvaluationId == null || keyHandle == null || callerIdentity == null
                || callerIdentity.isBlank()
                || strictUtf8Length(callerIdentity) > MAXIMUM_CALLER_IDENTITY_BYTES
                || policyOperation == null || policyId == null || policyVersion == null
                || denyingRuleIds == null
                || denyingRuleIds.size() > MAXIMUM_DENYING_RULE_ID_COUNT
                || originalTimestamp == null) {
            throw new InvalidPolicyDenialEventException();
        }

        List<PolicyRuleId> canonicalIds = new ArrayList<>(denyingRuleIds.size());
        Set<PolicyRuleId> uniqueIds = new HashSet<>(denyingRuleIds.size());
        for (PolicyRuleId denyingRuleId : denyingRuleIds) {
            if (denyingRuleId == null || !uniqueIds.add(denyingRuleId)) {
                throw new InvalidPolicyDenialEventException();
            }
            canonicalIds.add(denyingRuleId);
        }
        canonicalIds.sort((left, right) -> left.token().compareTo(right.token()));
        denyingRuleIds = List.copyOf(canonicalIds);
    }

    private static int strictUtf8Length(String callerIdentity) {
        try {
            return StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(callerIdentity))
                    .remaining();
        } catch (CharacterCodingException malformedIdentity) {
            throw new InvalidPolicyDenialEventException();
        }
    }

    public PolicyAuditEventType type() {
        return PolicyAuditEventType.POLICY_DENIED_OPERATION;
    }

    public PolicyDenialOutcome outcome() {
        return PolicyDenialOutcome.DENIED;
    }
}
