@kms @key-policy @adr-0006
Feature: Provider-Neutral KMS Key Policy Enforcement

  Ability:
  As a KMS security operator
  I want configured key-use restrictions enforced independently from intrinsic key capability
  So that a configured policy can only narrow permitted use and every denial fails closed before provider entry

  Rules:
  - KeyMetadata usage is intrinsic capability intent; configured policy is an additional restriction and can never grant a usage absent from metadata
  - Policy operations SIGN_CONTENT and SIGN_PREHASHED are distinct input and trust-boundary contracts, and neither is represented by a generic SIGN operation
  - AES policy operations ENCRYPT and DECRYPT are distinct from one another and from intrinsic usages with the same names; no ENCRYPT_DECRYPT operation or usage exists
  - Configured ALLOW may narrow intrinsic capability but can never add ENCRYPT, DECRYPT, SIGN, or any other usage absent from key metadata
  - SIGN_CONTENT accepts caller-supplied original content and SHA_256_WITH_ECDSA hashes it exactly once inside KMS before ECDSA; SIGN_PREHASHED accepts 32 caller-supplied bytes asserted to be SHA-256, whose provenance KMS cannot prove, and prevents a second hash
  - PolicyId, PolicyRuleId, and caller-supplied non-derived PolicyEvaluationId are canonical 16-byte values encoded as exactly 22 unpadded base64url characters
  - PolicyVersion is in the range 1 through 9223372036854775807 and has a minimal unsigned base-10 wire form without leading zeros
  - One evaluation reads and pins one immutable snapshot containing 1 through 64 typed rules, sorted by canonical PolicyRuleId; an empty snapshot or any duplicate rule ID is invalid
  - Matching DENY rules take precedence over matching ALLOW rules, all matching denial rule IDs are reported in canonical order, and no matching operation rule denies with an empty denial-rule-ID list
  - Authorization, lifecycle eligibility, intrinsic metadata usage, configured policy, and provider invocation occur in that order; any denial stops every later stage
  - Snapshot absence or unavailability returns KEY_POLICY_SNAPSHOT_UNAVAILABLE; invalid snapshot content returns KEY_POLICY_SNAPSHOT_INVALID; neither condition is a policy decision or produces POLICY_DENIED_OPERATION
  - KEY_USAGE_DENIED remains distinct from KEY_POLICY_DENIED, and earlier authorization, lifecycle, or intrinsic-usage failures produce no policy-denial event
  - KEY_POLICY_DENIED is released only after exactly one matching POLICY_DENIED_OPERATION is durably committed under PolicyEvaluationId; exact replay is a no-op, conflicting identity reuse fails closed, and commit failure withholds the denial
  - ADR 0013 applies the ADR 0012 admission order and durable configured-denial protocol independently to ENCRYPT and DECRYPT without making PolicyEvaluationId an encryption or decryption operation identity
  - Configured policy administration, persistence, administrator authentication, provenance, distribution, dynamic reload, audited SIGN_PREHASHED, backend constraints, approval, external immutable or WORM evidence, production readiness, and compliance are outside these requirements

  @functional-requirement @implemented-and-validated @adr-0012 @REQ-KMS-KEY-POLICY-001
  Scenario: Explicitly allow original-content signing without allowing prehashed signing
    Given caller identity "certificate-service" is supplied by the trusted inbound application context without claiming authentication
    And PolicyEvaluationId "ZXZhbHVhdGlvbi0wMDAwMQ" is supplied by the caller before evaluation and is not derived from request data
    And the authorization gate allows the request
    And an ENABLED key exists with algorithm EC_P256 and intrinsic usage SIGN
    And the client supplies the original UTF-8 content bytes of "hello-world"
    And the active immutable policy snapshot has PolicyId "cG9saWN5LTAwMDAwMDAwMQ" and canonical version 1
    And the snapshot contains these typed rules in canonical PolicyRuleId order:
      | PolicyRuleId             | effect | operation      |
      | cnVsZS1hbGxvdy0wMDAwMQ | ALLOW  | SIGN_CONTENT   |
      | cnVsZS1kZW55LS0wMDAwMQ | DENY   | SIGN_PREHASHED |
    When the caller requests audited signContent with SHA_256_WITH_ECDSA
    Then the active policy snapshot is read exactly once and remains pinned to PolicyId "cG9saWN5LTAwMDAwMDAwMQ" and version 1
    And configured policy returns ALLOW for SIGN_CONTENT before any ADR 0011 journal reservation, signing intent, or provider invocation
    And the DENY SIGN_PREHASHED rule does not deny SIGN_CONTENT
    And SHA_256_WITH_ECDSA hashes the caller's original content exactly once inside KMS before ECDSA
    And the signing provider is invoked exactly once through the existing audited signing protocol
    And no POLICY_DENIED_OPERATION event is produced

  @functional-requirement @non-functional-requirement @implemented-and-validated @adr-0012 @REQ-KMS-KEY-POLICY-002
  Scenario Outline: Fail closed at the deciding admission gate before any signing effect
    Given caller identity "certificate-service" is supplied by the trusted inbound application context without claiming authentication
    And PolicyEvaluationId "ZXZhbHVhdGlvbi0wMDAwMQ" is supplied by the caller before evaluation and is not derived from request data
    And an EC_P256 key and SIGN_CONTENT request have pre-policy admission state "<prePolicyState>"
    And the trusted snapshot port is configured with "<snapshotState>"
    And every supplied snapshot identifies PolicyId "cG9saWN5LTAwMDAwMDAwMQ" and canonical version 1
    When the caller attempts audited signContent with SHA_256_WITH_ECDSA
    Then the KMS returns <expectedOutcome>
    And evaluation stops at the <stoppingGate> gate
    And no admission gate after the <stoppingGate> gate is evaluated
    And the active policy snapshot port is read <snapshotReads> time(s)
    And <denialEvidence>
    And no ADR 0011 journal reservation or KEY_SIGNING_INTENT is committed
    And the signing provider is not invoked

    Examples:
      | prePolicyState                                                   | snapshotState                                                                                                                               | expectedOutcome                      | stoppingGate                            | snapshotReads | denialEvidence                                                                                                                     |
      | authorization, ENABLED lifecycle, and intrinsic SIGN all allow   | ALLOW SIGN_CONTENT plus DENY SIGN_CONTENT rules cnVsZS1kZW55LS0wMDAwMg and cnVsZS1kZW55LS0wMDAwMQ supplied out of canonical order             | "KEY_POLICY_DENIED"                 | configured policy                       | 1             | exactly one durable POLICY_DENIED_OPERATION contains cnVsZS1kZW55LS0wMDAwMQ then cnVsZS1kZW55LS0wMDAwMg as its denying rule IDs |
      | authorization, ENABLED lifecycle, and intrinsic SIGN all allow   | one ALLOW SIGN_PREHASHED rule and no SIGN_CONTENT rule                                                                                      | "KEY_POLICY_DENIED"                 | configured policy                       | 1             | exactly one durable POLICY_DENIED_OPERATION has an empty denying-rule-ID list                                                     |
      | authorization, ENABLED lifecycle, and intrinsic SIGN all allow   | no snapshot because the active snapshot port is unavailable                                                                                | "KEY_POLICY_SNAPSHOT_UNAVAILABLE"    | configured policy snapshot acquisition  | 1             | no POLICY_DENIED_OPERATION exists                                                                                                  |
      | authorization, ENABLED lifecycle, and intrinsic SIGN all allow   | PolicyId and version with an empty rule set                                                                                                 | "KEY_POLICY_SNAPSHOT_INVALID"        | configured policy snapshot validation   | 1             | no POLICY_DENIED_OPERATION exists                                                                                                  |
      | authorization, ENABLED lifecycle, and intrinsic SIGN all allow   | two SIGN_CONTENT rules both identified by cnVsZS1kZW55LS0wMDAwMQ                                                                           | "KEY_POLICY_SNAPSHOT_INVALID"        | configured policy snapshot validation   | 1             | no POLICY_DENIED_OPERATION exists                                                                                                  |
      | authorization denies before lifecycle evaluation                | a valid DENY SIGN_CONTENT rule                                                                                                              | the existing authorization denial     | authorization                            | 0             | no POLICY_DENIED_OPERATION exists                                                                                                  |
      | authorization allows but lifecycle state DISABLED               | a valid DENY SIGN_CONTENT rule                                                                                                              | the existing typed lifecycle denial   | lifecycle eligibility                    | 0             | no POLICY_DENIED_OPERATION exists                                                                                                  |
      | authorization and lifecycle allow but intrinsic usages omit SIGN | a valid DENY SIGN_CONTENT rule                                                                                                              | "KEY_USAGE_DENIED"                  | intrinsic metadata usage                 | 0             | no POLICY_DENIED_OPERATION exists                                                                                                  |

  @functional-requirement @placeholder @needs-adr @adr-0012 @REQ-KMS-KEY-POLICY-003
  Scenario: Define backend constraints before claiming HSM or software-backend policy enforcement
    Given ADR 0012 deliberately excludes HSM-versus-SOFTWARE backend constraints from the typed policy model
    And no approved requirement defines backend evidence, provider-neutral matching semantics, failure ordering, or stable outcomes
    When a separate architecture decision approves backend policy constraints
    Then executable requirements must define those semantics and validation evidence before backend policy enforcement is implemented
    And this placeholder claims no HSM, software-backend, encryption, production, or compliance support

  @functional-requirement @placeholder @needs-adr @adr-0012 @REQ-KMS-KEY-POLICY-004
  Scenario: Define approval constraints before claiming approval or quorum policy enforcement
    Given ADR 0012 deliberately excludes approval, quorum, and multi-party authorization from the typed policy model
    And no approved requirement defines approval identity, authenticity, freshness, binding, revocation, quorum, failure ordering, or audit evidence
    When a separate architecture decision approves an approval policy protocol
    Then executable requirements must define those semantics and validation evidence before approval policy enforcement is implemented
    And this placeholder claims no approval, authentication, audited SIGN_PREHASHED, production, or compliance support

  @functional-requirement @non-functional-requirement @implemented-and-validated @adr-0012 @REQ-KMS-KEY-POLICY-005
  Scenario Outline: Gate a policy-denial result on identity-aware durable evidence
    Given authorization, ENABLED lifecycle, and intrinsic SIGN usage allow configured-policy evaluation
    And the original denial binding uses PolicyEvaluationId "ZXZhbHVhdGlvbi0wMDAwMQ", caller "certificate-service", KeyHandle "a2V5LWhhbmRsZS0wMDAwMQ", and SIGN_CONTENT
    And a new evaluation would pin PolicyId "cG9saWN5LTAwMDAwMDAwMQ", canonical version 1, and DENY rule "cnVsZS1kZW55LS0wMDAwMQ"
    And the policy-denial audit state is "<priorEvidence>"
    And the current request uses "<requestBinding>"
    And a required new denial-event commit "<commitBehavior>"
    When the application reconciles PolicyEvaluationId before ADR 0011 admission or provider entry
    Then the application returns "<resultCode>"
    And <snapshotBehavior>
    And <clockBehavior>
    And <appendBehavior>
    And <evidenceBehavior>
    And no ADR 0011 signing-journal reservation, KEY_SIGNING_INTENT, or terminal signing result is created
    And the signing provider is not invoked

    Examples:
      | priorEvidence                                                                                                  | requestBinding                                                                            | commitBehavior                              | resultCode                           | snapshotBehavior                                                    | clockBehavior                                     | appendBehavior                                                      | evidenceBehavior                                                                                              |
      | no committed event for ZXZhbHVhdGlvbi0wMDAwMQ                                                                 | the original caller, KeyHandle, and SIGN_CONTENT binding                                   | succeeds                                    | KEY_POLICY_DENIED                    | the active snapshot is read and evaluated exactly once              | the injected clock is read exactly once           | exactly one canonical denial event is durably appended              | the matching event is durable before KEY_POLICY_DENIED is released                                              |
      | the exact original event committed at 2026-07-16T10:15:30.123456789Z                                          | the original caller, KeyHandle, and SIGN_CONTENT binding                                   | is not needed                               | KEY_POLICY_DENIED                    | no active snapshot is read or evaluated                             | the injected clock is not read                    | no append is attempted and the durable bytes remain unchanged       | the original policy, version, rule IDs, timestamp, and denial are replayed unchanged                            |
      | the exact original event committed at 2026-07-16T10:15:30.123456789Z                                          | caller audit-service with the original KeyHandle and SIGN_CONTENT                          | is not permitted                            | POLICY_EVALUATION_ID_CONFLICT        | no active snapshot is read or evaluated                             | the injected clock is not read                    | no append is attempted and the durable bytes remain unchanged       | the original committed event is preserved and no requested denial is released                                  |
      | the exact original event committed at 2026-07-16T10:15:30.123456789Z                                          | the original caller with KeyHandle a2V5LWhhbmRsZS0wMDAwMg and SIGN_CONTENT                 | is not permitted                            | POLICY_EVALUATION_ID_CONFLICT        | no active snapshot is read or evaluated                             | the injected clock is not read                    | no append is attempted and the durable bytes remain unchanged       | the original committed event is preserved and no requested denial is released                                  |
      | the exact original event committed at 2026-07-16T10:15:30.123456789Z                                          | the original caller and KeyHandle with SIGN_PREHASHED                                      | is not permitted                            | POLICY_EVALUATION_ID_CONFLICT        | no active snapshot is read or evaluated                             | the injected clock is not read                    | no append is attempted and the durable bytes remain unchanged       | the original committed event is preserved and no requested denial is released                                  |
      | no committed event for ZXZhbHVhdGlvbi0wMDAwMQ                                                                 | the original caller, KeyHandle, and SIGN_CONTENT binding                                   | is refused before durability is established | POLICY_DENIAL_AUDIT_COMMIT_FAILURE   | the active snapshot is read and evaluated exactly once              | the injected clock is read exactly once           | the required matching durable commit is not established             | KEY_POLICY_DENIED and every successful operation result are withheld                                           |
      | no committed event for ZXZhbHVhdGlvbi0wMDAwMQ                                                                 | the original caller, KeyHandle, and SIGN_CONTENT binding                                   | has an uncertain force acknowledgement      | POLICY_DENIAL_AUDIT_COMMIT_FAILURE   | the active snapshot is read and evaluated exactly once              | the injected clock is read exactly once           | the required matching durable commit cannot be established by the call | KEY_POLICY_DENIED and every successful operation result are withheld                                         |

  @functional-requirement @non-functional-requirement @implemented-and-validated @adr-0013 @REQ-KMS-KEY-POLICY-006
  Scenario Outline: Enforce independent intrinsic and configured gates for AES operations
    Given caller identity "data-service" is supplied by the trusted inbound application context without claiming authentication
    And PolicyEvaluationId "ZXZhbHVhdGlvbi0wMDAwMg" is supplied before evaluation and is not derived from operation data
    And authorization and ENABLED lifecycle allow an AES_256_GCM "<operation>" request for an AES_256 key
    And the key has intrinsic usages "<intrinsic-usages>"
    And the active immutable policy snapshot contains "<configured-rules>"
    When KMS evaluates authorization, lifecycle, the intrinsic "<operation>" usage, configured "<operation>" policy, and provider entry in that order
    Then the result is "<result>"
    And the active policy snapshot is read <snapshot-reads> time(s)
    And <denial-evidence>
    And the AES provider is invoked <provider-calls> time(s)
    And no configured ALLOW grants a usage absent from metadata
    And neither intrinsic metadata nor configured policy uses or infers a generic ENCRYPT_DECRYPT value
    And PolicyEvaluationId supplies only configured-denial commitment and replay identity, not operation idempotency or successful-result replay

    Examples:
      | operation | intrinsic-usages | configured-rules                                                                                   | result            | snapshot-reads | denial-evidence                                                                                                               | provider-calls |
      | ENCRYPT   | ENCRYPT          | ALLOW ENCRYPT under rule cnVsZS1hbGxvdy0wMDAwMg                                                | ALLOW             | 1              | no POLICY_DENIED_OPERATION exists                                                                                             | 1              |
      | DECRYPT   | DECRYPT          | ALLOW DECRYPT under rule cnVsZS1hbGxvdy0wMDAwMw                                                | ALLOW             | 1              | no POLICY_DENIED_OPERATION exists                                                                                             | 1              |
      | ENCRYPT   | DECRYPT          | ALLOW ENCRYPT under rule cnVsZS1hbGxvdy0wMDAwMg                                                | KEY_USAGE_DENIED  | 0              | no POLICY_DENIED_OPERATION exists because intrinsic usage stops evaluation before configured policy                          | 0              |
      | DECRYPT   | ENCRYPT          | ALLOW DECRYPT under rule cnVsZS1hbGxvdy0wMDAwMw                                                | KEY_USAGE_DENIED  | 0              | no POLICY_DENIED_OPERATION exists because intrinsic usage stops evaluation before configured policy                          | 0              |
      | ENCRYPT   | ENCRYPT,DECRYPT  | ALLOW DECRYPT under rule cnVsZS1hbGxvdy0wMDAwMw and no ENCRYPT rule                            | KEY_POLICY_DENIED | 1              | exactly one empty-rule-ID POLICY_DENIED_OPERATION is durable under PolicyEvaluationId before denial is released              | 0              |
      | DECRYPT   | ENCRYPT,DECRYPT  | ALLOW ENCRYPT under rule cnVsZS1hbGxvdy0wMDAwMg and no DECRYPT rule                            | KEY_POLICY_DENIED | 1              | exactly one empty-rule-ID POLICY_DENIED_OPERATION is durable under PolicyEvaluationId before denial is released              | 0              |
      | ENCRYPT   | ENCRYPT          | ALLOW ENCRYPT plus DENY ENCRYPT under canonical rule cnVsZS1kZW55LS0wMDAwMg                    | KEY_POLICY_DENIED | 1              | exactly one POLICY_DENIED_OPERATION with rule cnVsZS1kZW55LS0wMDAwMg is durable before denial is released                    | 0              |
      | DECRYPT   | DECRYPT          | ALLOW DECRYPT plus DENY DECRYPT under canonical rule cnVsZS1kZW55LS0wMDAwMw                    | KEY_POLICY_DENIED | 1              | exactly one POLICY_DENIED_OPERATION with rule cnVsZS1kZW55LS0wMDAwMw is durable before denial is released                    | 0              |
