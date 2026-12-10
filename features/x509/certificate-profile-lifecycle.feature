@x509 @certificate-profile @lifecycle @governance @event-envelope @adr-0002 @uc-x509-profile @adr-0017
Feature: Governed X.509 certificate profile lifecycle events

  Business Need:
  As a Registration Authority Operator
  I want certificate profile lifecycle changes to follow a governed state machine with REGISTERED, APPROVED, ACTIVE, DEPRECATED, REVOKED, and ARCHIVED states
  So that profile governance has an executable contract before any persistence or projection technology is introduced

  Rules:
  - Certificate profile lifecycle governance belongs to `UC-X509-PROFILE`
  - Lifecycle states follow ADR 0017 vocabulary: REGISTERED, APPROVED, ACTIVE, DEPRECATED, REVOKED, ARCHIVED
  - Legal transitions are:
      REGISTERED → APPROVED
      APPROVED → ACTIVE
      ACTIVE → DEPRECATED
      ACTIVE → REVOKED (including emergency path)
      DEPRECATED → REVOKED
      REVOKED → ARCHIVED
      DEPRECATED → ARCHIVED
  - Emergency revocation (ACTIVE → REVOKED) requires approval by 2+ authorized approvers
  - Illegal transitions produce an `IllegalLifecycleTransition` typed domain error
  - ARCHIVED is terminal; no transition from ARCHIVED is valid
  - Profile identity is separated into `ProfileLifecycleId` (stable lineage) and `CertificateProfileId` (content-addressed revision)
  - Lifecycle event envelopes never contain secrets in metadata or payload
  - This requirement defines only the structured event envelope for a profile lifecycle change
  - Persistence, stream layout, compare-and-swap writes, signed commits, publication, projectors, read models, replay, and runtime support are outside this requirement

  @functional-requirement @partial @req-x509-profile-lifecycle-001
  Scenario: Register a certificate profile lifecycle change as a structured event envelope
    Given a Registration Authority Operator "ra-operator@example.test" is registering the lifecycle of certificate profile aggregate "x509-profile/tls-server-baseline"
    And the lifecycle change has these envelope inputs:
      | aggregateId      | x509-profile/tls-server-baseline          |
      | aggregateVersion | 1                                         |
      | eventType        | CERTIFICATE_PROFILE_REGISTERED            |
      | actor            | ra-operator@example.test                  |
      | causationId      | cmd-register-profile-2026-0001            |
      | correlationId    | profile-onboarding-2026-0001              |
      | schemaVersion    | certificate-profile-lifecycle-event.v1    |
    And the lifecycle change payload is:
      | profileId      | x509-profile-v1-sha256-d40ed2a8c1f61164e3f540e7623608c9a8797a7ad1a657d4dffbb661cd1999ee |
      | profilePath    | profiles/x509/tls-server-baseline.yaml                                               |
      | lifecycleState | draft                                                                                 |
      | reason         | Initial registration for TLS server certificate issuance policy                        |
    When Magrathea records the certificate profile lifecycle change as an event envelope
    Then the event envelope contains these fields:
      | field            | expected value or constraint                                                          |
      | eventId          | a non-empty unique event identifier                                                    |
      | aggregateId      | x509-profile/tls-server-baseline                                                       |
      | aggregateVersion | 1                                                                                      |
      | eventType        | CERTIFICATE_PROFILE_REGISTERED                                                         |
      | occurredAt       | an ISO-8601 UTC timestamp for when the lifecycle event occurred                         |
      | actor            | ra-operator@example.test                                                               |
      | causationId      | cmd-register-profile-2026-0001                                                         |
      | correlationId    | profile-onboarding-2026-0001                                                           |
      | schemaVersion    | certificate-profile-lifecycle-event.v1                                                 |
      | payload          | the structured lifecycle change payload supplied for the certificate profile aggregate  |
    And the payload includes the profile identifier, profile path, lifecycle state, and reason from the lifecycle change
    And no envelope field is omitted, empty, or represented only as unstructured text
    And the envelope does not assert persistence, stream placement, publication, projection, read-model availability, replay support, or runtime Git integration

  @functional-requirement @partial @req-x509-profile-lifecycle-001
  Scenario Outline: Reject an event envelope with invalid required metadata
    When the lifecycle event envelope field "<field>" has invalid value "<value>"
    Then lifecycle event envelope construction is rejected

    Examples:
      | field            | value      |
      | eventId          | null       |
      | eventId          | blank      |
      | eventId          | empty      |
      | eventId          | whitespace |
      | aggregateId      | null       |
      | aggregateId      | blank      |
      | aggregateId      | empty      |
      | aggregateId      | whitespace |
      | aggregateVersion | 0          |
      | aggregateVersion | -1         |
      | eventType        | null       |
      | occurredAt       | null       |
      | actor            | null       |
      | actor            | blank      |
      | actor            | empty      |
      | actor            | whitespace |
      | causationId      | null       |
      | causationId      | blank      |
      | causationId      | empty      |
      | causationId      | whitespace |
      | correlationId    | null       |
      | correlationId    | blank      |
      | correlationId    | empty      |
      | correlationId    | whitespace |
      | schemaVersion    | null       |
      | schemaVersion    | blank      |
      | schemaVersion    | empty      |
      | schemaVersion    | whitespace |
      | payload          | null       |

  @functional-requirement @partial @req-x509-profile-lifecycle-001
  Scenario Outline: Reject a registered-profile payload with invalid required facts
    When the registered-profile payload field "<field>" has invalid value "<value>"
    Then registered-profile payload construction is rejected

    Examples:
      | field          | value      |
      | profileId      | null       |
      | profileId      | blank      |
      | profileId      | empty      |
      | profileId      | whitespace |
      | profilePath    | null       |
      | profilePath    | blank      |
      | profilePath    | empty      |
      | profilePath    | whitespace |
      | lifecycleState | null       |
      | reason         | null       |
      | reason         | blank      |
      | reason         | empty      |
      | reason         | whitespace |

  @functional-requirement @partial @req-x509-profile-lifecycle-001
  Scenario: Preserve significant whitespace in nonblank lifecycle metadata
    When Magrathea creates a lifecycle envelope preserving significant whitespace
    Then the event actor and payload reason preserve their supplied whitespace

  @functional-requirement @not-implemented @req-x509-profile-lifecycle-002
  Scenario: Register a certificate profile into REGISTERED lifecycle state
    Given a Registration Authority Operator "ra-operator@example.test" intends to register a new certificate profile
    And the profile lifecycle aggregate "x509-profile/tls-server-baseline" has no prior events
    And the profile content is identified by CertificateProfileId "x509-profile-v1-sha256-d40ed2a8c1f61164e3f540e7623608c9a8797a7ad1a657d4dffbb661cd1999ee"
    When the operator registers the profile with ProfileLifecycleId "x509-profile/tls-server-baseline"
    Then the aggregate lifecycle state is REGISTERED
    And a ProfileRegistered event is emitted with the ProfileLifecycleId, CertificateProfileId, profilePath, and reason
    And the event is the first event in the stream

  @functional-requirement @not-implemented @req-x509-profile-lifecycle-003
  Scenario: Approve a registered certificate profile (REGISTERED → APPROVED)
    Given the certificate profile lifecycle aggregate "x509-profile/tls-server-baseline" is in REGISTERED state
    And an authorized approver "approver@example.test" reviews the profile content
    When the approver approves the profile transition
    Then the aggregate lifecycle state is APPROVED
    And a ProfileApproved event is recorded with the approver identity and reason

  @functional-requirement @not-implemented @req-x509-profile-lifecycle-004
  Scenario: Activate an approved certificate profile (APPROVED → ACTIVE)
    Given the certificate profile lifecycle aggregate "x509-profile/tls-server-baseline" is in APPROVED state
    And a Certificate Authority operator "ca-operator@example.test" is ready to activate the profile for issuance
    When the operator activates the profile
    Then the aggregate lifecycle state is ACTIVE
    And a ProfileActivated event is recorded with the actor identity and reason

  @functional-requirement @not-implemented @req-x509-profile-lifecycle-005
  Scenario: Deprecate an active certificate profile (ACTIVE → DEPRECATED)
    Given the certificate profile lifecycle aggregate "x509-profile/tls-server-baseline" is in ACTIVE state
    And a Certificate Authority operator "ca-operator@example.test" determines the profile should be phased out
    When the operator deprecates the profile with a warning configuration
    Then the aggregate lifecycle state is DEPRECATED
    And a ProfileDeprecated event is recorded with the actor identity, reason, and warning configuration

  @functional-requirement @not-implemented @req-x509-profile-lifecycle-006
  Scenario: Revoke a deprecated certificate profile (DEPRECATED → REVOKED)
    Given the certificate profile lifecycle aggregate "x509-profile/tls-server-baseline" is in DEPRECATED state
    And a Certificate Authority operator "ca-operator@example.test" determines the profile must be revoked
    When the operator revokes the profile
    Then the aggregate lifecycle state is REVOKED
    And a ProfileRevoked event is recorded with the actor identity and reason

  @functional-requirement @not-implemented @req-x509-profile-lifecycle-007
  Scenario: Archive a revoked certificate profile (REVOKED → ARCHIVED)
    Given the certificate profile lifecycle aggregate "x509-profile/tls-server-baseline" is in REVOKED state
    And a governance administrator "admin@example.test" approves archival of the profile record
    When the administrator archives the profile
    Then the aggregate lifecycle state is ARCHIVED
    And a ProfileArchived event is recorded with the actor identity and reason
    And no further transitions are permitted from ARCHIVED state

  @functional-requirement @not-implemented @req-x509-profile-lifecycle-008
  Scenario: Reject illegal transition from REGISTERED directly to REVOKED
    Given the certificate profile lifecycle aggregate "x509-profile/tls-server-baseline" is in REGISTERED state
    And an operator attempts to revoke the profile without approval and activation
    When the transition to REVOKED is attempted from REGISTERED
    Then the transition is rejected with an IllegalLifecycleTransition typed domain error
    And the aggregate lifecycle state remains REGISTERED
    And no event is emitted

  @functional-requirement @not-implemented @req-x509-profile-lifecycle-009
  Scenario: Emergency revocation from ACTIVE state with multi-approver quorum
    Given the certificate profile lifecycle aggregate "x509-profile/tls-server-baseline" is in ACTIVE state
    And a security incident requires immediate revocation of the profile
    And two authorized approvers "security-admin@example.test" and "ca-operator@example.test" authorize the emergency revocation
    When the emergency revocation is executed
    Then the aggregate lifecycle state is REVOKED
    And a ProfileEmergencyRevoked event is recorded with the emergency approvers (2+) and reason
    And issuance using this profile is blocked
