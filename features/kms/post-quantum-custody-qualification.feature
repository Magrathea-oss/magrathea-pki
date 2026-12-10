@kms @post-quantum @custody
Feature: Qualify ML-DSA custody for production

  Key Management owns production custody admission for the selected provider
  and deployment environment. FIPS 140-3 evidence is required when the
  applicable deployment policy requires it.

  @functional-requirement @non-functional-requirement @not-implemented @req-kms-pqc-custody-001
  Scenario: Admit the approved ML-DSA provider and recover a managed issuer key
    Given a production deployment policy approves the provider, environment and required ML-DSA services
    And any required FIPS 140-3 evidence matches the module identity, version, operating environment and approved services
    When an authorized operator generates and uses an issuer key and completes an isolated recovery drill
    Then signatures before and after recovery verify against the managed issuer key's public key
    And the recovered KMS key retains its identity and authorization policy
    And the qualification evidence binds the key reference, provider and approved mode used

  @functional-requirement @non-functional-requirement @not-implemented @req-kms-pqc-custody-001
  Scenario Outline: Reject production ML-DSA custody outside required module validation
    Given the production deployment policy requires FIPS 140-3 validation for the requested ML-DSA service
    And <condition>
    When Key Management evaluates production custody admission
    Then production custody is denied with a reason identifying the failed check
    And no key generation or signing is performed for that request

    Examples:
      | condition                                                      |
      | no CMVP validation meets the deployment policy                 |
      | the module version differs from the accepted validation        |
      | the operating environment falls outside the accepted validation |
      | the runtime cannot demonstrate its approved mode               |
      | the requested ML-DSA service or parameter set is out of scope   |
