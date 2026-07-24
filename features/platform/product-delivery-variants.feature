@platform @product-delivery @deployment @adr-0006 @adr-0007
Feature: Approved product families and delivery variants

  Business Need:
  As a product and deployment maintainer
  I want assemblies to preserve bounded-context and custody boundaries
  So that each delivery variant has an explicit topology without redefining the product architecture

  Rules:
  - KMS, X.509, SSH, and CVC remain separate C2 bounded contexts even when initially co-located
  - Every custody adapter remains internal to the provider-neutral KMS boundary
  - PlainFileKeyStoreAdapter is restricted to explicit development and bootstrap selection and makes no regulated-production compliance claim
  - Encrypted software custody remains a planned portable software path
  - PKCS11Adapter is the provider-neutral HSM path, but adapter support alone makes no certification or compliance claim
  - Standalone KMS and PKI+KMS are separate product families
  - Browser, remote client, and self-contained desktop delivery reuse one shared web UI
  - Offline automation is not a supported capability until its exchange and security protocol is approved

  @functional-requirement @non-functional-requirement @partial @req-platform-product-delivery-001
  Scenario: Co-locate separate contexts only in the initial Deployment View
    Given the C2 model defines KMS, X.509, SSH, and CVC as separate bounded contexts
    When the initial PKI+KMS deployment is assembled
    Then KMS, X.509, SSH, and CVC are co-located only in the initial Deployment View
    And the assembly does not merge their C2 ownership, language, or dependency direction
    And a later service split changes deployment topology without redefining those C2 boundaries

  @functional-requirement @non-functional-requirement @implemented-and-validated @req-platform-product-delivery-002
  Scenario: Keep assurance-specific key-storage integrations inside KMS
    Given KMS owns the provider-neutral key-storage boundary
    When the planned key-storage paths are assembled
    Then PlainFileKeyStoreAdapter is available only through explicit development or bootstrap configuration
    And PlainFileKeyStoreAdapter is not presented as encrypted custody or as suitable for regulated, public-trust, or qualified CA private keys
    And EncryptedSoftwareKeyStoreAdapter remains a separate planned software-custody path
    And PKCS11Adapter remains the provider-neutral internal KMS path to a generic HSM ContainerDb
    And PKCS11Adapter support alone makes no certification, regulatory-compliance, public-trust, qualified-signature, QSCD, or HSM-validation claim
    And a regulated, public-trust, or qualified profile requires the applicable validated HSM, QSCD, cryptographic module, operational controls, and evidence
    And TPMAdapter remains an internal KMS component connected to a generic TPM ContainerDb
    And no certificate context or delivery variant accesses a custody adapter or either ContainerDb without going through KMS

  @functional-requirement @partial @req-platform-product-delivery-003
  Scenario: Assemble two distinct product families
    Given the approved product line contains the Standalone KMS and PKI+KMS families
    When their application contents are inspected
    Then Standalone KMS contains KMS without X.509, SSH, or CVC
    And PKI+KMS contains KMS together with the separate X.509, SSH, and CVC contexts

  @functional-requirement @non-functional-requirement @partial @req-platform-product-delivery-004
  Scenario Outline: Provide every approved delivery variant for each product family
    Given the approved product family is "<family>"
    When its "<variant>" assembly is selected
    Then the assembly contains only the contexts applicable to that product family
    And its runtime boundary matches the selected delivery variant

    Examples:
      | family         | variant     |
      | Standalone KMS | server-api  |
      | Standalone KMS | server-web  |
      | Standalone KMS | client-gui  |
      | Standalone KMS | desktop-gui |
      | PKI+KMS        | server-api  |
      | PKI+KMS        | server-web  |
      | PKI+KMS        | client-gui  |
      | PKI+KMS        | desktop-gui |

  @non-functional-requirement @partial @req-platform-product-delivery-005
  Scenario Outline: Package each server variant as an Alpine Docker image
    Given the "<family>" product family has an assembled "<variant>" application
    When its server image is built
    Then the result is a runnable Alpine-based Docker image for that family and variant

    Examples:
      | family         | variant    |
      | Standalone KMS | server-api |
      | Standalone KMS | server-web |
      | PKI+KMS        | server-api |
      | PKI+KMS        | server-web |

  @functional-requirement @non-functional-requirement @implemented-and-validated @web-acceptance @req-platform-product-delivery-006
  Scenario: Serve the shared web UI from server-web
    Given a product family provides server-api and server-web
    When an operator opens server-web in a browser
    Then server-web serves the shared web UI
    And backend operations are performed through that product family's API

  @functional-requirement @non-functional-requirement @implemented-and-validated @web-acceptance @req-platform-product-delivery-007
  Scenario: Call a remote API from client-gui
    Given client-gui embeds the shared web UI
    And the operator configures a remote server-api endpoint
    When the operator performs an available operation in client-gui
    Then the embedded web UI calls the configured remote server-api
    And client-gui does not substitute a local product API

  @functional-requirement @non-functional-requirement @implemented-and-validated @web-acceptance @req-platform-product-delivery-008
  Scenario: Run root CA and CVC administration locally in desktop-gui
    Given the PKI+KMS desktop-gui embeds the shared web UI, a local API, and its applicable local contexts
    And no remote server is available
    When an operator performs a root CA or CVC administration workflow
    Then the shared web UI calls the local API
    And the workflow is performed by the local PKI+KMS contexts without a remote server

  @functional-requirement @non-functional-requirement @placeholder @req-platform-product-delivery-009
  Scenario: Define the offline request and certificate exchange
    Given disconnected PKI+KMS administration requires certificate requests to enter the offline environment
    And issued certificates must leave the offline environment
    And the exchange and security protocol is not yet approved
    When that protocol is approved
    Then executable requirements must define the controlled request import and issued-certificate export behavior before implementation

  @functional-requirement @non-functional-requirement @placeholder @req-platform-product-delivery-010
  Scenario: Define removable-media exchange automation
    Given automatic removable-media detection and import or export orchestration are not approved capabilities
    When the removable-media workflow and its security controls are approved
    Then executable requirements must define media detection, authorization, import, export, failure, and audit behavior before implementation
