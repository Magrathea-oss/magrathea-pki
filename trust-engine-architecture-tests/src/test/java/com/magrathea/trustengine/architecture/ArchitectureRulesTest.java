package com.magrathea.trustengine.architecture;

import com.magrathea.trustengine.application.kms.audit.AuditEventIdentityConflictException;
import com.magrathea.trustengine.infrastructure.kms.journal.cipher.WireHelper;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.RestrictedLocalSigningResultJournalAdapter;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaModifier;
import com.tngtech.archunit.junit.AnalyzeClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchCondition;
import com.tngtech.archunit.lang.ArchRule;
import com.tngtech.archunit.lang.ConditionEvents;
import com.tngtech.archunit.lang.SimpleConditionEvent;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.security.MessageDigest;
import java.util.Base64;

import static com.tngtech.archunit.core.domain.JavaClass.Predicates.equivalentTo;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.classes;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;

/**
 * Trust Engine architecture rules (ADR 0015).
 *
 * <p>Package layout: x509 domain = {@code com.magrathea.trustengine.x509..},
 * KMS domain = {@code com.magrathea.trustengine.kms..}, application ACL layer =
 * {@code com.magrathea.trustengine.application..}, infrastructure =
 * {@code com.magrathea.trustengine.infrastructure..}, API adapter =
 * {@code com.magrathea.trustengine.api..}.</p>
 *
 * <p>ArchUnit {@code ignorePattern(...)} was removed before 1.5.0. CRL and OCSP domain
 * services contain no wire-format work. No {@code java.io} exception remains.</p>
 */
@AnalyzeClasses(packages = "com.magrathea.trustengine")
public class ArchitectureRulesTest {

    private static final String X509_DOMAIN = "com.magrathea.trustengine.x509..";
    private static final String KMS_DOMAIN = "com.magrathea.trustengine.kms..";
    private static final String APPLICATION = "com.magrathea.trustengine.application..";
    private static final String INFRASTRUCTURE = "com.magrathea.trustengine.infrastructure..";
    private static final String API_ADAPTER = "com.magrathea.trustengine.api..";

    @ArchTest
    static final ArchRule x509_has_no_domain_ca_hierarchy_repository = classes()
            .should(new ArchCondition<>("not declare a CA hierarchy persistence repository") {
                @Override
                public void check(JavaClass candidate, ConditionEvents events) {
                    if (candidate.getPackageName().equals("com.magrathea.trustengine.x509.ca.hierarchy")
                            && candidate.getSimpleName().equals("CaHierarchyRepository")) {
                        events.add(SimpleConditionEvent.violated(candidate,
                                "CA hierarchy persistence repositories belong to application boundaries"));
                    }
                }
            })
            .because("ADR 0015: domain packages must not define persistence boundaries");

    @ArchTest
    static final ArchRule ca_hierarchy_read_queries_are_not_domain_owned = classes()
            .that().haveSimpleName("CaHierarchyRepository")
            .should(new ArchCondition<>("not expose CA hierarchy read queries") {
                @Override
                public void check(JavaClass repository, ConditionEvents events) {
                    boolean exposesProjectionQuery = repository.getMethods().stream()
                            .anyMatch(method -> method.getName().equals("getHierarchy")
                                    || method.getName().equals("findRootCAs")
                                    || method.getName().equals("findIntermediateCAs")
                                    || method.getName().equals("findAll"));
                    if (exposesProjectionQuery) {
                        events.add(SimpleConditionEvent.violated(repository,
                                "CaHierarchyRepository exposes a CA hierarchy read query method"));
                    }
                }
            })
            .because("ADR 0015: CA hierarchy read queries belong to application ports, not the domain repository")
            .allowEmptyShould(true);

    @ArchTest
    static final ArchRule x509_revocation_repository_has_no_global_serial_lookup = classes()
            .that().haveSimpleName("RevocationRepository")
            .should(new ArchCondition<>("not expose a globally scoped certificate-serial lookup") {
                @Override
                public void check(JavaClass repository, ConditionEvents events) {
                    if (repository.getMethods().stream()
                            .anyMatch(method -> method.getName().equals("findBySerialNumber"))) {
                        events.add(SimpleConditionEvent.violated(repository,
                                "RevocationRepository exposes findBySerialNumber without issuer identity"));
                    }
                }
            })
            .because("D-M2-03: X.509 certificate serial numbers are scoped by issuer, not globally unique")
            .allowEmptyShould(true);

    @ArchTest
    static final ArchRule x509_ocsp_service_has_no_wire_encoding_or_provider_signing = noClasses()
            .that().haveSimpleName("OcspService")
            .should().dependOnClassesThat().resideInAnyPackage(
                    "java.nio.charset..", "java.security..", "javax.crypto..", "org.bouncycastle..")
            .because("D-M2-03: OCSP status decisions stay semantic; protocol encoding and signing belong outside the domain");

    @ArchTest
    static final ArchRule x509_crl_domain_has_no_wire_or_provider_dependencies = noClasses()
            .that().haveSimpleName("Crl").or().haveSimpleName("CrlService")
            .should().dependOnClassesThat().resideInAnyPackage(
                    "java.io..", "java.nio..", "java.security..", "javax.crypto..", "org.bouncycastle..")
            .because("D-M2-03: CRL domain facts stay semantic; DER encoding and provider signing belong to infrastructure");

    @ArchTest
    static final ArchRule x509_revocation_reason_does_not_own_rfc5280_codes = classes()
            .that().haveSimpleName("RevocationReason")
            .should(new ArchCondition<>("represent semantic reasons without protocol integer codes") {
                @Override
                public void check(JavaClass reason, ConditionEvents events) {
                    boolean protocolCodeField = reason.getFields().stream()
                            .anyMatch(field -> field.getName().equals("code"));
                    boolean protocolMappingMethod = reason.getMethods().stream()
                            .anyMatch(method -> method.getName().equals("code")
                                    || method.getName().equals("fromCode"));
                    if (protocolCodeField || protocolMappingMethod) {
                        events.add(SimpleConditionEvent.violated(reason,
                                "RevocationReason exposes RFC 5280 reasonCode parsing or formatting"));
                    }
                }
            })
            .because("D-M2-03 and ADR 0014: RFC 5280 wire-code mapping belongs to X.509 infrastructure, not domain vocabulary");

    @ArchTest
    static final ArchRule x509_ocsp_response_is_not_a_domain_document = noClasses()
            .that().haveSimpleName("OcspResponse")
            .should().resideInAPackage(X509_DOMAIN)
            .because("D-M2-03: encoded RFC 6960 response documents belong at the application/infrastructure boundary")
            .allowEmptyShould(true);

    @ArchTest
    static final ArchRule x509_revocation_repository_port_is_not_domain_owned = noClasses()
            .that().haveSimpleName("RevocationRepository")
            .should().resideInAPackage(X509_DOMAIN)
            .because("application owns persistence lookup; domain behavior receives explicit revocation facts")
            .allowEmptyShould(true);

    @ArchTest
    static final ArchRule x509_certificate_status_lookup_is_an_application_reactive_port = classes()
            .that().haveSimpleName("CertificateStatusLookupPort")
            .should(new ArchCondition<>("be application-owned and query by CertificateId with Mono") {
                @Override
                public void check(JavaClass port, ConditionEvents events) {
                    boolean applicationOwned = port.getPackageName().equals(
                            "com.magrathea.trustengine.application.x509.certificate.revocation");
                    boolean issuerScopedMonoLookup = port.getMethods().stream()
                            .anyMatch(method -> method.getName().equals("findByCertificateId")
                                    && method.getRawParameterTypes().size() == 1
                                    && method.getRawParameterTypes().get(0).getName().equals(
                                            "com.magrathea.trustengine.x509.certificate.identity.CertificateId")
                                    && method.getRawReturnType().getName().equals("reactor.core.publisher.Mono"));
                    if (!applicationOwned || !issuerScopedMonoLookup) {
                        events.add(SimpleConditionEvent.violated(port,
                                "Certificate status lookup must be an application-owned Mono<CertificateStatus> port keyed by CertificateId"));
                    }
                }
            })
            .because("application owns persistence lookup and preserves reactive zero-or-one cardinality");

    @ArchTest
    static final ArchRule x509_profile_repository_port_is_application_owned_and_reactive = classes()
            .that().haveSimpleName("CertificateProfileRepositoryPort")
            .should(new ArchCondition<>("be application-owned with reactive lookup and listing cardinality") {
                @Override
                public void check(JavaClass port, ConditionEvents events) {
                    boolean applicationOwned = port.getPackageName().equals(
                            "com.magrathea.trustengine.application.x509.profile");
                    boolean reactiveLookup = port.getMethods().stream()
                            .anyMatch(method -> method.getName().equals("findById")
                                    && method.getRawParameterTypes().size() == 1
                                    && method.getRawParameterTypes().get(0).getName().equals(
                                            "com.magrathea.trustengine.x509.profile.CertificateProfileId")
                                    && method.getRawReturnType().getName().equals("reactor.core.publisher.Mono"));
                    boolean reactiveListing = port.getMethods().stream()
                            .anyMatch(method -> method.getName().equals("findAll")
                                    && method.getRawParameterTypes().isEmpty()
                                    && method.getRawReturnType().getName().equals("reactor.core.publisher.Flux"));
                    if (!applicationOwned || !reactiveLookup || !reactiveListing) {
                        events.add(SimpleConditionEvent.violated(port,
                                "CertificateProfileRepositoryPort must be application-owned and expose Mono lookup plus Flux listing without extending the domain repository"));
                    }
                }
            })
            .because("repository and gateway ports belong to application boundaries and preserve reactive cardinality");

    @ArchTest
    static final ArchRule x509_profile_repository_port_does_not_extend_domain_repository = noClasses()
            .that().haveSimpleName("CertificateProfileRepositoryPort")
            .should().dependOnClassesThat().haveSimpleName("CertificateProfileRepository")
            .because("domain repositories are not application persistence ports");

    @ArchTest
    static final ArchRule x509_profile_repository_contract_is_not_domain_owned = noClasses()
            .that().haveSimpleName("CertificateProfileRepository")
            .should().resideInAPackage(X509_DOMAIN)
            .because("profile lookup and listing are application persistence concerns")
            .allowEmptyShould(true);

    @ArchTest
    static final ArchRule x509_ca_hierarchy_entry_repository_port_is_application_owned_and_reactive = classes()
            .that().haveSimpleName("CaHierarchyEntryRepositoryPort")
            .should(new ArchCondition<>("be application-owned with reactive save and lookup contracts") {
                @Override
                public void check(JavaClass port, ConditionEvents events) {
                    boolean applicationOwned = port.getPackageName().equals(
                            "com.magrathea.trustengine.application.x509.ca.hierarchy");
                    boolean reactiveSave = port.getMethods().stream()
                            .anyMatch(method -> method.getName().equals("save")
                                    && method.getRawParameterTypes().size() == 1
                                    && method.getRawParameterTypes().get(0).getName().equals(
                                            "com.magrathea.trustengine.x509.ca.hierarchy.CaEntry")
                                    && method.getRawReturnType().getName().equals("reactor.core.publisher.Mono"));
                    boolean reactiveLookup = port.getMethods().stream()
                            .anyMatch(method -> method.getName().equals("loadByIdentity")
                                    && method.getRawParameterTypes().size() == 1
                                    && method.getRawParameterTypes().get(0).getName().equals(
                                            "com.magrathea.trustengine.x509.ca.hierarchy.CaIdentity")
                                    && method.getRawReturnType().getName().equals("reactor.core.publisher.Mono"));
                    if (!applicationOwned || !reactiveSave || !reactiveLookup) {
                        events.add(SimpleConditionEvent.violated(port,
                                "CA hierarchy entry persistence must be application-owned and reactive"));
                    }
                }
            })
            .because("ADR 0015: application owns reactive repository boundaries for CA hierarchy entries");

    @ArchTest
    static final ArchRule x509_root_ca_domain_creation_does_not_own_persistence = classes()
            .that().haveSimpleName("CaHierarchyService")
            .should(new ArchCondition<>("not accept a repository when creating a root CA") {
                @Override
                public void check(JavaClass service, ConditionEvents events) {
                    boolean repositoryParameter = service.getMethods().stream()
                            .filter(method -> method.getName().equals("createRootCa"))
                            .anyMatch(method -> method.getRawParameterTypes().stream()
                                    .anyMatch(parameter -> parameter.getName().equals(
                                            "com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyRepository")));
                    if (repositoryParameter) {
                        events.add(SimpleConditionEvent.violated(service,
                                "CaHierarchyService.createRootCa accepts the domain persistence repository"));
                    }
                }
            })
            .because("ADR 0015 and REQ-X509-CA-HIERARCHY-001: root-CA persistence is application orchestration");

    @ArchTest
    static final ArchRule x509_intermediate_ca_domain_creation_does_not_own_persistence = classes()
            .that().haveSimpleName("CaHierarchyService")
            .should(new ArchCondition<>("not accept a repository when creating an intermediate CA") {
                @Override
                public void check(JavaClass service, ConditionEvents events) {
                    boolean repositoryParameter = service.getMethods().stream()
                            .filter(method -> method.getName().equals("createIntermediateCa"))
                            .anyMatch(method -> method.getRawParameterTypes().stream()
                                    .anyMatch(parameter -> parameter.getName().equals(
                                            "com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyRepository")));
                    if (repositoryParameter) {
                        events.add(SimpleConditionEvent.violated(service,
                                "CaHierarchyService.createIntermediateCa accepts the domain persistence repository"));
                    }
                }
            })
            .because("ADR 0015 and REQ-X509-CA-HIERARCHY-002: intermediate-CA persistence is application orchestration");

    @ArchTest
    static final ArchRule x509_intermediate_ca_use_case_uses_application_owned_reactive_boundaries = classes()
            .that().haveSimpleName("CreateIntermediateCaUseCase")
            .should(new ArchCondition<>("use an application inbound port and reactive persistence port") {
                @Override
                public void check(JavaClass useCase, ConditionEvents events) {
                    boolean applicationOwned = useCase.getPackageName().equals(
                            "com.magrathea.trustengine.application.x509.ca.hierarchy");
                    boolean inboundPort = useCase.getRawInterfaces().stream()
                            .anyMatch(type -> type.getName().equals(
                                    "com.magrathea.trustengine.application.x509.ca.hierarchy.CreateIntermediateCaPort"));
                    boolean reactiveResult = useCase.getMethods().stream()
                            .anyMatch(method -> method.getName().equals("createIntermediateCa")
                                    && method.getRawReturnType().getName().equals("reactor.core.publisher.Mono"));
                    boolean applicationPersistence = useCase.getFields().stream()
                            .anyMatch(field -> field.getRawType().getName().equals(
                                    "com.magrathea.trustengine.application.x509.ca.hierarchy.CaHierarchyEntryRepositoryPort"));
                    boolean signingCoordinator = useCase.getFields().stream()
                            .anyMatch(field -> field.getRawType().getName().equals(
                                    "com.magrathea.trustengine.application.x509.certificate.issuance.CertificateSigningCoordinator"));
                    boolean subjectPublicKeyPort = useCase.getFields().stream()
                            .anyMatch(field -> field.getRawType().getName().equals(
                                    "com.magrathea.trustengine.application.x509.ca.hierarchy.CaSubjectPublicKeyPort"));
                    if (!applicationOwned || !inboundPort || !reactiveResult || !applicationPersistence
                            || !signingCoordinator || !subjectPublicKeyPort) {
                        events.add(SimpleConditionEvent.violated(useCase,
                                "CreateIntermediateCaUseCase must use application persistence, key, and signing boundaries"));
                    }
                }
            })
            .because("REQ-X509-CA-HIERARCHY-002: intermediate-CA creation and persistence are application orchestration");

    @ArchTest
    static final ArchRule x509_intermediate_ca_use_case_does_not_use_domain_repository = noClasses()
            .that().haveSimpleName("CreateIntermediateCaUseCase")
            .should().dependOnClassesThat().haveSimpleName("CaHierarchyRepository")
            .because("REQ-X509-CA-HIERARCHY-002: persistence is delegated through an application-owned reactive port");

    @ArchTest
    static final ArchRule x509_intermediate_ca_use_case_does_not_use_domain_serialization_or_signing = noClasses()
            .that().haveSimpleName("CreateIntermediateCaUseCase")
            .should().dependOnClassesThat().haveSimpleName("TbsDerEncoder")
            .orShould().dependOnClassesThat().haveSimpleName("SigningService")
            .because("REQ-X509-CA-HIERARCHY-002: encoding and signing use application-owned boundaries");

    @ArchTest
    static final ArchRule x509_root_ca_use_case_uses_application_owned_reactive_boundaries = classes()
            .that().haveSimpleName("CreateRootCaUseCase")
            .should(new ArchCondition<>("use an application inbound port and reactive persistence port") {
                @Override
                public void check(JavaClass useCase, ConditionEvents events) {
                    boolean applicationOwned = useCase.getPackageName().equals(
                            "com.magrathea.trustengine.application.x509.ca.hierarchy");
                    boolean inboundPort = useCase.getRawInterfaces().stream()
                            .anyMatch(type -> type.getName().equals(
                                    "com.magrathea.trustengine.application.x509.ca.hierarchy.CreateRootCaPort"));
                    boolean reactiveResult = useCase.getMethods().stream()
                            .anyMatch(method -> method.getName().equals("createRootCa")
                                    && method.getRawReturnType().getName().equals("reactor.core.publisher.Mono"));
                    boolean applicationPersistence = useCase.getFields().stream()
                            .anyMatch(field -> field.getRawType().getName().equals(
                                    "com.magrathea.trustengine.application.x509.ca.hierarchy.CaHierarchyEntryRepositoryPort"));
                    if (!applicationOwned || !inboundPort || !reactiveResult || !applicationPersistence) {
                        events.add(SimpleConditionEvent.violated(useCase,
                                "CreateRootCaUseCase must use an application inbound port and reactive persistence port"));
                    }
                }
            })
            .because("REQ-X509-CA-HIERARCHY-001: root creation and persistence are application orchestration");

    @ArchTest
    static final ArchRule x509_root_ca_use_case_does_not_use_domain_repository = noClasses()
            .that().haveSimpleName("CreateRootCaUseCase")
            .should().dependOnClassesThat().haveSimpleName("CaHierarchyRepository")
            .because("REQ-X509-CA-HIERARCHY-001: persistence is delegated through an application-owned reactive port");

    @ArchTest
    static final ArchRule x509_root_ca_use_case_does_not_use_domain_orchestration = noClasses()
            .that().haveSimpleName("CreateRootCaUseCase")
            .should().dependOnClassesThat().haveSimpleName("CaHierarchyService")
            .because("REQ-X509-CA-HIERARCHY-001: root creation orchestration belongs to the application");

    @ArchTest
    static final ArchRule x509_root_ca_use_case_does_not_use_domain_tbs_encoder = noClasses()
            .that().haveSimpleName("CreateRootCaUseCase")
            .should().dependOnClassesThat().haveSimpleName("TbsDerEncoder")
            .because("REQ-X509-CA-HIERARCHY-001: TBS encoding uses the application coordinator");

    @ArchTest
    static final ArchRule x509_root_ca_use_case_does_not_use_domain_signing_service = noClasses()
            .that().haveSimpleName("CreateRootCaUseCase")
            .should().dependOnClassesThat().haveSimpleName("SigningService")
            .because("REQ-X509-CA-HIERARCHY-001: signing uses the PKI application boundary");

    @ArchTest
    static final ArchRule x509_ca_subject_public_key_port_is_application_owned_and_reactive = classes()
            .that().haveSimpleName("CaSubjectPublicKeyPort")
            .should(new ArchCondition<>("be application-owned and return a reactive SPKI result") {
                @Override
                public void check(JavaClass port, ConditionEvents events) {
                    boolean applicationOwned = port.getPackageName().equals(
                            "com.magrathea.trustengine.application.x509.ca.hierarchy");
                    boolean reactiveSpki = port.getMethods().stream()
                            .anyMatch(method -> method.getName().equals("subjectPublicKeyInfo")
                                    && method.getRawReturnType().getName().equals("reactor.core.publisher.Mono"));
                    if (!applicationOwned || !reactiveSpki) {
                        events.add(SimpleConditionEvent.violated(port,
                                "CA subject-public-key resolution must be an application-owned reactive port"));
                    }
                }
            })
            .because("REQ-X509-CA-HIERARCHY-001: public-key material is resolved at an application boundary");

    @ArchTest
    static final ArchRule x509_ca_hierarchy_projection_query_port_is_application_owned_and_reactive = classes()
            .that().haveSimpleName("CaHierarchyProjectionQueryPort")
            .should(new ArchCondition<>("be application-owned and return Mono for the projection query") {
                @Override
                public void check(JavaClass port, ConditionEvents events) {
                    boolean applicationOwned = port.getPackageName().equals(
                            "com.magrathea.trustengine.application.x509.ca.hierarchy");
                    boolean reactiveQuery = port.getMethods().stream()
                            .anyMatch(method -> method.getName().equals("loadHierarchy")
                                    && method.getRawParameterTypes().isEmpty()
                                    && method.getRawReturnType().getName().equals("reactor.core.publisher.Mono"));
                    if (!applicationOwned || !reactiveQuery) {
                        events.add(SimpleConditionEvent.violated(port,
                                "CA hierarchy projection query must be an application-owned Mono port"));
                    }
                }
            })
            .because("ADR 0015: application owns the query boundary for CA hierarchy projections");

    @ArchTest
    static final ArchRule x509_ca_entry_by_subject_query_port_is_application_owned_and_reactive = classes()
            .that().haveSimpleName("CaEntryBySubjectQueryPort")
            .should(new ArchCondition<>("be application-owned and return Mono for subject lookup") {
                @Override
                public void check(JavaClass port, ConditionEvents events) {
                    boolean applicationOwned = port.getPackageName().equals(
                            "com.magrathea.trustengine.application.x509.ca.hierarchy");
                    boolean reactiveQuery = port.getMethods().stream()
                            .anyMatch(method -> method.getName().equals("findBySubject")
                                    && method.getRawParameterTypes().size() == 1
                                    && method.getRawParameterTypes().get(0).getName().equals("java.lang.String")
                                    && method.getRawReturnType().getName().equals("reactor.core.publisher.Mono"));
                    if (!applicationOwned || !reactiveQuery) {
                        events.add(SimpleConditionEvent.violated(port,
                                "CA subject lookup must be an application-owned Mono port"));
                    }
                }
            })
            .because("REQ-X509-CA-HIERARCHY-004: subject lookup is a reactive application persistence query");

    @ArchTest
    static final ArchRule x509_list_hierarchy_inbound_port_is_application_owned_and_reactive = classes()
            .that().haveSimpleName("ListHierarchyPort")
            .should(new ArchCondition<>("be application-owned and return Mono from the list use case") {
                @Override
                public void check(JavaClass port, ConditionEvents events) {
                    boolean applicationOwned = port.getPackageName().equals(
                            "com.magrathea.trustengine.application.x509.ca.hierarchy");
                    boolean reactiveListing = port.getMethods().stream()
                            .anyMatch(method -> method.getName().equals("listHierarchy")
                                    && method.getRawReturnType().getName().equals("reactor.core.publisher.Mono"));
                    if (!applicationOwned || !reactiveListing) {
                        events.add(SimpleConditionEvent.violated(port,
                                "ListHierarchyPort must be application-owned and reactive"));
                    }
                }
            })
            .because("REQ-X509-CA-HIERARCHY-003: application query cardinality is zero-or-one and reactive");

    @ArchTest
    static final ArchRule x509_find_ca_inbound_port_is_application_owned_and_reactive = classes()
            .that().haveSimpleName("CaHierarchyQueryPort")
            .should(new ArchCondition<>("be application-owned and return Mono from the find use case") {
                @Override
                public void check(JavaClass port, ConditionEvents events) {
                    boolean applicationOwned = port.getPackageName().equals(
                            "com.magrathea.trustengine.application.x509.ca.hierarchy");
                    boolean reactiveFind = port.getMethods().stream()
                            .anyMatch(method -> method.getName().equals("findCa")
                                    && method.getRawReturnType().getName().equals("reactor.core.publisher.Mono"));
                    if (!applicationOwned || !reactiveFind) {
                        events.add(SimpleConditionEvent.violated(port,
                                "CaHierarchyQueryPort must be application-owned and reactive"));
                    }
                }
            })
            .because("REQ-X509-CA-HIERARCHY-004: subject lookup preserves reactive zero-or-one cardinality");

    @ArchTest
    static final ArchRule x509_list_hierarchy_use_case_does_not_use_domain_repository = noClasses()
            .that().haveSimpleName("ListHierarchyUseCase")
            .should().dependOnClassesThat().haveSimpleName("CaHierarchyRepository")
            .because("REQ-X509-CA-HIERARCHY-003: projection loading is delegated through the application query port");

    @ArchTest
    static final ArchRule x509_list_hierarchy_use_case_does_not_use_domain_service = noClasses()
            .that().haveSimpleName("ListHierarchyUseCase")
            .should().dependOnClassesThat().haveSimpleName("CaHierarchyService")
            .because("REQ-X509-CA-HIERARCHY-003: listing is application orchestration, not domain service behavior");

    @ArchTest
    static final ArchRule x509_find_ca_use_case_does_not_use_domain_repository = noClasses()
            .that().haveSimpleName("FindCaUseCase")
            .should().dependOnClassesThat().haveSimpleName("CaHierarchyRepository")
            .because("REQ-X509-CA-HIERARCHY-004: subject lookup is delegated through an application query port");

    @ArchTest
    static final ArchRule x509_find_ca_use_case_does_not_use_domain_service = noClasses()
            .that().haveSimpleName("FindCaUseCase")
            .should().dependOnClassesThat().haveSimpleName("CaHierarchyService")
            .because("REQ-X509-CA-HIERARCHY-004: CA subject query orchestration belongs to the application");

    @ArchTest
    static final ArchRule x509_deployment_policy_repository_port_is_application_owned_and_reactive = classes()
            .that().haveSimpleName("DeploymentPolicySnapshotRepositoryPort")
            .should(new ArchCondition<>("be application-owned with reactive persistence cardinality") {
                @Override
                public void check(JavaClass port, ConditionEvents events) {
                    boolean applicationOwned = port.getPackageName().equals(
                            "com.magrathea.trustengine.application.x509.deployment.policy");
                    boolean reactiveStore = port.getMethods().stream()
                            .anyMatch(method -> method.getName().equals("store")
                                    && method.getRawParameterTypes().size() == 1
                                    && method.getRawParameterTypes().get(0).getName().equals(
                                            "com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySnapshot")
                                    && method.getRawReturnType().getName().equals("reactor.core.publisher.Mono"));
                    boolean reactiveLookup = port.getMethods().stream()
                            .anyMatch(method -> method.getName().equals("findById")
                                    && method.getRawReturnType().getName().equals("reactor.core.publisher.Mono"));
                    boolean reactiveListing = port.getMethods().stream()
                            .anyMatch(method -> method.getName().equals("findAll")
                                    && method.getRawReturnType().getName().equals("reactor.core.publisher.Flux"));
                    boolean reactiveDelete = port.getMethods().stream()
                            .anyMatch(method -> method.getName().equals("delete")
                                    && method.getRawReturnType().getName().equals("reactor.core.publisher.Mono"));
                    if (!applicationOwned || !reactiveStore || !reactiveLookup
                            || !reactiveListing || !reactiveDelete) {
                        events.add(SimpleConditionEvent.violated(port,
                                "DeploymentPolicySnapshotRepositoryPort must be application-owned and expose reactive store, lookup, listing, and deletion contracts"));
                    }
                }
            })
            .because("application owns persistence boundaries and reactive ports preserve natural cardinality");

    @ArchTest
    static final ArchRule x509_deployment_policy_repository_is_not_domain_owned = noClasses()
            .that().haveSimpleName("DeploymentPolicySnapshotRepository")
            .should().resideInAPackage(X509_DOMAIN)
            .because("the immutable deployment-policy document store is an application persistence boundary")
            .allowEmptyShould(true);

    @ArchTest
    static final ArchRule pki_domain_acl = noClasses()
            .that().resideInAPackage(X509_DOMAIN)
            .should().dependOnClassesThat().resideInAPackage(KMS_DOMAIN)
            .because("ADR 0015: the PKI (x509) domain must never depend on the KMS domain; "
                    + "cross-context calls go through the application ACL layer");

    @ArchTest
    static final ArchRule x509_issuance_request_is_application_owned = noClasses()
            .that().haveSimpleName("IssuanceRequest")
            .should().resideInAPackage(X509_DOMAIN)
            .allowEmptyShould(true)
            .because("ADR 0015: issuance input is an application command; domain contracts exclude SPKI bytes");

    @ArchTest
    static final ArchRule x509_issuance_command_is_application_owned = classes()
            .that().haveSimpleName("CertificateIssuanceCommand")
            .should().resideInAPackage("com.magrathea.trustengine.application.x509.certificate.issuance..")
            .because("issuance commands contain protocol input such as SubjectPublicKeyInfo bytes and belong at the application boundary");

    @ArchTest
    static final ArchRule x509_domain_does_not_own_serialization_or_signing_ports = classes()
            .that().resideInAPackage(X509_DOMAIN)
            .should(new ArchCondition<>("not declare serialization or provider-signing ports") {
                @Override
                public void check(JavaClass candidate, ConditionEvents events) {
                    String typeName = candidate.getSimpleName();
                    if (typeName.equals("TbsDerEncoder") || typeName.equals("SigningService")) {
                        events.add(SimpleConditionEvent.violated(candidate,
                                typeName + " is an operational boundary and must not be domain-owned"));
                    }
                }
            })
            .because("ADR 0020: TBS DER encoding and signing are application/infrastructure responsibilities");

    @ArchTest
    static final ArchRule x509_issuance_domain_service_does_not_invoke_serialization_or_signing = classes()
            .that().haveSimpleName("IssuanceService")
            .should(new ArchCondition<>("not accept encoding or signing collaborators") {
                @Override
                public void check(JavaClass service, ConditionEvents events) {
                    boolean operationalCollaborator = service.getMethods().stream()
                            .flatMap(method -> method.getRawParameterTypes().stream())
                            .anyMatch(parameter -> parameter.getSimpleName().equals("TbsDerEncoder")
                                    || parameter.getSimpleName().equals("SigningService"));
                    if (operationalCollaborator) {
                        events.add(SimpleConditionEvent.violated(service,
                                "IssuanceService delegates serialization or signing from the domain"));
                    }
                }
            })
            .because("ADR 0020: domain issuance behavior must not orchestrate DER encoding or cryptographic providers");

    @ArchTest
    static final ArchRule x509_issuance_extension_metadata_does_not_carry_wire_identifiers = classes()
            .that().haveSimpleName("ExtensionSpec")
            .should(new ArchCondition<>("not carry protocol OIDs or wire criticality flags") {
                @Override
                public void check(JavaClass extensionSpec, ConditionEvents events) {
                    boolean hasOid = extensionSpec.getFields().stream()
                            .anyMatch(field -> field.getName().equals("oid")
                                    && field.getRawType().getName().equals(String.class.getName()));
                    boolean hasCriticality = extensionSpec.getFields().stream()
                            .anyMatch(field -> field.getName().equals("critical")
                                    && (field.getRawType().getName().equals("boolean")
                                            || field.getRawType().getName().equals(Boolean.class.getName())));
                    if (hasOid || hasCriticality) {
                        events.add(SimpleConditionEvent.violated(extensionSpec,
                                "ExtensionSpec carries protocol OID or criticality metadata in the domain"));
                    }
                }
            })
            .allowEmptyShould(true)
            .because("ADR 0020: infrastructure maps semantic extension values to X.509 wire identifiers");

    @ArchTest
    static final ArchRule x509_certificate_issuance_use_case_does_not_depend_on_domain_tbs_encoder = noClasses()
            .that().haveSimpleName("CertificateIssuanceUseCase")
            .should().dependOnClassesThat().haveSimpleName("TbsDerEncoder")
            .because("DER encoding belongs behind an application-owned port and specialized infrastructure adapter");

    @ArchTest
    static final ArchRule x509_certificate_issuance_use_case_does_not_depend_on_domain_signing_service = noClasses()
            .that().haveSimpleName("CertificateIssuanceUseCase")
            .should().dependOnClassesThat().haveSimpleName("SigningService")
            .because("issuance orchestration invokes signing through a PKI application port, not a domain-owned provider boundary");

    @ArchTest
    static final ArchRule x509_cross_certify_use_case_does_not_depend_on_domain_tbs_encoder = noClasses()
            .that().haveSimpleName("CrossCertifyUseCase")
            .should().dependOnClassesThat().haveSimpleName("TbsDerEncoder")
            .because("cross-certification TBS encoding belongs behind the application signing coordinator");

    @ArchTest
    static final ArchRule x509_cross_certify_use_case_does_not_depend_on_domain_signing_service = noClasses()
            .that().haveSimpleName("CrossCertifyUseCase")
            .should().dependOnClassesThat().haveSimpleName("SigningService")
            .because("cross-certification signing belongs behind the PKI application signing port");

    @ArchTest
    static final ArchRule x509_cross_certify_does_not_read_domain_tbs_document = noClasses()
            .that().haveSimpleName("CrossCertifyUseCase")
            .should().dependOnClassesThat().haveSimpleName("TbsCertificateStruct")
            .because("ADR 0015 and D-M2-02: application cross-certification resolves CA subject keys through a PKI-owned port, not a domain wire document");

    @ArchTest
    static final ArchRule x509_cross_certify_uses_injected_clock = noClasses()
            .that().haveSimpleName("CrossCertifyUseCase")
            .should().callMethod(Instant.class, "now")
            .because("CA validity time is supplied by the application composition root through Clock");

    @ArchTest
    static final ArchRule x509_renew_ca_use_case_does_not_read_domain_tbs_document = noClasses()
            .that().haveSimpleName("RenewCaCertificateUseCase")
            .should().dependOnClassesThat().haveSimpleName("TbsCertificateStruct")
            .because("ADR 0015 and D-M2-02: renewal resolves the CA subject key through its application-owned key port");

    @ArchTest
    static final ArchRule x509_renew_ca_use_case_does_not_depend_on_domain_tbs_encoder = noClasses()
            .that().haveSimpleName("RenewCaCertificateUseCase")
            .should().dependOnClassesThat().haveSimpleName("TbsDerEncoder")
            .because("CA renewal TBS encoding belongs behind the application signing coordinator");

    @ArchTest
    static final ArchRule x509_renew_ca_use_case_does_not_depend_on_domain_signing_service = noClasses()
            .that().haveSimpleName("RenewCaCertificateUseCase")
            .should().dependOnClassesThat().haveSimpleName("SigningService")
            .because("CA renewal signing belongs behind the PKI application signing port");

    @ArchTest
    static final ArchRule x509_ca_hierarchy_domain_service_does_not_depend_on_repository = noClasses()
            .that().haveSimpleName("CaHierarchyService")
            .should().dependOnClassesThat().haveSimpleName("CaHierarchyRepository")
            .because("CA hierarchy persistence is owned by application use cases, not the domain service");

    @ArchTest
    static final ArchRule x509_ca_hierarchy_domain_service_does_not_depend_on_ca_entry = noClasses()
            .that().haveSimpleName("CaHierarchyService")
            .should().dependOnClassesThat().haveSimpleName("CaEntry")
            .because("CA admission consumes only the semantic certificate facts needed by its domain policy");

    @ArchTest
    static final ArchRule x509_ca_hierarchy_domain_service_does_not_depend_on_issued_certificate = noClasses()
            .that().haveSimpleName("CaHierarchyService")
            .should().dependOnClassesThat().haveSimpleName("IssuedCertificate")
            .because("the signed certificate artifact is not a domain policy input");

    @ArchTest
    static final ArchRule x509_cross_certify_use_case_uses_application_repository_port = noClasses()
            .that().haveSimpleName("CrossCertifyUseCase")
            .should().dependOnClassesThat().haveSimpleName("CaHierarchyRepository")
            .because("cross-certification loads CA entries through an application-owned reactive port");

    @ArchTest
    static final ArchRule x509_renew_ca_use_case_uses_application_repository_port = noClasses()
            .that().haveSimpleName("RenewCaCertificateUseCase")
            .should().dependOnClassesThat().haveSimpleName("CaHierarchyRepository")
            .because("CA renewal loads its entry through an application-owned reactive port");

    @ArchTest
    static final ArchRule x509_cross_certify_port_returns_mono = classes()
            .that().haveSimpleName("CrossCertifyPort")
            .should(new ArchCondition<>("return Mono from crossCertify") {
                @Override
                public void check(JavaClass port, ConditionEvents events) {
                    boolean reactive = port.getMethods().stream()
                            .anyMatch(method -> method.getName().equals("crossCertify")
                                    && method.getRawReturnType().getName()
                                    .equals("reactor.core.publisher.Mono"));
                    if (!reactive) {
                        events.add(SimpleConditionEvent.violated(port,
                                "CrossCertifyPort.crossCertify must return Mono"));
                    }
                }
            })
            .because("application ports preserve reactive-stream cardinality and demand");

    @ArchTest
    static final ArchRule x509_renew_ca_port_returns_mono = classes()
            .that().haveSimpleName("RenewCaCertificatePort")
            .should(new ArchCondition<>("return Mono from renewCaCertificate") {
                @Override
                public void check(JavaClass port, ConditionEvents events) {
                    boolean reactive = port.getMethods().stream()
                            .anyMatch(method -> method.getName().equals("renewCaCertificate")
                                    && method.getRawReturnType().getName()
                                    .equals("reactor.core.publisher.Mono"));
                    if (!reactive) {
                        events.add(SimpleConditionEvent.violated(port,
                                "RenewCaCertificatePort.renewCaCertificate must return Mono"));
                    }
                }
            })
            .because("application ports preserve reactive-stream cardinality and demand");

    @ArchTest
    static final ArchRule x509_root_ca_command_uses_pki_owned_key_reference = noClasses()
            .that().haveSimpleName("CreateRootCaCommand")
            .should().dependOnClassesThat().resideInAPackage(KMS_DOMAIN)
            .because("ADR 0015 and D-M2-02: PKI application commands carry PKI-owned opaque key references, not Key Management domain types");

    @ArchTest
    static final ArchRule x509_intermediate_ca_command_uses_pki_owned_key_reference = noClasses()
            .that().haveSimpleName("CreateIntermediateCaCommand")
            .should().dependOnClassesThat().resideInAPackage(KMS_DOMAIN)
            .because("ADR 0015 and D-M2-02: PKI application commands carry PKI-owned opaque key references, not Key Management domain types");

    @ArchTest
    static final ArchRule x509_cross_certify_command_uses_pki_owned_key_references = noClasses()
            .that().haveSimpleName("CrossCertifyCommand")
            .should().dependOnClassesThat().resideInAPackage(KMS_DOMAIN)
            .because("ADR 0015 and D-M2-02: PKI application commands carry PKI-owned opaque key references, not Key Management domain types");

    @ArchTest
    static final ArchRule x509_ca_renewal_command_uses_pki_owned_key_reference = noClasses()
            .that().haveSimpleName("RenewCaCertificateCommand")
            .should().dependOnClassesThat().resideInAPackage(KMS_DOMAIN)
            .because("ADR 0015 and D-M2-02: PKI application commands carry PKI-owned opaque key references, not Key Management domain types");

    @ArchTest
    static final ArchRule kms_domain_acl = noClasses()
            .that().resideInAPackage(KMS_DOMAIN)
            .should().dependOnClassesThat().resideInAPackage(X509_DOMAIN)
            .because("ADR 0015: the KMS domain must never depend on the PKI (x509) domain");

    @ArchTest
    static final ArchRule domain_framework_purity = noClasses()
            .that().resideInAnyPackage(X509_DOMAIN, KMS_DOMAIN)
            .should().dependOnClassesThat().resideInAnyPackage("reactor.core..", "org.springframework..")
            .because("domain code stays pure: no Reactor or Spring framework dependencies in x509/KMS domains");

    @ArchTest
    static final ArchRule domain_serialization_library_purity = noClasses()
            .that().resideInAnyPackage(X509_DOMAIN, KMS_DOMAIN)
            .should().dependOnClassesThat()
                    .resideInAnyPackage("tools.jackson..", "org.snakeyaml..", "org.bouncycastle..")
            .because("domain code stays pure: serialization/parsing/crypto libraries live in infrastructure");

    @ArchTest
    static final ArchRule kms_prehashed_digest_is_application_owned = classes()
            .that().haveSimpleName("Sha256PrehashedDigest")
            .should().resideInAPackage("com.magrathea.trustengine.application.kms.signing")
            .because("REQ-KMS-SIGNING-006/007: the raw digest is validated at the application trust boundary, not retained as domain state");

    @ArchTest
    static final ArchRule kms_signing_request_fingerprint_does_not_store_or_expose_wire_bytes = classes()
            .that().haveSimpleName("SigningRequestFingerprint")
            .should(new ArchCondition<>("represent the 256-bit fingerprint without byte arrays") {
                @Override
                public void check(JavaClass fingerprint, ConditionEvents events) {
                    boolean byteArrayField = fingerprint.getFields().stream()
                            .anyMatch(field -> field.getRawType().isArray()
                                    && field.getRawType().getComponentType().getName().equals("byte"));
                    boolean byteArrayMethod = fingerprint.getMethods().stream()
                            .anyMatch(method -> method.getRawReturnType().isArray()
                                    && method.getRawReturnType().getComponentType().getName().equals("byte")
                                    || method.getRawParameterTypes().stream().anyMatch(parameter ->
                                            parameter.isArray()
                                                    && parameter.getComponentType().getName().equals("byte")));
                    boolean byteArrayConstructor = fingerprint.getConstructors().stream()
                            .anyMatch(constructor -> constructor.getRawParameterTypes().stream()
                                    .anyMatch(parameter -> parameter.isArray()
                                            && parameter.getComponentType().getName().equals("byte")));
                    if (byteArrayField || byteArrayMethod || byteArrayConstructor) {
                        events.add(SimpleConditionEvent.violated(fingerprint,
                                "SigningRequestFingerprint stores or exposes raw wire bytes"));
                    }
                }
            })
            .because("REQ-KMS-KEY-AUDIT-009/010: fingerprint bytes are parsed and serialized only at infrastructure edges");

    @ArchTest
    static final ArchRule kms_domain_types_do_not_expose_byte_arrays = classes()
            .that().resideInAPackage(KMS_DOMAIN)
            .should(new ArchCondition<>("keep raw bytes outside KMS domain contracts") {
                @Override
                public void check(JavaClass candidate, ConditionEvents events) {
                    boolean byteArrayField = candidate.getFields().stream()
                            .anyMatch(field -> isByteArray(field.getRawType()));
                    boolean byteArrayMethod = candidate.getMethods().stream()
                            .anyMatch(method -> isByteArray(method.getRawReturnType())
                                    || method.getRawParameterTypes().stream().anyMatch(
                                            ArchitectureRulesTest::isByteArray));
                    boolean byteArrayConstructor = candidate.getConstructors().stream()
                            .anyMatch(constructor -> constructor.getRawParameterTypes().stream()
                                    .anyMatch(ArchitectureRulesTest::isByteArray));
                    if (byteArrayField || byteArrayMethod || byteArrayConstructor) {
                        events.add(SimpleConditionEvent.violated(candidate,
                                "KMS domain type stores or exposes a byte array"));
                    }
                }
            })
            .because("ADR 0014: domain contracts do not contain byte arrays or protocol material");

    @ArchTest
    static final ArchRule signing_terminal_outcome_does_not_own_wire_tokens = classes()
            .that().haveSimpleName("SigningTerminalOutcome")
            .should(new ArchCondition<>("keep terminal outcome wire tokens outside the domain") {
                @Override
                public void check(JavaClass candidate, ConditionEvents events) {
                    boolean exposesWireToken = candidate.getMethods().stream()
                            .anyMatch(method -> method.getName().equals("wireToken")
                                    || method.getName().equals("findByWireToken"));
                    if (exposesWireToken) {
                        events.add(SimpleConditionEvent.violated(candidate,
                                "SigningTerminalOutcome owns persistence token parsing or formatting"));
                    }
                }
            })
            .because("ADR 0014 and REQ-KMS-KEY-AUDIT-010: signing journal tokens belong to infrastructure");

    private static boolean isByteArray(JavaClass type) {
        return type.isArray() && type.getComponentType().getName().equals("byte");
    }

    @ArchTest
    static final ArchRule kms_signing_request_binding_does_not_encode_utf8 = noClasses()
            .that().haveSimpleName("SigningRequestBinding")
            .should().dependOnClassesThat().resideInAnyPackage("java.nio.charset..")
            .because("ADR 0014: caller-identity wire bounds belong in infrastructure encoders/parsers");

    @ArchTest
    static final ArchRule kms_key_handle_does_not_encode_utf8 = noClasses()
            .that().haveSimpleName("KeyHandle")
            .should().dependOnClassesThat().resideInAnyPackage("java.nio.charset..")
            .because("ADR 0014: KeyHandle's UTF-8 wire-size admission belongs at infrastructure boundaries");

    @ArchTest
    static final ArchRule x509_certificate_encode_request_is_not_a_domain_type = noClasses()
            .that().haveSimpleName("CertificateEncodeRequest")
            .should().resideInAnyPackage(X509_DOMAIN)
            .because("complete certificate DER encoding requests belong to the application boundary")
            .allowEmptyShould(true);

    @ArchTest
    static final ArchRule certificate_profile_sort_does_not_encode_tokens = noClasses()
            .that().haveSimpleName("CertificateProfile")
            .should().dependOnClassesThat(equivalentTo(StandardCharsets.class))
            .because("the domain orders its closed set of ASCII profile tokens without encoding wire bytes")
            .allowEmptyShould(true);

    @ArchTest
    static final ArchRule x509_subject_template_does_not_encode_utf8 = noClasses()
            .that().haveSimpleName("SubjectTemplate")
            .should().dependOnClassesThat(equivalentTo(StandardCharsets.class))
            .because("ADR 0001's serialized UTF-8 byte-length admission belongs in the YAML infrastructure adapter")
            .allowEmptyShould(true);

    @ArchTest
    static final ArchRule domain_no_cryptographic_digest = noClasses()
            .that().resideInAnyPackage(X509_DOMAIN, KMS_DOMAIN)
            .should().dependOnClassesThat(equivalentTo(MessageDigest.class))
            .because("cryptographic digest computation belongs to infrastructure, not domain behavior");

    @ArchTest
    static final ArchRule x509_domain_does_not_read_wall_clock = noClasses()
            .that().resideInAPackage(X509_DOMAIN)
            .should().callMethod(Instant.class, "now")
            .because("application use cases supply the current instant to deterministic X.509 domain policy")
            .allowEmptyShould(true);

    @ArchTest
    static final ArchRule kms_domain_does_not_decode_base64_identity_tokens = noClasses()
            .that().resideInAPackage(KMS_DOMAIN)
            .should().dependOnClassesThat(equivalentTo(Base64.class))
            .because("KMS identity values retain canonical token grammar without decoding wire bytes")
            .allowEmptyShould(true);

    @ArchTest
    static final ArchRule policy_denial_event_does_not_encode_utf8 = noClasses()
            .that().haveSimpleName("PolicyDenialEvent")
            .should().dependOnClassesThat().resideInAnyPackage("java.nio.charset..")
            .because("strict UTF-8 admission for the audit wire format belongs in infrastructure");

    @ArchTest
    static final ArchRule aes_key_use_audit_event_does_not_encode_utf8 = noClasses()
            .that().haveSimpleName("AesKeyUseAuditEvent")
            .should().dependOnClassesThat().resideInAnyPackage("java.nio.charset..")
            .because("strict UTF-8 admission for the terminal audit wire format belongs in infrastructure");

    @ArchTest
    static final ArchRule kms_frame_binding_uses_bounded_utf8_encoding = classes()
            .that().haveSimpleName("FrameBinding")
            .should().callMethod(WireHelper.class, "boundedUtf8", String.class, int.class, String.class)
            .because("ADR 0014: canonical signing identity fields use the strict infrastructure UTF-8 boundary");

    @ArchTest
    static final ArchRule kms_frame_domain_separators_are_not_public_mutable_arrays = classes()
            .that().haveSimpleName("FrameConstants")
            .should(new ArchCondition<>("keep protocol domain-separator arrays private") {
                @Override
                public void check(JavaClass constants, ConditionEvents events) {
                    boolean exposesMutableArray = constants.getFields().stream()
                            .anyMatch(field -> field.getRawType().isArray()
                                    && field.getRawType().getComponentType().getName().equals("byte")
                                    && field.getModifiers().contains(JavaModifier.PUBLIC));
                    if (exposesMutableArray) {
                        events.add(SimpleConditionEvent.violated(constants,
                                "FrameConstants exposes mutable protocol bytes through a public array field"));
                    }
                }
            })
            .because("canonical journal commitments must not be mutable through shared protocol constants");

    @ArchTest
    static final ArchRule audit_identity_conflict_exception_does_not_encode_utf8 = noClasses()
            .that().haveSimpleName("AuditEventIdentityConflictException")
            .should().dependOnClassesThat().resideInAnyPackage("java.nio.charset..")
            .because("D-M2-01: audit wire-byte bounds belong to the infrastructure serializer, not the application exception");

    @ArchTest
    static final ArchRule key_audit_serializer_uses_strict_utf8_encoder = noClasses()
            .that().haveSimpleName("KeyAuditRecordSerializer")
            .should().callMethod(String.class, "getBytes", Charset.class)
            .because("D-M2-01: persisted audit text fields must reject malformed UTF-16, not replacement-encode it");

    @ArchTest
    static final ArchRule restricted_local_signing_journal_does_not_use_replacement_text_decoder = noClasses()
            .that().haveSimpleName("RestrictedLocalSigningResultJournalAdapter")
            .should().callConstructor(String.class, byte[].class, Charset.class)
            .because("D-M2-01: persisted signing text must reject malformed bytes instead of replacement-decoding them");

    @ArchTest
    static final ArchRule restricted_local_signing_journal_does_not_use_replacement_text_encoder = noClasses()
            .that().haveSimpleName("RestrictedLocalSigningResultJournalAdapter")
            .should().callMethod(String.class, "getBytes", Charset.class)
            .because("D-M2-01: signing identity and wire-token text must be strictly encoded at the infrastructure edge");

    @ArchTest
    static final ArchRule restricted_reservation_segments_does_not_replacement_decode_text = noClasses()
            .that().haveSimpleName("RestrictedSigningReservationSegments")
            .should().callConstructor(String.class, byte[].class, Charset.class)
            .because("REQ-KMS-KEY-AUDIT-010: persisted reservation text must reject malformed bytes");

    @ArchTest
    static final ArchRule restricted_reservation_segments_does_not_replacement_encode_text = noClasses()
            .that().haveSimpleName("RestrictedSigningReservationSegments")
            .should().callMethod(String.class, "getBytes", Charset.class)
            .because("REQ-KMS-KEY-AUDIT-010: reservation text must be strictly encoded before persistence");

    @ArchTest
    static final ArchRule restricted_signing_result_segments_does_not_replacement_encode_ascii = noClasses()
            .that().haveSimpleName("RestrictedSigningResultSegments")
            .should().callMethod(String.class, "getBytes", Charset.class)
            .because("REQ-KMS-KEY-AUDIT-010: reservation commitments and format domains must be strictly encoded before deriving immutable slots");

    @ArchTest
    static final ArchRule signing_result_journal_keys_does_not_encode_utf8 = noClasses()
            .that().haveSimpleName("SigningResultJournalKeys")
            .should().callMethod(String.class, "getBytes", Charset.class)
            .because("REQ-KMS-KEY-AUDIT-010: journal key identifier byte bounds belong to infrastructure wire adapters");

    @ArchTest
    static final ArchRule nonce_authority_codec_does_not_replacement_encode_text = noClasses()
            .that().haveSimpleName("NonceCodec")
            .should().callMethod(String.class, "getBytes", Charset.class)
            .because("REQ-KMS-ENCRYPTION-005: immutable KeyHandle bytes must use strict infrastructure encoding");

    @ArchTest
    static final ArchRule nonce_authority_serializer_does_not_replacement_encode_text = noClasses()
            .that().haveSimpleName("NonceAuthoritySerializer")
            .should().callMethod(String.class, "getBytes", Charset.class)
            .because("REQ-KMS-ENCRYPTION-005: directory names must hash exact strictly encoded "
                    + "KeyHandle bytes");

    @ArchTest
    static final ArchRule signing_audit_serializer_does_not_replacement_encode_text = noClasses()
            .that().haveSimpleName("SigningAuditRecordSerializer")
            .should().callMethod(String.class, "getBytes", Charset.class)
            .because("REQ-KMS-KEY-AUDIT-002: signing-audit text fields require strict UTF-8/ASCII encoding");

    @ArchTest
    static final ArchRule terminal_payload_codec_does_not_replacement_encode_ascii = noClasses()
            .that().haveNameMatching(
                    "com\\.magrathea\\.trustengine\\.infrastructure\\.kms\\.journal\\.codec\\.TerminalPayload(Encoder|FieldWriter)")
            .should().callMethod(String.class, "getBytes", Charset.class)
            .because("REQ-KMS-KEY-AUDIT-002: persisted intent commitments and wire tokens require strict ASCII encoding");

    @ArchTest
    static final ArchRule recovery_index_serializer_does_not_replacement_encode_text = noClasses()
            .that().haveSimpleName("RecoveryIndexSerializer")
            .should().callMethod(String.class, "getBytes", Charset.class)
            .because("REQ-KMS-PLAINTEXT-CUSTODY-009: persisted recovery text rejects malformed UTF-16");

    @ArchTest
    static final ArchRule restricted_nonce_adapter_does_not_encode_key_handles_directly = noClasses()
            .that().haveSimpleName("RestrictedLocalNonceAuthorityAdapter")
            .should().callMethod(String.class, "getBytes", Charset.class)
            .because("REQ-KMS-ENCRYPTION-005: legacy-path KeyHandle bytes delegate to the nonce serializer");

    @ArchTest
    static final ArchRule audit_envelope_codec_does_not_replacement_encode_text = noClasses()
            .that().haveSimpleName("AuditEnvelopeCodecAdapter")
            .should().callMethod(String.class, "getBytes", Charset.class)
            .because("REQ-KMS-ENCRYPTION-001: MAGRAEAD KeyHandle fields require strict UTF-8 encoding");

    @ArchTest
    static final ArchRule event_sourced_aad_parser_does_not_replacement_decode_text = noClasses()
            .that().haveSimpleName("FrameAadParser")
            .should().callConstructor(String.class, byte[].class, Charset.class)
            .because("REQ-KMS-KEY-AUDIT-010: persisted key identifiers must reject malformed UTF-8");

    @ArchTest
    static final ArchRule event_sourced_result_decoders_do_not_replacement_decode_ascii = noClasses()
            .that().haveNameMatching(
                    "com\\.magrathea\\.trustengine\\.infrastructure\\.kms\\.journal\\.codec\\.(TerminalPayloadDecoder|ResultDecoder)")
            .should().callConstructor(String.class, byte[].class, Charset.class)
            .because("REQ-KMS-KEY-AUDIT-010: persisted signing wire tokens must reject malformed ASCII rather than replacement-decode it");

    @ArchTest
    static final ArchRule event_sourced_result_encoder_does_not_replacement_encode_ascii = noClasses()
            .that().haveSimpleName("ResultEncoder")
            .should().callMethod(String.class, "getBytes", Charset.class)
            .because("REQ-KMS-KEY-AUDIT-010: persisted signing result tokens must use strict ASCII encoding");

    @ArchTest
    static final ArchRule event_sourced_frame_commitment_uses_bounded_utf8 = classes()
            .that().haveSimpleName("FrameCommitment")
            .should().callMethod(WireHelper.class, "boundedUtf8", String.class, int.class, String.class)
            .because("REQ-KMS-KEY-AUDIT-010: key identifiers are strictly bounded before commitment hashing");

    @ArchTest
    static final ArchRule audited_signing_binding_factory_does_not_encode_or_use_crypto = noClasses()
            .that().haveSimpleName("AuditedSigningRequestBindingFactory")
            .should().dependOnClassesThat().resideInAnyPackage(
                    "java.io..", "java.nio.charset..", "java.security..", "javax.crypto..")
            .because("ADR 0014: canonical signing serialization and HMAC belong behind an infrastructure port");

    @ArchTest
    static final ArchRule x509_profile_identity_is_not_a_domain_protocol_document = noClasses()
            .that().haveSimpleName("CertificateProfileIdentity")
            .should().resideInAnyPackage(X509_DOMAIN)
            .because("canonical JSON and its SHA-256 projection belong to application/infrastructure")
            .allowEmptyShould(true);

    @ArchTest
    static final ArchRule x509_profile_lifecycle_protocol_documents_are_not_domain_types = noClasses()
            .that().haveNameMatching(
                    "com\\.magrathea\\.trustengine\\.x509\\.profile\\.(CertificateProfileLifecycleEventEnvelope|CertificateProfileRegisteredPayload|CertificateProfileLifecycleEventType)")
            .should().resideInAnyPackage(X509_DOMAIN)
            .because("the registration envelope, payload, and stable event-type token are application protocol documents")
            .allowEmptyShould(true);

    @ArchTest
    static final ArchRule x509_profile_lifecycle_state_does_not_own_wire_token_parsing = classes()
            .that().haveNameMatching(
                    "com\\.magrathea\\.trustengine\\.x509\\.profile\\.CertificateProfileLifecycleState")
            .should(new ArchCondition<>("keep legacy manifest lifecycle tokens outside the domain") {
                @Override
                public void check(JavaClass state, ConditionEvents events) {
                    boolean tokenField = state.getFields().stream()
                            .anyMatch(field -> field.getName().equals("wireToken"));
                    boolean tokenMethods = state.getMethods().stream()
                            .anyMatch(method -> method.getName().equals("wireToken")
                                    || method.getName().equals("findByWireToken"));
                    if (tokenField || tokenMethods) {
                        events.add(SimpleConditionEvent.violated(state,
                                "CertificateProfileLifecycleState exposes a wire-token codec in the domain"));
                    }
                }
            })
            .because("manifest scalar parsing belongs at the infrastructure boundary, not the domain value");

    @ArchTest
    static final ArchRule x509_csr_input_command_is_not_a_domain_type = noClasses()
            .that().haveSimpleName("CsrParsingRequest")
            .should().resideInAnyPackage(X509_DOMAIN)
            .because("raw PEM/DER parse input is an application command, not a domain value")
            .allowEmptyShould(true);

    @ArchTest
    static final ArchRule x509_csr_protocol_and_signature_contracts_are_not_domain_types = noClasses()
            .that().haveNameMatching(
                    "com\\.magrathea\\.trustengine\\.x509\\.certificate\\.csr\\.(CertificateSigningRequest|CsrAttribute|CsrExtension|SubjectPublicKeyInfo|CsrRepository|CsrValidator|CsrValidationRequest|CsrError)")
            .should().resideInAnyPackage(X509_DOMAIN)
            .because("PKCS#10 wire documents, application-port errors, persistence contracts, and signature-validation requests belong outside the domain")
            .allowEmptyShould(true);

    @ArchTest
    static final ArchRule domain_no_yaml_parser_types = noClasses()
            .that().haveSimpleNameEndingWith("YamlParser")
            .should().resideInAnyPackage(X509_DOMAIN, KMS_DOMAIN)
            .because("YAML syntax and format admission belong to application ports and infrastructure adapters")
            .allowEmptyShould(true);

    @ArchTest
    static final ArchRule deployment_policy_content_addressed_builder_not_in_domain = noClasses()
            .that().haveSimpleName("DeploymentPolicyContentAddressedBuilder")
            .should().resideInAPackage("com.magrathea.trustengine.x509.deployment.policy..")
            .because("canonical wire-format identity construction is deferred while REQ-X509-DEPLOYMENT-POLICY-013 remains a placeholder")
            .allowEmptyShould(true);

    @ArchTest
    static final ArchRule x509_distribution_domain_no_base64_pem_encoding = noClasses()
            .that().resideInAPackage("com.magrathea.trustengine.x509.distribution..")
            .should().dependOnClassesThat(equivalentTo(Base64.class))
            .because("certificate wire-format encoding belongs in infrastructure adapters, not X.509 domain behavior")
            .allowEmptyShould(true);

    @ArchTest
    static final ArchRule kms_domain_no_basename_types = noClasses()
            .that().haveSimpleNameEndingWith("Basename")
            .should().resideInAnyPackage(KMS_DOMAIN)
            .because("filesystem namespace encoding and parsing belong in KMS infrastructure, "
                    + "not in the KMS domain")
            .allowEmptyShould(true);

    @ArchTest
    static final ArchRule kms_domain_no_wire_envelope = noClasses()
            .that().haveSimpleName("AuditEnvelope")
            .should().resideInAnyPackage(KMS_DOMAIN)
            .because("the binary MAGRAEAD document and codec belong behind the KMS application port")
            .allowEmptyShould(true);

    @ArchTest
    static final ArchRule key_import_application_contracts_are_not_domain_types = noClasses()
            .that().haveSimpleNameContaining("KeyImport")
            .should().resideInAnyPackage(KMS_DOMAIN)
            .because("key-import parsing, persistence contracts, command data, and orchestration belong to application/infrastructure")
            .allowEmptyShould(true);

    @ArchTest
    static final ArchRule domain_no_java_io_legacy = noClasses()
            .that().resideInAnyPackage(X509_DOMAIN, KMS_DOMAIN)
            .should().dependOnClassesThat().resideInAPackage("java.io..")
            .because("x509/KMS domain must not depend on java.io; chain PEM and PKCS#7 encoding "
                    + "is delegated to application ports and infrastructure adapters");

    @ArchTest
    static final ArchRule domain_no_string_builder_legacy = noClasses()
            .that().resideInAnyPackage(X509_DOMAIN, KMS_DOMAIN)
            .should().dependOnClassesThat(equivalentTo(StringBuilder.class))
            .because("x509/KMS domain must not depend on java.lang.StringBuilder for wire-format production");

    @ArchTest
    static final ArchRule domain_no_upper_layer = noClasses()
            .that().resideInAnyPackage(X509_DOMAIN, KMS_DOMAIN)
            .should().dependOnClassesThat().resideInAnyPackage(APPLICATION, INFRASTRUCTURE, API_ADAPTER)
            .because("ADR 0015: domain depends on nothing above it — no application, infrastructure, or api references");

    @ArchTest
    static final ArchRule application_no_infrastructure_or_api = noClasses()
            .that().resideInAPackage(APPLICATION)
            .should().dependOnClassesThat().resideInAnyPackage(INFRASTRUCTURE, API_ADAPTER)
            .because("ADR 0015: application is the PKI-owned ACL and must not depend on infrastructure or the api adapter");

    @ArchTest
    static final ArchRule kms_handler_delegates_custody_reads_to_application_use_case = noClasses()
            .that().haveSimpleName("KmsKeyHandler")
            .should().dependOnClassesThat()
                    .resideInAPackage("com.magrathea.trustengine.application.kms.custody..")
            .because("ADR 0014: KmsKeyHandler must not bypass KeyClientAccessUseCase with direct custody lookups");

    @ArchTest
    static final ArchRule kms_handler_admits_raw_key_handle_through_application_port = noClasses()
            .that().haveSimpleName("KmsKeyHandler")
            .should().callConstructor(KeyHandle.class, String.class)
            .because("raw HTTP KeyHandle tokens must pass through the application admission port, with strict UTF-8 validation owned by infrastructure");

    @ArchTest
    static final ArchRule adapter_no_infrastructure = noClasses()
            .that().resideInAPackage(API_ADAPTER)
            .should().dependOnClassesThat().resideInAPackage(INFRASTRUCTURE)
            .because("ADR 0015: the api adapter may depend on the application ACL but never on infrastructure");
}
