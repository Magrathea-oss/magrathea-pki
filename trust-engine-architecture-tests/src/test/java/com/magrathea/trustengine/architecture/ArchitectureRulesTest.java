package com.magrathea.trustengine.architecture;

import com.tngtech.archunit.junit.AnalyzeClasses;
import com.tngtech.archunit.junit.ArchTest;
import com.tngtech.archunit.lang.ArchRule;

import static com.tngtech.archunit.core.domain.JavaClass.Predicates.equivalentTo;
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
 * <p>ArchUnit {@code ignorePattern(...)} was removed before 1.5.0; the legacy
 * writer classes listed in ADR 0016 are therefore excluded via the fluent
 * {@code that().and().haveNameNotMatching(...)} predicate instead, which has
 * the same per-rule semantics.</p>
 */
@AnalyzeClasses(packages = "com.magrathea.trustengine")
public class ArchitectureRulesTest {

    private static final String X509_DOMAIN = "com.magrathea.trustengine.x509..";
    private static final String KMS_DOMAIN = "com.magrathea.trustengine.kms..";
    private static final String APPLICATION = "com.magrathea.trustengine.application..";
    private static final String INFRASTRUCTURE = "com.magrathea.trustengine.infrastructure..";
    private static final String API_ADAPTER = "com.magrathea.trustengine.api..";

    // Legacy writers (ADR 0016, actionable debt): x509 domain classes that may
    // still use java.io / StringBuilder until migrated to infrastructure.
    private static final String JAVA_IO_LEGACY =
            ".*CsrParser|.*CertificateDistributionService|.*TbsCertificateDerBuilder";
    private static final String STRING_BUILDER_LEGACY =
            ".*CrlService|.*OcspService|.*CsrParser|.*CertificateDistributionService|.*DeploymentPolicySnapshotDiff";

    @ArchTest
    static final ArchRule pki_domain_acl = noClasses()
            .that().resideInAPackage(X509_DOMAIN)
            .should().dependOnClassesThat().resideInAPackage(KMS_DOMAIN)
            .because("ADR 0015: the PKI (x509) domain must never depend on the KMS domain; "
                    + "cross-context calls go through the application ACL layer");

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
                    .resideInAnyPackage("com.fasterxml.jackson..", "org.yaml..", "org.bouncycastle..")
            .because("domain code stays pure: serialization/parsing/crypto libraries live in infrastructure");

    @ArchTest
    static final ArchRule domain_no_java_io_legacy = noClasses()
            .that().resideInAnyPackage(X509_DOMAIN, KMS_DOMAIN)
            .and().haveNameNotMatching(JAVA_IO_LEGACY)
            .should().dependOnClassesThat().resideInAPackage("java.io..")
            .because("x509/KMS domain must not depend on java.io; legacy writers "
                    + "CsrParser/CertificateDistributionService/TbsCertificateDerBuilder are actionable debt");

    @ArchTest
    static final ArchRule domain_no_string_builder_legacy = noClasses()
            .that().resideInAnyPackage(X509_DOMAIN, KMS_DOMAIN)
            .and().haveNameNotMatching(STRING_BUILDER_LEGACY)
            .should().dependOnClassesThat(equivalentTo(StringBuilder.class))
            .because("x509/KMS domain must not depend on java.lang.StringBuilder; legacy writer classes "
                    + "CrlService/OcspService/CsrParser/CertificateDistributionService/DeploymentPolicySnapshotDiff "
                    + "are actionable debt");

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
    static final ArchRule adapter_no_infrastructure = noClasses()
            .that().resideInAPackage(API_ADAPTER)
            .should().dependOnClassesThat().resideInAPackage(INFRASTRUCTURE)
            .because("ADR 0015: the api adapter may depend on the application ACL but never on infrastructure");
}
