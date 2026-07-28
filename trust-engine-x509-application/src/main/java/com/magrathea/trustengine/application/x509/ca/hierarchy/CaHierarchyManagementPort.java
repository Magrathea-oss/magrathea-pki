package com.magrathea.trustengine.application.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyError;

/**
 * Inbound port for CA hierarchy management operations.
 *
 * <p>Traceability: UC-X509-CA-HIERARCHY; feature
 * {@code features/x509/ca-hierarchy.feature}; ARC42 requirements appendix,
 * REQ-X509-CA-HIERARCHY-001 through REQ-X509-CA-HIERARCHY-008.
 */
public interface CaHierarchyManagementPort {

    /**
     * Creates a root CA with a self-signed certificate and key pair.
     *
     * @param command the create-root-CA command
     * @return the creation result
     */
    CreateRootCaResult createRootCa(CreateRootCaCommand command);

    /**
     * Creates an intermediate CA under an existing root CA.
     *
     * @param command the create-intermediate-CA command
     * @return the creation result, either a success or a typed error
     */
    CreateIntermediateCaResult createIntermediateCa(CreateIntermediateCaCommand command);

    /**
     * Lists the CA hierarchy showing root and intermediate CAs in order.
     *
     * @param command the list-hierarchy command
     * @return the hierarchy listing result
     */
    ListHierarchyResult listHierarchy(ListHierarchyCommand command);

    /**
     * Finds a CA by its subject Distinguished Name.
     *
     * @param command the find-CA command
     * @return the find result
     */
    FindCaResult findCa(FindCaCommand command);

    /**
     * Cross-certifies between two root CAs (mesh trust).
     *
     * @param command the cross-certify command
     * @return the cross-certification result
     */
    CrossCertifyResult crossCertify(CrossCertifyCommand command);

    /**
     * Renews a CA certificate by re-signing with the same key before expiry.
     *
     * @param command the renew-CA-certificate command
     * @return the renewal result
     */
    RenewCaCertificateResult renewCaCertificate(RenewCaCertificateCommand command);
}
