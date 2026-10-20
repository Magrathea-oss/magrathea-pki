package com.magrathea.trustengine.infrastructure.x509.distribution.inmemory;

import com.magrathea.trustengine.application.x509.distribution.CertificateChainSourcePort;
import com.magrathea.trustengine.x509.distribution.CertificateRepository;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import reactor.core.publisher.Mono;

/**
 * In-memory implementation of the certificate lookup and chain-source ports.
 *
 * <p>Stores certificate DER bytes indexed by serial number, with issuer-chain
 * lookups via parent-serial mapping. This adapter is suitable for testing,
 * development, and single-node deployments where persistent storage is not required.
 *
 * <p>Traceability: UC-X509-CERT-DISTRIBUTION; feature
 * {@code features/x509/certificate-distribution.feature}; ARC42 requirements appendix,
 * REQ-X509-CERT-DISTRIBUTION-001 through REQ-X509-CERT-DISTRIBUTION-006.
 */
public final class InMemoryCertificateRepository implements CertificateRepository, CertificateChainSourcePort {

    private final Map<String, byte[]> certStore = new HashMap<>();
    private final Map<String, String> issuerBySerial = new HashMap<>();
    private final Map<String, byte[]> caCertStore = new HashMap<>();
    private final Map<String, String> serialByIdentifier = new HashMap<>();

    /**
     * Stores a certificate DER blob indexed by serial number.
     *
     * @param serialNumber the certificate serial number
     * @param derBytes     the DER-encoded certificate bytes
     */
    public void store(String serialNumber, byte[] derBytes) {
        Objects.requireNonNull(serialNumber, "serialNumber must not be null");
        Objects.requireNonNull(derBytes, "derBytes must not be null");
        certStore.put(serialNumber, derBytes);
    }

    /**
     * Stores a CA certificate DER blob indexed by subject or identifier.
     *
     * @param caIdentifier the CA identifier (typically subject DN or key)
     * @param derBytes     the DER-encoded CA certificate bytes
     */
    public void storeCaCertificate(String caIdentifier, byte[] derBytes) {
        Objects.requireNonNull(caIdentifier, "caIdentifier must not be null");
        Objects.requireNonNull(derBytes, "derBytes must not be null");
        caCertStore.put(caIdentifier, derBytes);
    }

    /**
     * Records which serial number corresponds to a given CA identifier.
     * Used for chain walking: given a CA identifier, find the serial to look up its issuer.
     *
     * @param caIdentifier the CA identifier (typically subject DN)
     * @param serialNumber the CA certificate's serial number
     */
    public void recordSerialForIdentifier(String caIdentifier, String serialNumber) {
        Objects.requireNonNull(caIdentifier, "caIdentifier must not be null");
        Objects.requireNonNull(serialNumber, "serialNumber must not be null");
        serialByIdentifier.put(caIdentifier, serialNumber);
    }

    /**
     * Clears all stored certificates and issuer mappings. Used for test reset.
     */
    public void clear() {
        certStore.clear();
        caCertStore.clear();
        issuerBySerial.clear();
        serialByIdentifier.clear();
    }

    /**
     * Records which CA issued a given certificate (by serial number).
     *
     * @param serialNumber  the issued certificate serial number
     * @param caIdentifier  the CA identifier (subject DN or key)
     */
    public void recordIssuer(String serialNumber, String caIdentifier) {
        Objects.requireNonNull(serialNumber, "serialNumber must not be null");
        Objects.requireNonNull(caIdentifier, "caIdentifier must not be null");
        issuerBySerial.put(serialNumber, caIdentifier);
    }

    @Override
    public Optional<byte[]> findBySerial(String serialNumber) {
        Objects.requireNonNull(serialNumber, "serialNumber must not be null");
        byte[] found = certStore.get(serialNumber);
        return Optional.ofNullable(found);
    }

    @Override
    public Mono<byte[]> loadCertificate(String serialNumber) {
        return Mono.justOrEmpty(findBySerial(serialNumber));
    }

    @Override
    public Mono<List<byte[]>> loadIssuerChain(String serialNumber) {
        return Mono.justOrEmpty(lookupIssuerChain(serialNumber));
    }

    private Optional<List<byte[]>> lookupIssuerChain(String serialNumber) {
        Objects.requireNonNull(serialNumber, "serialNumber must not be null");

        // Find the immediate issuer CA identifier
        String caIdentifier = issuerBySerial.get(serialNumber);
        if (caIdentifier == null) {
            return Optional.empty();
        }

        List<byte[]> chain = new ArrayList<>();

        // Walk the CA chain: each CA may itself be issued by another CA
        // We look up CA certs by identifier and walk issuer relations via serial numbers
        String currentIdentifier = caIdentifier;
        while (currentIdentifier != null) {
            byte[] caCert = caCertStore.get(currentIdentifier);
            if (caCert == null) {
                return Optional.empty();
            }
            chain.add(caCert);

            // Find the serial number for this CA identifier
            String caSerial = serialByIdentifier.get(currentIdentifier);
            if (caSerial == null) {
                // No serial recorded — this is a root CA, end of chain
                break;
            }

            // Find the issuer of this CA serial
            String parentIdentifier = issuerBySerial.get(caSerial);
            if (parentIdentifier == null) {
                // This CA has no recorded issuer — it is a root CA, end of chain
                break;
            }
            currentIdentifier = parentIdentifier;
        }

        return Optional.of(List.copyOf(chain));
    }
}
