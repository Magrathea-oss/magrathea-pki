package com.magrathea.bootstrap.staging;

import com.magrathea.trustengine.application.kms.profile.KeyBaseProfileRevision;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSignatureSuite;
import com.magrathea.trustengine.infrastructure.kms.profile.SnakeYamlKeyBaseProfileCatalog;
import com.magrathea.trustengine.infrastructure.x509.certificate.issuance.profile.SnakeYamlCsrProofProfiles;
import com.magrathea.trustengine.infrastructure.x509.certificate.issuance.profile.SnakeYamlIssuerSigningProfileCatalog;
import com.magrathea.trustengine.infrastructure.x509.profile.JacksonCertificateProfileEncoder;
import com.magrathea.trustengine.infrastructure.x509.profile.Sha256CertificateProfileIdentityAdapter;
import com.magrathea.trustengine.infrastructure.x509.profile.SnakeYamlCertificateProfileAdmissionAdapter;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Locale;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.Optional;

final class StagingProfiles {
    private static final int MAX_YAML_BYTES = 64 * 1024;
    final SnakeYamlKeyBaseProfileCatalog keyCatalog;
    final KeyBaseProfileRevision keyRevision;
    final SnakeYamlCsrProofProfiles csrProof;
    final SnakeYamlCertificateProfileAdmissionAdapter certificates;
    final CertificateProfileId root;
    final CertificateProfileId intermediate;
    final CertificateProfileId leaf;
    private final byte[] issuerYaml;
    final String issuerRevision;

    StagingProfiles(Path profiles, String profileSet) throws IOException {
        var documents = switch (profileSet) {
            case "ecdsa-p256" -> new ProfileFiles("ec-p256-signing.yaml", "ecdsa-sha256.yaml", "x509/staging");
            case "mldsa-65-lab" -> new ProfileFiles("mldsa-65-signing.yaml", "mldsa-65.yaml", "x509/staging/mldsa-65");
            default -> postQuantumFiles(profileSet);
        };
        keyCatalog = new SnakeYamlKeyBaseProfileCatalog(List.of(read(profiles.resolve("kms/key-base").resolve(documents.keyBase()))));
        keyRevision = keyCatalog.list().getFirst().revision();
        csrProof = new SnakeYamlCsrProofProfiles(Optional.of(read(profiles.resolve("x509/csr-proof").resolve(documents.signature()))));
        issuerYaml = read(profiles.resolve("x509/issuer-signing").resolve(documents.signature()));
        issuerRevision = "sha256:" + digest(issuerYaml);
        certificates = new SnakeYamlCertificateProfileAdmissionAdapter(
                new JacksonCertificateProfileEncoder(), new Sha256CertificateProfileIdentityAdapter());
        var certificateDirectory = profiles.resolve(documents.certificates());
        root = admit(certificateDirectory.resolve("root-ca.yaml"));
        intermediate = admit(certificateDirectory.resolve("intermediate-ca.yaml"));
        leaf = admit(certificateDirectory.resolve("client-authentication.yaml"));
    }

    SnakeYamlIssuerSigningProfileCatalog issuerCatalog(Set<SigningKeyReference> keys) {
        return new SnakeYamlIssuerSigningProfileCatalog(keys.stream()
                .collect(Collectors.toUnmodifiableMap(key -> key, key -> issuerYaml)));
    }

    private CertificateProfileId admit(Path path) throws IOException {
        byte[] yaml = read(path);
        String id = certificates.admit(yaml).profileId()
                .orElseThrow(() -> new IllegalArgumentException("Invalid staging certificate profile " + path.getFileName()));
        certificates.addFromYaml(yaml);
        return new CertificateProfileId(id);
    }

    private static ProfileFiles postQuantumFiles(String selected) {
        return Arrays.stream(IssuerSignatureSuite.values())
                .filter(suite -> suite != IssuerSignatureSuite.ECDSA_WITH_SHA256)
                .map(suite -> suite.wireToken().toLowerCase(Locale.ROOT).replace("ml-dsa", "mldsa").replace("slh-dsa", "slhdsa"))
                .filter(stem -> selected.equals(stem + "-lab"))
                .map(stem -> new ProfileFiles(stem + "-signing.yaml", stem + ".yaml", "x509/staging/post-quantum"))
                .findFirst().orElseThrow(() -> new IllegalArgumentException("Unknown private PKI staging profile set"));
    }

    private record ProfileFiles(String keyBase, String signature, String certificates) {}

    static String digest(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException unavailable) {
            throw new IllegalStateException("SHA-256 is required for profile identity", unavailable);
        }
    }

    private static byte[] read(Path path) throws IOException {
        try (var input = Files.newInputStream(path)) {
            byte[] bytes = input.readNBytes(MAX_YAML_BYTES + 1);
            if (bytes.length > MAX_YAML_BYTES) throw new IOException("Staging profile exceeds its document size limit");
            return bytes;
        }
    }
}
