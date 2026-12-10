package com.magrathea.trustengine.infrastructure.x509.persistence.sqlite;

import com.magrathea.trustengine.application.x509.ca.authority.RegisteredAuthority;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSignatureSuite;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSigningProfile;
import com.magrathea.trustengine.application.x509.certificate.issuance.profile.SelectIssuerSigningProfileUseCase.Selection;
import com.magrathea.trustengine.x509.ca.authority.CaStatus;
import com.magrathea.trustengine.x509.ca.authority.CertificationAuthority;
import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.certificate.identity.CertificateId;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicyId;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;
import java.math.BigInteger;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;

final class SqliteAuthorityRow {
    static final String SCHEMA = """
            CREATE TABLE IF NOT EXISTS private_authority (
                ca_id TEXT PRIMARY KEY NOT NULL,
                parent_id TEXT REFERENCES private_authority(ca_id),
                path_length INTEGER NOT NULL CHECK (path_length >= 0),
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                subject TEXT NOT NULL,
                signing_key TEXT NOT NULL UNIQUE,
                serial TEXT NOT NULL UNIQUE,
                certificate_profile TEXT NOT NULL,
                signing_profile TEXT NOT NULL,
                signature_suite TEXT NOT NULL,
                policy_id TEXT NOT NULL,
                evaluated_at TEXT NOT NULL,
                not_before TEXT NOT NULL,
                not_after TEXT NOT NULL,
                public_key BLOB NOT NULL CHECK (length(public_key) > 0),
                certificate BLOB NOT NULL CHECK (length(certificate) > 0),
                CHECK (parent_id IS NULL OR parent_id <> ca_id)
            ) STRICT
            """;

    static final String INSERT = """
            INSERT INTO private_authority
                (ca_id, parent_id, path_length, status, created_at, subject, signing_key, serial,
                certificate_profile, signing_profile, signature_suite, policy_id, evaluated_at,
                not_before, not_after, public_key, certificate)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT DO NOTHING
            """;

    private SqliteAuthorityRow() {}

    static void bind(PreparedStatement command, RegisteredAuthority record) throws SQLException {
        var ca = record.authority();
        var selection = record.signingSelection();
        command.setString(1, ca.id().id().toString());
        command.setString(2, ca.parentCaId() == null ? null : ca.parentCaId().id().toString());
        command.setInt(3, ca.pathLength());
        command.setString(4, ca.status().name());
        command.setString(5, ca.createdAt().toString());
        command.setString(6, record.subject());
        command.setString(7, record.signingKey().value());
        command.setString(8, record.certificateId().serial().toString());
        command.setString(9, record.certificateProfile().value());
        command.setString(10, selection.profile().revision());
        command.setString(11, selection.profile().suite().wireToken());
        command.setString(12, selection.policyId().value());
        command.setString(13, selection.evaluatedAt().toString());
        command.setString(14, record.notBefore().toString());
        command.setString(15, record.notAfter().toString());
        command.setBytes(16, record.publicKeyInfo());
        command.setBytes(17, record.certificateDer());
    }

    static RegisteredAuthority read(ResultSet row) throws SQLException {
        var id = CaId.fromString(row.getString("ca_id"));
        var parent = row.getString("parent_id");
        int pathLength = row.getInt("path_length");
        var created = Instant.parse(row.getString("created_at"));
        var ca = parent == null ? CertificationAuthority.createRoot(id, pathLength, created)
                : CertificationAuthority.createIntermediate(id, CaId.fromString(parent), pathLength, created);
        var profile = new IssuerSigningProfile(row.getString("signing_profile"),
                IssuerSignatureSuite.fromWireToken(row.getString("signature_suite")));
        var selection = new Selection(profile, new DeploymentPolicyId(row.getString("policy_id")),
                Instant.parse(row.getString("evaluated_at")));
        var issuerId = parent == null ? id : ca.parentCaId();
        return new RegisteredAuthority(ca.withStatus(CaStatus.valueOf(row.getString("status"))),
                row.getString("subject"), new SigningKeyReference(row.getString("signing_key")),
                CertificateId.of(issuerId, new BigInteger(row.getString("serial"))),
                new CertificateProfileId(row.getString("certificate_profile")), selection,
                Instant.parse(row.getString("not_before")), Instant.parse(row.getString("not_after")),
                row.getBytes("public_key"), row.getBytes("certificate"));
    }
}
