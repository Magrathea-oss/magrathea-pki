package spec.com.magrathea.trustengine.kms.encryption;

import com.magrathea.trustengine.kms.encryption.MagnonceDirectoryBasename;
import com.magrathea.trustengine.kms.key.KeyHandle;

public class MagnonceDirectoryBasenameSpec extends MagnonceDirectoryBasenameSpecSupport {
    /**
     * Accepted ADR 0013; REQ-KMS-ENCRYPTION-005 case 21 —
     * features/kms/key-encryption.feature.
     */
    public void it_derives_the_canonical_magnonce_version_1_directory_basename() {
        shouldBeARecord();

        MagnonceDirectoryBasename decomposed = MagnonceDirectoryBasename.from(
                new KeyHandle("key-e\u0301"));
        shouldEqual(
                decomposed.value(),
                "magnonce-9d39a93261dac3bb33e5329dc1d1462ce144ca2773a811a48759fbe31fef9eec.v1");
        shouldEqual(decomposed.value().matches("magnonce-[0-9a-f]{64}\\.v1"), true);
        shouldEqual(decomposed.value().contains("/"), false);
        shouldEqual(decomposed.value().startsWith("nonce-"), false);
        shouldEqual(decomposed, MagnonceDirectoryBasename.from(new KeyHandle("key-e\u0301")));
        shouldEqual(
                decomposed.hashCode(),
                MagnonceDirectoryBasename.from(new KeyHandle("key-e\u0301")).hashCode());

        MagnonceDirectoryBasename composed = MagnonceDirectoryBasename.from(
                new KeyHandle("key-\u00e9"));
        shouldEqual(
                composed.value(),
                "magnonce-c6d5a7f88315ef7aadab2ef271aa8f6cc827101738132e8ad74d1c6357ef9319.v1");
        shouldEqual(decomposed.equals(composed), false);

        shouldEqual(
                MagnonceDirectoryBasename.from(new KeyHandle("a")).value(),
                "magnonce-11d9f96c7ff039f818ead2a7c49bcb4b5e9a45c85839f295a85cd5fa775ca751.v1");
        shouldEqual(
                MagnonceDirectoryBasename.from(new KeyHandle("h".repeat(255))).value(),
                "magnonce-da568ba04970ac728f1354bae9b2ea75d46b197762c8029733932d1933879694.v1");
    }
}
