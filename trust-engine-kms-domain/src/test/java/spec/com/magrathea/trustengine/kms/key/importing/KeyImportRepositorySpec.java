package spec.com.magrathea.trustengine.kms.key.importing;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.kms.key.importing.KeyImportRepository;

import java.time.Instant;
import java.util.Optional;
import java.util.Set;

public class KeyImportRepositorySpec extends KeyImportRepositorySpecSupport {
    public void it_is_an_interface_for_storing_and_querying_imported_keys() {
        shouldBeAnInterface();
    }

    public void it_contractually_requires_store_method_returning_handle() throws Exception {
        var storeMethod = KeyImportRepository.class.getDeclaredMethod(
                "store", KeyMetadata.class, byte[].class);
        shouldEqual(storeMethod.getReturnType(), KeyHandle.class);

        var findByHandleMethod = KeyImportRepository.class.getDeclaredMethod(
                "findByHandle", KeyHandle.class);
        shouldEqual(findByHandleMethod.getReturnType(), Optional.class);
    }

    public void it_can_be_stubbed_to_demonstrate_store_and_query_cycle() {
        byte[] keyMaterial = new byte[] { 0x30, (byte) 0x82, 0x01, 0x00, 0x02 };
        KeyMetadata metadata = new KeyMetadata(
                KmsKeyAlgorithm.RSA_2048,
                Set.of(KmsKeyUsage.SIGN, KmsKeyUsage.VERIFY_SIGNATURE),
                "rsa-2048-key",
                KeyLifecycleState.ENABLED,
                KeyOrigin.IMPORTED,
                Instant.parse("2026-07-29T00:00:00Z"));

        KeyImportRepository repo = new KeyImportRepository() {
            private KeyHandle storedHandle;
            private KeyMetadata storedMetadata;

            @Override
            public KeyHandle store(KeyMetadata m, byte[] km) {
                storedHandle = new KeyHandle("handle-" + m.label());
                storedMetadata = m;
                return storedHandle;
            }

            @Override
            public Optional<KeyMetadata> findByHandle(KeyHandle handle) {
                if (handle.equals(storedHandle)) {
                    return Optional.of(storedMetadata);
                }
                return Optional.empty();
            }
        };

        KeyHandle handle = repo.store(metadata, keyMaterial);
        shouldEqual(handle.token(), "handle-rsa-2048-key");

        Optional<KeyMetadata> found = repo.findByHandle(handle);
        shouldEqual(found.isPresent(), true);
        shouldEqual(found.get().algorithm(), KmsKeyAlgorithm.RSA_2048);
        shouldEqual(found.get().state(), KeyLifecycleState.ENABLED);
        shouldEqual(found.get().origin(), KeyOrigin.IMPORTED);
    }
}
