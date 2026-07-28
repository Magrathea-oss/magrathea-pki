package spec.com.magrathea.trustengine.x509.ca.hierarchy;

import com.magrathea.trustengine.x509.ca.hierarchy.CaHierarchyRepository;
import com.magrathea.trustengine.x509.ca.hierarchy.CaEntry;
import com.magrathea.trustengine.x509.ca.hierarchy.CaIdentity;
import com.magrathea.trustengine.x509.ca.hierarchy.CaType;

import java.util.List;
import java.util.Optional;

public class CaHierarchyRepositorySpec extends CaHierarchyRepositorySpecSupport {

    public void it_describes_a_repository_interface_for_ca_hierarchy() {
        // CaHierarchyRepository is a repository interface for CA entries.
        // It provides:
        // - store(CaEntry) to persist a CA entry
        // - findByIdentity(CaIdentity) to retrieve a CA by identity
        // - findAll() to list all CA entries
        // - findRootCAs() to list root CAs
        // - findIntermediateCAs() to list intermediate CAs
        // - getHierarchy() to get the full hierarchy

        // Verify the interface can be referenced by class literal
        Class<CaHierarchyRepository> repoClass = CaHierarchyRepository.class;
        shouldEqual(repoClass.isInterface(), true);

        // Verify methods exist on the interface
        java.lang.reflect.Method[] methods = repoClass.getMethods();
        boolean hasStore = false;
        boolean hasFindByIdentity = false;
        boolean hasFindAll = false;
        boolean hasGetHierarchy = false;
        for (java.lang.reflect.Method m : methods) {
            if (m.getName().equals("store")) hasStore = true;
            if (m.getName().equals("findByIdentity")) hasFindByIdentity = true;
            if (m.getName().equals("findAll")) hasFindAll = true;
            if (m.getName().equals("getHierarchy")) hasGetHierarchy = true;
        }
        shouldEqual(hasStore, true);
        shouldEqual(hasFindByIdentity, true);
        shouldEqual(hasFindAll, true);
        shouldEqual(hasGetHierarchy, true);
    }
}
