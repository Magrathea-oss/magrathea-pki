package com.magrathea.trustengine.infrastructure.kms.key;

import java.io.IOException;
import java.nio.file.FileStore;

/** Explicit qualification boundary for rename and directory-fsync crash semantics. */
@FunctionalInterface
public interface MagnonceStorageQualification {
    boolean isQualified(FileStore fileStore) throws IOException;
}
