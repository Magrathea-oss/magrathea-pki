package com.magrathea.trustengine.infrastructure.kms.key;

import java.io.IOException;
import java.nio.file.FileStore;
import java.nio.file.attribute.PosixFileAttributeView;
import java.util.Locale;
import java.util.Set;

/** Conservative built-in qualification for common host-local POSIX filesystems. */
public final class RestrictedLocalMagnonceStorageQualification
        implements MagnonceStorageQualification {
    private static final Set<String> QUALIFIED_TYPES = Set.of(
            "ext2", "ext3", "ext4", "xfs", "btrfs", "tmpfs", "overlay");

    @Override
    public boolean isQualified(FileStore fileStore) throws IOException {
        String type = fileStore.type().toLowerCase(Locale.ROOT);
        return QUALIFIED_TYPES.contains(type)
                && fileStore.supportsFileAttributeView(PosixFileAttributeView.class);
    }
}
