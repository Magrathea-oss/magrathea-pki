package com.magrathea.trustengine.infrastructure.kms.lifecycle;

import com.magrathea.trustengine.infrastructure.kms.key.LinuxNoFollowFileDescriptor;
import java.nio.file.Path;

record ComponentIdentity(
        Path path, LinuxNoFollowFileDescriptor.ObjectIdentity identity) {
}
