package com.magrathea.trustengine.infrastructure.kms.lifecycle;

import com.magrathea.trustengine.infrastructure.kms.key.LinuxNoFollowFileDescriptor;

record MaterialFileIdentity(LinuxNoFollowFileDescriptor.Identity identity) {
}
