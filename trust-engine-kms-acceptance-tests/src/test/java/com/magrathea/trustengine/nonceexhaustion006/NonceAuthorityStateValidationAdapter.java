package com.magrathea.trustengine.nonceexhaustion006;

import com.magrathea.trustengine.kms.encryption.NonceAuthority;
import com.magrathea.trustengine.kms.encryption.NonceAuthorityStateBasename;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.io.IOException;
import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;

/**
 * Acceptance-only bridge to the package-private production Nonce Authority serializer.
 *
 * <p>The bridge contains no directory or state-filename format rules; fixture creation and
 * inspection delegate to the serializer used by the restricted-local nonce-authority adapter.</p>
 */
final class NonceAuthorityStateValidationAdapter {
    private static final String SERIALIZER_TYPE =
            "com.magrathea.trustengine.infrastructure.kms.nonce.NonceAuthoritySerializer";
    private static final Class<?> TYPE = loadType();
    private static final Object DELEGATE = createDelegate();
    private static final Method ENCODE_DIRECTORY = accessibleMethod(
            "serializeDirectoryBasename", KeyHandle.class);
    private static final Method ENCODE = accessibleMethod(
            "serializeStateBasename", NonceAuthorityStateBasename.class);
    private static final Method DECODE = accessibleMethod(
            "parseStateBasename", NonceAuthority.class, String.class);

    private NonceAuthorityStateValidationAdapter() {
    }

    static String encodeDirectoryBasename(KeyHandle keyHandle) throws IOException {
        return invoke(ENCODE_DIRECTORY, String.class, keyHandle);
    }

    static String encode(NonceAuthorityStateBasename state) throws IOException {
        return invoke(ENCODE, String.class, state);
    }

    static NonceAuthorityStateBasename decode(
            NonceAuthority authority, String filename) throws IOException {
        return invoke(DECODE, NonceAuthorityStateBasename.class, authority, filename);
    }

    private static Class<?> loadType() {
        try {
            return Class.forName(SERIALIZER_TYPE);
        } catch (ClassNotFoundException unavailable) {
            throw new ExceptionInInitializerError(unavailable);
        }
    }

    private static Object createDelegate() {
        try {
            Constructor<?> constructor = TYPE.getDeclaredConstructor();
            if (!constructor.trySetAccessible()) {
                throw new IllegalStateException("Nonce authority serializer is inaccessible");
            }
            return constructor.newInstance();
        } catch (ReflectiveOperationException unavailable) {
            throw new ExceptionInInitializerError(unavailable);
        }
    }

    private static Method accessibleMethod(String name, Class<?>... parameterTypes) {
        try {
            Method method = TYPE.getDeclaredMethod(name, parameterTypes);
            if (!method.trySetAccessible()) {
                throw new IllegalStateException("Nonce authority serializer method is inaccessible");
            }
            return method;
        } catch (NoSuchMethodException unavailable) {
            throw new ExceptionInInitializerError(unavailable);
        }
    }

    private static <T> T invoke(Method method, Class<T> resultType, Object... arguments)
            throws IOException {
        try {
            return resultType.cast(method.invoke(DELEGATE, arguments));
        } catch (IllegalAccessException inaccessible) {
            throw new IllegalStateException("Nonce authority serializer is inaccessible", inaccessible);
        } catch (InvocationTargetException failed) {
            Throwable cause = failed.getCause();
            if (cause instanceof IOException ioFailure) {
                throw ioFailure;
            }
            if (cause instanceof RuntimeException runtimeFailure) {
                throw runtimeFailure;
            }
            if (cause instanceof Error error) {
                throw error;
            }
            throw new IOException("Nonce authority serializer failed", cause);
        }
    }
}
