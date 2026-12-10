package com.magrathea.trustengine.nonceallocation005;

import com.magrathea.trustengine.kms.encryption.NonceAuthority;
import com.magrathea.trustengine.kms.encryption.NonceAuthorityState;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.io.IOException;
import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.file.Path;

/**
 * Acceptance bridge to the package-private production Nonce Authority serializer.
 *
 * <p>The bridge contains no body, basename, checksum, or path-format rules. Fixtures and
 * inspection delegate to the serializer used by {@code RestrictedLocalNonceAuthorityAdapter}.</p>
 */
final class NonceAuthoritySerializationValidationAdapter {
    private static final String SERIALIZER_TYPE =
            "com.magrathea.trustengine.infrastructure.kms.nonce.NonceAuthoritySerializer";
    private static final Class<?> TYPE = loadType();
    private static final Object DELEGATE = createDelegate();
    private static final Method ENCODE_AUTHORITY = accessibleMethod(
            "serializeAuthority", NonceAuthority.class);
    private static final Method PARSE_AUTHORITY = accessibleMethod(
            "parseAuthority", byte[].class);
    private static final Method ENCODE_STATE = accessibleMethod(
            "serializeStateBasename", NonceAuthorityState.class);
    private static final Method PARSE_STATE = accessibleMethod(
            "parseStateBasename", NonceAuthority.class, String.class);
    private static final Method READ_BOUNDED = accessibleMethod("readBounded", Path.class);

    private NonceAuthoritySerializationValidationAdapter() {
    }

    static byte[] encodeAuthority(NonceAuthority authority) throws IOException {
        return invoke(ENCODE_AUTHORITY, byte[].class, authority).clone();
    }

    static NonceAuthority parseAuthority(byte[] bytes) throws IOException {
        return invoke(PARSE_AUTHORITY, NonceAuthority.class, bytes.clone());
    }

    static String encodeDirectoryBasename(KeyHandle keyHandle) throws IOException {
        return invoke(
                accessibleMethod("serializeDirectoryBasename", KeyHandle.class),
                String.class,
                keyHandle);
    }

    static byte[] encodeDirectoryKeyHandle(String token) throws IOException {
        return invoke(
                accessibleMethod("encodeDirectoryKeyHandle", String.class), byte[].class, token);
    }

    static String encodeState(NonceAuthorityState state) throws IOException {
        return invoke(ENCODE_STATE, String.class, state);
    }

    static NonceAuthorityState parseState(
            NonceAuthority authority, String basename) throws IOException {
        return invoke(PARSE_STATE, NonceAuthorityState.class, authority, basename);
    }

    static byte[] readBounded(Path path) throws IOException {
        return invoke(READ_BOUNDED, byte[].class, path).clone();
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
            throw new IllegalStateException(
                    "Nonce authority serializer is inaccessible", inaccessible);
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
