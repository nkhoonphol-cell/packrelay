package com.packrelay.client;

import com.packrelay.security.ModrinthVerifier;
import java.lang.reflect.Constructor;
import java.net.URI;
import java.util.function.Predicate;

/** Test helper creating a package-private ModrinthVerifier wired to a local loopback HttpServer. */
final class ModrinthVerifierTestHelper {
    private ModrinthVerifierTestHelper() {}

    static ModrinthVerifier createLocal(String apiUrl, int port) throws Exception {
        Constructor<ModrinthVerifier> ctor = ModrinthVerifier.class.getDeclaredConstructor(URI.class, Predicate.class);
        ctor.setAccessible(true);
        Predicate<URI> allow = uri -> uri.getHost() != null && uri.getHost().equals("127.0.0.1") && uri.getPort() == port;
        return ctor.newInstance(URI.create(apiUrl), allow);
    }
}
