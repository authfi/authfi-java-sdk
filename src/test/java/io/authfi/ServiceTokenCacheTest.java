package io.authfi;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class ServiceTokenCacheTest {

    private final AtomicInteger requests = new AtomicInteger();
    private HttpServer server;
    private AuthFI authfi;

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", x -> {
            String form = URLDecoder.decode(new String(x.getRequestBody().readAllBytes()), StandardCharsets.UTF_8);
            requests.incrementAndGet();
            String scope = form.contains("&scope=") ? form.substring(form.indexOf("&scope=") + 7) : "ALL";
            byte[] body = ("{\"access_token\":\"token for " + scope + "\",\"expires_in\":3600}").getBytes();
            x.sendResponseHeaders(200, body.length);
            x.getResponseBody().write(body);
            x.close();
        });
        server.setExecutor(Executors.newCachedThreadPool());
        server.start();
        authfi = AuthFI.service().tenant("acme").clientId("cid").clientSecret("secret")
            .baseUrl("http://127.0.0.1:" + server.getAddress().getPort()).build();
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    @Test
    void aTokenIsServedOnlyForTheScopesItWasAskedFor() {
        assertEquals("token for admin", authfi.token("admin"));
        assertEquals("token for read", authfi.token("read"));
        assertEquals("token for ALL", authfi.token());
        assertEquals("token for admin read", authfi.token("admin", "read"));
        assertEquals("token for read", authfi.token("read"));
        assertEquals(4, requests.get());
    }

    @Test
    void theSameScopesInAnyOrderShareOneToken() {
        assertEquals(authfi.token("read", "admin"), authfi.token("admin read"));
        assertEquals(1, requests.get());
    }

    @Test
    void concurrentCallersGetTheirOwnScopeFromOneRequestEach() throws Exception {
        var pool = Executors.newFixedThreadPool(16);
        try {
            var calls = new ArrayList<Callable<Boolean>>();
            for (int i = 0; i < 400; i++) {
                String scope = "s" + (i % 4);
                calls.add(() -> ("token for " + scope).equals(authfi.token(scope)));
            }
            for (var result : pool.invokeAll(calls)) assertTrue(result.get());
            assertEquals(4, requests.get());
        } finally {
            pool.shutdown();
        }
    }
}
