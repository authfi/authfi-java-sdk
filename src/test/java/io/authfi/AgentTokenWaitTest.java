package io.authfi;

import com.sun.net.httpserver.HttpServer;
import io.authfi.agent.AgentDiscovery;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

/** An agent whose token request fails waits before it asks again. */
class AgentTokenWaitTest {

    private final AtomicLong now = new AtomicLong(1_000);
    private final AgentTokenWait wait = new AgentTokenWait(now::get, () -> 1.0);
    private final AtomicInteger asked = new AtomicInteger();
    private HttpServer server;
    private volatile int status = 401;

    @BeforeEach
    void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        String base = "http://127.0.0.1:" + server.getAddress().getPort();
        server.createContext("/.well-known/", ex -> answer(ex, 200, "{\"issuer\":\"" + base + "\",\"token_endpoint\":\"" + base + "/oauth/token\"}"));
        server.createContext("/oauth/token", ex -> {
            asked.incrementAndGet();
            answer(ex, status, status == 200 ? "{\"access_token\":\"tok-1\",\"expires_in\":3600}" : "{\"error\":\"invalid_client\"}");
        });
        server.start();
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private static void answer(com.sun.net.httpserver.HttpExchange ex, int code, String body) throws java.io.IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.sendResponseHeaders(code, b.length);
        ex.getResponseBody().write(b);
        ex.close();
    }

    private HttpTransport transport(String secret) {
        String base = "http://127.0.0.1:" + server.getAddress().getPort();
        var http = new HttpTransport(new AuthFIConfig("acme", null, null, null, "agt_1", secret, base,
            AuthFIConfig.AuthMode.AGENT_CREDENTIALS));
        http.useDiscovery(AgentDiscovery.fetch(HttpClient.newHttpClient(), base));
        return http;
    }

    private static AuthFIException refusal(int code) {
        return new AuthFIException("refused", code, "invalid_client");
    }

    @Test
    void aRefusedAgentAsksOnceAlsoThroughANewClient() {
        for (int i = 0; i < 5; i++) {
            var http = transport("s-1");
            for (int j = 0; j < 4; j++) {
                assertEquals(401, assertThrows(AuthFIException.class, http::agentToken).getStatus());
            }
        }
        assertEquals(1, asked.get());
    }

    @Test
    void anotherCredentialDoesNotWaitAndASuccessIsServed() {
        assertThrows(AuthFIException.class, () -> transport("s-2").agentToken());
        status = 200;
        assertEquals("tok-1", transport("s-3").agentToken());
        assertEquals(2, asked.get());
    }

    @Test
    void theWaitDoublesUpToFiveMinutes() {
        for (long seconds : new long[]{5, 10, 20, 40, 80, 160, 300, 300}) {
            wait.check();
            wait.failed(refusal(401), true, 0);
            now.addAndGet(seconds * 1000 - 1);
            var held = assertThrows(AuthFIException.class, wait::check);
            assertEquals("invalid_client", held.getCode());
            assertTrue(held.getMessage().contains("no request was sent"));
            now.addAndGet(1);
        }
    }

    @Test
    void aPlatformThatCannotAnswerIsAskedAgainSooner() {
        for (int i = 0; i < 10; i++) {
            wait.check();
            wait.failed(refusal(503), false, 0);
            now.addAndGet(30_000);
        }
        wait.check();
    }

    @Test
    void aLongerRetryAfterIsFollowedAndAShorterOneIsNot() {
        wait.failed(refusal(429), true, 90);
        now.addAndGet(89_999);
        assertThrows(AuthFIException.class, wait::check);
        now.addAndGet(1);
        wait.check();
        wait.failed(refusal(429), true, 1);
        now.addAndGet(9_999);
        assertThrows(AuthFIException.class, wait::check);
        now.addAndGet(1);
        wait.check();
    }

    @Test
    void oneCallerAsksWhenTheWaitEndsAndASuccessForgetsTheFailures() {
        wait.failed(refusal(401), true, 0);
        now.addAndGet(5_000);
        wait.check();
        assertThrows(AuthFIException.class, wait::check);
        wait.succeeded();
        wait.check();
        wait.failed(refusal(401), true, 0);
        now.addAndGet(5_000);
        wait.check();
    }
}
