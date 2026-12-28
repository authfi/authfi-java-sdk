package io.authfi;

import com.sun.net.httpserver.HttpServer;
import io.authfi.agent.AgentDiscovery;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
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
    private volatile String retryAfter;
    private volatile int expiresIn = 3600;
    private volatile CountDownLatch slow;

    @BeforeEach
    void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        String base = "http://127.0.0.1:" + server.getAddress().getPort();
        server.createContext("/.well-known/", ex -> answer(ex, 200, "{\"issuer\":\"" + base + "\",\"token_endpoint\":\"" + base + "/oauth/token\"}"));
        server.createContext("/oauth/token", ex -> {
            asked.incrementAndGet();
            if (slow != null) {
                slow.countDown();
                try {
                    Thread.sleep(3_000);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            if (retryAfter != null) ex.getResponseHeaders().set("Retry-After", retryAfter);
            answer(ex, status, status == 200 ? "{\"access_token\":\"tok-1\",\"expires_in\":" + expiresIn + "}" : "{\"error\":\"invalid_client\"}");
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
            long ticket = wait.check();
            wait.failed(refusal(401), true, 0, ticket);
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
            wait.failed(refusal(503), false, 0, wait.check());
            now.addAndGet(30_000);
        }
        wait.check();
    }

    @Test
    void aLongerRetryAfterIsFollowedAndAShorterOneIsNot() {
        wait.failed(refusal(429), true, 90, 0);
        now.addAndGet(89_999);
        assertThrows(AuthFIException.class, wait::check);
        now.addAndGet(1);
        wait.failed(refusal(429), true, 1, wait.check());
        now.addAndGet(9_999);
        assertThrows(AuthFIException.class, wait::check);
        now.addAndGet(1);
        wait.check();
    }

    @Test
    void oneCallerAsksWhenTheWaitEndsAndASuccessForgetsTheFailures() {
        wait.failed(refusal(401), true, 0, 0);
        now.addAndGet(5_000);
        wait.check();
        assertThrows(AuthFIException.class, wait::check);
        wait.succeeded();
        wait.check();
        wait.failed(refusal(401), true, 0, 0);
        now.addAndGet(5_000);
        wait.check();
    }

    @Test
    void aLongerRetryAfterOnA503IsFollowed() {
        status = 503;
        retryAfter = "120";
        var http = transport("s-503");
        assertThrows(AuthFIException.class, http::agentToken);
        var held = assertThrows(AuthFIException.class, http::agentToken);
        assertTrue(held.getMessage().contains("in 120s") || held.getMessage().contains("in 119s"), held.getMessage());
        assertEquals(1, asked.get());
        assertNotNull(held.getCause());
    }

    @Test
    void anInterruptStartsNoWaitAndKeepsTheFlag() throws Exception {
        slow = new CountDownLatch(1);
        var http = transport("s-interrupt");
        var flagged = new AtomicBoolean();
        var thread = new Thread(() -> {
            assertThrows(AuthFIException.class, http::agentToken);
            flagged.set(Thread.currentThread().isInterrupted());
        });
        thread.start();
        assertTrue(slow.await(10, TimeUnit.SECONDS));
        thread.interrupt();
        thread.join(10_000);
        assertTrue(flagged.get());
        slow = null;
        status = 200;
        assertEquals("tok-1", transport("s-interrupt").agentToken());
    }

    @Test
    void anAttemptThatEndsBeforeItSendsHoldsNobody() {
        wait.failed(refusal(401), true, 0, 0);
        now.addAndGet(5_000);
        long ticket = wait.check();
        assertThrows(AuthFIException.class, wait::check);
        wait.release(ticket);
        long next = wait.check();
        wait.failed(refusal(401), true, 0, next);
        wait.release(ticket); // an attempt that is over says nothing about a later one
        now.addAndGet(9_999);
        assertThrows(AuthFIException.class, wait::check);
    }

    @Test
    void credentialsWithTheSameHashCodeDoNotShareAWait() {
        assertEquals("s-Aa".hashCode(), "s-BB".hashCode());
        assertThrows(AuthFIException.class, () -> transport("s-Aa").agentToken());
        status = 200;
        assertEquals("tok-1", transport("s-BB").agentToken());
    }

    @Test
    void aTokenThatIsStillValidIsServedWhileThePlatformCannotAnswerButNotAfterARefusal() {
        status = 200;
        expiresIn = 50; // inside the last minute, so every call asks for a new one
        var http = transport("s-valid");
        assertEquals("tok-1", http.agentToken());
        status = 503;
        assertEquals("tok-1", http.agentToken());
        assertEquals("tok-1", http.agentToken());
        assertEquals(2, asked.get());

        var refused = transport("s-refused");
        status = 200;
        refused.agentToken();
        status = 401;
        assertThrows(AuthFIException.class, refused::agentToken);
        assertThrows(AuthFIException.class, refused::agentToken);
    }
}
