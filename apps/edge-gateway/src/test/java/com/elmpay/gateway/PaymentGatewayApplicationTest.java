package com.elmpay.gateway;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.elmpay.payment.admin.PaymentAdminDomainCommandConsumer;
import com.elmpay.webhook.ingress.WebhookIngressRuntime;
import com.elmpay.webhook.ingress.WebhookIngressService;
import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

final class PaymentGatewayApplicationTest {
    private static final Instant NOW = Instant.parse("2026-08-30T00:00:00Z");

    @Test
    void registersReachableProductionWebhookPath() throws Exception {
        WebhookIngressService service = new WebhookIngressService(Map.of("stripe",
                (context, headers, body, receivedAt) -> new WebhookIngressService.VerifiedEvent(
                        "evt-edge", "payment.succeeded", "pi-edge", "order-edge", receivedAt,
                        "key-edge", "{\"verified\":true}".getBytes(StandardCharsets.UTF_8))),
                (context, event, digest) -> true);
        WebhookIngressRuntime runtime = new WebhookIngressRuntime(token -> Optional.of(
                new WebhookIngressRuntime.EndpointBinding("tenant-edge", "project-edge",
                        "stripe", "account-edge")), service);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        PaymentGatewayApplication.registerProviderWebhookRoute(server, runtime,
                Clock.fixed(NOW, ZoneOffset.UTC));
        server.start();
        try {
            URI uri = URI.create("http://127.0.0.1:" + server.getAddress().getPort()
                    + "/v1/provider-webhooks/" + "a".repeat(32));
            HttpResponse<Void> response = HttpClient.newHttpClient().send(
                    HttpRequest.newBuilder(uri).POST(HttpRequest.BodyPublishers.ofString("{}"))
                            .build(), HttpResponse.BodyHandlers.discarding());
            assertEquals(202, response.statusCode());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void healthListenerHasNoBusinessCapability() throws Exception {
        RuntimeComponents components = localRuntime();
        HttpServer health = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 4);
        GatewayHealthHandler handler = new GatewayHealthHandler(components);
        health.createContext("/", handler);
        health.start();
        try {
            URI base = URI.create("http://127.0.0.1:" + health.getAddress().getPort());
            HttpClient client = HttpClient.newHttpClient();
            HttpResponse<String> live = client.send(HttpRequest.newBuilder(
                    base.resolve("/health/live")).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(200, live.statusCode());
            assertReadiness(client, base.resolve("/health/ready"), 200, "ready");
            handler.beginDrain();
            assertReadiness(client, base.resolve("/health/ready"), 503, "not_ready");
            assertEquals(200, client.send(HttpRequest.newBuilder(base.resolve("/health/live")).GET().build(),
                    HttpResponse.BodyHandlers.discarding()).statusCode());
            HttpResponse<String> business = client.send(HttpRequest.newBuilder(
                    base.resolve("/v1/payment_intents")).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
            assertEquals(404, business.statusCode());
            assertFalse(business.body().contains("payment"));
        } finally {
            health.stop(0);
            components.adminCommands().close();
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void readinessStatusAndBodyUseTheSameObservation(boolean probeListener) throws Exception {
        RuntimeComponents local = localRuntime();
        ReadinessBoundaryClock clock = new ReadinessBoundaryClock();
        try (var worker = new PaymentAdminCommandRuntime(
                        () -> PaymentAdminDomainCommandConsumer.Outcome.IDLE, clock,
                        Duration.ofMillis(100), Duration.ofMillis(300), NOW.plusSeconds(1), 1)) {
            worker.start();
            for (int attempt = 0; attempt < 100 && !worker.ready(); attempt++) {
                Thread.sleep(10);
            }
            assertTrue(worker.ready());
            RuntimeComponents runtime = new RuntimeComponents(local.payments(), local.authenticator(),
                    local.refunds(), local.metadata(), local.webhookIngress(), local.timeline(),
                    local.merchantControl(), true, local.mode(), worker);
            HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 4);
            server.setExecutor(clock::runRequest);
            server.createContext("/", probeListener
                    ? new GatewayHealthHandler(runtime) : new PaymentHttpHandler(runtime));
            server.start();
            try {
                URI uri = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/health/ready");
                HttpClient client = HttpClient.newHttpClient();
                assertReadiness(client, uri, 200, "ready");
                assertReadiness(client, uri, 503, "not_ready");
                assertEquals(2, clock.observations.get());
            } finally {
                server.stop(0);
            }
        } finally {
            local.adminCommands().close();
        }
    }

    private static void assertReadiness(HttpClient client, URI uri, int code, String status) throws Exception {
        HttpResponse<String> response = client.send(HttpRequest.newBuilder(uri)
                .timeout(Duration.ofSeconds(3)).GET().build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(code, response.statusCode());
        assertEquals(status, Json.object(response.body()).get("status"));
    }

    private static RuntimeComponents localRuntime() {
        return RuntimeFactory.create(Map.of(
                "ELMPAY_RUNTIME_MODE", "local", "ELMPAY_ENABLE_LOCAL_SANDBOX", "true",
                "ELMPAY_LOCAL_RISK_POLICY", "approve-sandbox", "ELMPAY_API_PRINCIPALS",
                ApiKeyAuthenticator.digestForProvisioning("health-listener-placeholder")
                        + "|health|61000000-0000-4000-8000-000000000001"
                        + "|61000000-0000-4000-8000-000000000002|61000000-0000-4000-8000-000000000003"));
    }

    private static final class ReadinessBoundaryClock extends Clock {
        private final ThreadLocal<Boolean> request = new ThreadLocal<>();
        private final AtomicInteger observations = new AtomicInteger();

        void runRequest(Runnable work) {
            request.set(true);
            try {
                work.run();
            } finally {
                request.remove();
            }
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return Clock.fixed(instant(), zone);
        }

        @Override
        public Instant instant() {
            return Boolean.TRUE.equals(request.get()) && observations.getAndIncrement() > 0
                    ? NOW.plusSeconds(2) : NOW;
        }
    }
}
