package com.elmpay.gateway;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.elmpay.webhook.delivery.DataSourceWebhookOutbox;
import com.elmpay.webhook.delivery.WebhookDeliveryRuntime;
import com.elmpay.webhook.delivery.WebhookDeliveryService;
import java.io.IOException;
import java.io.PrintWriter;
import java.lang.reflect.InvocationTargetException;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.InstantSource;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.logging.Logger;
import java.util.stream.Stream;
import javax.sql.DataSource;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Real repository classes, PostgreSQL transactions and FORCE RLS; no network/provider acceptance. */
final class WebhookRecoveryPostgresIT {
    private static final Instant NOW = Instant.now().minusSeconds(60);
    private static final String SUFFIX = UUID.randomUUID().toString().replace("-", "");
    private static final String SCHEMA = "p1_recovery_" + SUFFIX;
    private static final String ADMIN = "p1_recovery_admin_" + SUFFIX;
    private static final String FANOUT = "p1_recovery_fanout_" + SUFFIX;
    private static final String WORKER = "p1_recovery_worker_" + SUFFIX;
    private static String url;
    private static Path repo;

    @BeforeAll
    static void provision() throws Exception {
        url = LoopbackPostgresTestCluster.jdbcUrl();
        assertTrue(url != null && url.matches("jdbc:postgresql://127\\.0\\.0\\.1:[0-9]+/elmpay_p1_[a-z0-9_]+"));
        assertEquals("elmpay_p1_admin", LoopbackPostgresTestCluster.adminUser());
        repo = Path.of(System.getProperty("user.dir")).toAbsolutePath();
        while (repo != null && !Files.isRegularFile(repo.resolve("governance/project-config.json"))) {
            repo = repo.getParent();
        }
        assertTrue(repo != null);
        try (Connection connection = DriverManager.getConnection(url,"elmpay_p1_admin","");
                Statement sql = connection.createStatement()) {
            sql.execute("CREATE SCHEMA " + SCHEMA);
            sql.execute("SET search_path TO " + SCHEMA + ",public");
            for (String name : new String[] {"V038__business_webhook_delivery.sql", "V108__webhook_recovery_rounds.sql"}) {
                for (String command : SqlScripts.split(Files.readString(repo.resolve(
                        "services/webhook-delivery/src/main/resources/db/migration/" + name)))) {
                    sql.execute(command);
                }
            }
            sql.execute("CREATE ROLE " + ADMIN + " NOLOGIN NOSUPERUSER NOBYPASSRLS");
            sql.execute("CREATE ROLE " + FANOUT + " NOLOGIN NOSUPERUSER NOBYPASSRLS");
            sql.execute("CREATE ROLE " + WORKER + " NOLOGIN NOSUPERUSER NOBYPASSRLS");
            sql.execute("GRANT USAGE ON SCHEMA " + SCHEMA + " TO " + ADMIN + "," + FANOUT + "," + WORKER);
            sql.execute("GRANT SELECT,INSERT,UPDATE ON ALL TABLES IN SCHEMA " + SCHEMA + " TO " + ADMIN);
            sql.execute("GRANT USAGE,SELECT ON ALL SEQUENCES IN SCHEMA " + SCHEMA + " TO " + ADMIN);
            sql.execute("GRANT SELECT ON webhook_endpoint TO " + FANOUT);
            sql.execute("GRANT SELECT,INSERT ON webhook_delivery_outbox TO " + FANOUT);
            sql.execute("GRANT SELECT ON webhook_endpoint, webhook_signing_key TO " + WORKER);
            sql.execute("GRANT SELECT,UPDATE ON webhook_delivery_outbox TO " + WORKER);
            sql.execute("GRANT INSERT ON webhook_delivery_dead_letter TO " + WORKER);
        }
        try (Connection connection = new RealDatabase(ADMIN).getConnection(); Statement sql = connection.createStatement()) {
            assertEquals("false", scalar(sql,"SELECT (rolsuper OR rolbypassrls)::text FROM pg_roles WHERE rolname=current_user"));
        }
        System.out.println("webhook_recovery_jvm_pid=" + ProcessHandle.current().pid()
                + " schema=" + SCHEMA + " external_calls=0 channel_acceptance=NOT_RUN");
    }

    @Test
    void enqueuesOnlyForTheEndpointProjectAndKeepsDuplicatesIdempotent() throws Exception {
        Fixture fixture = fixture();
        var outbox = new DataSourceWebhookOutbox(new RealDatabase(ADMIN));
        byte[] payload = "{\"event\":true}".getBytes(StandardCharsets.UTF_8);

        assertFalse(outbox.enqueue(fixture.tenant(), "project_two", "endpoint_one", "event_two",
                "payment.succeeded", payload, NOW));
        assertEquals("1", query(fixture, "SELECT count(*) FROM webhook_delivery_outbox"));

        assertTrue(outbox.enqueue(fixture.tenant(), "project_one", "endpoint_one", "event_two",
                "payment.succeeded", payload, NOW));
        assertFalse(outbox.enqueue(fixture.tenant(), "project_one", "endpoint_one", "event_two",
                "payment.succeeded", payload, NOW));
        assertEquals("2", query(fixture, "SELECT count(*) FROM webhook_delivery_outbox"));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void conflictingWebhookReplayDoesNotOverwriteOriginal(boolean changedType) throws Exception {
        Fixture fixture = fixture();
        var fanout = new DataSourceWebhookOutbox(new RealDatabase(FANOUT));
        byte[] payload = "{\"payment\":1}".getBytes(StandardCharsets.UTF_8);
        assertTrue(fanout.enqueue(fixture.tenant(), "project_one", "endpoint_one", "event_two",
                "payment.succeeded", payload, NOW));
        assertFalse(fanout.enqueue(fixture.tenant(), "project_one", "endpoint_one", "event_two",
                "payment.succeeded", payload, NOW.plusSeconds(1)));
        String replayType = changedType ? "payment.failed" : "payment.succeeded";
        byte[] replayPayload = changedType ? payload : "{\"payment\":2}".getBytes(StandardCharsets.UTF_8);
        var conflict = assertThrows(IllegalStateException.class, () -> fanout.enqueue(fixture.tenant(),
                "project_one", "endpoint_one", "event_two", replayType, replayPayload, NOW.plusSeconds(2)));
        assertEquals("webhook event replay differs from stored delivery", conflict.getMessage());
        assertEquals("payment.succeeded:" + HexFormat.of().formatHex(payload), query(fixture, """
                SELECT event_type || ':' || encode(payload, 'hex')
                FROM webhook_delivery_outbox WHERE event_id='event_two'
                """));
        assertEquals("2", query(fixture, "SELECT count(*) FROM webhook_delivery_outbox"));
    }

    @Test
    void concurrentDifferentPayloadsForOneWebhookEventCommitOnlyTheWinner() throws Exception {
        Fixture fixture = fixture();
        var fanout = new DataSourceWebhookOutbox(new RealDatabase(FANOUT));
        List<String> payloads = List.of("{\"payment\":1}", "{\"payment\":2}");
        var start = new CountDownLatch(1);
        String winner = null;
        int conflicts = 0;
        try (var threads = Executors.newFixedThreadPool(payloads.size())) {
            var futures = payloads.stream().map(payload -> threads.submit(() -> {
                assertTrue(start.await(10, TimeUnit.SECONDS));
                return fanout.enqueue(fixture.tenant(), "project_one", "endpoint_one", "event_race",
                        "payment.succeeded", payload.getBytes(StandardCharsets.UTF_8), NOW);
            })).toList();
            start.countDown();
            for (int index = 0; index < futures.size(); index++) {
                try {
                    assertTrue(futures.get(index).get(10, TimeUnit.SECONDS));
                    assertNull(winner);
                    winner = payloads.get(index);
                } catch (ExecutionException failure) {
                    assertEquals(IllegalStateException.class, failure.getCause().getClass());
                    assertEquals("webhook event replay differs from stored delivery", failure.getCause().getMessage());
                    conflicts++;
                }
            }
        }
        assertEquals(1, conflicts);
        assertEquals(winner, query(fixture, """
                SELECT convert_from(payload, 'UTF8')
                FROM webhook_delivery_outbox WHERE event_id='event_race'
                """));
        assertEquals("2", query(fixture, "SELECT count(*) FROM webhook_delivery_outbox"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"PAUSED", "REVOKED"})
    void aRetainedEndpointIdCannotEnqueueAfterDeactivation(String status) throws Exception {
        Fixture fixture = fixture();
        var admin = new DataSourceWebhookOutbox(new RealDatabase(ADMIN));
        var fanout = new DataSourceWebhookOutbox(new RealDatabase(FANOUT));
        var worker = new DataSourceWebhookOutbox(new RealDatabase(WORKER));
        String endpointId = query(fixture, "SELECT endpoint_id FROM webhook_endpoint WHERE status='ACTIVE'");
        byte[] payload = "{}".getBytes(StandardCharsets.UTF_8);
        Instant now = NOW.plusSeconds(2);

        admin.setEndpointStatus(fixture.tenant(), endpointId, status,
                "actor_one", "approver_one", "fixture", "endpoint_stop", NOW.plusSeconds(1));

        assertFalse(fanout.enqueue(fixture.tenant(), "project_one", endpointId, "event_during_stop",
                "payment.succeeded", payload, now));
        assertEquals("1", query(fixture, "SELECT count(*) FROM webhook_delivery_outbox"));
        assertTrue(worker.claim(fixture.tenant(), now, now.plusSeconds(30)).isEmpty());

        if ("PAUSED".equals(status)) {
            Instant resumedAt = now.plusSeconds(1);
            admin.setEndpointStatus(fixture.tenant(), endpointId, "ACTIVE",
                    "actor_one", "approver_one", "fixture", "endpoint_resume", resumedAt);
            try (var pending = worker.claim(fixture.tenant(), resumedAt,
                    resumedAt.plusSeconds(30)).orElseThrow()) {
                assertEquals("event_one", pending.eventId());
                worker.markDelivered(pending, 204, resumedAt);
            }
            assertTrue(worker.claim(fixture.tenant(), resumedAt, resumedAt.plusSeconds(30)).isEmpty());
            assertTrue(fanout.enqueue(fixture.tenant(), "project_one", endpointId, "event_after_resume",
                    "payment.succeeded", payload, resumedAt));
            assertFalse(fanout.enqueue(fixture.tenant(), "project_one", endpointId, "event_after_resume",
                    "payment.succeeded", payload, resumedAt));
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void retiresMalformedEndpointAndKeepsTheRestOfTheQueueClaimable(boolean historyFails)
            throws Exception {
        Fixture fixture = fixture();
        try (Connection connection = tenant(fixture); Statement sql = connection.createStatement()) {
            assertEquals(1, sql.executeUpdate("""
                    UPDATE webhook_endpoint SET endpoint_uri='https://example.com/%zz'
                    WHERE endpoint_id='endpoint_one'
                    """));
            sql.execute("""
                    INSERT INTO webhook_endpoint
                    VALUES (current_setting('app.tenant_id'), 'project_one', 'endpoint_two',
                            'https://example.com/second', 'example.com', 'ACTIVE', 2, now(), now())
                    """);
            connection.commit();
        }
        var publisher = new DataSourceWebhookOutbox(new RealDatabase(FANOUT));
        var worker = new DataSourceWebhookOutbox(new RealDatabase(WORKER));
        assertTrue(publisher.enqueue(fixture.tenant(), "project_one", "endpoint_two", "event_two",
                "payment.succeeded", "{}".getBytes(StandardCharsets.UTF_8), NOW.plusSeconds(1)));
        Instant now = NOW.plusSeconds(2).truncatedTo(ChronoUnit.SECONDS);
        Instant leaseUntil = now.plusSeconds(30);

        if (historyFails) {
            try (Connection owner = DriverManager.getConnection(url, "elmpay_p1_admin", "");
                    Statement ddl = owner.createStatement()) {
                ddl.execute("ALTER TABLE " + SCHEMA + ".webhook_delivery_dead_letter "
                        + "ADD CONSTRAINT malformed_uri_history_probe CHECK (final_error_code <> 'ENDPOINT_URI_INVALID') NOT VALID");
                try {
                    var failure = assertThrows(IllegalStateException.class,
                            () -> worker.claim(fixture.tenant(), now, leaseUntil));
                    assertTrue(failure.getCause().getMessage().contains("malformed_uri_history_probe"));
                    assertEquals("PENDING:1:0", state(fixture));
                    assertEquals("0", query(fixture, "SELECT count(*) FROM webhook_delivery_dead_letter"));
                } finally {
                    ddl.execute("ALTER TABLE " + SCHEMA + ".webhook_delivery_dead_letter "
                            + "DROP CONSTRAINT malformed_uri_history_probe");
                }
            }
        }

        assertTrue(worker.claim(fixture.tenant(), now, leaseUntil).isEmpty());
        assertEquals("DEAD:1:1", state(fixture));
        assertEquals("ENDPOINT_URI_INVALID:1", query(fixture, """
                SELECT final_error_code || ':' || attempt_count FROM webhook_delivery_dead_letter
                """));
        try (var healthy = worker.claim(fixture.tenant(), now, leaseUntil).orElseThrow()) {
            assertEquals("event_two", healthy.eventId());
            assertEquals(URI.create("https://example.com/second"), healthy.endpoint());
        }
    }

    @Test
    void claimSkipsEventsFromThePreviousEndpointProject() throws Exception {
        Fixture fixture = fixture();
        try (Connection connection = tenant(fixture); Statement sql = connection.createStatement()) {
            assertEquals(1, sql.executeUpdate("""
                    UPDATE webhook_endpoint
                    SET project_id='project_two', endpoint_uri='https://other.example.com/hook',
                        approved_host='other.example.com'
                    WHERE endpoint_id='endpoint_one'
                    """));
            connection.commit();
        }
        var publisher = new DataSourceWebhookOutbox(new RealDatabase(ADMIN));
        Instant now = NOW.plusSeconds(1);
        assertTrue(publisher.enqueue(fixture.tenant(), "project_two", "endpoint_one", "event_two",
                "payment.succeeded", "{}".getBytes(StandardCharsets.UTF_8), now));

        var worker = new DataSourceWebhookOutbox(new RealDatabase(WORKER));
        try (var current = worker.claim(fixture.tenant(), now, now.plusSeconds(30)).orElseThrow()) {
            assertEquals("event_two", current.eventId());
            assertEquals("project_two", current.projectId());
            assertEquals(URI.create("https://other.example.com/hook"), current.endpoint());
        }
        assertEquals("PENDING:0", query(fixture, """
                SELECT state || ':' || fencing_token
                FROM webhook_delivery_outbox WHERE event_id='event_one'
                """));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void loweringRetryLimitRetiresExhaustedDeliveryAndKeepsTheQueueMoving(boolean wasInFlight)
            throws Exception {
        Fixture fixture = fixture();
        var worker = new DataSourceWebhookOutbox(new RealDatabase(WORKER));
        Instant retryAt = NOW.plusSeconds(5);
        try (var first = worker.claim(fixture.tenant(), NOW, NOW.plusSeconds(30)).orElseThrow()) {
            worker.reschedule(first, 503, "HTTP_RETRYABLE", retryAt);
        }
        Instant dueAt = wasInFlight ? retryAt.plusSeconds(30) : retryAt;
        if (wasInFlight) {
            try (var second = worker.claim(fixture.tenant(), retryAt, dueAt).orElseThrow()) {
                assertEquals(1, second.attemptCount());
            }
        }
        try (Connection connection = tenant(fixture); Statement sql = connection.createStatement()) {
            assertEquals(1, sql.executeUpdate("""
                    UPDATE webhook_endpoint SET max_attempts=1 WHERE endpoint_id='endpoint_one'
                    """));
            connection.commit();
        }

        assertTrue(worker.claim(fixture.tenant(), dueAt.minusSeconds(1), dueAt).isEmpty());
        assertEquals(wasInFlight ? "IN_FLIGHT:1:1" : "RETRY:1:1", state(fixture));
        var publisher = new DataSourceWebhookOutbox(new RealDatabase(ADMIN));
        assertTrue(publisher.enqueue(fixture.tenant(), "project_one", "endpoint_one", "event_two",
                "payment.succeeded", "{}".getBytes(StandardCharsets.UTF_8), dueAt));

        try (var next = worker.claim(fixture.tenant(), dueAt, dueAt.plusSeconds(30)).orElseThrow()) {
            assertEquals("event_two", next.eventId());
            assertEquals(0, next.attemptCount());
        }
        assertEquals("DEAD:1:ATTEMPT_LIMIT_REACHED:true", query(fixture, """
                SELECT state || ':' || attempt_count || ':' || last_error_code || ':' ||
                       ((lease_owner IS NULL AND lease_until IS NULL)::text)
                FROM webhook_delivery_outbox WHERE event_id='event_one'
                """));
        assertTrue(worker.claim(fixture.tenant(), dueAt, dueAt.plusSeconds(1)).isEmpty());
        assertEquals("1:503:ATTEMPT_LIMIT_REACHED:1", query(fixture, """
                SELECT attempt_count || ':' || final_status_code || ':' || final_error_code || ':' ||
                       recovery_round
                FROM webhook_delivery_dead_letter WHERE event_id='event_one'
                """));
        assertEquals("1", query(fixture, "SELECT count(*) FROM webhook_delivery_dead_letter"));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void retryWaitStartsAfterTransportFinishes(boolean ioFailure) throws Exception {
        Fixture fixture = fixture();
        Instant startedAt = NOW.plusSeconds(1);
        Instant finishedAt = startedAt.plusSeconds(8);
        Instant retryAt = finishedAt.plusSeconds(5);
        var outbox = new DataSourceWebhookOutbox(new RealDatabase(WORKER));
        assertEquals(WebhookDeliveryService.Outcome.RETRY_SCHEDULED,
                deliverWithTimedTransport(fixture, outbox, startedAt, finishedAt, request -> {
                    if (ioFailure) {
                        throw new IOException("synthetic transport failure");
                    }
                    return new WebhookDeliveryService.HttpResult(503, Map.of());
                }));
        assertEquals("RETRY:1:1", state(fixture));
        assertTrue(outbox.claim(fixture.tenant(), retryAt.minusSeconds(1),
                retryAt.plusSeconds(30)).isEmpty());
        try (var next = outbox.claim(fixture.tenant(), retryAt, retryAt.plusSeconds(30)).orElseThrow()) {
            assertEquals(fixture.id(), next.deliveryId());
            assertEquals(1, next.attemptCount());
        }
    }

    @ParameterizedTest
    @CsvSource({
        "204, 204,",
        "302, 302, HTTP_REDIRECT_FORBIDDEN",
        "400, 400, HTTP_TERMINAL",
        "503, 503, HTTP_RETRYABLE",
        "0, 0, TRANSPORT_IO",
        "-1, 0, SECURITY_POLICY"
    })
    void terminalOutcomePersistsTransportCompletionTime(int responseCode, int expectedStatus,
            String expectedError) throws Exception {
        Fixture fixture = fixture();
        Instant startedAt = NOW.plusSeconds(2).truncatedTo(ChronoUnit.SECONDS);
        Instant finishedAt = startedAt.plusSeconds(8);
        var outbox = new DataSourceWebhookOutbox(new RealDatabase(WORKER));
        try (var first = outbox.claim(fixture.tenant(), NOW, NOW.plusSeconds(30)).orElseThrow()) {
            outbox.reschedule(first, 503, "HTTP_RETRYABLE", startedAt);
        }

        var outcome = deliverWithTimedTransport(fixture, outbox, startedAt, finishedAt, request -> {
            if (responseCode == 0) {
                throw new IOException("synthetic transport failure");
            }
            if (responseCode == -1) {
                throw new SecurityException("synthetic policy rejection");
            }
            return new WebhookDeliveryService.HttpResult(responseCode, Map.of());
        });
        boolean delivered = expectedError == null;
        assertEquals(delivered ? WebhookDeliveryService.Outcome.DELIVERED
                : WebhookDeliveryService.Outcome.DEAD_LETTERED, outcome);
        assertEquals(delivered ? "DELIVERED:1:2" : "DEAD:1:2", state(fixture));
        try (Connection connection = tenant(fixture); Statement sql = connection.createStatement();
                ResultSet row = sql.executeQuery("""
                        SELECT updated_at, delivered_at, last_status_code, last_error_code
                        FROM webhook_delivery_outbox
                        """)) {
            assertTrue(row.next());
            assertEquals(finishedAt, row.getTimestamp("updated_at").toInstant());
            assertEquals(expectedStatus, row.getInt("last_status_code"));
            assertEquals(expectedError, row.getString("last_error_code"));
            if (delivered) {
                assertEquals(finishedAt, row.getTimestamp("delivered_at").toInstant());
            } else {
                assertNull(row.getTimestamp("delivered_at"));
            }
        }
        try (Connection connection = tenant(fixture); Statement sql = connection.createStatement();
                ResultSet row = sql.executeQuery("""
                        SELECT failed_at, final_status_code, final_error_code, attempt_count
                        FROM webhook_delivery_dead_letter
                        """)) {
            if (!delivered) {
                assertTrue(row.next());
                assertEquals(finishedAt, row.getTimestamp("failed_at").toInstant());
                assertEquals(expectedStatus, row.getInt("final_status_code"));
                assertEquals(expectedError, row.getString("final_error_code"));
                assertEquals(2, row.getInt("attempt_count"));
            }
            assertFalse(row.next());
        }
    }

    @ParameterizedTest
    @CsvSource({
        "429, 19, HTTP_RETRYABLE",
        "503, 5, HTTP_RETRYABLE",
        "0, 5, TRANSPORT_IO"
    })
    void retryRowUsesAttemptCompletionForBothTimestamps(int status, long delaySeconds, String errorCode)
            throws Exception {
        Fixture fixture = fixture();
        Instant completedAt = NOW.plusSeconds(10).truncatedTo(ChronoUnit.SECONDS);
        var outbox = new DataSourceWebhookOutbox(new RealDatabase(WORKER));
        var outcome = deliverWithTimedTransport(fixture, outbox, completedAt.minusSeconds(8), completedAt,
                request -> {
                    if (status == 0) {
                        throw new IOException("fixture transport failure");
                    }
                    Map<String, List<String>> headers = status == 429
                            ? Map.of("Retry-After", List.of("19")) : Map.of();
                    return new WebhookDeliveryService.HttpResult(status, headers);
                });

        assertEquals(WebhookDeliveryService.Outcome.RETRY_SCHEDULED, outcome);
        try (Connection connection = tenant(fixture); Statement sql = connection.createStatement();
                ResultSet row = sql.executeQuery("""
                        SELECT updated_at, next_attempt_at, attempt_count, last_status_code,
                               last_error_code, lease_owner, lease_until
                          FROM webhook_delivery_outbox
                        """)) {
            assertTrue(row.next());
            assertEquals(completedAt.plusSeconds(delaySeconds), row.getTimestamp("next_attempt_at").toInstant());
            assertEquals(1, row.getInt("attempt_count"));
            assertEquals(status, row.getInt("last_status_code"));
            assertEquals(errorCode, row.getString("last_error_code"));
            assertNull(row.getString("lease_owner"));
            assertNull(row.getTimestamp("lease_until"));
            assertEquals(completedAt, row.getTimestamp("updated_at").toInstant());
        }
    }

    @ParameterizedTest
    @MethodSource("retryAfterCases")
    void retryAfterPersistsBoundedDelayFromResponseCompletion(int status, Map<String, List<String>> headers,
            long expectedDelaySeconds) throws Exception {
        Fixture fixture = fixture();
        Instant completedAt = retryAfterCompletedAt();
        var outbox = new DataSourceWebhookOutbox(new RealDatabase(WORKER));
        var outcome = deliverWithTimedTransport(fixture, outbox, completedAt.minusSeconds(8), completedAt,
                request -> new WebhookDeliveryService.HttpResult(status, headers));

        assertEquals(WebhookDeliveryService.Outcome.RETRY_SCHEDULED, outcome);
        try (Connection connection = tenant(fixture); Statement sql = connection.createStatement();
                ResultSet row = sql.executeQuery("SELECT next_attempt_at FROM webhook_delivery_outbox")) {
            assertTrue(row.next());
            assertEquals(completedAt.plusSeconds(expectedDelaySeconds),
                    row.getTimestamp("next_attempt_at").toInstant());
        }
    }

    private static Stream<Arguments> retryAfterCases() {
        Instant completedAt = retryAfterCompletedAt();
        return Stream.of(
                Arguments.of(429, Map.of("Retry-After", List.of("19")), 19),
                Arguments.of(503, Map.of("retry-after", List.of(httpDate(completedAt.plusSeconds(23)))), 23),
                Arguments.of(429, Map.of("retry-after", List.of("120")), 60),
                Arguments.of(503, Map.of("retry-after", List.of("999999999999999999999999999999")), 60),
                Arguments.of(503, Map.of("retry-after", List.of("1")), 5),
                Arguments.of(503, Map.of("retry-after", List.of(httpDate(completedAt.minusSeconds(1)))), 5),
                Arguments.of(429, Map.of("retry-after", List.of("-20")), 5),
                Arguments.of(429, Map.of("retry-after", List.of("25", "40")), 5),
                Arguments.of(429, Map.of("retry-after", List.of("25"), "Retry-After", List.of("40")), 5),
                Arguments.of(408, Map.of("retry-after", List.of("25")), 5));
    }

    private static Instant retryAfterCompletedAt() {
        return NOW.plusSeconds(9).truncatedTo(ChronoUnit.SECONDS);
    }

    private static String httpDate(Instant time) {
        return DateTimeFormatter.RFC_1123_DATE_TIME.format(time.atOffset(ZoneOffset.UTC));
    }

    private static WebhookDeliveryService.Outcome deliverWithTimedTransport(Fixture fixture,
            DataSourceWebhookOutbox outbox, Instant startedAt, Instant finishedAt,
            WebhookDeliveryService.Transport transport) {
        var time = new AtomicReference<>(startedAt);
        InstantSource source = time::get;
        Clock clock = source.withZone(ZoneOffset.UTC);
        var endpoint = new WebhookDeliveryService.EndpointPolicy(Set.of("example.com"),
                host -> new InetAddress[] {InetAddress.getByAddress(new byte[] {8, 8, 8, 8})});
        try (var key = new WebhookDeliveryService.SigningKey("project_one", "key_one", new byte[32],
                    startedAt.minusSeconds(60), startedAt.plusSeconds(60));
                var ring = new WebhookDeliveryService.RotatingKeyRing(List.of(key))) {
            var service = new WebhookDeliveryService(fixture.tenant(), outbox, request -> {
                assertEquals(Long.toString(startedAt.getEpochSecond()),
                        request.headers().get("X-Elmpay-Timestamp"));
                time.set(finishedAt);
                return transport.send(request);
            }, endpoint, ring, Duration.ofSeconds(10), Duration.ofSeconds(30),
                    Duration.ofSeconds(5), Duration.ofMinutes(1), clock);

            return service.deliverNext();
        }
    }

    @Test
    void signingKeyConfigurationUsesAnInclusiveStartAndExclusiveEndForTheTenant() throws Exception {
        Fixture fixture = fixture();
        Instant cutover = Instant.parse("2026-01-01T00:00:00Z");
        try (Connection connection = tenant(fixture); Statement sql = connection.createStatement()) {
            sql.execute("""
                    INSERT INTO webhook_signing_key
                        (tenant_id, project_id, key_id, secret_ref, valid_from, valid_until, status, created_at)
                    VALUES
                        (current_setting('app.tenant_id'), 'project_one', 'previous_key', 'kms://previous',
                         '2025-12-01T00:00:00Z', '2026-01-01T00:00:00Z', 'OVERLAP', now()),
                        (current_setting('app.tenant_id'), 'project_one', 'current_key', 'kms://current',
                         '2026-01-01T00:00:00Z', '2026-02-01T00:00:00Z', 'ACTIVE', now()),
                        (current_setting('app.tenant_id'), 'project_one', 'revoked_key', 'kms://revoked',
                         '2025-12-01T00:00:00Z', '2026-02-01T00:00:00Z', 'REVOKED', now())
                    """);
            connection.commit();
        }

        Object source = Class.forName("com.elmpay.webhook.delivery.WebhookDeliveryRuntime$JdbcConfigurationSource")
                .getConstructor(DataSource.class).newInstance(new RealDatabase(WORKER));
        Object before = call(source, "load", fixture.tenant(), cutover.minusSeconds(1));
        List<?> beforeKeys = (List<?>) call(before, "keys");
        assertEquals(1, beforeKeys.size());
        assertEquals("previous_key", call(beforeKeys.getFirst(), "keyId"));
        assertEquals(cutover, call(beforeKeys.getFirst(), "validUntil"));

        Object atCutover = call(source, "load", fixture.tenant(), cutover);
        List<?> currentKeys = (List<?>) call(atCutover, "keys");
        assertEquals(Set.of("example.com"), call(atCutover, "approvedHosts"));
        assertEquals(1, currentKeys.size());
        assertEquals("current_key", call(currentKeys.getFirst(), "keyId"));
        assertEquals(cutover, call(currentKeys.getFirst(), "validFrom"));

        Object otherTenant = call(source, "load", "other_tenant", cutover);
        assertEquals(Set.of(), call(otherTenant, "approvedHosts"));
        assertEquals(List.of(), call(otherTenant, "keys"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"PAUSED", "REVOKED"})
    void inactiveEndpointLeavesTheWorkerIdleWithoutLeasingItsRetainedKey(String status) throws Exception {
        Fixture fixture = fixture();
        try (Connection connection = tenant(fixture)) {
            insertActiveSigningKey(connection, "project_one", "key_one");
            connection.commit();
        }
        var admin = new DataSourceWebhookOutbox(new RealDatabase(ADMIN));
        admin.setEndpointStatus(fixture.tenant(), "endpoint_one", status,
                "actor_one", "approver_one", "fixture", "endpoint_ticket", NOW);

        var database = new RealDatabase(WORKER);
        var source = new WebhookDeliveryRuntime.JdbcConfigurationSource(database);
        var runtime = new WebhookDeliveryRuntime(database, source,
                (tenant, key, duration) -> {
                    throw new AssertionError("inactive endpoint requested a signing secret");
                }, WebhookDeliveryRuntime.Settings.productionDefaults(), Clock.fixed(NOW, ZoneOffset.UTC));
        assertEquals(WebhookDeliveryService.Outcome.IDLE, runtime.runOnce(fixture.tenant()));
        assertEquals("PENDING:1:0", state(fixture));
        assertEquals("1", query(fixture, "SELECT count(*) FROM webhook_signing_key WHERE status='ACTIVE'"));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void aPausedProjectKeyNeverParticipatesInActiveProjectConfiguration(boolean hasMatchingKey)
            throws Exception {
        Fixture fixture = fixture();
        try (Connection connection = tenant(fixture); Statement sql = connection.createStatement()) {
            sql.execute("""
                    INSERT INTO webhook_endpoint
                    VALUES (current_setting('app.tenant_id'), 'project_two', 'endpoint_two',
                            'https://paused.example.com/hook', 'paused.example.com', 'PAUSED', 2, now(), now())
                    """);
            insertActiveSigningKey(connection, "project_two", "key_two");
            if (hasMatchingKey) {
                insertActiveSigningKey(connection, "project_one", "key_one");
            }
            connection.commit();
        }
        var source = new WebhookDeliveryRuntime.JdbcConfigurationSource(new RealDatabase(WORKER));
        if (hasMatchingKey) {
            var configuration = source.load(fixture.tenant(), NOW);
            assertEquals(Set.of("example.com"), configuration.approvedHosts());
            assertEquals(List.of("key_one"), configuration.keys().stream()
                    .map(WebhookDeliveryRuntime.KeyDescriptor::keyId).toList());
        } else {
            assertThrows(IllegalArgumentException.class, () -> source.load(fixture.tenant(), NOW));
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void outboundDeliveryChecksItsOwnEndpointApprovedHostBeforeDns(boolean matches) throws Exception {
        Fixture fixture = fixture();
        try (Connection connection = tenant(fixture); Statement sql = connection.createStatement()) {
            sql.execute("""
                    INSERT INTO webhook_endpoint
                    VALUES (current_setting('app.tenant_id'), 'project_two', 'endpoint_two',
                            'https://other.example.com/hook', 'other.example.com', 'ACTIVE', 2, now(), now())
                    """);
            try (var update = connection.prepareStatement("""
                    UPDATE webhook_endpoint SET approved_host='EXAMPLE.COM', endpoint_uri=?
                    WHERE endpoint_id='endpoint_one'
                    """)) {
                update.setString(1, matches ? "https://example.com/hook" : "https://other.example.com/hook");
                assertEquals(1, update.executeUpdate());
            }
            insertActiveSigningKey(connection, "project_one", "key_one");
            connection.commit();
        }
        var database = new RealDatabase(WORKER);
        var source = new WebhookDeliveryRuntime.JdbcConfigurationSource(database);
        var config = source.load(fixture.tenant(), NOW);
        assertEquals(Set.of("EXAMPLE.COM", "other.example.com"), config.approvedHosts());
        var worker = new DataSourceWebhookOutbox(database);
        var dnsCalls = new AtomicInteger();
        var sends = new AtomicInteger();
        var endpoints = new WebhookDeliveryService.EndpointPolicy(config.approvedHosts(), host -> {
            dnsCalls.incrementAndGet();
            return new InetAddress[] {InetAddress.getByAddress(new byte[] {8, 8, 8, 8})};
        });
        WebhookDeliveryService.Outcome outcome;
        try (var key = new WebhookDeliveryService.SigningKey("project_one", "key_one", new byte[32],
                    NOW.minusSeconds(60), NOW.plusSeconds(60));
                var ring = new WebhookDeliveryService.RotatingKeyRing(List.of(key))) {
            var service = new WebhookDeliveryService(fixture.tenant(), worker, request -> {
                sends.incrementAndGet();
                return new WebhookDeliveryService.HttpResult(204, Map.of());
            }, endpoints, ring, Duration.ofSeconds(10), Duration.ofSeconds(30),
                    Duration.ofSeconds(5), Duration.ofMinutes(1), Clock.fixed(NOW, ZoneOffset.UTC));
            outcome = service.deliverNext();
        }
        assertAll(
                () -> assertEquals(matches ? WebhookDeliveryService.Outcome.DELIVERED
                        : WebhookDeliveryService.Outcome.DEAD_LETTERED, outcome),
                () -> assertEquals(matches ? 1 : 0, dnsCalls.get()),
                () -> assertEquals(matches ? 1 : 0, sends.get()));
        if (!matches) {
            assertEquals("SECURITY_POLICY", query(fixture, """
                    SELECT final_error_code FROM webhook_delivery_dead_letter
                    WHERE event_id='event_one'
                    """));
        }
    }

    @ParameterizedTest
    @CsvSource({"true, false", "true, true", "false, false"})
    void retriesDnsLookupFailuresWithoutRetryingUnsafeAddresses(boolean lookupFailed, boolean finalAttempt)
            throws Exception {
        Fixture fixture = fixture();
        if (finalAttempt) {
            try (Connection connection = tenant(fixture); Statement sql = connection.createStatement()) {
                assertEquals(1, sql.executeUpdate("UPDATE webhook_endpoint SET max_attempts=1"));
                connection.commit();
            }
        }
        var outbox = new DataSourceWebhookOutbox(new RealDatabase(WORKER));
        Instant startedAt = NOW.plusSeconds(2).truncatedTo(ChronoUnit.SECONDS);
        Instant completedAt = startedAt.plusSeconds(4);
        var time = new AtomicReference<>(startedAt);
        InstantSource source = time::get;
        var endpoints = new WebhookDeliveryService.EndpointPolicy(Set.of("example.com"), host -> {
            time.set(completedAt);
            if (lookupFailed) {
                throw new UnknownHostException("fixture DNS lookup failure");
            }
            return new InetAddress[] {InetAddress.getLoopbackAddress()};
        });
        boolean retry = lookupFailed && !finalAttempt;
        String error = lookupFailed ? "DNS_RESOLUTION_FAILED" : "SECURITY_POLICY";
        try (var key = new WebhookDeliveryService.SigningKey("project_one", "key_one",
                    new byte[32], startedAt.minusSeconds(30), completedAt.plusSeconds(30));
                var ring = new WebhookDeliveryService.RotatingKeyRing(List.of(key))) {
            var delivery = new WebhookDeliveryService(fixture.tenant(), outbox, request -> {
                throw new AssertionError("transport must not run without an approved DNS result");
            }, endpoints, ring, Duration.ofSeconds(10), Duration.ofSeconds(30),
                    Duration.ofSeconds(5), Duration.ofMinutes(1), source.withZone(ZoneOffset.UTC));
            assertEquals(retry ? WebhookDeliveryService.Outcome.RETRY_SCHEDULED
                    : WebhookDeliveryService.Outcome.DEAD_LETTERED, delivery.deliverNext());
        }
        try (Connection connection = tenant(fixture); Statement sql = connection.createStatement();
                ResultSet row = sql.executeQuery("""
                        SELECT state, last_error_code, updated_at, next_attempt_at, attempt_count
                        FROM webhook_delivery_outbox
                        """)) {
            assertTrue(row.next());
            assertEquals(retry ? "RETRY" : "DEAD", row.getString("state"));
            assertEquals(error, row.getString("last_error_code"));
            assertEquals(completedAt, row.getTimestamp("updated_at").toInstant());
            assertEquals(1, row.getInt("attempt_count"));
            if (retry) {
                assertEquals(completedAt.plusSeconds(5), row.getTimestamp("next_attempt_at").toInstant());
            }
        }
        if (retry) {
            assertEquals("0", query(fixture, "SELECT count(*) FROM webhook_delivery_dead_letter"));
        } else {
            assertEquals(error, query(fixture, "SELECT final_error_code FROM webhook_delivery_dead_letter"));
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void checksKeyWindowAtSigningAfterEndpointResolution(boolean hasOverlap) throws Exception {
        Fixture fixture = fixture();
        var outbox = new DataSourceWebhookOutbox(new RealDatabase(WORKER));
        Instant startedAt = NOW.plusSeconds(2).truncatedTo(ChronoUnit.SECONDS);
        Instant signingAt = startedAt.plusSeconds(5);
        var time = new AtomicReference<>(startedAt);
        InstantSource source = time::get;
        var endpoints = new WebhookDeliveryService.EndpointPolicy(Set.of("example.com"), host -> {
            time.set(signingAt);
            return new InetAddress[] {InetAddress.getByAddress(new byte[] {8, 8, 8, 8})};
        });
        var sent = new AtomicReference<Map<String, String>>();
        WebhookDeliveryService.Outcome outcome;
        try (var expiring = new WebhookDeliveryService.SigningKey("project_one", "expiring",
                    new byte[32], startedAt.minusSeconds(1), signingAt);
                var overlap = new WebhookDeliveryService.SigningKey("project_one", "overlap",
                    new byte[32], startedAt.minusSeconds(30), signingAt.plusSeconds(30));
                var ring = new WebhookDeliveryService.RotatingKeyRing(
                    hasOverlap ? List.of(expiring, overlap) : List.of(expiring))) {
            var delivery = new WebhookDeliveryService(fixture.tenant(), outbox, request -> {
                sent.set(request.headers());
                return new WebhookDeliveryService.HttpResult(204, Map.of());
            }, endpoints, ring, Duration.ofSeconds(10), Duration.ofSeconds(30),
                    Duration.ofSeconds(5), Duration.ofMinutes(1), source.withZone(ZoneOffset.UTC));
            outcome = delivery.deliverNext();
        }

        if (hasOverlap) {
            assertEquals(WebhookDeliveryService.Outcome.DELIVERED, outcome);
            assertEquals("overlap", sent.get().get("X-Elmpay-Key-Id"));
            assertEquals(Long.toString(signingAt.getEpochSecond()), sent.get().get("X-Elmpay-Timestamp"));
            assertEquals("DELIVERED:1:1", state(fixture));
        } else {
            assertEquals(WebhookDeliveryService.Outcome.DEAD_LETTERED, outcome);
            assertNull(sent.get());
            assertEquals("SECURITY_POLICY", query(fixture, "SELECT final_error_code FROM webhook_delivery_dead_letter"));
        }
    }

    @ParameterizedTest
    @CsvSource({"0, false", "1, true", "120, true", "121, false"})
    void validatesSigningSecretLifetimeWhenResolverReturns(long lifetimeSeconds, boolean valid)
            throws Exception {
        Fixture fixture = fixture();
        try (Connection connection = tenant(fixture)) {
            insertActiveSigningKey(connection, "project_one", "key_one");
            connection.commit();
        }
        var database = new RealDatabase(WORKER);
        var outbox = new DataSourceWebhookOutbox(database);
        try (var pending = outbox.claim(fixture.tenant(), NOW, NOW.plusSeconds(30)).orElseThrow()) {
            outbox.reschedule(pending, 503, "HTTP_RETRYABLE", NOW.plusSeconds(60));
        }
        String retryState = state(fixture);
        Instant receivedAt = NOW.plusSeconds(8);
        var time = new AtomicReference<>(NOW);
        InstantSource source = time::get;
        var runtime = new WebhookDeliveryRuntime(database,
                new WebhookDeliveryRuntime.JdbcConfigurationSource(database),
                (tenant, descriptor, maximumLifetime) -> {
                    assertEquals(Duration.ofSeconds(120), maximumLifetime);
                    time.set(receivedAt);
                    return new WebhookDeliveryRuntime.SecretLease(tenant, descriptor.projectId(),
                            descriptor.keyId(), descriptor.secretReference(), "lease_one",
                            receivedAt.plusSeconds(lifetimeSeconds), new byte[32]);
                }, WebhookDeliveryRuntime.Settings.productionDefaults(), source.withZone(ZoneOffset.UTC));

        if (valid) {
            assertEquals(WebhookDeliveryService.Outcome.IDLE, runtime.runOnce(fixture.tenant()));
        } else {
            assertThrows(SecurityException.class, () -> runtime.runOnce(fixture.tenant()));
        }
        assertEquals(retryState, state(fixture));
    }

    private static void insertActiveSigningKey(Connection connection, String projectId, String keyId)
            throws SQLException {
        try (var statement = connection.prepareStatement("""
                INSERT INTO webhook_signing_key
                    (tenant_id, project_id, key_id, secret_ref, valid_from, valid_until, status, created_at)
                VALUES (current_setting('app.tenant_id'), ?, ?, 'kms://fixture-key',
                        now() - interval '1 day', now() + interval '1 day', 'ACTIVE', now())
                """)) {
            statement.setString(1, projectId);
            statement.setString(2, keyId);
            assertEquals(1, statement.executeUpdate());
        }
    }

    @Test
    void twoFailuresAndReplaysRetainBothRoundsAndMonotonicFences() throws Exception {
        Fixture value = fixture();
        Object first = claim(value, NOW);
        dead(value, first, "first_error", NOW);
        replay(value,"ticket_one",NOW);
        Object second = claim(value,NOW.plusSeconds(1));
        assertTrue(number(second,"fencingToken") > number(first,"fencingToken"));
        assertEquals(0, number(second,"attemptCount"));
        dead(value,second,"second_error",NOW.plusSeconds(2));
        assertEquals("2", query(value,"SELECT count(*) FROM webhook_delivery_dead_letter"));
        assertEquals("first_error,second_error", query(value,
                "SELECT string_agg(final_error_code,',' ORDER BY recovery_round) FROM webhook_delivery_dead_letter"));
        assertEquals("1,1", query(value,"SELECT string_agg(attempt_count::text,',' ORDER BY recovery_round) FROM webhook_delivery_dead_letter"));
        replay(value,"ticket_two",NOW.plusSeconds(3));
        Object third = claim(value,NOW.plusSeconds(4));
        call(value.repository(),"markDelivered",third,200,NOW.plusSeconds(4));
        assertEquals("DELIVERED:3:1", state(value));
        assertEquals("2", query(value,"SELECT count(*) FROM webhook_delivery_admin_audit"));
        assertEquals("2", query(value,"SELECT count(*) FROM webhook_delivery_dead_letter WHERE replayed_at IS NOT NULL"));
        assertEquals("1",query(value,"SELECT count(DISTINCT encode(payload,'hex')) FROM webhook_delivery_dead_letter"));
        proof(value);
    }

    @Test
    void duplicateTicketNeverReplaysALaterRoundAndBindsApprovalFields() throws Exception {
        Fixture value = fixture();
        dead(value,claim(value,NOW),"first",NOW);
        replay(value,"original_ticket",NOW);
        replay(value,"original_ticket",NOW.plusSeconds(1));
        Object second = claim(value,NOW.plusSeconds(2));
        replay(value,"original_ticket",NOW.plusSeconds(3));
        assertEquals("IN_FLIGHT:2:0",state(value));
        dead(value,second,"second",NOW.plusSeconds(4));
        replay(value,"original_ticket",NOW.plusSeconds(5));
        assertEquals("DEAD:2:1",state(value));
        assertThrows(IllegalArgumentException.class, () -> call(value.repository(),"replayDeadLetter",
                value.tenant(),value.id(),"actor_changed","approver_one","reason","original_ticket",NOW));
        assertThrows(IllegalArgumentException.class, () -> call(value.repository(),"replayDeadLetter",
                value.tenant(),value.id(),"actor_one","approver_changed","reason","original_ticket",NOW));
        assertThrows(IllegalArgumentException.class, () -> call(value.repository(),"replayDeadLetter",
                value.tenant(),value.id(),"actor_one","approver_one","different_reason","original_ticket",NOW));
        replay(value,"next_ticket",NOW.plusSeconds(6));
        assertEquals("PENDING:3:0",state(value));
        assertEquals("2",query(value,"SELECT count(*) FROM webhook_delivery_admin_audit"));
        proof(value);
    }

    @Test
    void staleLeaseCannotCopyHistoryOrChangeStateAcrossRecovery() throws Exception {
        Fixture value = fixture();
        Object stale = claim(value,NOW);
        Object current = claim(value,NOW.plusSeconds(31));
        assertThrows(IllegalStateException.class, () -> dead(value,stale,"stale",NOW.plusSeconds(31)));
        assertEquals("IN_FLIGHT:1:0",state(value));
        assertEquals("0",query(value,"SELECT count(*) FROM webhook_delivery_dead_letter"));
        dead(value,current,"current",NOW.plusSeconds(32));
        replay(value,"recover_ticket",NOW.plusSeconds(33));
        assertThrows(IllegalStateException.class, () -> dead(value,current,"old_round",NOW.plusSeconds(34)));
        assertEquals("PENDING:2:0",state(value));
        assertEquals("1",query(value,"SELECT count(*) FROM webhook_delivery_dead_letter"));
        proof(value);
    }

    @Test
    void concurrentSameTicketIsOneReplayAndDistinctTicketsCannotDoubleReplay() throws Exception {
        Fixture same = fixture();
        dead(same,claim(same,NOW),"failure",NOW);
        assertEquals(2,race(same,"same_ticket","same_ticket"));
        assertEquals("PENDING:2:0",state(same));
        assertEquals("1",query(same,"SELECT count(*) FROM webhook_delivery_admin_audit"));
        Fixture distinct = fixture();
        dead(distinct,claim(distinct,NOW),"failure",NOW);
        assertEquals(1,race(distinct,"ticket_left","ticket_right"));
        assertEquals("PENDING:2:0",state(distinct));
        assertEquals("1",query(distinct,"SELECT count(*) FROM webhook_delivery_admin_audit"));
        proof(same);
        proof(distinct);
    }

    @Test
    void auditInsertionFailureRollsBackHistoryAndOutboxTogether() throws Exception {
        Fixture value = fixture();
        dead(value,claim(value,NOW),"failure",NOW);
        try (Connection connection = DriverManager.getConnection(url,"elmpay_p1_admin","");
                Statement sql = connection.createStatement()) {
            sql.execute("ALTER TABLE " + SCHEMA + ".webhook_delivery_admin_audit ADD CONSTRAINT audit_failure_probe "
                    + "CHECK(reason <> 'reject_audit')");
        }
        IllegalStateException auditFailure = assertThrows(IllegalStateException.class, () -> call(value.repository(),"replayDeadLetter",value.tenant(),
                value.id(),"actor_one","approver_one","reject_audit","rollback_ticket",NOW));
        assertTrue(auditFailure.getCause().getMessage().contains("audit_failure_probe"));
        assertEquals("DEAD:1:1",state(value));
        assertEquals("1",query(value,"SELECT count(*) FROM webhook_delivery_dead_letter WHERE replayed_at IS NULL"));
        assertEquals("0",query(value,"SELECT count(*) FROM webhook_delivery_admin_audit"));
        replay(value,"rollback_ticket",NOW.plusSeconds(1));
        assertEquals("PENDING:2:0",state(value));
        proof(value);
    }

    @Test
    void tenantIsolationAndDualApprovalAreNotBypassed() throws Exception {
        Fixture value = fixture();
        dead(value,claim(value,NOW),"failure",NOW);
        assertThrows(IllegalArgumentException.class, () -> call(value.repository(),"replayDeadLetter","other_tenant",
                value.id(),"actor_one","approver_one","reason","tenant_ticket",NOW));
        assertThrows(IllegalArgumentException.class, () -> call(value.repository(),"replayDeadLetter",value.tenant(),
                value.id(),"actor_one","actor_one","reason","self_approved",NOW));
        try (Connection connection = new RealDatabase(ADMIN).getConnection(); Statement sql = connection.createStatement()) {
            connection.setAutoCommit(false);
            sql.execute("SELECT set_config('app.tenant_id','other_tenant',true)");
            assertEquals("other_tenant",scalar(sql,"SELECT current_setting('app.tenant_id')"));
            assertEquals("0",scalar(sql,"SELECT count(*) FROM webhook_delivery_dead_letter"));
            assertEquals("0",scalar(sql,"SELECT count(*) FROM webhook_delivery_admin_audit"));
        }
        assertEquals("DEAD:1:1",state(value));
        proof(value);
    }

    @Test
    void actualWorkerNeedsOnlyInsertOnHistoryForEveryRound() throws Exception {
        Fixture value = fixture();
        Object worker = repository(new RealDatabase(WORKER));
        try (Connection connection = new RealDatabase(WORKER).getConnection(); Statement sql = connection.createStatement()) {
            assertEquals("false",scalar(sql,"SELECT has_table_privilege(current_user,'webhook_delivery_dead_letter','SELECT')::text"));
            assertFalse(Boolean.parseBoolean(scalar(sql,"SELECT has_table_privilege(current_user,'webhook_delivery_dead_letter','UPDATE')::text")));
        }
        Object first = ((Optional<?>)call(worker,"claim",value.tenant(),NOW,NOW.plusSeconds(30))).orElseThrow();
        call(worker,"deadLetter",first,503,"worker_first",NOW);
        replay(value,"worker_recover",NOW.plusSeconds(1));
        Object second = ((Optional<?>)call(worker,"claim",value.tenant(),NOW.plusSeconds(2),NOW.plusSeconds(32))).orElseThrow();
        call(worker,"deadLetter",second,504,"worker_second",NOW.plusSeconds(3));
        assertEquals("DEAD:2:1",state(value));
        assertEquals("2",query(value,"SELECT count(*) FROM webhook_delivery_dead_letter"));
        proof(value);
    }

    @Test
    void failedHistoryCopyAndMissingRoundCannotPartiallyCommit() throws Exception {
        Fixture value = fixture();
        Object delivery = claim(value,NOW);
        assertThrows(IllegalStateException.class, () -> dead(value,delivery,"x".repeat(81),NOW));
        try (Connection connection = DriverManager.getConnection(url,"elmpay_p1_admin","");
                Statement sql = connection.createStatement()) {
            sql.execute("ALTER TABLE " + SCHEMA + ".webhook_delivery_dead_letter ADD CONSTRAINT history_failure_probe "
                    + "CHECK(final_error_code <> 'reject_history')");
        }
        IllegalStateException historyFailure = assertThrows(IllegalStateException.class,
                () -> dead(value,delivery,"reject_history",NOW));
        assertTrue(historyFailure.getCause().getMessage().contains("history_failure_probe"));
        assertEquals("IN_FLIGHT:1:0",state(value));
        assertEquals(Long.toString(number(delivery,"fencingToken")),
                query(value,"SELECT fencing_token::text FROM webhook_delivery_outbox"));
        assertEquals("0",query(value,"SELECT count(*) FROM webhook_delivery_dead_letter"));
        dead(value,delivery,"valid_error",NOW.plusSeconds(1));
        Fixture missing = fixture();
        try (Connection connection = tenant(missing); Statement sql = connection.createStatement()) {
            sql.execute("UPDATE webhook_delivery_outbox SET state='DEAD' WHERE delivery_id=" + missing.id());
            connection.commit();
        }
        assertThrows(IllegalArgumentException.class, () -> replay(missing,"missing_round",NOW));
        assertEquals("DEAD:1:0",state(missing));
        assertEquals("0",query(missing,"SELECT count(*) FROM webhook_delivery_admin_audit"));
        proof(value);
    }

    private static int race(Fixture value,String first,String second) throws Exception {
        CountDownLatch ready = new CountDownLatch(2);
        CountDownLatch start = new CountDownLatch(1);
        try (var threads = Executors.newFixedThreadPool(2)) {
            var left = threads.submit(() -> replayAfterBarrier(value,first,ready,start));
            var right = threads.submit(() -> replayAfterBarrier(value,second,ready,start));
            assertTrue(ready.await(10,TimeUnit.SECONDS));
            start.countDown();
            return left.get(20,TimeUnit.SECONDS) + right.get(20,TimeUnit.SECONDS);
        }
    }

    private static int replayAfterBarrier(Fixture value,String ticket,CountDownLatch ready,CountDownLatch start)
            throws Exception {
        ready.countDown();
        assertTrue(start.await(10,TimeUnit.SECONDS));
        try {
            replay(value,ticket,NOW.plusSeconds(1));
            return 1;
        } catch (IllegalArgumentException expectedConflict) {
            assertTrue(expectedConflict.getMessage() != null && !expectedConflict.getMessage().isBlank());
            return 0;
        }
    }

    private static Fixture fixture() throws Exception {
        String tenant = "tenant_" + UUID.randomUUID().toString().replace("-","");
        Object repository = repository(new RealDatabase(ADMIN));
        try (Connection connection = new RealDatabase(ADMIN).getConnection();
                var insert = connection.prepareStatement("""
                        INSERT INTO webhook_endpoint
                        VALUES (?, 'project_one', 'endpoint_one',
                                'https://example.com/hook', 'example.com', 'ACTIVE', 2, now(), now())
                        """)) {
            connection.setAutoCommit(false);
            setTestTenant(connection, tenant);
            insert.setString(1, tenant);
            insert.executeUpdate();
            connection.commit();
        }
        assertEquals(true,call(repository,"enqueue",tenant,"project_one","endpoint_one","event_one", "payment.succeeded",
                "{\"immutable\":true}".getBytes(StandardCharsets.UTF_8),NOW));
        Fixture placeholder = new Fixture(tenant,0,repository);
        return new Fixture(tenant,Long.parseLong(query(placeholder,"SELECT delivery_id::text FROM webhook_delivery_outbox")),repository);
    }

    private static Object repository(DataSource database) throws Exception {
        return Class.forName("com.elmpay.webhook.delivery.DataSourceWebhookOutbox")
                .getConstructor(DataSource.class).newInstance(database);
    }

    private static Object call(Object subject,String method,Object... arguments) throws Exception {
        for (var candidate : subject.getClass().getMethods()) {
            if (candidate.getName().equals(method) && candidate.getParameterCount()==arguments.length) {
                try {
                    return candidate.invoke(subject,arguments);
                } catch (InvocationTargetException failure) {
                    if (failure.getCause() instanceof Exception exception) {
                        throw exception;
                    }
                    throw failure;
                }
            }
        }
        throw new NoSuchMethodException(method);
    }

    private static long number(Object record,String method) throws Exception {
        return ((Number)call(record,method)).longValue();
    }

    private static Object claim(Fixture value,Instant at) throws Exception {
        return ((Optional<?>)call(value.repository(),"claim",value.tenant(),at,at.plusSeconds(30))).orElseThrow();
    }

    private static void dead(Fixture value,Object delivery,String error,Instant at) throws Exception {
        call(value.repository(),"deadLetter",delivery,503,error,at);
    }

    private static void replay(Fixture value,String ticket,Instant at) throws Exception {
        call(value.repository(),"replayDeadLetter",value.tenant(),value.id(),"actor_one","approver_one","reason",ticket,at);
    }

    private static Connection tenant(Fixture value) throws SQLException {
        Connection connection = new RealDatabase(ADMIN).getConnection();
        connection.setAutoCommit(false);
        setTestTenant(connection, value.tenant());
        return connection;
    }

    private static void setTestTenant(Connection connection, String tenant) throws SQLException {
        try (var statement = connection.prepareStatement("SELECT set_config('app.tenant_id', ?, true)")) {
            statement.setString(1, tenant);
            statement.execute();
        }
    }

    private static String query(Fixture value,String query) throws SQLException {
        try (Connection connection = tenant(value); Statement sql = connection.createStatement()) {
            return scalar(sql,query);
        }
    }

    private static String scalar(Statement sql,String query) throws SQLException {
        try (ResultSet rows = sql.executeQuery(query)) {
            assertTrue(rows.next());
            return rows.getString(1);
        }
    }

    private static String state(Fixture value) throws SQLException {
        return query(value,"SELECT state||':'||recovery_round||':'||attempt_count FROM webhook_delivery_outbox");
    }

    private static void proof(Fixture value) throws Exception {
        String rows = query(value,"SELECT coalesce(string_agg(to_jsonb(d)::text,',' ORDER BY recovery_round),'') "
                + "FROM webhook_delivery_dead_letter d");
        String hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(rows.getBytes(StandardCharsets.UTF_8)));
        System.out.println("recovery_postimage tenant=" + value.tenant() + " sha256=" + hash);
    }

    private record Fixture(String tenant,long id,Object repository) { }

    private record RealDatabase(String role) implements DataSource {
        @Override public Connection getConnection() throws SQLException {
            Connection connection = DriverManager.getConnection(url,"elmpay_p1_admin","");
            try (Statement sql = connection.createStatement()) {
                sql.execute("SET ROLE " + role);
                sql.execute("SET search_path TO " + SCHEMA + ",public");
            }
            return connection;
        }
        @Override public Connection getConnection(String user,String password) throws SQLException {
            throw new SQLException("task-owned role only");
        }
        @Override public PrintWriter getLogWriter() { return null; }
        @Override public void setLogWriter(PrintWriter value) throws SQLException { throw new SQLException("unsupported"); }
        @Override public void setLoginTimeout(int seconds) throws SQLException { throw new SQLException("unsupported"); }
        @Override public int getLoginTimeout() { return 0; }
        @Override public Logger getParentLogger() { return Logger.getLogger("elmpay.p1.recovery"); }
        @Override public <T> T unwrap(Class<T> type) throws SQLException { throw new SQLException("not wrapped"); }
        @Override public boolean isWrapperFor(Class<?> type) { return false; }
    }
}
