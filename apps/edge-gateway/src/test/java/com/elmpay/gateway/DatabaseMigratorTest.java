package com.elmpay.gateway;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

final class DatabaseMigratorTest {
    @Test
    void verifiesRestrictedMigrationHistoryAsGateway() throws Exception {
        withMigrationDatabase(DatabaseMigratorTest::assertHistoryTableGuard);
    }

    @Test
    void migratesEmptyDatabaseAndVerifiesGatewayStartupSchema() throws Exception {
        withMigrationDatabase(DatabaseMigratorTest::assertColdMigration);
    }

    @Test
    void installsAdminDispatchTriggerAndEnforcesAttemptCounters() throws Exception {
        withMigrationDatabase((target, admin) -> assertAdminDispatchTrigger(target));
    }

    @Test
    void upgradesAdminQueueConstraintsOnlyAfterRuntimeSessionsDrain() throws Exception {
        withMigrationDatabase((target, admin) -> assertAdminQueueUpgrade(target));
    }

    @Test
    void installsArchiveObserverWithoutGrantingNewAuthority() throws Exception {
        withMigrationDatabase((target, admin) -> assertArchiveObserverUpgrade(target));
    }

    @ParameterizedTest
    @ValueSource(strings = {"empty", "valid account", "foreign project"})
    void validatesLegacyProviderBindingsAndRejectsWrongProject(String fixture) throws Exception {
        withMigrationDatabase((target, admin) -> assertProviderBindingUpgrade(target, fixture));
    }

    @ParameterizedTest
    @ValueSource(strings = {"empty", "same tenant", "foreign tenant"})
    void validatesRefundReferencesWithNoSessionTenant(String fixture) throws Exception {
        withMigrationDatabase((target, admin) -> assertRefundReferences(target, fixture));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void backfillsLegacyPaymentAttemptLeasesForEachTenant(boolean populated) throws Exception {
        withMigrationDatabase((target, admin) -> assertAttemptLeaseBackfill(target, populated));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void backfillsOutboxDeliveryUnderForcedRls(boolean populated) throws Exception {
        withMigrationDatabase((target, admin) -> assertOutboxBackfill(target, populated));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void backfillsEventRevisionAndInboxWithTenantBoundSources(boolean populated) throws Exception {
        withMigrationDatabase((target, admin) -> assertRevisionBackfill(target, populated));
    }

    @FunctionalInterface
    private interface MigrationDatabaseCase {
        void run(String target, String admin) throws Exception;
    }

    private static void withMigrationDatabase(MigrationDatabaseCase testCase) throws Exception {
        String url = LoopbackPostgresTestCluster.jdbcUrl();
        assertTrue(url.matches("jdbc:postgresql://127\\.0\\.0\\.1:[0-9]+/elmpay_p1_[a-z0-9_]+"));
        String admin = LoopbackPostgresTestCluster.adminUser();
        String database = "p1_migration_" + UUID.randomUUID().toString().replace("-", "");
        String target = url.substring(0, url.lastIndexOf('/') + 1) + database;
        try (Connection cluster = DriverManager.getConnection(url, admin, "");
                Statement provision = cluster.createStatement()) {
            provision.setQueryTimeout(30);
            provision.execute("SELECT pg_advisory_lock(1163158352, 22)");
            var createdRoles = new ArrayList<String>();
            try {
                for (String role : List.of("elmpay_migrator", "elmpay_edge_gateway", "elmpay_worker",
                        "elmpay_risk_engine", "elmpay_webhook_processor", "elmpay_admin_web",
                        "elmpay_partition_precreator", "elmpay_archive_verifier", "elmpay_partition_detacher")) {
                    provision.execute("CREATE ROLE " + role + " LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS");
                    createdRoles.add(role);
                }
                provision.execute("CREATE DATABASE " + database + " OWNER elmpay_migrator");
                try {
                    testCase.run(target, admin);
                } finally {
                    provision.execute("DROP DATABASE " + database);
                }
            } finally {
                for (String role : createdRoles.reversed()) {
                    provision.execute("DROP ROLE " + role);
                }
            }
        }
    }

    private static void assertOutboxBackfill(String target, boolean populated) throws Exception {
        String base = "db/migration/V032__payment_runtime.sql";
        String delivery = "db/migration/V012__event_delivery_runtime.sql";
        String tenantA = "10000000-0000-0000-0000-000000000001";
        String tenantB = "10000000-0000-0000-0000-000000000002";
        try (Connection owner = DriverManager.getConnection(target, "elmpay_migrator", "");
                Statement sql = owner.createStatement()) {
            sql.execute("""
                    CREATE TABLE public.elmpay_schema_history (
                        version text PRIMARY KEY, checksum char(64) NOT NULL, installed_at timestamptz NOT NULL
                    )
                    """);
            owner.setAutoCommit(false);
            applyMigration(owner, base);
            if (populated) {
                for (String tenant : List.of(tenantA, tenantB)) {
                    setTestTenant(sql, tenant, true);
                    sql.execute("""
                            INSERT INTO public.outbox_event
                            (id, tenant_id, project_id, aggregate_type, aggregate_id, event_type,
                             event_version, payload, correlation_id, created_at)
                            VALUES (gen_random_uuid(), current_setting('app.tenant_id')::uuid,
                                    gen_random_uuid(), 'payment', gen_random_uuid(),
                                    'payment.created', 1, '{}'::jsonb, 'correlation', clock_timestamp())
                            """);
                }
            }
            owner.commit();
            if (populated) {
                sql.execute("SET app.tenant_id = '" + tenantA + "'");
            }
            applyMigration(owner, delivery);
            owner.rollback();
            assertEquals("0", scalar(sql, """
                    SELECT count(*) FROM information_schema.columns WHERE table_schema='public'
                      AND table_name='outbox_event' AND column_name='next_attempt_at'
                    """));
            assertEquals("0", scalar(sql, "SELECT count(*) FROM public.elmpay_schema_history WHERE version='"
                    + delivery + "'"));
            if (populated) {
                sql.execute("SET app.tenant_id = '" + tenantA + "'");
            }
            applyMigration(owner, delivery);
            owner.commit();
            assertEquals(populated ? tenantA : "unset", scalar(sql, """
                    SELECT coalesce(nullif(current_setting('app.tenant_id', true), ''), 'unset')
                    """));
            assertEquals("true", scalar(sql, """
                    SELECT relforcerowsecurity::text FROM pg_class WHERE oid='public.outbox_event'::regclass
                    """));
            assertEquals("1", scalar(sql, """
                    SELECT count(*) FROM pg_policies WHERE schemaname='public' AND tablename='outbox_event'
                    """));
            for (String tenant : List.of(tenantA, tenantB)) {
                setTestTenant(sql, tenant, true);
                assertEquals(populated ? "1:1" : "0:0", scalar(sql, """
                        SELECT count(*) || ':' || count(*) FILTER (
                            WHERE next_attempt_at = created_at AND tenant_id = current_setting('app.tenant_id')::uuid)
                          FROM public.outbox_event
                        """));
            }
            assertEquals("969f875928ce61e7ee45c9e580091b305b00e9085a2ae0b746b6a34469209e9e",
                    scalar(sql, "SELECT checksum FROM public.elmpay_schema_history WHERE version='" + delivery + "'"));
            owner.commit();
            String installed = scalar(sql, "SELECT installed_at::text FROM public.elmpay_schema_history WHERE version='"
                    + delivery + "'");
            applyMigration(owner, delivery);
            assertEquals(installed, scalar(sql,
                    "SELECT installed_at::text FROM public.elmpay_schema_history WHERE version='" + delivery + "'"));
            assertEquals("1", scalar(sql, """
                    SELECT count(*) FROM pg_policies WHERE schemaname='public' AND tablename='outbox_event'
                    """));
            owner.commit();
        }
    }

    private static void applyMigration(Connection connection, String resource) throws Exception {
        var apply = DatabaseMigrator.class.getDeclaredMethod("apply", Connection.class, String.class);
        apply.setAccessible(true);
        try {
            apply.invoke(null, connection, resource);
        } catch (InvocationTargetException failure) {
            throw (Exception) failure.getCause();
        }
    }

    private static void assertRevisionBackfill(String target, boolean populated) throws Exception {
        String tenantA = "10000000-0000-0000-0000-000000000001";
        String tenantB = "10000000-0000-0000-0000-000000000002";
        String first = "20000000-0000-0000-0000-000000000001";
        String second = "20000000-0000-0000-0000-000000000002";
        String third = "20000000-0000-0000-0000-000000000003";
        String revision = "db/migration/V012_1__event_envelope_revision.sql";
        try (Connection owner = DriverManager.getConnection(target, "elmpay_migrator", "");
                Statement sql = owner.createStatement()) {
            sql.execute("""
                    CREATE TABLE public.elmpay_schema_history (
                        version text PRIMARY KEY, checksum char(64) NOT NULL, installed_at timestamptz NOT NULL
                    )
                    """);
            owner.setAutoCommit(false);
            applyMigration(owner, "db/migration/V032__payment_runtime.sql");
            applyMigration(owner, "db/migration/V012__event_delivery_runtime.sql");
            if (populated) {
                sql.execute("SET LOCAL app.tenant_id = '" + tenantA + "'");
                insertLegacyEvent(sql, tenantA, first);
                insertLegacyEvent(sql, tenantA, second);
                insertLegacyInbox(sql, tenantA, second);
                sql.execute("SET LOCAL app.tenant_id = '" + tenantB + "'");
                insertLegacyEvent(sql, tenantB, third);
                insertLegacyInbox(sql, tenantB, third);
                insertLegacyInbox(sql, tenantB, second);
            }
            owner.commit();
            applyMigration(owner, revision);
            assertEquals("unset", scalar(sql, """
                    SELECT coalesce(nullif(current_setting('app.tenant_id', true), ''), 'unset')
                    """));
            assertEquals("3", scalar(sql, """
                    SELECT count(*) FROM pg_policies WHERE schemaname='public'
                      AND tablename IN ('outbox_event', 'consumer_event_inbox', 'event_aggregate_revision')
                    """));
            assertEquals("3", scalar(sql, """
                    SELECT count(*) FROM pg_class WHERE relforcerowsecurity AND oid IN (
                        'public.outbox_event'::regclass, 'public.consumer_event_inbox'::regclass,
                        'public.event_aggregate_revision'::regclass)
                    """));
            for (String tenant : List.of(tenantA, tenantB)) {
                setTestTenant(sql, tenant, true);
                boolean firstTenant = tenant.equals(tenantA);
                assertEquals(populated ? (firstTenant ? "1,2" : "1") : "empty", scalar(sql, """
                        SELECT coalesce(string_agg(aggregate_revision::text, ',' ORDER BY sequence_no), 'empty')
                        FROM public.outbox_event
                        """));
                assertEquals(populated ? (firstTenant ? "2" : "1") : "empty", scalar(sql, """
                        SELECT coalesce(max(current_revision)::text, 'empty') FROM public.event_aggregate_revision
                        """));
                assertEquals(populated ? (firstTenant ? "payment.created:2" : "legacy.unknown:1,payment.created:1")
                        : "empty", scalar(sql, """
                        SELECT coalesce(string_agg(event_name || ':' || aggregate_revision,
                                                  ',' ORDER BY event_name), 'empty')
                        FROM public.consumer_event_inbox
                        """));
            }
            assertEquals("804e6063891910b48daf9211ade8231345a846ffe58a25aacbb29e10469fd683",
                    scalar(sql, "SELECT checksum FROM public.elmpay_schema_history WHERE version='" + revision + "'"));
            owner.commit();
        }
    }

    private static void assertAdminDispatchTrigger(String target) throws Exception {
        String version = "V018_019__admin_web_runtime.sql";
        try (Connection owner = DriverManager.getConnection(target, "elmpay_migrator", "");
                Statement sql = owner.createStatement()) {
            sql.execute("""
                    CREATE TABLE public.elmpay_schema_history (
                        version text PRIMARY KEY, checksum char(64) NOT NULL, installed_at timestamptz NOT NULL
                    )
                    """);
            owner.setAutoCommit(false);
            applyMigration(owner, version);
            owner.commit();
            owner.setAutoCommit(true);
            assertEquals("a28ddb0ab4544c71a75d1869b6eb98377569d5fa759e37e75d827587544deb6b",
                    scalar(sql, "SELECT checksum FROM public.elmpay_schema_history WHERE version='" + version + "'"));
            assertEquals("true", scalar(sql, """
                    SELECT relforcerowsecurity::text FROM pg_class
                    WHERE oid='public.admin_action_dispatch'::regclass
                    """));
            sql.execute("SET elmpay.tenant_id = '10000000-0000-0000-0000-000000000001'");
            sql.execute("""
                    INSERT INTO public.admin_approval
                    (approval_id, tenant_id, project_id, kind, operation_code, target_id, proposal_digest,
                     permission, resource_type, proposer_id, reason_code, ticket_digest, request_key_digest,
                     policy_digest, status, version, created_at, expires_at)
                    VALUES ('20000000-0000-0000-0000-000000000001', current_setting('elmpay.tenant_id')::uuid,
                            '30000000-0000-0000-0000-000000000001', 'CASE_CLOSE', 'CASE_CLOSE', 'case_one',
                            repeat('a',64), 'risk_decision.override', 'risk_decision', 'proposer', 'APPROVAL',
                            repeat('b',64), repeat('c',64), repeat('d',64), 'PENDING', 1, now(),
                            now() + interval '5 minutes')
                    """);
            sql.execute("""
                    INSERT INTO public.admin_action_dispatch
                    (dispatch_id, tenant_id, project_id, approval_id, kind, operation_code, target_id,
                     proposal_digest, policy_digest, approval_version, proposer_digest, approver_digest,
                     idempotency_key, state, next_attempt_at, approval_expires_at, created_at, updated_at)
                    SELECT approval_id, tenant_id, project_id, approval_id, kind, operation_code, target_id,
                           proposal_digest, policy_digest, 2, repeat('e',64), repeat('f',64), repeat('0',64),
                           'PENDING', now(), expires_at, now(), now()
                    FROM public.admin_approval
                    """);
            String attemptedClaim = """
                    UPDATE public.admin_action_dispatch SET state='DISPATCHING', next_attempt_at=NULL,
                      lease_owner='worker', lease_until=now() + interval '1 minute', fencing_token=1
                    """;
            assertEquals("55000", assertThrows(SQLException.class, () -> sql.executeUpdate(attemptedClaim)).getSQLState());
            assertEquals(1, sql.executeUpdate(attemptedClaim + ", attempts=1"));
            assertEquals("55000", assertThrows(SQLException.class, () -> sql.executeUpdate("""
                    UPDATE public.admin_action_dispatch SET fencing_token=2, attempts=2
                    """)).getSQLState());
            assertEquals(1, sql.executeUpdate("""
                    UPDATE public.admin_action_dispatch SET fencing_token=2, receipt_poll_attempts=1
                    """));
            assertEquals("DISPATCHING:1:1:2", scalar(sql, """
                    SELECT state || ':' || attempts || ':' || receipt_poll_attempts || ':' || fencing_token
                    FROM public.admin_action_dispatch
                    """));
            assertEquals("55000", assertThrows(SQLException.class,
                    () -> sql.executeUpdate("DELETE FROM public.admin_action_dispatch")).getSQLState());
        }
    }

    private static void assertAdminQueueUpgrade(String target) throws Exception {
        String version = "db/migration/V103__admin_queue_runtime_role_hardening.sql";
        try (Connection owner = DriverManager.getConnection(target, "elmpay_migrator", "");
                Statement sql = owner.createStatement()) {
            sql.execute("""
                    CREATE TABLE public.elmpay_schema_history (
                        version text PRIMARY KEY, checksum char(64) NOT NULL, installed_at timestamptz NOT NULL
                    )
                    """);
            owner.setAutoCommit(false);
            applyBefore(owner, version);
            owner.commit();
            try (Connection worker = DriverManager.getConnection(target, "elmpay_worker", "");
                    Statement runtime = worker.createStatement()) {
                assertEquals("elmpay_worker", scalar(runtime, "SELECT session_user"));
                SQLException blocked = assertThrows(SQLException.class, () -> applyMigration(owner, version));
                assertEquals("55000", blocked.getSQLState());
                assertTrue(blocked.getMessage().contains("requires drained edge/risk/worker database sessions"));
                owner.rollback();
            }
            applyMigration(owner, version);
            assertEquals("27a6ef2b15ba0a1a3a2e3b225445fb5a90ec3b3a0835328aa43d42f522a3455d",
                    scalar(sql, "SELECT checksum FROM public.elmpay_schema_history WHERE version='" + version + "'"));
            assertEquals("2", scalar(sql, """
                    SELECT count(*) FROM pg_constraint
                     WHERE convalidated AND cardinality(conkey)=11 AND (
                         (conrelid='public.admin_domain_command'::regclass AND contype='u'
                           AND conname='admin_domain_command_exact_receipt_binding_key')
                         OR (conrelid='public.admin_action_effect_receipt'::regclass AND contype='f'
                           AND conname='admin_action_effect_receipt_exact_command_fk'))
                    """));
            owner.commit();
        }
    }

    private static void applyBefore(Connection owner, String version) throws Exception {
        List<String> resources = DatabaseMigrator.migrationResources();
        int cutoff = resources.indexOf(version);
        assertTrue(cutoff > 0);
        for (String resource : resources.subList(0, cutoff)) {
            applyMigration(owner, resource);
        }
    }

    private static void assertArchiveObserverUpgrade(String target) throws Exception {
        String version = "db/migration/V106__tenant_partition_maintenance_hardening.sql";
        String observation = """
                SELECT public.elmpay_observe_archive_partition_detach(
                  'tenant_archive_fact_202601', '20000000-0000-0000-0000-000000000001', repeat('a',64))::text
                """;
        try (Connection owner = DriverManager.getConnection(target, "elmpay_migrator", "");
                Statement sql = owner.createStatement()) {
            sql.execute("""
                    CREATE TABLE public.elmpay_schema_history (
                        version text PRIMARY KEY, checksum char(64) NOT NULL, installed_at timestamptz NOT NULL
                    )
                    """);
            owner.setAutoCommit(false);
            applyBefore(owner, version);
            applyMigration(owner, version);
            owner.commit();
            owner.setAutoCommit(true);
            assertEquals("31206a64562e87182ecf469f5699accca52d14246a88800b77c0e76518e40493",
                    scalar(sql, "SELECT checksum FROM public.elmpay_schema_history WHERE version='" + version + "'"));
            assertEquals("42501", assertThrows(SQLException.class, () -> scalar(sql, observation)).getSQLState());
            assertEquals("false", scalar(sql, """
                    SELECT has_function_privilege('elmpay_edge_gateway',
                        'public.elmpay_observe_archive_partition_detach(text,uuid,text)', 'EXECUTE')::text
                    """));
            try (Connection detacher = DriverManager.getConnection(target, "elmpay_partition_detacher", "");
                    Statement authorized = detacher.createStatement()) {
                assertEquals("false", scalar(authorized, observation));
                assertEquals("42501", assertThrows(SQLException.class,
                        () -> scalar(authorized, observation.replace("repeat('a',64)", "'invalid'")))
                        .getSQLState());
            }
        }
    }

    private static void assertProviderBindingUpgrade(String target, String fixture) throws Exception {
        String version = "db/migration/V105__provider_tenant_binding_hardening.sql";
        try (Connection owner = DriverManager.getConnection(target, "elmpay_migrator", "");
                Statement sql = owner.createStatement()) {
            sql.execute("""
                    CREATE TABLE public.elmpay_schema_history (
                        version text PRIMARY KEY, checksum char(64) NOT NULL, installed_at timestamptz NOT NULL
                    )
                    """);
            owner.setAutoCommit(false);
            applyBefore(owner, version);
            if (!fixture.equals("empty")) {
                insertLegacyProviderBinding(sql, fixture.equals("foreign project"));
            }
            owner.commit();
            if (fixture.equals("foreign project")) {
                SQLException rejected = assertThrows(SQLException.class, () -> applyMigration(owner, version));
                assertEquals("23514", rejected.getSQLState());
                assertTrue(rejected.getMessage().contains("legacy payment attempt crosses tenant/project/provider"));
                owner.rollback();
            } else {
                applyMigration(owner, version);
                assertEquals("200f6ecea8a5b7fcf50d7f8f5c7054243c44c82c81955b801782567bebee687d",
                        scalar(sql, "SELECT checksum FROM public.elmpay_schema_history WHERE version='" + version + "'"));
                try (var check = owner.prepareStatement("""
                        SELECT count(*) FROM pg_constraint c
                        WHERE c.conname = ? AND c.contype='f' AND c.convalidated
                        """)) {
                    List<String> validations = SqlScripts.split(resource(version)).stream()
                            .filter(command -> command.contains(" VALIDATE CONSTRAINT ")).toList();
                    assertEquals(25, validations.size());
                    for (String command : validations) {
                        check.setString(1, command.substring(command.lastIndexOf(' ') + 1));
                        try (ResultSet result = check.executeQuery()) {
                            assertTrue(result.next());
                            assertEquals(1, result.getInt(1));
                        }
                    }
                }
            }
            assertEquals("0", scalar(sql, """
                    SELECT count(*) FROM pg_policies WHERE policyname='elmpay_v105_binding_validation'
                    """));
            owner.commit();
        }
    }

    private static void insertLegacyProviderBinding(Statement sql, boolean foreignProject) throws SQLException {
        sql.execute("SET LOCAL app.tenant_id = '10000000-0000-0000-0000-000000000001'");
        sql.execute("""
                INSERT INTO public.tenant(id, code, display_name, status, data_residency)
                VALUES (current_setting('app.tenant_id')::uuid, 'legacy', 'Legacy test', 'active', 'test')
                """);
        sql.execute("""
                INSERT INTO public.project(id, tenant_id, code, display_name, status)
                VALUES ('30000000-0000-0000-0000-000000000001', current_setting('app.tenant_id')::uuid,
                         'valid', 'Valid', 'active'),
                       ('30000000-0000-0000-0000-000000000002', current_setting('app.tenant_id')::uuid,
                         'other', 'Other', 'active')
                """);
        sql.execute("""
                INSERT INTO public.merchant(id, tenant_id, legal_name, settlement_mode, status)
                VALUES ('40000000-0000-0000-0000-000000000001', current_setting('app.tenant_id')::uuid,
                        'Test Merchant', 'direct_to_merchant', 'active')
                """);
        sql.execute("""
                INSERT INTO public.provider_account
                (id, tenant_id, project_id, merchant_id, provider, provider_merchant_id, credential_ref,
                 credential_version, environment, status)
                VALUES ('50000000-0000-0000-0000-000000000001', current_setting('app.tenant_id')::uuid,
                        '30000000-0000-0000-0000-00000000000%s', '40000000-0000-0000-0000-000000000001',
                        'stripe', 'legacy-provider', 'vault://test-only', '1', 'sandbox', 'active')
                """.formatted(foreignProject ? "2" : "1"));
        sql.execute("""
                INSERT INTO public.payment_intent
                (id, tenant_id, project_id, merchant_id, external_reference, amount_minor, currency, state,
                 allowed_methods, confirmation_mode, region, idempotency_key, expires_at, created_at, updated_at)
                VALUES ('20000000-0000-0000-0000-000000000001', current_setting('app.tenant_id')::uuid,
                        '30000000-0000-0000-0000-000000000001', '40000000-0000-0000-0000-000000000001',
                        'legacy-payment', 900, 'USD', 'created', ARRAY['card'], 'automatic', 'test',
                        'payment-key', now() + interval '1 minute', now(), now())
                """);
        sql.execute("""
                INSERT INTO public.payment_attempt
                (id, tenant_id, payment_intent_id, provider_account_id, provider, operation, sequence,
                 request_digest, idempotency_key, state, started_at, lease_owner, fencing_token, lease_expires_at)
                VALUES (gen_random_uuid(), current_setting('app.tenant_id')::uuid,
                        '20000000-0000-0000-0000-000000000001', '50000000-0000-0000-0000-000000000001',
                        'stripe', 'payment', 1, repeat('a',64), 'attempt-key', 'pending',
                        now(), 'test-worker', 1, now() + interval '1 minute')
                """);
    }

    private static void insertLegacyEvent(Statement sql, String tenant, String event) throws SQLException {
        sql.execute("""
                INSERT INTO public.outbox_event
                (id, tenant_id, project_id, aggregate_type, aggregate_id, event_type,
                 event_version, payload, correlation_id, created_at)
                VALUES ('%s', '%s', '30000000-0000-0000-0000-000000000001', 'payment',
                        '40000000-0000-0000-0000-000000000001', 'payment.created',
                        1, '{}'::jsonb, 'correlation', clock_timestamp())
                """.formatted(event, tenant));
    }

    private static void insertLegacyInbox(Statement sql, String tenant, String event) throws SQLException {
        sql.execute("""
                INSERT INTO public.consumer_event_inbox
                (tenant_id, consumer_name, source_event_id, project_id, payload_sha256, state,
                 fencing_token, delivery_attempts, next_attempt_at, received_at, processed_at)
                VALUES ('%s', 'ledger', '%s', '30000000-0000-0000-0000-000000000001',
                        repeat('a', 64), 'processed', 1, 1, now(), now(), now())
                """.formatted(tenant, event));
    }

    private static void assertRefundReferences(String target, String fixture) throws Exception {
        String tenantA = "10000000-0000-0000-0000-000000000001";
        String tenantB = "10000000-0000-0000-0000-000000000002";
        String payment = "20000000-0000-0000-0000-000000000001";
        String refund = "30000000-0000-0000-0000-000000000001";
        String policy = "db/migration/V032_1__payment_intent_empty_tenant_rls.sql";
        String version = "db/migration/V034__durable_refund_runtime.sql";
        try (Connection owner = DriverManager.getConnection(target, "elmpay_migrator", "");
                Statement sql = owner.createStatement()) {
            sql.execute("""
                    CREATE TABLE public.elmpay_schema_history (
                        version text PRIMARY KEY, checksum char(64) NOT NULL, installed_at timestamptz NOT NULL
                    )
                    """);
            owner.setAutoCommit(false);
            applyMigration(owner, "db/migration/V032__payment_runtime.sql");
            if (!fixture.equals("empty")) {
                sql.execute("SET LOCAL app.tenant_id = '" + tenantA + "'");
                insertLegacyPayment(sql, tenantA, payment);
                sql.execute(SqlScripts.split(resource(version)).getFirst());
                insertRefund(sql, refund, fixture.equals("same tenant") ? tenantA : tenantB, payment);
                sql.execute("ALTER TABLE public.refund ENABLE ROW LEVEL SECURITY");
                sql.execute("ALTER TABLE public.refund FORCE ROW LEVEL SECURITY");
                sql.execute("""
                        CREATE POLICY refund_tenant_policy ON public.refund
                          USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
                        """);
            }
            if (DatabaseMigrator.migrationResources().contains(policy)) {
                applyMigration(owner, policy);
            }
            owner.commit();
            if (!fixture.equals("empty")) {
                sql.execute("SET LOCAL app.tenant_id = ''");
            }
            if (fixture.equals("foreign tenant")) {
                assertEquals("23503", assertThrows(SQLException.class,
                        () -> applyMigration(owner, version)).getSQLState());
                owner.rollback();
                sql.execute("SET LOCAL app.tenant_id = '" + tenantB + "'");
                assertEquals("1", scalar(sql, "SELECT count(*) FROM public.refund"));
                assertEquals("0", scalar(sql, """
                        SELECT count(*) FROM pg_policies WHERE policyname='elmpay_v034_fk_validation'
                        """));
                return;
            }
            applyMigration(owner, version);
            assertEquals("true", scalar(sql, """
                    SELECT convalidated::text FROM pg_constraint
                    WHERE conrelid='public.refund'::regclass AND conname='refund_payment_tenant_fk'
                    """));
            assertEquals("0", scalar(sql, "SELECT count(*) FROM public.payment_intent"));
            assertEquals("0", scalar(sql, """
                    SELECT count(*) FROM pg_policies WHERE policyname='elmpay_v034_fk_validation'
                    """));
            assertEquals("true", scalar(sql, """
                    SELECT relforcerowsecurity::text FROM pg_class
                    WHERE oid='public.payment_intent'::regclass
                    """));
            owner.commit();
            owner.setAutoCommit(true);
            sql.execute("SET app.tenant_id = '" + tenantB + "'");
            assertEquals("0", scalar(sql, "SELECT count(*) FROM public.payment_intent"));
            if (fixture.equals("same tenant")) {
                assertEquals("23503", assertThrows(SQLException.class,
                        () -> insertRefund(sql, "30000000-0000-0000-0000-000000000002", tenantB, payment))
                        .getSQLState());
                sql.execute("SET app.tenant_id = '" + tenantA + "'");
                assertEquals("1", scalar(sql, "SELECT count(*) FROM public.payment_intent"));
                assertEquals("1", scalar(sql, "SELECT count(*) FROM public.refund"));
            }
        }
    }

    private static void assertAttemptLeaseBackfill(String target, boolean populated) throws Exception {
        String tenantA = "10000000-0000-0000-0000-000000000001";
        String tenantB = "10000000-0000-0000-0000-000000000002";
        String version = "db/migration/V036_1__payment_attempt_leases.sql";
        try (Connection owner = DriverManager.getConnection(target, "elmpay_migrator", "");
                Statement sql = owner.createStatement()) {
            sql.execute("""
                    CREATE TABLE public.elmpay_schema_history (
                        version text PRIMARY KEY, checksum char(64) NOT NULL, installed_at timestamptz NOT NULL
                    )
                    """);
            owner.setAutoCommit(false);
            applyMigration(owner, "db/migration/V032__payment_runtime.sql");
            applyMigration(owner, "db/migration/V036__payment_attempt_close.sql");
            if (populated) {
                insertLegacyAttempt(sql, tenantA, "20000000-0000-0000-0000-000000000001", "succeeded");
                insertLegacyAttempt(sql, tenantB, "20000000-0000-0000-0000-000000000002", "pending");
            }
            owner.commit();
            applyMigration(owner, version);
            assertEquals("1218da6ee6875e45600c8d8a46bc02e082853fe169fc06c761ddbfbd11a3b7c1",
                    scalar(sql, "SELECT checksum FROM public.elmpay_schema_history WHERE version='" + version + "'"));
            assertEquals("yes", scalar(sql, """
                    SELECT CASE WHEN c.relforcerowsecurity AND t.tgenabled='O' THEN 'yes' ELSE 'no' END
                    FROM pg_class c JOIN pg_trigger t ON t.tgrelid=c.oid
                    WHERE c.oid='public.payment_attempt'::regclass AND t.tgname='payment_attempt_final_guard'
                    """));
            assertEquals("1", scalar(sql, """
                    SELECT count(*) FROM pg_policies WHERE schemaname='public' AND tablename='payment_attempt'
                    """));
            for (String tenant : List.of(tenantA, tenantB)) {
                setTestTenant(sql, tenant, true);
                assertEquals(populated ? "1:1" : "0:0", scalar(sql, """
                        SELECT count(*) || ':' || count(*) FILTER (
                            WHERE lease_owner = 'legacy:' || id::text AND fencing_token = 1
                              AND lease_expires_at = COALESCE(settled_at, started_at))
                        FROM public.payment_attempt
                        """));
            }
            owner.commit();
            if (populated) {
                owner.setAutoCommit(true);
                sql.execute("SET app.tenant_id = '" + tenantA + "'");
                assertEquals("P0001", assertThrows(SQLException.class,
                        () -> sql.executeUpdate("UPDATE public.payment_attempt SET fencing_token = 2")).getSQLState());
            }
        }
    }

    private static void insertLegacyAttempt(Statement sql, String tenant, String payment, String state)
            throws SQLException {
        sql.execute("SET LOCAL app.tenant_id = '" + tenant + "'");
        insertLegacyPayment(sql, tenant, payment);
        sql.execute("""
                INSERT INTO public.payment_attempt
                (id, tenant_id, payment_intent_id, provider_account_id, provider, operation, sequence,
                 request_digest, idempotency_key, state, started_at, settled_at)
                VALUES (gen_random_uuid(), '%s', '%s', gen_random_uuid(), 'stripe', 'payment', 1,
                        repeat('a',64), 'attempt-key', '%s', now() - interval '1 minute',
                        CASE WHEN '%s'='succeeded' THEN now() END)
                """.formatted(tenant, payment, state, state));
    }

    private static void insertLegacyPayment(Statement sql, String tenant, String payment) throws SQLException {
        sql.execute("""
                INSERT INTO public.payment_intent
                (id, tenant_id, project_id, merchant_id, external_reference, amount_minor, currency,
                 state, allowed_methods, confirmation_mode, region, idempotency_key,
                 expires_at, created_at, updated_at)
                VALUES ('%s', '%s', gen_random_uuid(), gen_random_uuid(), 'legacy-payment', 900,
                        'USD', 'created', ARRAY['card'], 'automatic', 'test', 'payment-key',
                        now() + interval '1 hour', now(), now())
                """.formatted(payment, tenant));
    }

    private static void insertRefund(Statement sql, String refund, String tenant, String payment)
            throws SQLException {
        sql.execute("""
                INSERT INTO public.refund
                (id, tenant_id, payment_intent_id, amount_minor, currency, reason, state, idempotency_key,
                 created_at, updated_at)
                VALUES ('%s', '%s', '%s', 100, 'USD', 'customer_request', 'requested', 'refund-key',
                        now(), now())
                """.formatted(refund, tenant, payment));
    }

    private static void assertHistoryTableGuard(String target, String admin) throws Exception {
        var guard = DatabaseMigrator.class.getDeclaredMethod("requireHistoryTable", Connection.class, boolean.class);
        guard.setAccessible(true);
        try (Connection setup = DriverManager.getConnection(target, admin, "");
                Statement ddl = setup.createStatement();
                Connection owner = DriverManager.getConnection(target, "elmpay_migrator", "");
                Connection gateway = DriverManager.getConnection(target, "elmpay_edge_gateway", "");
                Statement sql = gateway.createStatement()) {
            ddl.execute("""
                    CREATE TABLE public.elmpay_schema_history (
                        version text PRIMARY KEY, checksum char(64) NOT NULL, installed_at timestamptz NOT NULL
                    )
                    """);
            ddl.execute("ALTER TABLE public.elmpay_schema_history OWNER TO elmpay_migrator");
            guard.invoke(null, owner, true);
            ddl.execute("GRANT SELECT ON public.elmpay_schema_history TO elmpay_edge_gateway");
            guard.invoke(null, gateway, false);
            assertEquals("0", scalar(sql, "SELECT count(*) FROM public.elmpay_schema_history"));
            assertEquals("42501", assertThrows(SQLException.class, () ->
                    sql.executeUpdate("DELETE FROM public.elmpay_schema_history WHERE false")).getSQLState());
            for (String privilege : List.of("SELECT", "INSERT", "UPDATE", "DELETE")) {
                ddl.execute("GRANT " + privilege + " ON public.elmpay_schema_history TO PUBLIC");
                InvocationTargetException denied = assertThrows(InvocationTargetException.class,
                        () -> guard.invoke(null, gateway, false));
                assertEquals("database schema history table is synthetic or over-privileged",
                        denied.getCause().getMessage());
                ddl.execute("REVOKE " + privilege + " ON public.elmpay_schema_history FROM PUBLIC");
            }
            ddl.execute("ALTER TABLE public.elmpay_schema_history DROP CONSTRAINT elmpay_schema_history_pkey");
            ddl.execute("ALTER TABLE public.elmpay_schema_history ADD PRIMARY KEY (checksum)");
            assertEquals("database schema history table is synthetic or over-privileged",
                    assertThrows(InvocationTargetException.class,
                            () -> guard.invoke(null, gateway, false)).getCause().getMessage());
        }
    }

    private static void assertColdMigration(String target, String admin) throws Exception {
        try (Connection setup = DriverManager.getConnection(target, admin, "");
                Statement ddl = setup.createStatement()) {
            ddl.execute("ALTER SCHEMA public OWNER TO elmpay_migrator");
        }
        DataSource owner = postgresSource(target, "elmpay_migrator");
        DataSource gateway = postgresSource(target, "elmpay_edge_gateway");
        var migrator = new DatabaseMigrator(owner);
        var history = new DatabaseMigrator(gateway);
        var startup = new PaymentAdminCommandSchemaVerifier(gateway);
        migrator.migrate();
        history.verifyApplied();
        startup.verify();
        String installed = migrationHistoryDigest(gateway);
        migrator.migrate();
        history.verifyApplied();
        startup.verify();
        assertEquals(installed, migrationHistoryDigest(gateway));

        try (Connection connection = owner.getConnection(); Statement ddl = connection.createStatement()) {
            ddl.execute("GRANT UPDATE ON public.elmpay_schema_history TO elmpay_edge_gateway");
            try {
                assertEquals("payment admin table privilege boundary is invalid",
                        assertThrows(IllegalStateException.class, startup::verify).getMessage());
            } finally {
                ddl.execute("REVOKE UPDATE ON public.elmpay_schema_history FROM elmpay_edge_gateway");
            }
            if (connection.getMetaData().getDatabaseMajorVersion() >= 17) {
                ddl.execute("GRANT MAINTAIN ON public.elmpay_schema_history TO elmpay_edge_gateway");
                try {
                    assertEquals("payment admin table privilege boundary is invalid",
                            assertThrows(IllegalStateException.class, startup::verify).getMessage());
                } finally {
                    ddl.execute("REVOKE MAINTAIN ON public.elmpay_schema_history FROM elmpay_edge_gateway");
                }
                ddl.execute("CREATE TABLE public.unexpected_maintenance_target (id integer)");
                try {
                    ddl.execute("GRANT MAINTAIN ON public.unexpected_maintenance_target TO elmpay_edge_gateway");
                    assertEquals("payment runtime has an unexpected relation or ownership surface",
                            assertThrows(IllegalStateException.class, startup::verify).getMessage());
                } finally {
                    ddl.execute("DROP TABLE public.unexpected_maintenance_target");
                }
            }
        }
        startup.verify();
    }

    private static DataSource postgresSource(String target, String role) throws Exception {
        var type = Class.forName("org.postgresql.ds.PGSimpleDataSource");
        var source = type.getConstructor().newInstance();
        type.getMethod("setURL", String.class).invoke(source, target);
        type.getMethod("setUser", String.class).invoke(source, role);
        return (DataSource) source;
    }

    private static String migrationHistoryDigest(DataSource gateway) throws SQLException {
        try (Connection connection = gateway.getConnection(); Statement sql = connection.createStatement()) {
            int migrations = DatabaseMigrator.migrationResources().size();
            assertEquals(Integer.toString(migrations),
                    scalar(sql, "SELECT count(*) FROM public.elmpay_schema_history"));
            String digest = scalar(sql, """
                    SELECT encode(sha256(convert_to(string_agg(
                      version || ':' || checksum || ':' || installed_at::text, ',' ORDER BY version
                    ), 'UTF8')), 'hex')
                      FROM public.elmpay_schema_history
                    """);
            assertNotNull(digest);
            System.out.printf("migration_history_jvm_pid=%d pg_backend_pid=%s migrations=%d db_postimage_sha256=%s%n",
                    ProcessHandle.current().pid(), scalar(sql, "SELECT pg_backend_pid()"), migrations, digest);
            return digest;
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void endpointResolverUsesForcedRlsOnFreshAndExistingDatabases(boolean existing) throws Exception {
        String url = LoopbackPostgresTestCluster.jdbcUrl();
        assertTrue(url.matches("jdbc:postgresql://127\\.0\\.0\\.1:[0-9]+/elmpay_p1_[a-z0-9_]+"));
        String admin = LoopbackPostgresTestCluster.adminUser();
        String suffix = UUID.randomUUID().toString().replace("-", "");
        String owner = "p1_lookup_owner_" + suffix;
        String gateway = "p1_lookup_gateway_" + suffix;
        String database = "p1_lookup_" + suffix;
        String databaseUrl = url.substring(0, url.lastIndexOf('/') + 1) + database;
        try (Connection cluster = DriverManager.getConnection(url, admin, "");
                Statement provision = cluster.createStatement()) {
            provision.execute("CREATE ROLE " + owner + " NOLOGIN NOSUPERUSER NOBYPASSRLS");
            provision.execute("CREATE ROLE " + gateway + " NOLOGIN NOSUPERUSER NOBYPASSRLS");
            provision.execute("CREATE DATABASE " + database + " OWNER " + owner);
            try (Connection target = DriverManager.getConnection(databaseUrl, admin, "");
                    Statement sql = target.createStatement()) {
                assertEndpointResolver(target, sql, owner, gateway, existing);
            } finally {
                provision.execute("DROP DATABASE " + database);
            }
        }
    }

    private static void assertEndpointResolver(Connection target, Statement sql, String owner,
            String gateway, boolean existing) throws Exception {
        String original = "db/migration/V037__provider_webhook_inbox.sql";
        String resolver = "db/migration/V037_5__provider_webhook_endpoint_lookup_rls.sql";
        String checksum = java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256")
                .digest(resource(original).getBytes(StandardCharsets.UTF_8)));
        if (existing) {
            for (String command : SqlScripts.split(resource(original))) {
                sql.execute(command);
            }
            sql.execute("ALTER TABLE webhook_ingress_endpoint OWNER TO " + owner);
            sql.execute("ALTER FUNCTION elmpay_resolve_webhook_ingress_endpoint(text) OWNER TO " + owner);
            sql.execute("GRANT EXECUTE ON FUNCTION elmpay_resolve_webhook_ingress_endpoint(text) TO " + gateway);
        }
        sql.execute("SET ROLE " + owner);
        sql.execute("CREATE TABLE public.elmpay_schema_history "
                + "(version text PRIMARY KEY, checksum char(64) NOT NULL, installed_at timestamptz NOT NULL)");
        if (existing) {
            try (var history = target.prepareStatement(
                    "INSERT INTO public.elmpay_schema_history VALUES (?,?,now())")) {
                history.setString(1, original);
                history.setString(2, checksum);
                history.executeUpdate();
            }
        }

        target.setAutoCommit(false);
        var searchPath = DatabaseMigrator.class.getDeclaredMethod("setSafeSearchPath", Connection.class);
        searchPath.setAccessible(true);
        searchPath.invoke(null, target);
        assertEquals("pg_catalog", scalar(sql, "SELECT (current_schemas(true))[1]::text"));
        assertEquals("public", scalar(sql, "SELECT current_schema()"));
        var apply = DatabaseMigrator.class.getDeclaredMethod("apply", Connection.class, String.class);
        apply.setAccessible(true);
        try {
            for (String migration : DatabaseMigrator.migrationResources()) {
                if (migration.equals(original) || migration.equals(resolver)) {
                    apply.invoke(null, target, migration);
                }
            }
            target.commit();
        } catch (InvocationTargetException failure) {
            target.rollback();
            throw (Exception) failure.getCause();
        }
        target.setAutoCommit(true);
        assertEquals(checksum, scalar(sql, "SELECT checksum FROM public.elmpay_schema_history WHERE version='" + original + "'"));
        for (String[] endpoint : List.of(new String[] {"tenant_a", "a", "ACTIVE"},
                new String[] {"tenant_b", "b", "ACTIVE"}, new String[] {"tenant_c", "c", "REVOKED"})) {
            setTestTenant(sql, endpoint[0], false);
            try (var insert = target.prepareStatement("""
                    INSERT INTO public.webhook_ingress_endpoint
                        (endpoint_id, token_digest, tenant_id, project_id, provider,
                         merchant_account_id, status, created_at)
                    VALUES (?, repeat(?, 64), ?, 'project_one', 'stripe', 'merchant_one', ?, now())
                    """)) {
                insert.setString(1, endpoint[0]);
                insert.setString(2, endpoint[1]);
                insert.setString(3, endpoint[0]);
                insert.setString(4, endpoint[2]);
                insert.executeUpdate();
            }
        }
        assertEquals("true", scalar(sql, """
                SELECT relforcerowsecurity::text FROM pg_class WHERE oid='public.webhook_ingress_endpoint'::regclass
                """));
        assertEquals("false", scalar(sql, """
                SELECT EXISTS (
                    SELECT 1 FROM pg_proc p,
                        LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) acl
                    WHERE p.oid='public.elmpay_resolve_webhook_ingress_endpoint(text)'::regprocedure
                      AND acl.grantee=0 AND acl.privilege_type='EXECUTE'
                )::text
                """));
        if (!existing) {
            sql.execute("GRANT EXECUTE ON FUNCTION elmpay_resolve_webhook_ingress_endpoint(text) TO " + gateway);
        }
        sql.execute("RESET ROLE");
        sql.execute("SET ROLE " + gateway);
        sql.execute("SET app.webhook_endpoint_lookup_digest = 'caller-setting'");
        sql.execute("SET app.tenant_id = 'tenant_c'");
        assertEquals("tenant_a", scalar(sql,
                "SELECT tenant_id FROM public.elmpay_resolve_webhook_ingress_endpoint(repeat('a',64))"));
        assertEquals("tenant_b", scalar(sql,
                "SELECT tenant_id FROM public.elmpay_resolve_webhook_ingress_endpoint(repeat('b',64))"));
        assertEquals("0", scalar(sql,
                "SELECT count(*) FROM public.elmpay_resolve_webhook_ingress_endpoint(repeat('c',64))"));
        assertEquals("0", scalar(sql,
                "SELECT count(*) FROM public.elmpay_resolve_webhook_ingress_endpoint('invalid')"));
        assertEquals("caller-setting", scalar(sql, "SELECT current_setting('app.webhook_endpoint_lookup_digest')"));
        assertEquals("42501", assertThrows(SQLException.class,
                () -> sql.executeQuery("SELECT * FROM public.webhook_ingress_endpoint")).getSQLState());
        PaymentAdminCommandSchemaVerifier.requireWebhookEndpointLookupScope(target);
        sql.execute("RESET ROLE");
        sql.execute("SET ROLE " + owner);
        assertEquals(resolver, scalar(sql, "SELECT version FROM public.elmpay_schema_history WHERE version='" + resolver + "'"));
        target.setAutoCommit(false);
        try {
            var originalScope = target.setSavepoint();
            sql.execute("ALTER FUNCTION public.elmpay_resolve_webhook_ingress_endpoint(text) SET row_security=off");
            assertThrows(IllegalStateException.class,
                    () -> PaymentAdminCommandSchemaVerifier.requireWebhookEndpointLookupScope(target));
            target.rollback(originalScope);
            sql.execute("DROP POLICY webhook_ingress_endpoint_token_lookup ON public.webhook_ingress_endpoint");
            assertThrows(IllegalStateException.class,
                    () -> PaymentAdminCommandSchemaVerifier.requireWebhookEndpointLookupScope(target));
            sql.execute("""
                    CREATE POLICY webhook_ingress_endpoint_token_lookup ON public.webhook_ingress_endpoint
                    FOR SELECT TO CURRENT_USER USING (true)
                    """);
            assertThrows(IllegalStateException.class,
                    () -> PaymentAdminCommandSchemaVerifier.requireWebhookEndpointLookupScope(target));
        } finally {
            target.rollback();
        }
    }

    @Test
    void registeredWebhookMigrationsSupportTheVerifiedIngressStoreOnPostgres() throws Exception {
        String url = LoopbackPostgresTestCluster.jdbcUrl();
        String admin = LoopbackPostgresTestCluster.adminUser();
        String suffix = UUID.randomUUID().toString().replace("-", "");
        String database = "p1_inbox_" + suffix;
        String owner = "p1_inbox_owner_" + suffix;
        String receiver = "p1_inbox_receiver_" + suffix;
        String databaseUrl = url.substring(0, url.lastIndexOf('/') + 1) + database;
        try (Connection cluster = DriverManager.getConnection(url, admin, "");
                Statement provision = cluster.createStatement()) {
            provision.execute("CREATE ROLE " + owner + " NOLOGIN NOSUPERUSER NOBYPASSRLS");
            provision.execute("CREATE ROLE " + receiver + " NOLOGIN NOSUPERUSER NOBYPASSRLS");
            provision.execute("CREATE DATABASE " + database + " OWNER " + owner);
            try {
                verifyWebhookInboxUpgrade(databaseUrl, admin, owner, receiver);
            } finally {
                provision.execute("DROP DATABASE " + database);
            }
        }
    }

    private static void verifyWebhookInboxUpgrade(String url, String admin, String owner,
            String receiver) throws Exception {
        String tenant = UUID.randomUUID().toString();
        List<String> migrations = DatabaseMigrator.migrationResources().stream()
                .filter(name -> name.startsWith("db/migration/V037")).toList();
        try (Connection connection = DriverManager.getConnection(url, admin, "");
                Statement sql = connection.createStatement()) {
            sql.execute("SET search_path TO public");
            // Provision the historical baseline in the disposable database. Its endpoint
            // resolver is outside this test, which exercises the tenant-scoped inbox.
            for (String command : SqlScripts.split(resource(migrations.getFirst()))) {
                sql.execute(command);
            }
            sql.execute("ALTER TABLE provider_webhook_inbox OWNER TO " + owner);
            sql.execute("ALTER TABLE webhook_ingress_endpoint OWNER TO " + owner);
            sql.execute("ALTER FUNCTION elmpay_resolve_webhook_ingress_endpoint(text) OWNER TO " + owner);
            sql.execute("SET ROLE " + owner);
            setTestTenant(sql, tenant, false);
            sql.execute("""
                    INSERT INTO provider_webhook_inbox
                        (tenant_id, project_id, provider, merchant_account_id, provider_event_id,
                         event_type, provider_payment_id, business_order_no, occurred_at, received_at,
                         signature_key_id, raw_body_sha256, raw_body, canonical_payload, processing_status)
                    VALUES (current_setting('app.tenant_id'), 'project_one', 'stripe', 'merchant_one',
                            'legacy_event', 'payment.succeeded', 'payment_one', 'order_one', now(), now(),
                            'key_one', repeat('a',64), decode('7b7d','hex'), decode('7b7d','hex'), 'PROCESSED')
                    """);
            connection.setAutoCommit(false);
            var beforeUpgrade = connection.setSavepoint();
            applyWebhookInboxUpgrade(sql, migrations);
            connection.rollback(beforeUpgrade);
            assertEquals("1", scalar(sql, """
                    SELECT count(*) FROM provider_webhook_inbox WHERE raw_body = decode('7b7d','hex')
                    """));
            applyWebhookInboxUpgrade(sql, migrations);
            sql.execute("GRANT USAGE ON SCHEMA public TO " + receiver);
            sql.execute("GRANT SELECT, INSERT, UPDATE ON provider_webhook_inbox TO " + receiver);
            connection.commit();

            var pgSource = Class.forName("org.postgresql.ds.PGSimpleDataSource");
            var receiveSource = pgSource.getConstructor().newInstance();
            pgSource.getMethod("setURL", String.class).invoke(receiveSource,
                    url + "?currentSchema=public&options=-c%20role%3D" + receiver);
            pgSource.getMethod("setUser", String.class).invoke(receiveSource, admin);
            try (var runtimeConnection = ((DataSource) receiveSource).getConnection();
                    var runtime = runtimeConnection.createStatement()) {
                assertEquals(receiver, scalar(runtime, "SELECT current_user"));
                assertEquals("0", scalar(runtime, "SELECT count(*) FROM provider_webhook_inbox"));
            }
            assertEquals(true, storeVerifiedWebhook((DataSource) receiveSource, tenant));
            assertEquals(false, storeVerifiedWebhook((DataSource) receiveSource, tenant));
            assertEquals("9007199254740993:USD:provider-webhook-effect.v1", scalar(sql, """
                    SELECT amount_minor || ':' || currency || ':' || canonical_schema
                    FROM provider_webhook_inbox WHERE provider_event_id='event_new'
                    """));
            assertEquals("PROCESSED:" + "a".repeat(64), scalar(sql, """
                    SELECT processing_status || ':' || raw_body_sha256 FROM provider_webhook_inbox
                    WHERE provider_event_id='legacy_event'
                      AND amount_minor IS NULL AND currency IS NULL AND canonical_schema IS NULL
                    """));
            assertEquals("0", scalar(sql, """
                    SELECT count(*) FROM information_schema.columns
                    WHERE table_schema=current_schema() AND table_name='provider_webhook_inbox'
                      AND column_name='raw_body'
                    """));
            connection.rollback();
            assertEquals("23514", assertThrows(SQLException.class, () -> sql.execute("""
                    UPDATE provider_webhook_inbox SET currency=NULL WHERE provider_event_id='event_new'
                    """)).getSQLState());
            connection.rollback();
        }
    }

    private static void applyWebhookInboxUpgrade(Statement sql, List<String> migrations)
            throws Exception {
        for (String migration : migrations.subList(1, migrations.size())) {
            for (String command : SqlScripts.split(resource(migration))) {
                sql.execute(command);
            }
        }
    }

    private static Object storeVerifiedWebhook(DataSource dataSource, String tenant) throws Exception {
        String ingress = "com.elmpay.webhook.ingress.";
        var context = Class.forName(ingress + "WebhookIngressService$Context");
        var event = Class.forName(ingress + "WebhookIngressService$VerifiedEvent");
        var inbox = Class.forName(ingress + "DataSourceWebhookInbox");
        Instant received = Instant.parse("2026-01-01T00:00:00Z");
        var scope = context.getConstructor(String.class, String.class, String.class, String.class,
                Instant.class).newInstance(tenant, "project_one", "stripe", "merchant_one", received);
        var verified = event.getConstructor(String.class, String.class, String.class, String.class,
                Instant.class, String.class, Long.class, String.class, String.class, byte[].class)
                .newInstance("event_new", "payment.succeeded", "payment_one", "order_one", received,
                        "key_one", 9_007_199_254_740_993L, "USD", "provider-webhook-effect.v1",
                        "{}".getBytes(StandardCharsets.UTF_8));
        try {
            return inbox.getMethod("store", context, event, String.class)
                    .invoke(inbox.getConstructor(DataSource.class).newInstance(dataSource),
                            scope, verified, "b".repeat(64));
        } catch (InvocationTargetException failure) {
            throw (Exception) failure.getCause();
        }
    }

    @Test
    void usageWatermarkMigrationPreservesLegacyAndRejectsHalfNullOrMutableSeals() throws Exception {
        String url = LoopbackPostgresTestCluster.jdbcUrl();
        assertTrue(url != null && url.matches("jdbc:postgresql://127\\.0\\.0\\.1:[0-9]+/elmpay_p1_[a-z0-9_]+"));
        assertEquals("elmpay_p1_admin",LoopbackPostgresTestCluster.adminUser());
        String suffix = UUID.randomUUID().toString().replace("-","");
        String schema = "p1_usage_schema_" + suffix;
        String owner = "p1_usage_owner_" + suffix;
        String tenant = UUID.randomUUID().toString();
        String project = UUID.randomUUID().toString();
        String plan = UUID.randomUUID().toString();
        String mandate = UUID.randomUUID().toString();
        String subscription = UUID.randomUUID().toString();
        String cycle = UUID.randomUUID().toString();
        try (Connection connection = DriverManager.getConnection(url,"elmpay_p1_admin","");
                Statement sql = connection.createStatement()) {
            sql.execute("CREATE ROLE " + owner + " NOLOGIN NOSUPERUSER NOBYPASSRLS");
            sql.execute("CREATE SCHEMA " + schema + " AUTHORIZATION " + owner);
            sql.execute("SET ROLE " + owner);
            sql.execute("SET search_path TO " + schema + ",public");
            setTestTenant(sql, tenant, false);
            for (String name : new String[] {"V032__payment_runtime.sql","V034__durable_refund_runtime.sql",
                    "V012__event_delivery_runtime.sql","V012_1__event_envelope_revision.sql",
                    "V066__durable_commerce_runtime.sql"}) {
                for (String command : SqlScripts.split(resource("db/migration/" + name))) {
                    sql.execute(command);
                }
            }
            sql.execute("""
                    INSERT INTO billing_plan
                    (id,tenant_id,project_id,code,amount_minor,currency,billing_period_seconds,
                     trial_period_seconds,metered,created_at)
                    VALUES ('%s','%s','%s','legacy',100,'USD',60,0,true,now());
                    INSERT INTO billing_mandate
                    (id,tenant_id,project_id,customer_reference,provider,provider_mandate_reference,
                     payment_method_reference,purpose,maximum_amount_minor,currency,consent_digest,state,consented_at)
                    VALUES ('%s','%s','%s','test-customer','stripe','test-mandate','psp://stripe/test',
                     'renewal',10000,'USD',repeat('d',64),'active',now());
                    INSERT INTO billing_subscription
                    (id,tenant_id,project_id,customer_reference,plan_id,mandate_id,state,period_start,
                     period_end,usage_quantity,created_at,updated_at)
                    VALUES ('%s','%s','%s','test-customer','%s','%s','active',now()-interval '1 minute',now(),7,now(),now());
                    INSERT INTO subscription_billing_cycle
                    (id,tenant_id,project_id,subscription_id,period_start,period_end,amount_minor,currency,
                     state,created_at,updated_at)
                    VALUES ('%s','%s','%s','%s',now()-interval '1 minute',now(),500,'USD','queued',now(),now());
                    """.formatted(plan,tenant,project,mandate,tenant,project,subscription,tenant,project,
                            plan,mandate,cycle,tenant,project,subscription));
            for (String command : SqlScripts.split(resource("db/migration/V109__billing_usage_watermarks.sql"))) {
                sql.execute(command);
            }
            assertEquals("NULL:NULL:true:500",scalar(sql,"SELECT coalesce(captured_usage_quantity::text,'NULL')||':'||"
                    + "coalesce(usage_watermark_version::text,'NULL')||':'||usage_reconciliation_required||':'||amount_minor "
                    + "FROM subscription_billing_cycle"));
            assertEquals("7",scalar(sql,"SELECT usage_quantity::text FROM billing_subscription"));
            assertThrows(SQLException.class, () -> sql.execute("UPDATE subscription_billing_cycle SET captured_usage_quantity=5"));
            assertThrows(SQLException.class, () -> sql.execute("UPDATE subscription_billing_cycle SET usage_watermark_version=1"));
            assertThrows(SQLException.class, () -> sql.execute("UPDATE subscription_billing_cycle SET usage_reconciliation_required=false"));
            for (String invalid : new String[] {
                    "UPDATE subscription_billing_cycle SET captured_usage_quantity=-1,usage_watermark_version=1",
                    "UPDATE subscription_billing_cycle SET captured_usage_quantity=5,usage_watermark_version=0"}) {
                SQLException boundary = assertThrows(SQLException.class, () -> sql.execute(invalid));
                assertEquals("23514",boundary.getSQLState());
                assertTrue(boundary.getMessage().contains("billing_cycle_usage_seal_pair"));
            }
            sql.execute("UPDATE subscription_billing_cycle SET captured_usage_quantity=5,usage_watermark_version=1,usage_reconciliation_required=false");
            assertThrows(SQLException.class, () -> sql.execute("UPDATE subscription_billing_cycle SET captured_usage_quantity=-1"));
            assertThrows(SQLException.class, () -> sql.execute("UPDATE subscription_billing_cycle SET usage_watermark_version=0"));
            assertThrows(SQLException.class, () -> sql.execute("UPDATE subscription_billing_cycle SET captured_usage_quantity=6"));
            assertThrows(SQLException.class, () -> sql.execute("UPDATE subscription_billing_cycle SET amount_minor=600"));
            sql.execute("UPDATE subscription_billing_cycle SET state='succeeded',provider_result_digest=repeat('a',64)");
            assertEquals("5:1:false:succeeded",scalar(sql,"SELECT captured_usage_quantity||':'||usage_watermark_version||':'||"
                    + "usage_reconciliation_required||':'||state FROM subscription_billing_cycle"));
            try (var insert = connection.prepareStatement("""
                    INSERT INTO subscription_usage_inbox
                        (tenant_id, project_id, subscription_id, idempotency_key, request_digest, quantity, received_at)
                    VALUES (?, ?, ?, 'legacy_usage', repeat('d', 64), 7, now())
                    """)) {
                insert.setObject(1, UUID.fromString(tenant));
                insert.setObject(2, UUID.fromString(project));
                insert.setObject(3, UUID.fromString(subscription));
                insert.executeUpdate();
            }
            for (String command : SqlScripts.split(resource("db/migration/V109_1__usage_acceptance_order.sql"))) {
                sql.execute(command);
            }
            assertEquals("true",scalar(sql,"SELECT usage_traceability_requires_reconciliation::text FROM billing_subscription"));
            assertEquals("1",scalar(sql,"SELECT count(*) FROM subscription_usage_inbox WHERE accepted_subscription_version IS NULL"));
            assertThrows(SQLException.class, () -> sql.execute("UPDATE subscription_usage_inbox SET accepted_subscription_version=1"));
            try (var insert = connection.prepareStatement("""
                    INSERT INTO subscription_usage_inbox
                        (tenant_id, project_id, subscription_id, idempotency_key,
                         request_digest, quantity, received_at, accepted_subscription_version)
                    VALUES (?, ?, ?, ?, repeat('a', 64), 2, now(), ?)
                    """)) {
                insert.setObject(1, UUID.fromString(tenant));
                insert.setObject(2, UUID.fromString(project));
                insert.setObject(3, UUID.fromString(subscription));
                insert.setString(4, "invalid_version");
                insert.setLong(5, 0);
                SQLException invalid = assertThrows(SQLException.class,insert::executeUpdate);
                assertEquals("23514",invalid.getSQLState());
                assertTrue(invalid.getMessage().contains("subscription_usage_acceptance_positive"));
                insert.setString(4, "ordered_usage");
                insert.setLong(5, 2);
                assertEquals(1, insert.executeUpdate());
                insert.setString(4, "duplicate_version");
                SQLException duplicate = assertThrows(SQLException.class,insert::executeUpdate);
                assertEquals("23505",duplicate.getSQLState());
                assertTrue(duplicate.getMessage().contains("subscription_usage_accepted_version_once"));
            }
            assertEquals("1",scalar(sql,"SELECT count(*) FROM subscription_usage_inbox WHERE accepted_subscription_version=2"));
            assertThrows(SQLException.class, () -> sql.execute("UPDATE subscription_usage_inbox SET accepted_subscription_version=3 WHERE idempotency_key='ordered_usage'"));
            assertThrows(SQLException.class, () -> sql.execute("UPDATE subscription_usage_inbox SET quantity=3 WHERE idempotency_key='ordered_usage'"));
            assertThrows(SQLException.class, () -> sql.execute("DELETE FROM subscription_usage_inbox WHERE idempotency_key='ordered_usage'"));
            String postImage = scalar(sql,"SELECT row_to_json(c)::text FROM subscription_billing_cycle c")
                    + "|" + scalar(sql,"SELECT row_to_json(s)::text FROM billing_subscription s")
                    + "|" + scalar(sql,"SELECT string_agg(row_to_json(u)::text,',' ORDER BY idempotency_key) FROM subscription_usage_inbox u");
            String digest = java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256")
                    .digest(postImage.getBytes(StandardCharsets.UTF_8)));
            setTestTenant(sql, UUID.randomUUID().toString(), false);
            assertEquals("0",scalar(sql,"SELECT count(*) FROM subscription_billing_cycle"));
            assertEquals("false",scalar(sql,"SELECT (rolsuper OR rolbypassrls)::text FROM pg_roles WHERE rolname=current_user"));
            System.out.println("usage_schema_jvm_pid=" + ProcessHandle.current().pid()
                    + " pg_backend_pid=" + scalar(sql,"SELECT pg_backend_pid()::text") + " schema=" + schema
                    + " db_postimage_sha256=" + digest);
        }
    }

    @Test
    void recoverySchemaUpgradesLegacyRowsOnRealPostgres() throws Exception {
        String url = LoopbackPostgresTestCluster.jdbcUrl();
        assertTrue(url != null && url.matches(
                "jdbc:postgresql://127\\.0\\.0\\.1:[0-9]+/elmpay_p1_[a-z0-9_]+"),
                "a dedicated loopback task PostgreSQL database is mandatory");
        assertEquals("elmpay_p1_admin", LoopbackPostgresTestCluster.adminUser());
        String suffix = UUID.randomUUID().toString().replace("-", "");
        String schema = "p1_webhook_" + suffix;
        String worker = "p1_webhook_worker_" + suffix;
        String owner = "p1_webhook_owner_" + suffix;
        try (Connection connection = DriverManager.getConnection(url, "elmpay_p1_admin", "");
                Statement sql = connection.createStatement()) {
            sql.execute("CREATE ROLE " + owner + " NOLOGIN NOSUPERUSER NOBYPASSRLS");
            sql.execute("CREATE SCHEMA " + schema + " AUTHORIZATION " + owner);
            sql.execute("SET ROLE " + owner);
            sql.execute("SET search_path TO " + schema + ",public");
            sql.execute("SELECT set_config('app.tenant_id','tenant_one',false)");
            for (String command : SqlScripts.split(resource("db/migration/V038__business_webhook_delivery.sql"))) {
                sql.execute(command);
            }
            sql.execute("""
                    INSERT INTO webhook_endpoint VALUES
                    ('tenant_one','project_one','endpoint_one','https://example.com/hook',
                     'example.com','ACTIVE',2,now(),now());
                    INSERT INTO webhook_delivery_outbox
                    (delivery_id,tenant_id,project_id,endpoint_id,event_id,event_type,payload,state,
                     attempt_count,next_attempt_at,created_at,updated_at)
                    OVERRIDING SYSTEM VALUE VALUES
                    (1,'tenant_one','project_one','endpoint_one','event_one','payment.succeeded',
                     decode('010203','hex'),'PENDING',0,now(),now(),now()),
                    (2,'tenant_one','project_one','endpoint_one','event_two','payment.succeeded',
                     decode('040506','hex'),'DEAD',2,now(),now(),now());
                    INSERT INTO webhook_delivery_dead_letter
                    (delivery_id,tenant_id,project_id,endpoint_id,event_id,event_type,payload,attempt_count,
                     final_status_code,final_error_code,failed_at,replayed_at,replayed_by,replay_ticket_id)
                    VALUES
                    (1,'tenant_one','project_one','endpoint_one','event_one','payment.succeeded',
                     decode('010203','hex'),2,503,'legacy_error',now()-interval '1 day',now(),'actor_one','ticket_one'),
                    (2,'tenant_one','project_one','endpoint_one','event_two','payment.succeeded',
                     decode('040506','hex'),2,504,'legacy_timeout',now()-interval '1 day',NULL,NULL,NULL);
                    """);
            String before = scalar(sql, "SELECT string_agg(row_to_json(d)::text, ',' ORDER BY delivery_id) "
                    + "FROM webhook_delivery_dead_letter d");
            sql.execute("SELECT set_config('app.tenant_id','',false)");
            for (String command : SqlScripts.split(resource("db/migration/V108__webhook_recovery_rounds.sql"))) {
                sql.execute(command);
            }
            sql.execute("SELECT set_config('app.tenant_id','tenant_one',false)");
            String after = scalar(sql, "SELECT string_agg((to_jsonb(d)-'recovery_round')::text, ',' "
                    + "ORDER BY delivery_id) FROM webhook_delivery_dead_letter d");
            // Compare canonical JSONB representations so only the additive round field is ignored.
            try (var query = connection.prepareStatement("SELECT ?::jsonb = ?::jsonb")) {
                query.setString(1, "[" + before + "]");
                query.setString(2, "[" + after + "]");
                try (ResultSet rows = query.executeQuery()) {
                    assertTrue(rows.next());
                    assertTrue(rows.getBoolean(1), "legacy payload/error/replay history must remain exact");
                }
            }
            assertEquals("2,1", scalar(sql, "SELECT string_agg(recovery_round::text,',' ORDER BY delivery_id) "
                    + "FROM webhook_delivery_outbox"));
            assertEquals("1,1", scalar(sql, "SELECT string_agg(recovery_round::text,',' ORDER BY delivery_id) "
                    + "FROM webhook_delivery_dead_letter"));
            sql.execute("INSERT INTO webhook_delivery_dead_letter SELECT delivery_id,tenant_id,project_id,"
                    + "endpoint_id,event_id,event_type,payload,2,502,'round_two',now(),NULL,NULL,NULL,2 "
                    + "FROM webhook_delivery_outbox WHERE delivery_id=1");
            assertThrows(SQLException.class, () -> sql.execute(
                    "INSERT INTO webhook_delivery_dead_letter SELECT delivery_id,tenant_id,project_id,"
                    + "endpoint_id,event_id,event_type,payload,2,502,'round_three',now(),NULL,NULL,NULL,3 "
                    + "FROM webhook_delivery_outbox WHERE delivery_id=1"));
            assertThrows(SQLException.class, () -> sql.execute(
                    "UPDATE webhook_delivery_dead_letter SET final_error_code='changed' WHERE recovery_round=1"));
            assertThrows(SQLException.class, () -> sql.execute(
                    "DELETE FROM webhook_delivery_dead_letter WHERE delivery_id=2"));
            assertThrows(SQLException.class, () -> sql.execute(
                    "UPDATE webhook_delivery_dead_letter SET replayed_by='actor_two' WHERE delivery_id=1 AND recovery_round=1"));
            sql.execute("UPDATE webhook_delivery_dead_letter SET replayed_at=now(),replayed_by='actor_two',"
                    + "replay_ticket_id='ticket_two' WHERE delivery_id=1 AND recovery_round=2");
            sql.execute("INSERT INTO webhook_delivery_admin_audit "
                    + "(tenant_id,action,target_id,actor_id,approver_id,reason,ticket_id,occurred_at) "
                    + "VALUES ('tenant_one','DEAD_LETTER_REPLAY','1','actor_one','approver_one','reason','ticket_one',now())");
            assertThrows(SQLException.class, () -> sql.execute("INSERT INTO webhook_delivery_admin_audit "
                    + "(tenant_id,action,target_id,actor_id,approver_id,reason,ticket_id,occurred_at) "
                    + "VALUES ('tenant_one','DEAD_LETTER_REPLAY','1','actor_one','approver_one','reason','ticket_one',now())"));
            assertThrows(SQLException.class, () -> sql.execute(
                    "UPDATE webhook_delivery_admin_audit SET reason='changed'"));
            assertThrows(SQLException.class, () -> sql.execute("DELETE FROM webhook_delivery_admin_audit"));
            sql.execute("RESET ROLE");
            sql.execute("CREATE ROLE " + worker + " NOLOGIN NOSUPERUSER NOBYPASSRLS");
            sql.execute("GRANT USAGE ON SCHEMA " + schema + " TO " + worker);
            sql.execute("GRANT SELECT,UPDATE ON webhook_delivery_outbox TO " + worker);
            sql.execute("GRANT INSERT ON webhook_delivery_dead_letter TO " + worker);
            sql.execute("SET ROLE " + worker);
            sql.execute("SELECT set_config('app.tenant_id','tenant_one',false)");
            assertEquals("false", scalar(sql, "SELECT (rolsuper OR rolbypassrls)::text FROM pg_roles WHERE rolname=current_user"));
            sql.execute("UPDATE webhook_delivery_outbox SET recovery_round=3 WHERE delivery_id=1");
            sql.execute("INSERT INTO webhook_delivery_dead_letter "
                    + "(delivery_id,tenant_id,project_id,endpoint_id,event_id,event_type,payload,attempt_count,"
                    + "final_status_code,final_error_code,failed_at,recovery_round) "
                    + "SELECT delivery_id,tenant_id,project_id,endpoint_id,event_id,event_type,payload,2,"
                    + "503,'round_three',now(),recovery_round FROM webhook_delivery_outbox WHERE delivery_id=1");
            assertThrows(SQLException.class, () -> sql.executeQuery("SELECT * FROM webhook_delivery_dead_letter"));
            sql.execute("SELECT set_config('app.tenant_id','tenant_two',false)");
            assertEquals("0", scalar(sql, "SELECT count(*) FROM webhook_delivery_outbox"));
            assertEquals(0, sql.executeUpdate("INSERT INTO webhook_delivery_dead_letter "
                    + "(delivery_id,tenant_id,project_id,endpoint_id,event_id,event_type,payload,attempt_count,"
                    + "final_status_code,final_error_code,failed_at,recovery_round) "
                    + "SELECT delivery_id,tenant_id,project_id,endpoint_id,event_id,event_type,payload,2,"
                    + "503,'wrong_tenant',now(),4 FROM webhook_delivery_outbox WHERE delivery_id=1"));
            sql.execute("RESET ROLE");
            String postImage = scalar(sql, "SELECT string_agg(to_jsonb(d)::text,',' ORDER BY delivery_id,recovery_round) "
                    + "FROM webhook_delivery_dead_letter d");
            String digest = java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256")
                    .digest(postImage.getBytes(StandardCharsets.UTF_8)));
            String backendPid = scalar(sql, "SELECT pg_backend_pid()::text");
            System.out.println("webhook_schema_jvm_pid=" + ProcessHandle.current().pid()
                    + " pg_backend_pid=" + backendPid + " schema=" + schema
                    + " history_rows=4 postimage_sha256=" + digest);
        }
    }

    private static void setTestTenant(Statement sql, String tenant, boolean local) throws SQLException {
        try (var statement = sql.getConnection().prepareStatement("SELECT set_config('app.tenant_id', ?, ?)")) {
            statement.setString(1, tenant);
            statement.setBoolean(2, local);
            statement.execute();
        }
    }

    private static String scalar(Statement sql, String query) throws SQLException {
        try (ResultSet rows = sql.executeQuery(query)) {
            assertTrue(rows.next());
            return rows.getString(1);
        }
    }

    @Test
    void everyProductionMigrationHasAUniquePackagedResource() {
        List<String> resources = DatabaseMigrator.migrationResources();
        assertEquals(resources.size(), resources.stream().distinct().count());
        assertEquals(List.of(
                "db/migration/V032__payment_runtime.sql",
                "db/migration/V032_1__payment_intent_empty_tenant_rls.sql",
                "db/migration/V012__event_delivery_runtime.sql",
                "db/migration/V012_1__event_envelope_revision.sql",
                "db/migration/V013__tenant_partition_archive.sql",
                "db/migration/V023__audit_timestamp_anchor.sql",
                "db/migration/V024__tenant_project_registry.sql",
                "db/migration/V025__merchant_kyb_profile.sql",
                "db/migration/V028__versioned_routing_policy.sql",
                "db/migration/V030__merchant_onboarding_workflow.sql",
                "db/migration/V101__tenant_authority_evidence.sql",
                "V018_019__admin_web_runtime.sql",
                "db/migration/V033__payment_action_receipts.sql",
                "db/migration/V034__durable_refund_runtime.sql",
                "db/migration/V035__payment_intent_metadata.sql",
                "db/migration/V036__payment_attempt_close.sql",
                "db/migration/V036_1__payment_attempt_leases.sql",
                "db/migration/V036_2__verified_provider_effect_runtime.sql",
                "db/migration/V037__provider_webhook_inbox.sql",
                "db/migration/V037_1__provider_webhook_processing.sql",
                "db/migration/V037_2__provider_webhook_processor_runtime.sql",
                "db/migration/V037_3__provider_webhook_raw_body_retirement.sql",
                "db/migration/V037_4__provider_webhook_canonical_amount.sql",
                "db/migration/V037_5__provider_webhook_endpoint_lookup_rls.sql",
                "db/migration/V038__business_webhook_delivery.sql",
                "db/migration/V039__payment_timeline_read_model.sql",
                "db/migration/V054__apple_pay_lifecycle.sql",
                "db/migration/V056__checkout_sessions.sql",
                "db/migration/V056_1__checkout_provider_sdk_audit.sql",
                "db/migration/V057__durable_payment_links.sql",
                "db/migration/V062__checkout_capability_health.sql",
                "db/migration/V066__durable_commerce_runtime.sql",
                "db/migration/V066_1__provider_evidence_receipts.sql",
                "db/migration/V072__immutable_ledger.sql",
                "db/migration/V073__event_ledger_posting_policy.sql",
                "db/migration/V076__reconciliation.sql",
                "db/migration/V079__financial_runtime.sql",
                "db/migration/V079_1__reconciliation_snapshot_scheduler.sql",
                "db/migration/V080_087__risk_control.sql",
                "db/migration/V087_1__admin_action_effects.sql",
                "db/migration/V102__risk_engine_runtime.sql",
                "db/migration/V087_2__admin_rollout_effects.sql",
                "db/migration/V103__admin_queue_runtime_role_hardening.sql",
                "db/migration/V104__reconciliation_scheduler_hardening.sql",
                "db/migration/V100__provider_call_circuit.sql",
                "db/migration/V105__provider_tenant_binding_hardening.sql",
                "db/migration/V106__tenant_partition_maintenance_hardening.sql",
                "db/migration/V107__runtime_role_acl_manifest.sql",
                "db/migration/V108__webhook_recovery_rounds.sql",
                "db/migration/V109__billing_usage_watermarks.sql",
                "db/migration/V109_1__usage_acceptance_order.sql"), resources);
        for (String resource : resources) {
            assertNotNull(getClass().getClassLoader().getResource(resource), resource);
        }
    }

    @Test
    void appleAndRiskMigrationsForceFailClosedTenantIsolation() throws IOException {
        String apple = resource("db/migration/V054__apple_pay_lifecycle.sql");
        assertEquals(3, count(apple, "ENABLE ROW LEVEL SECURITY"));
        assertEquals(3, count(apple, "FORCE ROW LEVEL SECURITY"));
        assertEquals(6, count(apple, "current_setting('app.tenant_id', true)"));

        String risk = resource("db/migration/V080_087__risk_control.sql");
        assertEquals(8, count(risk, "ENABLE ROW LEVEL SECURITY"));
        assertEquals(8, count(risk, "FORCE ROW LEVEL SECURITY"));
        assertEquals(16, count(risk, "current_setting('app.tenant_id', true)"));
        assertFalse(risk.contains("elmpay.tenant_id"));
        assertTrue(risk.contains("CREATE POLICY risk_audit_tenant"));

        String checkoutSdk = resource(
                "db/migration/V056_1__checkout_provider_sdk_audit.sql");
        assertEquals(1, count(checkoutSdk, "ENABLE ROW LEVEL SECURITY"));
        assertEquals(1, count(checkoutSdk, "FORCE ROW LEVEL SECURITY"));
        assertTrue(checkoutSdk.contains("BEFORE UPDATE OR DELETE"));
        assertTrue(checkoutSdk.contains("channel_digest"));
        assertTrue(checkoutSdk.contains("checkout_snapshot_digest"));

        String adminAction = resource("db/migration/V087_1__admin_action_effects.sql");
        assertTrue(adminAction.contains("admin_action_effect_receipt_immutable"));
        assertTrue(adminAction.contains("admin_domain_command_signal"));
        assertTrue(adminAction.contains("project_id uuid NOT NULL"));

        String adminHardening = resource(
                "db/migration/V103__admin_queue_runtime_role_hardening.sql");
        assertTrue(adminHardening.contains(
                "ALTER TABLE admin_domain_command_signal FORCE ROW LEVEL SECURITY"));
        assertTrue(adminHardening.contains("elmpay.admin-command-db-api.v1"));
        assertTrue(adminHardening.contains("session_user = 'elmpay_risk_engine'"));
        assertTrue(adminHardening.contains("FROM elmpay_edge_gateway, elmpay_risk_engine,"
                + " elmpay_worker"));
        assertTrue(adminHardening.contains("elmpay_apply_admin_rollout_approval"));
        assertTrue(adminHardening.contains(
                "v_command.source_dispatch_fencing_token <>"));
        assertFalse(adminHardening.contains("current_setting('elmpay.tenant_id'"));

        String rolloutAction = resource("db/migration/V087_2__admin_rollout_effects.sql");
        assertEquals(2, count(rolloutAction, "ENABLE ROW LEVEL SECURITY"));
        assertEquals(2, count(rolloutAction, "FORCE ROW LEVEL SECURITY"));
        assertTrue(rolloutAction.contains("admin_rollout_stage_approval"));
        assertTrue(rolloutAction.contains("stage_proposal_digest"));

        String archive = resource("db/migration/V013__tenant_partition_archive.sql");
        assertTrue(archive.contains("tenant_archive_export_receipt"));
        assertTrue(archive.contains("tenant_partition_change"));

        String providerBinding = resource(
                "db/migration/V105__provider_tenant_binding_hardening.sql");
        assertTrue(providerBinding.contains("provider_capability_tenant_account_fk"));
        assertTrue(providerBinding.contains("routing_policy_rule_tenant_account_fk"));
        assertTrue(providerBinding.contains("payment_attempt_provider_project_guard"));
        assertTrue(providerBinding.contains("legacy payment attempt crosses"));
        assertTrue(providerBinding.contains("payment_attempt_intent_identity_key"));
        assertTrue(providerBinding.contains(
                "FOREIGN KEY (tenant_id, payment_intent_id, payment_attempt_id)"));
        assertTrue(providerBinding.contains("refund_payment_project_fk"));
        assertTrue(providerBinding.contains("VALIDATE CONSTRAINT"));

        String partitionHardening = resource(
                "db/migration/V106__tenant_partition_maintenance_hardening.sql");
        assertTrue(partitionHardening.contains("elmpay_ensure_archive_partitions"));
        assertTrue(partitionHardening.contains(
                "independent-ed25519-all-tenant-release"));
        assertTrue(partitionHardening.contains("elmpay_detach_archive_partition"));
        assertTrue(partitionHardening.contains("tenant_archive_verifier_nonce"));
        assertTrue(partitionHardening.contains("actor_verifier_key_id"));
        assertTrue(partitionHardening.contains("approver_verifier_key_id"));
        assertTrue(partitionHardening.contains(
                "p_actor_verifier_key_id = p_approver_verifier_key_id"));
        assertTrue(partitionHardening.contains(
                "v_authorization.partition_release_key_id IS DISTINCT FROM"));
        assertTrue(partitionHardening.contains("object_uri !~ '[?#@%]'"));
        assertTrue(partitionHardening.contains(
                "legacy archive receipt ingestion is disabled"));

        String runtimeAcl = resource("db/migration/V107__runtime_role_acl_manifest.sql");
        assertTrue(runtimeAcl.contains("runtime role % is absent or over-privileged"));
        assertTrue(runtimeAcl.contains("REVOKE CREATE, TEMPORARY ON DATABASE %I"));
        assertTrue(runtimeAcl.contains("REVOKE ALL PRIVILEGES ON SCHEMA %I"));
        assertTrue(runtimeAcl.contains("REVOKE ALL PRIVILEGES (%s) ON TABLE"));
        assertTrue(runtimeAcl.contains("GRANT EXECUTE ON FUNCTION"));
        assertFalse(runtimeAcl.contains("ON DATABASE elmpay"));
    }

    private static String resource(String name) throws IOException {
        try (var stream = DatabaseMigratorTest.class.getClassLoader().getResourceAsStream(name)) {
            assertNotNull(stream, name);
            return new String(stream.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static int count(String value, String needle) {
        return (value.length() - value.replace(needle, "").length()) / needle.length();
    }

}
