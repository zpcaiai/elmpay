package com.elmpay.gateway;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import javax.sql.DataSource;

/** Checksum-bound, transactional schema migration runner. */
public final class DatabaseMigrator {
    static final String MIGRATION_ROLE = "elmpay_migrator";
    private static final int ADVISORY_NAMESPACE = 1_163_158_352;
    private static final int ADVISORY_KEY = 1;
    private static final String EVENT_DELIVERY = "db/migration/V012__event_delivery_runtime.sql";
    private static final String LEGACY_EVENT_DELIVERY_SHA =
            "969f875928ce61e7ee45c9e580091b305b00e9085a2ae0b746b6a34469209e9e";
    private static final String LEGACY_OUTBOX_BACKFILL_SHA =
            "bcd8b16535d14e3d0d563c168208c7e5a86fb3cf812ef115bfda9f98b4fcf214";
    private static final String EVENT_REVISION = "db/migration/V012_1__event_envelope_revision.sql";
    private static final String LEGACY_EVENT_REVISION_SHA =
            "804e6063891910b48daf9211ade8231345a846ffe58a25aacbb29e10469fd683";
    // Rank events, fill envelope fields, seed revisions, enrich inbox, then mark legacy inbox rows.
    private static final Set<String> EVENT_REVISION_BACKFILL_COMMANDS = Set.of(
            "c434ad5ee6f5754e13b2d2b01e4bb5ccf37326db9b70aaf36f1b512f2d33c5bc",
            "b51adb7bed2448828cdcd4a63aa588bac1bfe138b4697807d0862e822400564a",
            "1d61e877afa4b19c8f4ccea4ebd3a587da47a00275841e62ca42c7d01bc486fb",
            "6266e578dfd6bc50779521ae61b2a531fbe61ff170a4c2f4d218ce52a0fc48e5",
            "f1ec27259a2bb6388c0152919ed2556511a6500ee2abe80c010bcd3ec4831c16");
    private static final String SCOPED_OUTBOX_BACKFILL = """
            DO $elmpay$
            DECLARE
                previous_tenant text := current_setting('app.tenant_id', true);
                target_tenant uuid;
            BEGIN
                -- Keep the legacy UUID-casting policy valid during tenant discovery.
                PERFORM set_config('app.tenant_id', '00000000-0000-0000-0000-000000000000', true);
                CREATE POLICY elmpay_v012_backfill_discovery ON public.outbox_event
                    FOR SELECT TO CURRENT_USER USING (next_attempt_at IS NULL);
                FOR target_tenant IN
                    SELECT DISTINCT tenant_id FROM public.outbox_event WHERE next_attempt_at IS NULL
                LOOP
                    -- The existing FORCE RLS policy still authorizes each UPDATE.
                    PERFORM set_config('app.tenant_id', target_tenant::text, true);
                    UPDATE public.outbox_event
                       SET next_attempt_at = created_at
                     WHERE tenant_id = target_tenant AND next_attempt_at IS NULL;
                END LOOP;
                DROP POLICY elmpay_v012_backfill_discovery ON public.outbox_event;
                PERFORM set_config('app.tenant_id', coalesce(previous_tenant, ''), true);
            END;
            $elmpay$
            """;
    private static final String WEBHOOK_INBOX = "db/migration/V037__provider_webhook_inbox.sql";
    private static final String WEBHOOK_LOOKUP_RLS =
            "db/migration/V037_5__provider_webhook_endpoint_lookup_rls.sql";
    private static final String LEGACY_WEBHOOK_INBOX_SHA =
            "8a89bad1bf52e1590571a293a8b22d9eb6a46bbceea8e365818246316fe0e212";
    private static final String LEGACY_WEBHOOK_LOOKUP_DDL_SHA =
            "6a1bc474944afa79bfe3ddf3166ada0c7d29bade52abc9230fb764a5fad192d9";
    private static final String ADMIN_WEB = "V018_019__admin_web_runtime.sql";
    private static final String LEGACY_ADMIN_WEB_SHA =
            "a28ddb0ab4544c71a75d1869b6eb98377569d5fa759e37e75d827587544deb6b";
    private static final String LEGACY_ADMIN_DISPATCH_GUARD_SHA =
            "446a32f84d779344d045f3624b47f0a4d3201044bd027a01bc9e21b0ad1106a2";
    private static final String ADMIN_DISPATCH_GUARD =
            "db/compat/V018_019__admin_dispatch_transition_guard.sql";
    private static final String REFUND_RUNTIME = "db/migration/V034__durable_refund_runtime.sql";
    private static final String LEGACY_REFUND_RUNTIME_SHA =
            "d0c4701c129e859a27996b2b9a4cd8827b9c6e858edfa1c17caa0a58a0490834";
    private static final String REFUND_PAYMENT_FK_SHA =
            "59346866abd1ddc49602f7ba808af46cccfea34182509874739c4cb334615b77";
    private static final String ATTEMPT_LEASE = "db/migration/V036_1__payment_attempt_leases.sql";
    private static final String LEGACY_ATTEMPT_LEASE_SHA =
            "1218da6ee6875e45600c8d8a46bc02e082853fe169fc06c761ddbfbd11a3b7c1";
    private static final String ATTEMPT_LEASE_BACKFILL_SHA =
            "9ce076e2ffba226c93816ccfa39856ad657f047622bd71f4a351d186b436ea2c";
    private static final String ADMIN_QUEUE = "db/migration/V103__admin_queue_runtime_role_hardening.sql";
    private static final String LEGACY_ADMIN_QUEUE_SHA =
            "27a6ef2b15ba0a1a3a2e3b225445fb5a90ec3b3a0835328aa43d42f522a3455d";
    private static final Set<String> LEGACY_ADMIN_QUEUE_CATALOG_COMMANDS = Set.of(
            "05b7d097bfa227b35c49c5a80371a0a2030656c89b35336b492be3e493f41139",
            "1d8de15b8bb54145434f32039187b3c5077ae30ebc402adf3aa749dff7838d56");
    private static final String PROVIDER_BINDING = "db/migration/V105__provider_tenant_binding_hardening.sql";
    private static final String LEGACY_PROVIDER_BINDING_SHA =
            "200f6ecea8a5b7fcf50d7f8f5c7054243c44c82c81955b801782567bebee687d";
    // Referencing and referenced tables, in the order their DDL first acquires locks.
    private static final List<String> PROVIDER_BINDING_TABLES = List.of(
            "public.project", "public.merchant", "public.provider_account", "public.payment_intent",
            "public.payment_attempt", "public.checkout_session", "public.provider_capability",
            "public.routing_rule", "public.routing_policy_rule", "public.routing_decision",
            "public.checkout_provider_sdk_audit", "public.provider_effect_expectation", "public.refund",
            "public.provider_call_circuit", "public.provider_call_outcome", "public.merchant_onboarding");
    private static final String PROVIDER_VALIDATION_POLICY = "elmpay_v105_binding_validation";
    private static final String EMPTY_TENANT_UUID = "00000000-0000-0000-0000-000000000000";
    private static final String ARCHIVE_MAINTENANCE = "db/migration/V106__tenant_partition_maintenance_hardening.sql";
    private static final String LEGACY_ARCHIVE_MAINTENANCE_SHA =
            "31206a64562e87182ecf469f5699accca52d14246a88800b77c0e76518e40493";
    private static final String LEGACY_ARCHIVE_OBSERVATION_SHA =
            "370e0b7afde0cbbb5a2a2fa5eb65ed7fe206d56f4c46fd98d1cf61fc4fc3d21e";
    private static final List<String> MIGRATIONS = List.of(
            "db/migration/V032__payment_runtime.sql",
            "db/migration/V032_1__payment_intent_empty_tenant_rls.sql",
            EVENT_DELIVERY,
            EVENT_REVISION,
            "db/migration/V013__tenant_partition_archive.sql",
            "db/migration/V023__audit_timestamp_anchor.sql",
            "db/migration/V024__tenant_project_registry.sql",
            "db/migration/V025__merchant_kyb_profile.sql",
            "db/migration/V028__versioned_routing_policy.sql",
            "db/migration/V030__merchant_onboarding_workflow.sql",
            "db/migration/V101__tenant_authority_evidence.sql",
            ADMIN_WEB,
            "db/migration/V033__payment_action_receipts.sql",
            REFUND_RUNTIME,
            "db/migration/V035__payment_intent_metadata.sql",
            "db/migration/V036__payment_attempt_close.sql",
            ATTEMPT_LEASE,
            "db/migration/V036_2__verified_provider_effect_runtime.sql",
            WEBHOOK_INBOX,
            "db/migration/V037_1__provider_webhook_processing.sql",
            "db/migration/V037_2__provider_webhook_processor_runtime.sql",
            "db/migration/V037_3__provider_webhook_raw_body_retirement.sql",
            "db/migration/V037_4__provider_webhook_canonical_amount.sql",
            WEBHOOK_LOOKUP_RLS,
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
            ADMIN_QUEUE,
            "db/migration/V104__reconciliation_scheduler_hardening.sql",
            "db/migration/V100__provider_call_circuit.sql",
            PROVIDER_BINDING,
            ARCHIVE_MAINTENANCE,
            "db/migration/V107__runtime_role_acl_manifest.sql",
            "db/migration/V108__webhook_recovery_rounds.sql",
            "db/migration/V109__billing_usage_watermarks.sql",
            "db/migration/V109_1__usage_acceptance_order.sql");
    private final DataSource dataSource;

    public DatabaseMigrator(DataSource dataSource) {
        this.dataSource = Objects.requireNonNull(dataSource, "dataSource");
    }

    public void migrate() {
        try (Connection connection = dataSource.getConnection()) {
            connection.setAutoCommit(false);
            try {
                setSafeSearchPath(connection);
                requireMigrationRole(connection);
                acquireMigrationLock(connection);
                try (Statement statement = connection.createStatement()) {
                    statement.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC");
                    statement.execute("""
                            CREATE TABLE IF NOT EXISTS public.elmpay_schema_history (
                                version text PRIMARY KEY,
                                checksum char(64) NOT NULL,
                                installed_at timestamptz NOT NULL
                            )
                            """);
                }
                requireHistoryTable(connection, true);
                for (String resource : MIGRATIONS) {
                    apply(connection, resource);
                }
                try (Statement statement = connection.createStatement()) {
                    statement.execute("REVOKE ALL ON public.elmpay_schema_history FROM PUBLIC");
                    statement.execute("GRANT SELECT ON public.elmpay_schema_history "
                            + "TO elmpay_edge_gateway");
                }
                requireHistoryTable(connection, true);
                connection.commit();
            } catch (SQLException | RuntimeException exception) {
                rollback(connection, exception);
                throw exception;
            }
        } catch (SQLException exception) {
            throw new IllegalStateException("database migration failed", exception);
        }
    }

    /** Read-only runtime gate: production services verify, but never apply, schema changes. */
    public void verifyApplied() {
        try (Connection connection = dataSource.getConnection()) {
            connection.setReadOnly(true);
            connection.setAutoCommit(false);
            try {
                setSafeSearchPath(connection);
                requireHistoryTable(connection, false);
                try (PreparedStatement statement = connection.prepareStatement(
                        "SELECT to_regclass('public.elmpay_schema_history') IS NOT NULL");
                        ResultSet result = statement.executeQuery()) {
                    if (!result.next() || !result.getBoolean(1)) {
                        throw new IllegalStateException(
                                "database schema history is missing; run the migration job");
                    }
                }
                for (String resource : MIGRATIONS) {
                    String expected = sha256(read(resource));
                    String actual = checksum(connection, resource, false);
                    if (!expected.equals(actual)) {
                        throw new IllegalStateException(
                                "database migration is missing or checksum-mismatched: "
                                        + resource);
                    }
                }
                connection.rollback();
            } catch (SQLException | RuntimeException failure) {
                rollback(connection, failure);
                throw failure;
            }
        } catch (SQLException failure) {
            throw new IllegalStateException("database schema verification failed", failure);
        }
    }

    static List<String> migrationResources() {
        return MIGRATIONS;
    }

    private static void apply(Connection connection, String resource) throws SQLException {
        String script = read(resource);
        String checksum = sha256(script);
        String existing = checksum(connection, resource, true);
        if (existing != null) {
            if (!existing.equals(checksum)) {
                throw new IllegalStateException("migration checksum changed: " + resource);
            }
            return;
        }
        boolean freshWebhookInbox = WEBHOOK_INBOX.equals(resource);
        if (freshWebhookInbox && !LEGACY_WEBHOOK_INBOX_SHA.equals(checksum)) {
            throw new IllegalStateException("historical webhook inbox migration has changed");
        }
        boolean freshEventDelivery = EVENT_DELIVERY.equals(resource);
        if (freshEventDelivery && !LEGACY_EVENT_DELIVERY_SHA.equals(checksum)) {
            throw new IllegalStateException("historical event delivery migration has changed");
        }
        boolean freshAdminWeb = ADMIN_WEB.equals(resource);
        if (freshAdminWeb && !LEGACY_ADMIN_WEB_SHA.equals(checksum)) {
            throw new IllegalStateException("historical admin web migration has changed");
        }
        boolean freshRefundRuntime = REFUND_RUNTIME.equals(resource);
        if (freshRefundRuntime && !LEGACY_REFUND_RUNTIME_SHA.equals(checksum)) {
            throw new IllegalStateException("historical refund runtime migration has changed");
        }
        boolean freshAdminQueue = ADMIN_QUEUE.equals(resource);
        if (freshAdminQueue && !LEGACY_ADMIN_QUEUE_SHA.equals(checksum)) {
            throw new IllegalStateException("historical admin queue migration has changed");
        }
        boolean freshArchiveMaintenance = ARCHIVE_MAINTENANCE.equals(resource);
        if (freshArchiveMaintenance && !LEGACY_ARCHIVE_MAINTENANCE_SHA.equals(checksum)) {
            throw new IllegalStateException("historical archive maintenance migration has changed");
        }
        List<String> commands = SqlScripts.split(script);
        TenantBackfill tenantBackfill = switch (resource) {
            case EVENT_REVISION -> discoverBackfillTenants(connection, resource, checksum,
                    LEGACY_EVENT_REVISION_SHA, commands, EVENT_REVISION_BACKFILL_COMMANDS,
                    List.of("public.outbox_event", "public.consumer_event_inbox"));
            case ATTEMPT_LEASE -> discoverBackfillTenants(connection, resource, checksum,
                    LEGACY_ATTEMPT_LEASE_SHA, commands, Set.of(ATTEMPT_LEASE_BACKFILL_SHA),
                    List.of("public.payment_attempt"));
            default -> null;
        };
        String providerValidationTenant = PROVIDER_BINDING.equals(resource)
                ? startProviderBindingValidation(connection, checksum) : null;
        for (String sql : commands) {
            if (freshWebhookInbox && LEGACY_WEBHOOK_LOOKUP_DDL_SHA.equals(sha256(sql))) {
                // Install the scoped replacement before the historical privilege statements.
                // Both migration receipts commit in the same transaction.
                apply(connection, WEBHOOK_LOOKUP_RLS);
                continue;
            }
            try (Statement statement = connection.createStatement()) {
                if (tenantBackfill != null && tenantBackfill.scopedCommands().contains(sha256(sql))) {
                    for (String tenant : tenantBackfill.tenants()) {
                        setMigrationTenant(connection, tenant);
                        statement.execute(sql);
                    }
                } else if (freshAdminWeb && LEGACY_ADMIN_DISPATCH_GUARD_SHA.equals(sha256(sql))) {
                    statement.execute(read(ADMIN_DISPATCH_GUARD));
                } else if (freshRefundRuntime && REFUND_PAYMENT_FK_SHA.equals(sha256(sql))) {
                    validateLegacyRefundReferences(statement, sql);
                } else if (freshAdminQueue && LEGACY_ADMIN_QUEUE_CATALOG_COMMANDS.contains(sha256(sql))) {
                    // The exact historical catalog blocks used a reserved keyword as an alias.
                    statement.execute(sql.replace("pg_constraint constraint", "pg_constraint AS catalog_constraint")
                            .replace("constraint.", "catalog_constraint."));
                } else if (freshArchiveMaintenance && LEGACY_ARCHIVE_OBSERVATION_SHA.equals(sha256(sql))) {
                    statement.execute(sql.replace("tenant_archive_detach_authorization authorization",
                                    "tenant_archive_detach_authorization AS detach_authority")
                            .replace("authorization.", "detach_authority."));
                } else {
                    statement.execute(freshEventDelivery && LEGACY_OUTBOX_BACKFILL_SHA.equals(sha256(sql))
                            ? SCOPED_OUTBOX_BACKFILL : sql);
                }
            }
        }
        if (tenantBackfill != null) {
            setMigrationTenant(connection, tenantBackfill.previousTenant());
        }
        if (providerValidationTenant != null) {
            try (Statement statement = connection.createStatement()) {
                dropMigrationReadPolicies(statement, PROVIDER_VALIDATION_POLICY, PROVIDER_BINDING_TABLES);
            }
            setMigrationTenant(connection, providerValidationTenant);
        }
        try (PreparedStatement statement = connection.prepareStatement("""
                INSERT INTO public.elmpay_schema_history(version, checksum, installed_at)
                VALUES (?, ?, clock_timestamp())
                """)) {
            statement.setString(1, resource);
            statement.setString(2, checksum);
            statement.executeUpdate();
        }
    }

    private record TenantBackfill(String previousTenant, List<String> tenants, Set<String> scopedCommands) { }

    private static void validateLegacyRefundReferences(Statement statement, String foreignKey) throws SQLException {
        // FK validation must see both sides, including older rows hidden by the session's RLS scope.
        // Keep the temporary read policies in the same transaction as the validated constraint.
        List<String> tables = List.of("public.refund", "public.payment_intent");
        String policy = "elmpay_v034_fk_validation";
        addMigrationReadPolicies(statement, policy, tables);
        statement.execute(foreignKey);
        dropMigrationReadPolicies(statement, policy, tables);
    }

    private static String startProviderBindingValidation(Connection connection, String checksum) throws SQLException {
        if (!LEGACY_PROVIDER_BINDING_SHA.equals(checksum)) {
            throw new IllegalStateException("historical provider binding migration has changed");
        }
        try (Statement statement = connection.createStatement()) {
            String previous = currentMigrationTenant(statement);
            setMigrationTenant(connection, EMPTY_TENANT_UUID);
            // V105 validates all prior rows and changes no tenant-bound row values.
            // The dedicated migration session can read those rows only until its validation ends.
            addMigrationReadPolicies(statement, PROVIDER_VALIDATION_POLICY, PROVIDER_BINDING_TABLES);
            return previous;
        }
    }

    private static TenantBackfill discoverBackfillTenants(Connection connection, String resource, String checksum,
            String expectedChecksum, List<String> commands, Set<String> scopedCommands, List<String> tables)
            throws SQLException {
        if (!expectedChecksum.equals(checksum) || commands.stream().map(DatabaseMigrator::sha256)
                .filter(scopedCommands::contains).distinct().count() != scopedCommands.size()) {
            throw new IllegalStateException("historical tenant backfill migration has changed: " + resource);
        }
        try (Statement sql = connection.createStatement()) {
            // Match the DDL lock order and keep the source tenant set stable through commit.
            sql.execute("LOCK TABLE " + String.join(", ", tables) + " IN ACCESS EXCLUSIVE MODE");
            String previous = currentMigrationTenant(sql);
            setMigrationTenant(connection, EMPTY_TENANT_UUID);
            addMigrationReadPolicies(sql, "elmpay_backfill_discover", tables);
            var tenants = new ArrayList<String>();
            List<String> scans = tables.stream().map(table -> "SELECT DISTINCT tenant_id FROM " + table).toList();
            try (ResultSet result = sql.executeQuery(String.join(" UNION ", scans) + " ORDER BY tenant_id")) {
                while (result.next()) {
                    tenants.add(result.getString(1));
                }
            }
            dropMigrationReadPolicies(sql, "elmpay_backfill_discover", tables);
            return new TenantBackfill(previous, tenants, scopedCommands);
        }
    }

    private static void addMigrationReadPolicies(Statement sql, String policy, List<String> tables) throws SQLException {
        for (String table : tables) {
            sql.execute("CREATE POLICY " + policy + " ON " + table
                    + " FOR SELECT TO CURRENT_USER USING (tenant_id IS NOT NULL)");
        }
    }

    private static void dropMigrationReadPolicies(Statement sql, String policy, List<String> tables) throws SQLException {
        for (String table : tables.reversed()) {
            sql.execute("DROP POLICY " + policy + " ON " + table);
        }
    }

    private static String currentMigrationTenant(Statement sql) throws SQLException {
        try (ResultSet result = sql.executeQuery("SELECT current_setting('app.tenant_id', true)")) {
            result.next();
            return Objects.toString(result.getString(1), "");
        }
    }

    private static void setMigrationTenant(Connection connection, String tenant) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement("SELECT set_config('app.tenant_id', ?, true)")) {
            statement.setString(1, tenant);
            statement.execute();
        }
    }

    private static String checksum(Connection connection, String version, boolean lock)
            throws SQLException {
        String sql = "SELECT checksum FROM public.elmpay_schema_history WHERE version = ?"
                + (lock ? " FOR UPDATE" : "");
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setString(1, version);
            try (ResultSet result = statement.executeQuery()) {
                return result.next() ? result.getString(1) : null;
            }
        }
    }

    private static void setSafeSearchPath(Connection connection) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(
                "SELECT set_config('search_path', 'public,pg_temp', true)")) {
            statement.execute();
        }
    }

    private static void acquireMigrationLock(Connection connection) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(
                "SELECT pg_advisory_xact_lock(?, ?)")) {
            statement.setInt(1, ADVISORY_NAMESPACE);
            statement.setInt(2, ADVISORY_KEY);
            statement.execute();
        }
    }

    private static void requireMigrationRole(Connection connection) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement("""
                SELECT current_user, session_user, rolcanlogin, rolsuper, rolbypassrls,
                       rolcreaterole, rolcreatedb, rolreplication,
                       EXISTS (SELECT 1 FROM pg_auth_members WHERE member = r.oid),
                       (SELECT nspowner = r.oid FROM pg_namespace WHERE nspname = 'public'),
                       (SELECT datdba = r.oid FROM pg_database WHERE datname = current_database()),
                       current_setting('search_path')
                  FROM pg_roles r
                 WHERE r.rolname = current_user
                """); ResultSet result = statement.executeQuery()) {
            if (!result.next() || !MIGRATION_ROLE.equals(result.getString(1))
                    || !MIGRATION_ROLE.equals(result.getString(2)) || !result.getBoolean(3)
                    || result.getBoolean(4) || result.getBoolean(5) || result.getBoolean(6)
                    || result.getBoolean(7) || result.getBoolean(8) || result.getBoolean(9)
                    || !result.getBoolean(10) || !result.getBoolean(11)
                    || !"public,pg_temp".equals(result.getString(12))) {
                throw new IllegalStateException(
                        "database migration requires the dedicated non-superuser owner role");
            }
        }
    }

    private static void requireHistoryTable(Connection connection, boolean migrationSession)
            throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement("""
                SELECT c.relkind = 'r', owner.rolname = ?, c.relrowsecurity,
                       count(column_name) = 3,
                       bool_and((ordinal_position = 1 AND column_name = 'version'
                                   AND data_type = 'text' AND is_nullable = 'NO')
                             OR (ordinal_position = 2 AND column_name = 'checksum'
                                   AND data_type = 'character' AND character_maximum_length = 64
                                   AND is_nullable = 'NO')
                             OR (ordinal_position = 3 AND column_name = 'installed_at'
                                   AND data_type = 'timestamp with time zone'
                                   AND is_nullable = 'NO')),
                       EXISTS (
                         SELECT 1 FROM pg_constraint pk
                          WHERE pk.conrelid = c.oid AND pk.contype = 'p'
                            AND pk.conkey = ARRAY[
                              (SELECT attnum FROM pg_attribute
                                WHERE attrelid = c.oid AND attname = 'version')]
                       ),
                       NOT EXISTS (
                         SELECT 1
                           FROM aclexplode(COALESCE(c.relacl, acldefault('r', c.relowner))) acl
                          WHERE acl.grantee = 0
                            AND acl.privilege_type IN ('SELECT', 'INSERT', 'UPDATE', 'DELETE')
                       ),
                       has_table_privilege('elmpay_edge_gateway', c.oid, 'SELECT')
                         OR ?
                  FROM pg_class c
                  JOIN pg_namespace namespace ON namespace.oid = c.relnamespace
                  JOIN pg_roles owner ON owner.oid = c.relowner
                  JOIN information_schema.columns columns
                    ON columns.table_schema = namespace.nspname
                   AND columns.table_name = c.relname
                 WHERE namespace.nspname = 'public'
                   AND c.relname = 'elmpay_schema_history'
                 GROUP BY c.oid, c.relkind, owner.rolname, c.relrowsecurity
                """)) {
            statement.setString(1, MIGRATION_ROLE);
            statement.setBoolean(2, migrationSession);
            try (ResultSet result = statement.executeQuery()) {
                if (!result.next() || !result.getBoolean(1) || !result.getBoolean(2)
                        || result.getBoolean(3) || !result.getBoolean(4)
                        || !result.getBoolean(5) || !result.getBoolean(6)
                        || !result.getBoolean(7) || !result.getBoolean(8)) {
                    throw new IllegalStateException(
                            "database schema history table is synthetic or over-privileged");
                }
            }
        }
    }

    private static String read(String resource) {
        ClassLoader loader = DatabaseMigrator.class.getClassLoader();
        try (InputStream input = loader.getResourceAsStream(resource)) {
            if (input == null) {
                throw new IllegalStateException("migration resource is missing: " + resource);
            }
            return new String(input.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException exception) {
            throw new IllegalStateException("cannot read migration: " + resource, exception);
        }
    }

    private static String sha256(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("JDK is missing SHA-256", exception);
        }
    }

    private static void rollback(Connection connection, Exception original) {
        try {
            connection.rollback();
        } catch (SQLException rollbackFailure) {
            original.addSuppressed(rollbackFailure);
        }
    }
}
