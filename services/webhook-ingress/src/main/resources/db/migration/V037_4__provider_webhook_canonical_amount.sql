-- Typed facts from the verifier. Historical rows keep their original digests
-- and no monetary or schema values are inferred for them.
ALTER TABLE provider_webhook_inbox
    ADD COLUMN amount_minor BIGINT,
    ADD COLUMN currency VARCHAR(3),
    ADD COLUMN canonical_schema VARCHAR(32),
    ADD CONSTRAINT provider_webhook_inbox_amount_pair_ck
        CHECK ((amount_minor IS NULL) = (currency IS NULL)
               AND (currency IS NULL OR currency COLLATE "C" ~ '^[A-Z]{3}$')),
    ADD CONSTRAINT provider_webhook_inbox_canonical_schema_ck
        CHECK ((canonical_schema IS NULL OR canonical_schema = 'provider-webhook-effect.v1')
               AND (verification_digest IS NULL OR canonical_schema IS NOT NULL));
