-- Keep payment intent queries tenant-scoped when a new transaction has no tenant yet.
ALTER POLICY payment_intent_tenant_policy ON public.payment_intent
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
