-- Keep the token lookup behind the existing SECURITY DEFINER entry point.
-- Its owner is subject to FORCE RLS and can see only the active token in scope.
CREATE POLICY webhook_ingress_endpoint_token_lookup ON public.webhook_ingress_endpoint
    FOR SELECT TO CURRENT_USER
    USING (
        status = 'ACTIVE'
        AND token_digest = current_setting('app.webhook_endpoint_lookup_digest', true)
    );

CREATE OR REPLACE FUNCTION public.elmpay_resolve_webhook_ingress_endpoint(request_token_digest text)
RETURNS TABLE (tenant_id VARCHAR(64), project_id VARCHAR(64), provider VARCHAR(32),
               merchant_account_id VARCHAR(64))
LANGUAGE plpgsql
STRICT
SECURITY DEFINER
SET search_path = pg_catalog, public
SET row_security = on
AS $elmpay$
DECLARE
    previous_digest text := current_setting('app.webhook_endpoint_lookup_digest', true);
BEGIN
    IF request_token_digest COLLATE "C" !~ '^[0-9a-f]{64}$' THEN
        RETURN;
    END IF;
    PERFORM set_config('app.webhook_endpoint_lookup_digest', request_token_digest, true);
    RETURN QUERY
    SELECT endpoint.tenant_id, endpoint.project_id, endpoint.provider,
           endpoint.merchant_account_id
      FROM public.webhook_ingress_endpoint endpoint
     WHERE endpoint.token_digest = request_token_digest
       AND endpoint.status = 'ACTIVE'
     LIMIT 2;
    PERFORM set_config('app.webhook_endpoint_lookup_digest', COALESCE(previous_digest, ''), true);
END;
$elmpay$;

REVOKE ALL ON FUNCTION public.elmpay_resolve_webhook_ingress_endpoint(text) FROM PUBLIC;
