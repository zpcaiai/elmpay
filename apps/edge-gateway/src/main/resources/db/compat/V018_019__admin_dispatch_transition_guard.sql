-- Exact V018_019 bootstrap compatibility. Parenthesize the CASE expressions in the PL/pgSQL IF.
CREATE OR REPLACE FUNCTION elmpay_admin_dispatch_transition_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'admin action dispatches cannot be deleted' USING ERRCODE = '55000';
  END IF;
  IF NEW.dispatch_id <> OLD.dispatch_id OR NEW.tenant_id <> OLD.tenant_id
     OR NEW.project_id <> OLD.project_id OR NEW.approval_id <> OLD.approval_id
     OR NEW.kind <> OLD.kind OR NEW.operation_code <> OLD.operation_code
     OR NEW.target_id <> OLD.target_id OR NEW.proposal_digest <> OLD.proposal_digest
     OR NEW.policy_digest <> OLD.policy_digest OR NEW.approval_version <> OLD.approval_version
     OR NEW.proposer_digest <> OLD.proposer_digest OR NEW.approver_digest <> OLD.approver_digest
     OR NEW.idempotency_key <> OLD.idempotency_key OR NEW.approval_expires_at <> OLD.approval_expires_at
     OR NEW.created_at <> OLD.created_at OR NEW.updated_at < OLD.updated_at
     OR NEW.attempts <> OLD.attempts + (CASE WHEN NEW.state = 'DISPATCHING'
       AND NOT OLD.outcome_unknown AND OLD.state <> 'DISPATCHING' THEN 1 ELSE 0 END)
     OR NEW.receipt_poll_attempts <> OLD.receipt_poll_attempts
       + (CASE WHEN NEW.state = 'DISPATCHING'
         AND (OLD.outcome_unknown OR OLD.state = 'DISPATCHING') THEN 1 ELSE 0 END)
     OR NOT (NEW.outcome_unknown = OLD.outcome_unknown
       OR (NOT OLD.outcome_unknown AND NEW.outcome_unknown
         AND (NEW.state = 'UNKNOWN' OR (OLD.state = 'DISPATCHING'
           AND NEW.state = 'DISPATCHING' AND OLD.lease_until <= clock_timestamp()))))
     OR NEW.fencing_token <> OLD.fencing_token + (CASE WHEN NEW.state = 'DISPATCHING' THEN 1 ELSE 0 END)
     OR NOT ((OLD.state IN ('PENDING','RETRY','UNKNOWN') AND NEW.state IN ('DISPATCHING','BLOCKED','FAILED'))
       OR (OLD.state = 'DISPATCHING' AND NEW.state IN
         ('DISPATCHING','RETRY','UNKNOWN','BLOCKED','FAILED','SUCCEEDED'))) THEN
    RAISE EXCEPTION 'invalid immutable admin dispatch transition' USING ERRCODE = '55000';
  END IF;
  RETURN NEW;
END;
$$;
