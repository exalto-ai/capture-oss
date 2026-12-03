-- Minimal tombstones survive deletion. Repeated sweeps remove even a late PUT
-- from an old, fenced worker; no request content or credentials are retained.
CREATE TABLE captured.artifact_cleanup (
    organization_id TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('capture_checkpoint', 'trace_package')),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, trace_id, kind)
);
CREATE INDEX artifact_cleanup_due_idx ON captured.artifact_cleanup(next_attempt_at);

-- The successful transition is the one source of cleanup intent, including
-- seals finished by older replicas during a rolling deployment.
CREATE FUNCTION captured.queue_sealed_checkpoint_cleanup() RETURNS TRIGGER
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    INSERT INTO captured.artifact_cleanup (organization_id, trace_id, kind)
    VALUES (NEW.organization_id, NEW.trace_id, 'capture_checkpoint')
    ON CONFLICT DO NOTHING;
    DELETE FROM captured.artifacts
    WHERE trace_id = NEW.trace_id AND kind = 'capture_checkpoint';
    RETURN NEW;
END;
$$;
CREATE TRIGGER sealed_checkpoint_cleanup
AFTER UPDATE OF notarization_status ON captured.traces
FOR EACH ROW WHEN (NEW.notarization_status = 'succeeded' AND NEW.evidence_kind = 'notarized')
EXECUTE FUNCTION captured.queue_sealed_checkpoint_cleanup();

-- Backfill checkpoints from previously successful seals as well.
INSERT INTO captured.artifact_cleanup (organization_id, trace_id, kind)
SELECT organization_id, trace_id, 'capture_checkpoint' FROM captured.traces
WHERE notarization_status = 'succeeded' AND evidence_kind = 'notarized';
DELETE FROM captured.artifacts a USING captured.traces t
WHERE a.trace_id = t.trace_id AND a.kind = 'capture_checkpoint'
    AND t.notarization_status = 'succeeded';
