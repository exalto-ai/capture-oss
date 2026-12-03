//! Durable artifact erasure after owner deletion or successful sealing. Cleanup tombstones contain
//! only identifiers and are swept again to catch writes by old fenced workers.

use std::{sync::Arc, time::Duration};

use anyhow::{Result, bail};
use sqlx::{Postgres, Row, Transaction};
use tokio::sync::watch;

use crate::{
    artifact_store::{ArtifactKey, ArtifactKind},
    metadata_store::{TraceDeletionOutcome, validate_trace_id},
    organization::OrganizationId,
    postgres_metadata_store::PostgresMetadataStore,
    s3_artifact_store::S3ArtifactStore,
};

impl PostgresMetadataStore {
    pub(crate) async fn delete_hosted_trace(
        &self,
        organization: &OrganizationId,
        trace_id: &str,
    ) -> Result<TraceDeletionOutcome> {
        validate_trace_id(trace_id)?;
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query("SELECT capture_status, notarization_status FROM captured.traces WHERE organization_id=$1 AND trace_id=$2 FOR UPDATE")
            .bind(organization.as_str()).bind(trace_id).fetch_optional(&mut *tx).await?;
        let Some(row) = row else {
            return Ok(TraceDeletionOutcome::NotFound);
        };
        if row.try_get::<String, _>("capture_status")? == "capturing" {
            return Ok(TraceDeletionOutcome::CaptureActive);
        }
        if matches!(
            row.try_get::<String, _>("notarization_status")?.as_str(),
            "queued" | "running"
        ) {
            return Ok(TraceDeletionOutcome::NotarizationActive);
        }
        // Enqueue locks this same Trace before starting a new operation. A
        // terminal Trace cannot acquire another writer while we hold it.
        erase_trace(&mut tx, organization.as_str(), trace_id).await?;
        tx.commit().await?;
        Ok(TraceDeletionOutcome::Deleted)
    }

    async fn cleanup_artifacts(&self, artifacts: &S3ArtifactStore) -> Result<()> {
        // Reserve work briefly, without holding a database connection during
        // S3 requests. A crash simply makes the tombstone due again.
        let rows = sqlx::query("UPDATE captured.artifact_cleanup SET next_attempt_at=clock_timestamp()+interval '5 minutes' WHERE (organization_id,trace_id,kind) IN (SELECT organization_id,trace_id,kind FROM captured.artifact_cleanup WHERE next_attempt_at <= clock_timestamp() ORDER BY next_attempt_at FOR UPDATE SKIP LOCKED LIMIT 100) RETURNING organization_id,trace_id,kind")
            .fetch_all(&self.pool).await?;
        for row in rows {
            let organization: String = row.try_get("organization_id")?;
            let trace_id: String = row.try_get("trace_id")?;
            let kind: String = row.try_get("kind")?;
            let artifact_kind = match kind.as_str() {
                "capture_checkpoint" => ArtifactKind::CaptureCheckpoint,
                "trace_package" => ArtifactKind::TracePackage,
                _ => bail!("unknown cleanup artifact kind"),
            };
            let store = artifacts.for_organization(&OrganizationId::parse(&organization)?);
            match store
                .erase_scopes(&ArtifactKey::new(&trace_id, artifact_kind)?)
                .await
            {
                Ok(()) => {
                    sqlx::query("UPDATE captured.artifact_cleanup SET next_attempt_at=clock_timestamp()+interval '1 day' WHERE organization_id=$1 AND trace_id=$2 AND kind=$3")
                        .bind(&organization).bind(&trace_id).bind(&kind).execute(&self.pool).await?;
                }
                Err(_) => {
                    tracing::warn!(%organization, %trace_id, %kind, "artifact erasure failed; cleanup will retry")
                }
            }
        }
        Ok(())
    }
}

async fn erase_trace(
    tx: &mut Transaction<'_, Postgres>,
    organization: &str,
    trace_id: &str,
) -> Result<()> {
    sqlx::query("INSERT INTO captured.artifact_cleanup (organization_id,trace_id,kind) VALUES ($1,$2,'capture_checkpoint'),($1,$2,'trace_package') ON CONFLICT (organization_id,trace_id,kind) DO UPDATE SET next_attempt_at=clock_timestamp()")
        .bind(organization).bind(trace_id).execute(&mut **tx).await?;
    // Delete content, previews, the search document and operation history in
    // the same transaction that makes erasure durable.
    sqlx::query("DELETE FROM captured.events WHERE organization_id=$2 AND (trace_id=$1 OR operation_id IN (SELECT operation_id FROM captured.operations WHERE trace_id=$1 AND organization_id=$2))")
        .bind(trace_id).bind(organization).execute(&mut **tx).await?;
    sqlx::query("DELETE FROM captured.operation_attempts WHERE operation_id IN (SELECT operation_id FROM captured.operations WHERE trace_id=$1 AND organization_id=$2)")
        .bind(trace_id).bind(organization).execute(&mut **tx).await?;
    sqlx::query("DELETE FROM captured.operations WHERE trace_id=$1 AND organization_id=$2")
        .bind(trace_id)
        .bind(organization)
        .execute(&mut **tx)
        .await?;
    sqlx::query("DELETE FROM captured.artifacts WHERE trace_id=$1")
        .bind(trace_id)
        .execute(&mut **tx)
        .await?;
    sqlx::query("DELETE FROM captured.traces WHERE trace_id=$1 AND organization_id=$2")
        .bind(trace_id)
        .bind(organization)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub(crate) fn spawn_cleanup(
    metadata: Arc<PostgresMetadataStore>,
    artifacts: Arc<S3ArtifactStore>,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if *shutdown.borrow() {
                return;
            }
            if let Err(error) = metadata.cleanup_artifacts(&artifacts).await {
                tracing::warn!(%error, "capture cleanup failed; retrying");
            }
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = tokio::time::sleep(Duration::from_secs(30)) => {}
            }
        }
    })
}
