//! The exact directional ranges the notary checks for hidden HTTP delimiters.

use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};
use tlsn::{
    attestation::Extension,
    config::prove::ProveRequest,
    connection::TranscriptLength,
    rangeset::{ops::Set, set::RangeSet},
    transcript::{Direction, PartialTranscript},
};

const EXTENSION_ID: &[u8] = b"ucp/http-header-no-crlf/v1";

pub(crate) struct HeaderRedactions {
    sent: RangeSet<usize>,
    received: RangeSet<usize>,
}

impl HeaderRedactions {
    // The notary derives these positions from the signed transcript lengths
    // and the ranges requested for disclosure. The client sends no assertion.
    pub(crate) fn from_request(request: &ProveRequest, length: &TranscriptLength) -> Result<Self> {
        let mut hidden = Self {
            sent: RangeSet::from(0..length.sent as usize),
            received: RangeSet::from(0..length.received as usize),
        };
        let config = request
            .transcript_commit()
            .ok_or_else(|| anyhow::anyhow!("missing transcript commitments"))?;
        for (direction, index, _) in config.iter_hash() {
            let remaining = match direction {
                Direction::Sent => &mut hidden.sent,
                Direction::Received => &mut hidden.received,
            };
            ensure!(
                !index.is_empty() && remaining.is_superset(index),
                "invalid or overlapping transcript commitment range"
            );
            remaining.difference_mut(index);
        }
        Ok(hidden)
    }

    pub(crate) fn from_transcript(transcript: &PartialTranscript) -> Self {
        Self {
            sent: transcript.sent_unauthed(),
            received: transcript.received_unauthed(),
        }
    }

    pub(crate) fn ranges(&self) -> (&RangeSet<usize>, &RangeSet<usize>) {
        (&self.sent, &self.received)
    }

    pub(crate) fn extension(&self) -> Extension {
        let mut digest = Sha256::new();
        // Sent, then received. Each list is a u64 LE count followed by
        // start/end-exclusive u64 LE pairs in ascending, coalesced order.
        for ranges in [&self.sent, &self.received] {
            digest.update((ranges.len_ranges() as u64).to_le_bytes());
            for range in ranges.iter() {
                digest.update((range.start as u64).to_le_bytes());
                digest.update((range.end as u64).to_le_bytes());
            }
        }
        Extension {
            id: EXTENSION_ID.to_vec(),
            value: digest.finalize().to_vec(),
        }
    }

    pub(crate) fn verify<'a>(
        &self,
        extensions: impl IntoIterator<Item = &'a Extension>,
    ) -> Result<()> {
        let mut claims = extensions.into_iter().filter(|ext| ext.id == EXTENSION_ID);
        ensure!(
            claims.next() == Some(&self.extension()) && claims.next().is_none(),
            "missing or mismatched notary proof of delimiter-free HTTP redactions"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_binds_direction_and_each_omitted_position() {
        let ranges = HeaderRedactions {
            sent: RangeSet::from([1..4, 8..11]),
            received: RangeSet::from(2..5),
        };
        let claim = ranges.extension();
        assert!(ranges.verify([&claim]).is_ok());
        assert!(ranges.verify([]).is_err());
        assert!(ranges.verify([&claim, &claim]).is_err());
        let different = HeaderRedactions {
            sent: RangeSet::from([1..4, 8..12]),
            received: ranges.received.clone(),
        };
        assert!(different.verify([&claim]).is_err());
        let swapped = HeaderRedactions {
            sent: ranges.received,
            received: ranges.sent,
        };
        assert!(swapped.verify([&claim]).is_err());
    }
}
