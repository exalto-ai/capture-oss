//! Prove a predicate on the authenticated plaintext references in a child VM.

use std::sync::Arc;

use mpz_circuits::{Circuit, CircuitBuilder};
use mpz_common::Context;
use mpz_memory_core::{
    MemoryExt,
    binary::{Binary, U8},
};
use mpz_vm_core::{Call, Vm, prelude::*};
use rangeset::set::RangeSet;
use tlsn_core::{hash::HashAlgId, transcript::Direction};

use crate::{Error, Result, transcript_internal::ReferenceMap};

/// Group disjoint positions by byte count, including gaps only in the indices.
fn batches(ranges: &RangeSet<usize>, limit: usize) -> Vec<RangeSet<usize>> {
    assert!(limit > 0);
    let mut batches = Vec::new();
    let mut batch = RangeSet::default();
    let mut size = 0;
    for range in ranges.iter() {
        let mut start = range.start;
        while start < range.end {
            let take = (limit - size).min(range.end - start);
            batch.union_mut(start..start + take);
            size += take;
            start += take;
            if size == limit {
                batches.push(std::mem::take(&mut batch));
                size = 0;
            }
        }
    }
    if size != 0 {
        batches.push(batch);
    }
    batches
}

pub(crate) enum Operation {
    Hash(HashAlgId),
    NoCrlf,
}

pub(crate) fn chunks(
    hashes: Vec<(Direction, RangeSet<usize>, HashAlgId)>,
    no_crlf: Option<(&RangeSet<usize>, &RangeSet<usize>)>,
    limit: usize,
) -> Result<Vec<(Direction, RangeSet<usize>, Operation)>> {
    if limit == 0 {
        return Err(Error::user().with_msg("private proof chunk size must be nonzero"));
    }
    let mut chunks: Vec<_> = hashes
        .into_iter()
        .map(|(dir, idx, alg)| (dir, idx, Operation::Hash(alg)))
        .collect();
    if let Some((sent, received)) = no_crlf {
        for (dir, ranges) in [(Direction::Sent, sent), (Direction::Received, received)] {
            chunks.extend(
                batches(ranges, limit)
                    .into_iter()
                    .map(|idx| (dir, idx, Operation::NoCrlf)),
            );
        }
    }
    Ok(chunks)
}

/// Match the existing opt-in private chunk profiler; include the cost of the
/// child VM's root binding and plaintext authentication in the elapsed time.
pub(crate) fn profile(role: &str, dir: Direction, bytes: usize, elapsed: std::time::Duration) {
    if std::env::var("TLSN_ZK_PROFILE_CHUNKS").as_deref() == Ok("1") {
        eprintln!(
            "tlsn_no_crlf role={role} direction={dir:?} bytes={bytes} elapsed_ms={}",
            elapsed.as_millis()
        );
    }
}

fn circuit(len: usize) -> Arc<Circuit> {
    let mut builder = CircuitBuilder::new();
    let mut clean = builder.get_const_one();
    for _ in 0..len {
        let bits = std::array::from_fn::<_, 8, _>(|_| builder.add_input());
        let mut equals = |value: u8| {
            let mut result = builder.get_const_one();
            for (i, bit) in bits.iter().enumerate() {
                let bit = if value & (1 << i) != 0 {
                    *bit
                } else {
                    builder.add_inv_gate(*bit)
                };
                result = builder.add_and_gate(result, bit);
            }
            result
        };
        let cr = equals(b'\r');
        let lf = equals(b'\n');
        // The two values are mutually exclusive.
        let delimiter = builder.add_xor_gate(cr, lf);
        let allowed = builder.add_inv_gate(delimiter);
        clean = builder.add_and_gate(clean, allowed);
    }
    // The VM decodes a U8. Use distinct output wires and a fixed public mask.
    for _ in 0..8 {
        let mask = builder.add_input();
        let output = builder.add_and_gate(clean, mask);
        builder.add_output(output);
    }
    Arc::new(builder.build().expect("valid delimiter circuit"))
}

pub(crate) async fn check<T: Vm<Binary> + Send + Sync>(
    ctx: &mut Context,
    vm: &mut T,
    refs: &ReferenceMap,
    idx: &RangeSet<usize>,
) -> Result<()> {
    let mask: U8 = vm.alloc().map_err(|e| Error::internal().with_source(e))?;
    vm.mark_public(mask)
        .map_err(|e| Error::internal().with_source(e))?;
    vm.assign(mask, 0xff)
        .map_err(|e| Error::internal().with_source(e))?;
    vm.commit(mask)
        .map_err(|e| Error::internal().with_source(e))?;
    // Execute one bounded circuit at a time, using only references already
    // authenticated against ciphertext under the receipt-bound traffic keys.
    for batch in batches(idx, 1024) {
        let mut call = Call::builder(circuit(batch.len()));
        for range in batch.iter() {
            for part in refs.get_chunks(range).ok_or_else(|| {
                Error::internal().with_msg("missing authenticated bytes for delimiter proof")
            })? {
                call = call.arg(part);
            }
        }
        let call = call
            .arg(mask)
            .build()
            .map_err(|e| Error::internal().with_source(e))?;
        let output: U8 = vm
            .call(call)
            .map_err(|e| Error::internal().with_source(e))?;
        let mut result = vm
            .decode(output)
            .map_err(|e| Error::internal().with_source(e))?;
        vm.execute_all(ctx)
            .await
            .map_err(|e| Error::internal().with_source(e))?;
        if result
            .try_recv()
            .map_err(|e| Error::internal().with_source(e))?
            != Some(0xff)
        {
            return Err(Error::user().with_msg("redacted bytes contain an HTTP line delimiter"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn predicate_batches_cover_gaps_and_the_last_byte() {
        let ranges = RangeSet::from([4..1004, 1020..1100]);
        assert_eq!(
            batches(&ranges, 1024),
            [
                RangeSet::from([4..1004, 1020..1044]),
                RangeSet::from(1044..1100)
            ]
        );
        assert!(batches(&RangeSet::default(), 1024).is_empty());
    }

    #[test]
    fn only_cr_and_lf_fail() {
        let c = circuit(1);
        for byte in 0..=255u8 {
            let bits = (0..8).map(|i| byte & (1 << i) != 0).chain([true; 8]);
            assert_eq!(
                c.evaluate(bits).unwrap(),
                vec![!matches!(byte, b'\r' | b'\n'); 8]
            );
        }
    }
}
