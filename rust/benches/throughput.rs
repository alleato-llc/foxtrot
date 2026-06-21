//! Throughput benchmarks for ChaCha20, Poly1305, and the ChaCha20-Poly1305 AEAD.
//!
//! Run with `cargo bench`. criterion saves each run and reports the change
//! against the previous one, so this also serves as a regression guard. These
//! produce *measured* numbers on the machine that runs them; do not quote them
//! as universal figures.

use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};

use foxtrot::{chacha, chacha20poly1305, poly1305};

/// Stream throughput over a 64 KiB buffer (ChaCha20 keystream, Poly1305 MAC, and
/// the full AEAD seal). The group reports bytes/second.
fn stream_throughput(c: &mut Criterion) {
    const LEN: usize = 64 * 1024;
    let mut g = c.benchmark_group("stream_throughput");
    g.throughput(Throughput::Bytes(LEN as u64));

    g.bench_function("chacha20", |b| {
        let mut d = vec![0u8; LEN];
        b.iter(|| chacha::apply(&[0x11; 32], 1, &[0x22; 12], black_box(&mut d)));
    });

    let msg = vec![0xa5u8; LEN];
    g.bench_function("poly1305", |b| {
        b.iter(|| poly1305::mac(&[0x11; 32], black_box(&msg)));
    });

    g.bench_function("chacha20poly1305_seal", |b| {
        let mut d = vec![0u8; LEN];
        b.iter(|| chacha20poly1305::seal_in_place(&[0x11; 32], &[0x22; 12], b"", black_box(&mut d)));
    });

    g.finish();
}

criterion_group!(benches, stream_throughput);
criterion_main!(benches);
