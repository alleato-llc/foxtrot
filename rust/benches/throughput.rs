//! Throughput benchmarks for the ChaCha stream variants, Poly1305, and the AEAD.
//!
//! Run with `cargo bench`. criterion saves each run and reports the change
//! against the previous one, so this also serves as a regression guard. These
//! produce *measured* numbers on the machine that runs them; do not quote them
//! as universal figures.

use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};

use foxtrot::chacha::{self, Rounds};
use foxtrot::chacha20poly1305::{self, Variant};
use foxtrot::poly1305;

/// Stream throughput over a 64 KiB buffer: the ChaCha round variants, Poly1305,
/// and the full AEAD seal (ChaCha20 and XChaCha20). Reports bytes/second.
fn stream_throughput(c: &mut Criterion) {
    const LEN: usize = 64 * 1024;
    let mut g = c.benchmark_group("stream_throughput");
    g.throughput(Throughput::Bytes(LEN as u64));

    for (name, rounds) in [
        ("chacha8", Rounds::Eight),
        ("chacha12", Rounds::Twelve),
        ("chacha20", Rounds::Twenty),
    ] {
        g.bench_function(name, |b| {
            let mut d = vec![0u8; LEN];
            b.iter(|| chacha::apply(&[0x11; 32], 1, &[0x22; 12], rounds, black_box(&mut d)));
        });
    }

    let msg = vec![0xa5u8; LEN];
    g.bench_function("poly1305", |b| {
        b.iter(|| poly1305::mac(&[0x11; 32], black_box(&msg)));
    });

    g.bench_function("chacha20poly1305_seal", |b| {
        let mut d = vec![0u8; LEN];
        b.iter(|| {
            chacha20poly1305::seal_in_place(
                Variant::ChaCha20Poly1305,
                &[0x11; 32],
                &[0x22; 12],
                b"",
                black_box(&mut d),
            )
        });
    });

    g.bench_function("xchacha20poly1305_seal", |b| {
        let mut d = vec![0u8; LEN];
        b.iter(|| {
            chacha20poly1305::seal_in_place(
                Variant::XChaCha20Poly1305,
                &[0x11; 32],
                &[0x22; 24],
                b"",
                black_box(&mut d),
            )
        });
    });

    g.finish();
}

criterion_group!(benches, stream_throughput);
criterion_main!(benches);
