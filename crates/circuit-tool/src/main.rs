//! `circuit-tool` — regenerate the p7s zero-knowledge circuit binary asset.
//!
//! The p7s ZK circuit is authored in C++ under `vendor/longfellow-zk`;
//! the pure-Rust prover/verifier consume a pre-compiled binary asset,
//! `crates/longfellow/circuits/p7s_circuit_v12.bin.zst`. This tool drives
//! the vendored C++ `p7s_dump_circuits` entry over FFI, concatenates the
//! hash + signature circuits in decode order, runs a reload + prove/verify
//! smoke test, then zstd-compresses and writes the asset.
//!
//! Regenerate the asset whenever the C++ circuit changes — most notably
//! after editing the compile-time `kTrustAnchors[]` table in
//! `vendor/longfellow-zk/lib/circuits/p7s/sub/p7s_signature.h`.
//!
//! Because it builds C++ (cmake + a C++17 toolchain + libcrypto), this
//! crate is excluded from the workspace `default-members`; build/run it
//! explicitly with `cargo run -p circuit-tool -- …`.

mod dump;
#[cfg(feature = "smoke-test")]
mod smoke;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, anyhow};

/// zstd compression level for the committed asset. The decompressed
/// bytes — not the compressed encoding — are what consumers depend on,
/// so this only affects on-disk size.
const ZSTD_LEVEL: i32 = 19;

/// Path of the committed circuit asset, relative to this crate.
fn committed_asset_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../longfellow/circuits/p7s_circuit_v12.bin.zst")
}

fn print_usage() {
    eprintln!(
        "circuit-tool — regenerate the p7s ZK circuit asset\n\
         \n\
         USAGE:\n    \
             cargo run -p circuit-tool -- (--out <FILE> | --in-place) [--no-verify]\n\
         \n\
         OPTIONS:\n    \
             --out <FILE>   Write the regenerated .bin.zst to FILE.\n    \
             --in-place     Overwrite the committed asset\n                   \
             (crates/longfellow/circuits/p7s_circuit_v12.bin.zst).\n    \
             --verify       Run the reload + prove/verify smoke test\n                   \
             (default on; requires the `smoke-test` feature).\n    \
             --no-verify    Skip the smoke test (faster, but the\n                   \
             regenerated asset is then unvalidated).\n    \
             --help         Show this message."
    );
}

/// Where the regenerated asset is written.
enum Output {
    File(PathBuf),
    InPlace,
}

struct Args {
    output: Output,
    verify: bool,
}

/// Parse argv. `Ok(None)` means "usage was requested, exit cleanly".
fn parse_args() -> Result<Option<Args>> {
    let mut out: Option<PathBuf> = None;
    let mut in_place = false;
    // Default: verify on iff the smoke-test feature is compiled in.
    let mut verify = cfg!(feature = "smoke-test");
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(None),
            "--in-place" => in_place = true,
            "--verify" => verify = true,
            "--no-verify" => verify = false,
            "--out" => {
                let p = it
                    .next()
                    .ok_or_else(|| anyhow!("--out requires a <FILE> argument"))?;
                out = Some(PathBuf::from(p));
            }
            other => return Err(anyhow!("unknown argument: {other}")),
        }
    }
    let output = match (out, in_place) {
        (Some(_), true) => {
            return Err(anyhow!("--out and --in-place are mutually exclusive"));
        }
        (None, false) => {
            return Err(anyhow!("one of --out <FILE> or --in-place is required"));
        }
        (Some(p), false) => Output::File(p),
        (None, true) => Output::InPlace,
    };
    Ok(Some(Args { output, verify }))
}

/// Compare the freshly dumped circuit against the committed asset and
/// report whether the circuit content changed. Purely informational —
/// a difference is expected and correct after any C++ circuit edit.
fn report_drift(fresh_raw: &[u8]) {
    let committed = committed_asset_path();
    match std::fs::read(&committed) {
        Ok(zst) => match zstd::decode_all(zst.as_slice()) {
            Ok(committed_raw) if committed_raw == fresh_raw => {
                eprintln!(
                    "circuit-tool: regenerated circuit is byte-identical to the \
                     committed asset."
                );
            }
            Ok(committed_raw) => {
                eprintln!(
                    "circuit-tool: NOTE regenerated circuit DIFFERS from the committed \
                     asset ({} -> {} raw bytes) — expected if the C++ circuit changed.",
                    committed_raw.len(),
                    fresh_raw.len()
                );
            }
            Err(e) => eprintln!("circuit-tool: (could not decode committed asset: {e})"),
        },
        Err(e) => eprintln!(
            "circuit-tool: (committed asset at {} not read: {e})",
            committed.display()
        ),
    }
}

fn run() -> Result<()> {
    let args = match parse_args()? {
        Some(a) => a,
        None => {
            print_usage();
            return Ok(());
        }
    };
    let dest = match &args.output {
        Output::File(p) => p.clone(),
        Output::InPlace => committed_asset_path(),
    };

    eprintln!("circuit-tool: invoking C++ p7s_dump_circuits ...");
    let raw = dump::dump_raw_circuit().context("dump circuit via FFI")?;
    eprintln!(
        "circuit-tool: raw circuit = {} bytes (hash circuit + sig circuit)",
        raw.len()
    );

    report_drift(&raw);

    if args.verify {
        #[cfg(feature = "smoke-test")]
        {
            eprintln!(
                "circuit-tool: running reload + prove/verify smoke test \
                 (slow — full ECDSA proving) ..."
            );
            smoke::smoke_test(&raw).context("smoke test on regenerated circuit")?;
            eprintln!("circuit-tool: smoke test PASSED (reload + prove + verify).");
        }
        #[cfg(not(feature = "smoke-test"))]
        {
            return Err(anyhow!(
                "--verify requires the `smoke-test` feature (rebuild without \
                 --no-default-features, or pass --no-verify)"
            ));
        }
    } else {
        eprintln!("circuit-tool: smoke test SKIPPED — regenerated asset is unvalidated.");
    }

    let compressed =
        zstd::encode_all(raw.as_slice(), ZSTD_LEVEL).context("zstd-compress circuit bytes")?;
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).ok();
    }
    std::fs::write(&dest, &compressed)
        .with_context(|| format!("write circuit asset to {}", dest.display()))?;
    eprintln!(
        "circuit-tool: wrote {} ({} bytes compressed, level {ZSTD_LEVEL}).",
        dest.display(),
        compressed.len()
    );
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("circuit-tool: error: {e:#}");
            ExitCode::FAILURE
        }
    }
}
