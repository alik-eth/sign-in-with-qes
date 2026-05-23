//! `circuit-tool` — regenerate the p7s zero-knowledge circuit binary asset.
//!
//! The p7s ZK circuit is authored in C++ under `vendor/longfellow-zk`;
//! the pure-Rust prover/verifier consume a pre-compiled binary asset,
//! `crates/longfellow/circuits/p7s_circuit.bin.zst`. This tool drives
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

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, anyhow};

/// zstd compression level for the committed asset. The decompressed
/// bytes — not the compressed encoding — are what consumers depend on,
/// so this only affects on-disk size.
const ZSTD_LEVEL: i32 = 19;

/// Path of the committed v16 circuit asset, relative to this crate.
fn committed_asset_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../longfellow/circuits/p7s_circuit.bin.zst")
}

/// Path of the committed 3a privacy circuit asset, relative to this
/// crate. Selected by `--privacy`.
fn privacy_committed_asset_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../longfellow/circuits/p7s_circuit_privacy.bin.zst")
}

/// Path of the committed 3b regular+adult circuit asset, relative to
/// this crate. Selected by `--adult`.
fn adult_committed_asset_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../longfellow/circuits/p7s_circuit_adult.bin.zst")
}

/// Path of the committed 3b privacy+adult circuit asset, relative to
/// this crate. Selected by `--privacy --adult`.
fn privacy_adult_committed_asset_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../longfellow/circuits/p7s_circuit_privacy_adult.bin.zst")
}

fn print_usage() {
    eprintln!(
        "circuit-tool — regenerate the p7s ZK circuit asset\n\
         \n\
         USAGE:\n    \
             cargo run -p circuit-tool -- (--out <FILE> | --in-place)\n                                          \
             [--privacy] [--adult] [--no-verify]\n\
         \n\
         OPTIONS:\n    \
             --out <FILE>   Write the regenerated .bin.zst to FILE.\n    \
             --in-place     Overwrite the committed asset for the selected\n                   \
             variant (v16 / privacy / adult / privacy+adult).\n    \
             --privacy      Regenerate the 3a PRIVACY circuit variant\n                   \
             (schema 17). With --adult, selects the 3b PRIVACY+ADULT\n                   \
             variant (schema 19). The smoke test runs the matching\n                   \
             prove + verify path.\n    \
             --adult        Regenerate the 3b REGULAR+ADULT circuit\n                   \
             variant (schema 18). With --privacy, selects the 3b\n                   \
             PRIVACY+ADULT variant (schema 19). The smoke test for\n                   \
             adult variants requires the Task 3 adult Rust host.\n    \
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
    /// Regenerate the 3a privacy circuit variant (or, with `adult`, the
    /// 3b privacy+adult variant) instead of the v16 one.
    privacy: bool,
    /// Regenerate the 3b adulthood variant — `regular+adult` on its own,
    /// or `privacy+adult` combined with `privacy`.
    adult: bool,
}

/// Parse argv. `Ok(None)` means "usage was requested, exit cleanly".
fn parse_args() -> Result<Option<Args>> {
    let mut out: Option<PathBuf> = None;
    let mut in_place = false;
    // Default: verify on iff the smoke-test feature is compiled in.
    let mut verify = cfg!(feature = "smoke-test");
    let mut privacy = false;
    let mut adult = false;
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(None),
            "--in-place" => in_place = true,
            "--privacy" => privacy = true,
            "--adult" => adult = true,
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
    Ok(Some(Args {
        output,
        verify,
        privacy,
        adult,
    }))
}

/// Compare the freshly dumped circuit against the committed asset and
/// report whether the circuit content changed. Purely informational —
/// a difference is expected and correct after any C++ circuit edit.
fn report_drift(fresh_raw: &[u8], committed: &Path) {
    match std::fs::read(committed) {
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

/// Decode the freshly dumped `hash ‖ sig` circuit pair and print each
/// circuit's `num_public_inputs` / `num_inputs` — the authoritative,
/// ground-truth dimensions straight from the serialized binary header
/// (not an estimate). Requires the `smoke-test` feature for the
/// `longfellow` circuit decoder.
#[cfg(feature = "smoke-test")]
fn report_dimensions(raw: &[u8]) {
    use longfellow::Codec;
    use longfellow::circuit::Circuit;
    use longfellow::fields::field2_128::Field2_128;
    use longfellow::fields::fieldp256::FieldP256;
    use longfellow::io::Cursor;

    let mut cursor = Cursor::new(raw);
    match Circuit::<Field2_128>::decode(&mut cursor) {
        Ok(hash) => eprintln!(
            "circuit-tool: hash circuit — num_public_inputs={}, num_inputs={}",
            hash.num_public_inputs(),
            hash.num_inputs()
        ),
        Err(e) => {
            eprintln!("circuit-tool: (hash circuit decode failed: {e})");
            return;
        }
    }
    match Circuit::<FieldP256>::decode(&mut cursor) {
        Ok(sig) => eprintln!(
            "circuit-tool: sig circuit  — num_public_inputs={}, num_inputs={}",
            sig.num_public_inputs(),
            sig.num_inputs()
        ),
        Err(e) => eprintln!("circuit-tool: (sig circuit decode failed: {e})"),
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
    let committed = match (args.privacy, args.adult) {
        (false, false) => committed_asset_path(),
        (true, false) => privacy_committed_asset_path(),
        (false, true) => adult_committed_asset_path(),
        (true, true) => privacy_adult_committed_asset_path(),
    };
    let dest = match &args.output {
        Output::File(p) => p.clone(),
        Output::InPlace => committed.clone(),
    };

    let (entry, raw) = match (args.privacy, args.adult) {
        (false, false) => ("p7s_dump_circuits", dump::dump_raw_circuit()),
        (true, false) => (
            "p7s_dump_privacy_circuits",
            dump::dump_raw_privacy_circuit(),
        ),
        (false, true) => (
            "p7s_dump_adult_circuits",
            dump::dump_raw_adult_circuit(),
        ),
        (true, true) => (
            "p7s_dump_privacy_adult_circuits",
            dump::dump_raw_privacy_adult_circuit(),
        ),
    };
    eprintln!("circuit-tool: invoking C++ {entry} ...");
    let raw = raw.context("dump circuit via FFI")?;
    eprintln!(
        "circuit-tool: raw circuit = {} bytes (hash circuit + sig circuit)",
        raw.len()
    );

    report_drift(&raw, &committed);

    #[cfg(feature = "smoke-test")]
    report_dimensions(&raw);

    if args.verify {
        #[cfg(feature = "smoke-test")]
        {
            eprintln!(
                "circuit-tool: running reload + prove/verify smoke test \
                 (slow — full ECDSA proving) ..."
            );
            match (args.privacy, args.adult) {
                (false, false) => smoke::smoke_test(&raw)
                    .context("smoke test on regenerated circuit")?,
                (true, false) => smoke::privacy_smoke_test(&raw)
                    .context("privacy smoke test on regenerated circuit")?,
                // The adult smoke paths land in 3b Task 4 (#68) once the
                // adult Rust host (#67) provides `prove_adult_with_circuit`
                // / `prove_privacy_adult_with_circuit`. Until then,
                // regenerating an adult asset must pass `--no-verify`.
                (_, true) => {
                    return Err(anyhow!(
                        "--verify on adult variants requires the 3b Task 4 (#68) \
                         smoke gate; pass --no-verify for now"
                    ));
                }
            }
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
