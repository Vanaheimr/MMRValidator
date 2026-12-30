//! Independent Rust/WebAssembly second-opinion verifier for `MMRValidator`.
//!
//! Uses `vanaheimr-mmr` (pure Rust, zero `unsafe` in library) compiled to
//! `wasm32-unknown-unknown` to independently verify `VHRPRF01` proofs,
//! `VHRSGN01` / `VHRHYB01` signed snapshots, RFC 3161 timestamps, RFC 4998
//! Evidence Records, and `SecureLog` binary files alongside the TypeScript
//! implementation.

use serde::Deserialize;
use serde_json::{Value, json};
use vanaheimr_mmr::core::frame_format::{DefaultFrameFormat, FrameFormat};
use vanaheimr_mmr::core::hasher::{MmrHasher, Sha256MmrHasher, fixed_time_eq};
use vanaheimr_mmr::core::mmr::MerkleMountainRange;
use vanaheimr_mmr::core::position::MmrPosition;
use vanaheimr_mmr::core::proofs::{MmrConsistencyProof, MmrInclusionProof};
use vanaheimr_mmr::core::store::{InMemoryMmrStore, MmrStore};
use vanaheimr_mmr::signing::algorithm::SignatureAlgorithm;
use vanaheimr_mmr::signing::asn1::parse_pem_blocks;
use vanaheimr_mmr::signing::ers::{ErsVerifyOptions, EvidenceRecord};
use vanaheimr_mmr::signing::local_signer::SoftwareLocalVerifier;
use vanaheimr_mmr::signing::rfc3161::Rfc3161TimestampClient;
use vanaheimr_mmr::signing::signed_snapshot::SignedSnapshot;
use vanaheimr_mmr::signing::snapshot_verifier::{SnapshotVerifier, VerifyOptions};

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum Request {
    Proof {
        #[serde(rename = "proofJson")]
        proof_json: String,
        #[serde(rename = "rootOverride")]
        root_override: Option<String>,
        #[serde(rename = "oldRootOverride")]
        old_root_override: Option<String>,
        #[serde(rename = "newRootOverride")]
        new_root_override: Option<String>,
    },
    Snapshot {
        #[serde(rename = "snapshotHex")]
        snapshot_hex: String,
        #[serde(rename = "publicKeyPem")]
        public_key_pem: Option<String>,
        #[serde(rename = "signerTrustPem")]
        signer_trust_pem: Option<String>,
        #[serde(rename = "tsaTrustPem")]
        tsa_trust_pem: Option<String>,
        #[serde(rename = "ersHex")]
        ers_hex: Option<String>,
    },
    Log {
        #[serde(rename = "mmrDatHex")]
        mmr_dat_hex: String,
        #[serde(rename = "logDatHex")]
        log_dat_hex: String,
        #[serde(rename = "logIdxHex")]
        log_idx_hex: String,
        #[serde(rename = "producersIdxHex")]
        producers_idx_hex: Option<String>,
    },
}

fn decode_hex_vec(s: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    hex::decode(cleaned).map_err(|e| format!("Invalid hex: {e}"))
}

fn decode_hex_list(val: Option<&Value>) -> Result<Vec<Vec<u8>>, String> {
    let Some(arr) = val.and_then(|v| v.as_array()) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| "Expected hex string in array".to_string())?;
        out.push(decode_hex_vec(s)?);
    }
    Ok(out)
}

fn parse_trust_anchors(pem: &str) -> Result<Vec<Vec<u8>>, String> {
    let blocks = parse_pem_blocks(pem).map_err(|e| format!("{e}"))?;
    Ok(blocks
        .into_iter()
        .filter(|(label, _)| label == "CERTIFICATE")
        .map(|(_, der)| der)
        .collect())
}

fn handle_proof(
    proof_json: &str,
    root_override: Option<&str>,
    old_root_override: Option<&str>,
    new_root_override: Option<&str>,
) -> Value {
    let raw: Value = match serde_json::from_str(proof_json) {
        Ok(v) => v,
        Err(e) => {
            return json!({
                "ok": false,
                "verified": false,
                "error": format!("Invalid JSON: {e}")
            });
        }
    };

    let format = raw.get("Format").and_then(|v| v.as_str()).unwrap_or("");
    let ptype = raw.get("Type").and_then(|v| v.as_str()).unwrap_or("");
    if format != "VHRPRF01" {
        return json!({
            "ok": false,
            "verified": false,
            "type": ptype,
            "error": format!("Unsupported proof Format \"{format}\"")
        });
    }

    let hasher = Sha256MmrHasher;
    match ptype {
        "inclusion" => {
            let leaf_index = raw.get("LeafIndex").and_then(|v| v.as_i64()).unwrap_or(-1);
            let leaf_pos = raw
                .get("LeafPosition")
                .and_then(|v| v.as_i64())
                .unwrap_or(-1);
            let mmr_size = raw.get("MmrSize").and_then(|v| v.as_i64()).unwrap_or(-1);
            let peak_index = raw.get("PeakIndex").and_then(|v| v.as_u64()).unwrap_or(0) as usize;

            let leaf_hash = match raw
                .get("LeafHash")
                .and_then(|v| v.as_str())
                .map(decode_hex_vec)
            {
                Some(Ok(b)) => b,
                _ => {
                    return json!({ "ok": false, "verified": false, "type": "inclusion", "error": "Invalid LeafHash" });
                }
            };
            let root_str = root_override
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| raw.get("Root").and_then(|v| v.as_str()))
                .unwrap_or("");
            let expected_root = match decode_hex_vec(root_str) {
                Ok(b) => b,
                Err(e) => {
                    return json!({ "ok": false, "verified": false, "type": "inclusion", "error": e });
                }
            };
            let path = match decode_hex_list(raw.get("Path")) {
                Ok(v) => v,
                Err(e) => {
                    return json!({ "ok": false, "verified": false, "type": "inclusion", "error": e });
                }
            };
            let peaks = match decode_hex_list(raw.get("Peaks")) {
                Ok(v) => v,
                Err(e) => {
                    return json!({ "ok": false, "verified": false, "type": "inclusion", "error": e });
                }
            };

            let proof = MmrInclusionProof {
                leaf_index,
                leaf_position: leaf_pos,
                mmr_size,
                leaf_hash,
                path,
                peaks,
                peak_index,
            };
            let verified =
                MerkleMountainRange::verify_inclusion_proof(&hasher, &proof, &expected_root);
            json!({
                "ok": true,
                "verified": verified,
                "type": "inclusion",
                "leafIndex": leaf_index,
                "leafPosition": leaf_pos,
                "mmrSize": mmr_size,
                "expectedRoot": hex::encode_upper(&expected_root)
            })
        }
        "consistency" => {
            let old_size = raw.get("OldSize").and_then(|v| v.as_i64()).unwrap_or(-1);
            let new_size = raw.get("NewSize").and_then(|v| v.as_i64()).unwrap_or(-1);

            let old_root_str = old_root_override
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| raw.get("OldRoot").and_then(|v| v.as_str()))
                .unwrap_or("");
            let new_root_str = new_root_override
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| root_override.map(str::trim).filter(|s| !s.is_empty()))
                .or_else(|| raw.get("NewRoot").and_then(|v| v.as_str()))
                .unwrap_or("");

            let old_root = match decode_hex_vec(old_root_str) {
                Ok(b) => b,
                Err(e) => {
                    return json!({ "ok": false, "verified": false, "type": "consistency", "error": e });
                }
            };
            let new_root = match decode_hex_vec(new_root_str) {
                Ok(b) => b,
                Err(e) => {
                    return json!({ "ok": false, "verified": false, "type": "consistency", "error": e });
                }
            };
            let old_peaks = match decode_hex_list(raw.get("OldPeaks")) {
                Ok(v) => v,
                Err(e) => {
                    return json!({ "ok": false, "verified": false, "type": "consistency", "error": e });
                }
            };
            let new_peaks = match decode_hex_list(raw.get("NewPeaks")) {
                Ok(v) => v,
                Err(e) => {
                    return json!({ "ok": false, "verified": false, "type": "consistency", "error": e });
                }
            };
            let climb_hashes = match decode_hex_list(raw.get("ClimbHashes")) {
                Ok(v) => v,
                Err(e) => {
                    return json!({ "ok": false, "verified": false, "type": "consistency", "error": e });
                }
            };

            let proof = MmrConsistencyProof {
                old_size,
                new_size,
                old_peaks,
                new_peaks,
                climb_hashes,
            };
            let verified = MerkleMountainRange::verify_consistency_proof(
                &hasher, &proof, &old_root, &new_root,
            );
            json!({
                "ok": true,
                "verified": verified,
                "type": "consistency",
                "oldSize": old_size,
                "newSize": new_size,
                "oldRoot": hex::encode_upper(&old_root),
                "newRoot": hex::encode_upper(&new_root)
            })
        }
        other => json!({
            "ok": false,
            "verified": false,
            "type": other,
            "error": format!("Unknown proof Type \"{other}\"")
        }),
    }
}

fn handle_snapshot(
    snapshot_hex: &str,
    public_key_pem: Option<&str>,
    signer_trust_pem: Option<&str>,
    tsa_trust_pem: Option<&str>,
    ers_hex: Option<&str>,
) -> Value {
    let snap_bytes = match decode_hex_vec(snapshot_hex) {
        Ok(b) => b,
        Err(e) => return json!({ "ok": false, "parsed": false, "overallValid": false, "error": e }),
    };

    let signed = match SignedSnapshot::parse(&snap_bytes) {
        Ok(s) => s,
        Err(e) => {
            return json!({
                "ok": false,
                "parsed": false,
                "overallValid": false,
                "error": format!("{e}")
            });
        }
    };

    let record_bytes = match signed.record_bytes() {
        Ok(b) => b,
        Err(e) => {
            return json!({
                "ok": false,
                "parsed": false,
                "overallValid": false,
                "error": format!("{e}")
            });
        }
    };

    let alg_name = SignatureAlgorithm::from_oid(&signed.local_signature_algorithm_oid)
        .map(|a| a.canonical_name().to_string())
        .unwrap_or_else(|| signed.local_signature_algorithm_oid.clone());

    let mut warnings: Vec<String> = Vec::new();
    let tsa_anchors = match tsa_trust_pem.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pem) => match parse_trust_anchors(pem) {
            Ok(a) => a,
            Err(e) => {
                warnings.push(format!("TSA trust PEM error: {e}"));
                Vec::new()
            }
        },
        None => Vec::new(),
    };
    let signer_anchors = match signer_trust_pem.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pem) => match parse_trust_anchors(pem) {
            Ok(a) => a,
            Err(e) => {
                warnings.push(format!("Signer trust PEM error: {e}"));
                Vec::new()
            }
        },
        None => Vec::new(),
    };

    let mut local_sig_valid: Option<bool> = None;
    let mut overall_valid: Option<bool> = None;
    let mut rfc3161_valid: Option<bool> = None;
    let mut signer_cert_trusted: Option<bool> = None;

    if let Some(pub_pem) = public_key_pem.map(str::trim).filter(|s| !s.is_empty()) {
        match SoftwareLocalVerifier::from_spki_pem(
            pub_pem,
            Some(signed.local_signature_algorithm_oid.as_str()),
        ) {
            Ok(verifier) => {
                let opts = VerifyOptions {
                    tsa_hash_algorithm: None,
                    tsa_trust_anchors_der: tsa_anchors.clone(),
                    tsa_extra_candidates_der: Vec::new(),
                    signer_trust_anchors_der: signer_anchors.clone(),
                    signer_extra_candidates_der: Vec::new(),
                    check_revocation: false,
                };
                let res = SnapshotVerifier::verify(&signed, &verifier, &opts);
                local_sig_valid = Some(res.local_signature_valid);
                overall_valid = Some(res.overall_valid());
                rfc3161_valid = res.rfc3161_token_present.then_some(res.rfc3161_token_valid);
                signer_cert_trusted = if res.signer_certificate_present {
                    if signer_anchors.is_empty() {
                        None
                    } else {
                        Some(res.signer_certificate_trusted)
                    }
                } else {
                    None
                };
                warnings.extend(res.warnings);
            }
            Err(e) => {
                local_sig_valid = Some(false);
                overall_valid = Some(false);
                warnings.push(format!("Public key / verifier error: {e}"));
            }
        }
    } else if let Some(ref token) = signed.rfc3161_token {
        let anchors_opt = (!tsa_anchors.is_empty()).then_some(tsa_anchors.as_slice());
        let tok_res =
            Rfc3161TimestampClient::verify_token(token, &record_bytes, None, anchors_opt, None);
        rfc3161_valid = Some(tok_res.valid);
        warnings.extend(tok_res.warnings);
    }

    let mut ers_valid: Option<bool> = None;
    let mut ers_chain_count: usize = 0;
    let mut ers_ats_count: usize = 0;

    if let Some(ehex) = ers_hex.map(str::trim).filter(|s| !s.is_empty()) {
        match decode_hex_vec(ehex)
            .and_then(|der| EvidenceRecord::decode(&der).map_err(|e| format!("{e}")))
        {
            Ok(er) => {
                ers_chain_count = er.chains().len();
                let opts = ErsVerifyOptions {
                    trust_anchors_der: tsa_anchors,
                    extra_candidates_der: Vec::new(),
                    check_revocation: false,
                };
                let (valid, details) = er.verify(&record_bytes, &opts);
                ers_valid = Some(valid);
                ers_ats_count = details.len();
                for d in details {
                    warnings.extend(d.warnings);
                }
                if !valid {
                    overall_valid = Some(false);
                }
            }
            Err(e) => {
                ers_valid = Some(false);
                overall_valid = Some(false);
                warnings.push(format!("ERS decode error: {e}"));
            }
        }
    }

    json!({
        "ok": true,
        "parsed": true,
        "overallValid": overall_valid,
        "algorithmOid": signed.local_signature_algorithm_oid,
        "algorithmName": alg_name,
        "mmrSize": signed.record.mmr_size.to_string(),
        "leafCount": signed.record.leaf_count.to_string(),
        "rootHex": hex::encode_upper(&signed.record.root),
        "signerId": signed.record.signer_id,
        "localSignatureValid": local_sig_valid,
        "rfc3161Present": signed.rfc3161_token.is_some(),
        "rfc3161Valid": rfc3161_valid,
        "signerCertPresent": signed.signer_certificate_der.is_some(),
        "signerCertificateTrusted": signer_cert_trusted,
        "ersPresent": ers_valid.is_some(),
        "ersValid": ers_valid,
        "ersChainCount": ers_chain_count,
        "ersAtsCount": ers_ats_count,
        "warnings": warnings
    })
}

fn handle_log(
    mmr_dat_hex: &str,
    log_dat_hex: &str,
    log_idx_hex: &str,
    _producers_idx_hex: Option<&str>,
) -> Value {
    let mmr_dat = match decode_hex_vec(mmr_dat_hex) {
        Ok(b) => b,
        Err(e) => return json!({ "ok": false, "verified": false, "error": e }),
    };
    let log_dat = match decode_hex_vec(log_dat_hex) {
        Ok(b) => b,
        Err(e) => return json!({ "ok": false, "verified": false, "error": e }),
    };
    let log_idx = match decode_hex_vec(log_idx_hex) {
        Ok(b) => b,
        Err(e) => return json!({ "ok": false, "verified": false, "error": e }),
    };

    if mmr_dat.len() < 16 || &mmr_dat[0..8] != b"VHRMMR01" {
        return json!({ "ok": false, "verified": false, "error": "Invalid mmr.dat magic header" });
    }
    let version = u32::from_be_bytes([mmr_dat[8], mmr_dat[9], mmr_dat[10], mmr_dat[11]]);
    let hash_size = u32::from_be_bytes([mmr_dat[12], mmr_dat[13], mmr_dat[14], mmr_dat[15]]);
    if version != 1 || hash_size != 32 {
        return json!({ "ok": false, "verified": false, "error": "Unsupported mmr.dat version or hashSize" });
    }

    let mut warnings: Vec<String> = Vec::new();
    let data_bytes = mmr_dat.len() - 16;
    if data_bytes % 32 != 0 {
        warnings.push(format!(
            "mmr.dat trailing partial bytes: {}",
            data_bytes % 32
        ));
    }
    let mmr_size = (data_bytes / 32) as i64;
    let store = match InMemoryMmrStore::new(32) {
        Ok(s) => s,
        Err(e) => return json!({ "ok": false, "verified": false, "error": format!("{e}") }),
    };
    for pos in 1..=mmr_size {
        let off = 16 + ((pos - 1) as usize) * 32;
        if let Err(e) = store.append(&mmr_dat[off..off + 32]) {
            return json!({ "ok": false, "verified": false, "error": format!("{e}") });
        }
    }

    let hasher = std::sync::Arc::new(Sha256MmrHasher);
    let mmr = match MerkleMountainRange::new(Box::new(store), hasher.clone()) {
        Ok(m) => m,
        Err(e) => return json!({ "ok": false, "verified": false, "error": format!("{e}") }),
    };
    let internal_ok = mmr.verify_internal_consistency().unwrap_or(false);
    if !internal_ok {
        warnings.push("MMR internal node hash consistency failed".into());
    }
    let root_hex = match mmr.compute_root() {
        Ok(r) => hex::encode_upper(r),
        Err(e) => return json!({ "ok": false, "verified": false, "error": format!("{e}") }),
    };
    let leaf_count = mmr.leaf_count();

    let first_frame_offset: usize = if log_dat.len() >= 16 && &log_dat[0..8] == b"VHRLOG01" {
        16
    } else {
        0
    };
    if log_idx.len() % 8 != 0 {
        warnings.push(format!("log.idx length {} not multiple of 8", log_idx.len()));
    }
    let idx_count = (log_idx.len() / 8) as i64;
    if idx_count != leaf_count {
        warnings.push(format!(
            "log.idx count ({idx_count}) != MMR leaf count ({leaf_count})"
        ));
    }

    let fmt = DefaultFrameFormat;
    let hdr_size = fmt.header_size();
    let check_count = idx_count.min(leaf_count);
    let mut failed: i64 = 0;

    for i in 0..check_count {
        let off_idx = (i as usize) * 8;
        let offset = i64::from_be_bytes([
            log_idx[off_idx],
            log_idx[off_idx + 1],
            log_idx[off_idx + 2],
            log_idx[off_idx + 3],
            log_idx[off_idx + 4],
            log_idx[off_idx + 5],
            log_idx[off_idx + 6],
            log_idx[off_idx + 7],
        ]);
        if offset < first_frame_offset as i64 || (offset as usize) + hdr_size > log_dat.len() {
            failed += 1;
            continue;
        }
        let uoff = offset as usize;
        let Ok((_, payload_len)) = fmt.decode_header(&log_dat[uoff..uoff + hdr_size]) else {
            failed += 1;
            continue;
        };
        if payload_len < 0 || uoff + hdr_size + (payload_len as usize) > log_dat.len() {
            failed += 1;
            continue;
        }
        let frame = &log_dat[uoff..uoff + hdr_size + (payload_len as usize)];
        let Ok(leaf_pos) = MmrPosition::leaf_index_to_position(i) else {
            failed += 1;
            continue;
        };
        let computed = hasher.hash_leaf(leaf_pos, frame);
        let stored_off = 16 + ((leaf_pos - 1) as usize) * 32;
        if stored_off + 32 > mmr_dat.len()
            || !fixed_time_eq(&computed, &mmr_dat[stored_off..stored_off + 32])
        {
            failed += 1;
        }
    }

    let verified = internal_ok && failed == 0 && warnings.is_empty() && idx_count == leaf_count;
    json!({
        "ok": true,
        "verified": verified,
        "mmrSize": mmr_size,
        "leafCount": leaf_count,
        "rootHex": root_hex,
        "internalConsistency": internal_ok,
        "entriesChecked": check_count,
        "entriesFailed": failed,
        "warnings": warnings
    })
}

fn dispatch(input: &[u8]) -> Value {
    let req: Request = match serde_json::from_slice(input) {
        Ok(r) => r,
        Err(e) => return json!({ "ok": false, "error": format!("Bad request JSON: {e}") }),
    };
    match req {
        Request::Proof {
            proof_json,
            root_override,
            old_root_override,
            new_root_override,
        } => handle_proof(
            &proof_json,
            root_override.as_deref(),
            old_root_override.as_deref(),
            new_root_override.as_deref(),
        ),
        Request::Snapshot {
            snapshot_hex,
            public_key_pem,
            signer_trust_pem,
            tsa_trust_pem,
            ers_hex,
        } => handle_snapshot(
            &snapshot_hex,
            public_key_pem.as_deref(),
            signer_trust_pem.as_deref(),
            tsa_trust_pem.as_deref(),
            ers_hex.as_deref(),
        ),
        Request::Log {
            mmr_dat_hex,
            log_dat_hex,
            log_idx_hex,
            producers_idx_hex,
        } => handle_log(
            &mmr_dat_hex,
            &log_dat_hex,
            &log_idx_hex,
            producers_idx_hex.as_deref(),
        ),
    }
}

/// Allocates a buffer in WASM linear memory for a single request.
/// Each verification uses a fresh WebAssembly.Instance so memory is reclaimed on drop.
#[unsafe(no_mangle)]
pub extern "C" fn alloc(length: usize) -> *mut u8 {
    Box::leak(vec![0u8; length].into_boxed_slice()).as_mut_ptr()
}

/// Runs a JSON verification request and returns `(ptr << 32) | len` of the UTF-8 JSON response.
///
/// # Safety
/// `address` must have been allocated by `alloc(length)` in the same instance.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn check(address: *const u8, length: usize) -> u64 {
    let input = unsafe { std::slice::from_raw_parts(address, length) };
    let text = dispatch(input).to_string();
    let bytes = Box::leak(text.into_bytes().into_boxed_slice());
    ((bytes.as_ptr() as u64) << 32) | (bytes.len() as u64)
}

/// Verification-only module: never needs randomness.
#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(
    _dest: *mut u8,
    _len: usize,
) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}
