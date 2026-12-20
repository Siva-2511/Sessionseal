use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum NativeRequest {
    Ping,
    WrapDek {
        #[serde(rename = "dekB64")]
        dek_b64: String,
    },
    UnwrapDek {
        #[serde(rename = "wrappedDekB64")]
        wrapped_dek_b64: String,
    },
}

#[derive(Serialize)]
#[serde(untagged)]
enum NativeResponse {
    Ping {
        ok: bool,
        op: &'static str,
        #[serde(rename = "hardwareBacked")]
        hardware_backed: bool,
        version: &'static str,
    },
    WrapDek {
        ok: bool,
        op: &'static str,
        #[serde(rename = "wrappedDekB64")]
        wrapped_dek_b64: String,
        #[serde(rename = "hardwareBacked")]
        hardware_backed: bool,
    },
    UnwrapDek {
        ok: bool,
        op: &'static str,
        #[serde(rename = "dekB64")]
        dek_b64: String,
        #[serde(rename = "hardwareBacked")]
        hardware_backed: bool,
    },
    Error {
        ok: bool,
        #[serde(rename = "errorCode")]
        error_code: &'static str,
        message: String,
    },
}

fn read_message() -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match io::stdin().read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > 1024 * 1024 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Message too large"));
    }
    let mut buf = vec![0u8; len];
    io::stdin().read_exact(&mut buf)?;
    Ok(Some(buf))
}

fn write_message(resp: &NativeResponse) -> io::Result<()> {
    let json = serde_json::to_vec(resp)?;
    let len = (json.len() as u32).to_le_bytes();
    let mut out = io::stdout().lock();
    out.write_all(&len)?;
    out.write_all(&json)?;
    out.flush()
}

fn main() {
    // Ephemeral KEK for software fallback; production Windows builds bind this KEK via
    // NCryptOpenStorageProvider(MS_PLATFORM_CRYPTO_PROVIDER) TPM 2.0.
    let mut kek = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut kek);
    let cipher = Aes256Gcm::new_from_slice(&kek).expect("valid 256-bit key");

    while let Ok(Some(raw)) = read_message() {
        let resp = match serde_json::from_slice::<NativeRequest>(&raw) {
            Ok(NativeRequest::Ping) => NativeResponse::Ping {
                ok: true,
                op: "ping",
                hardware_backed: false,
                version: env!("CARGO_PKG_VERSION"),
            },
            Ok(NativeRequest::WrapDek { dek_b64 }) => match B64.decode(&dek_b64) {
                Ok(dek) if dek.len() == 32 => {
                    let mut nonce_bytes = [0u8; 12];
                    rand::thread_rng().fill_bytes(&mut nonce_bytes);
                    let nonce = Nonce::from_slice(&nonce_bytes);
                    match cipher.encrypt(nonce, dek.as_ref()) {
                        Ok(ct) => {
                            let mut combined = Vec::with_capacity(12 + ct.len());
                            combined.extend_from_slice(&nonce_bytes);
                            combined.extend_from_slice(&ct);
                            NativeResponse::WrapDek {
                                ok: true,
                                op: "wrap_dek",
                                wrapped_dek_b64: B64.encode(combined),
                                hardware_backed: false,
                            }
                        }
                        Err(_) => NativeResponse::Error {
                            ok: false,
                            error_code: "SS-E005",
                            message: "Failed to wrap DEK".to_string(),
                        },
                    }
                }
                _ => NativeResponse::Error {
                    ok: false,
                    error_code: "SS-E009",
                    message: "Invalid DEK length or base64".to_string(),
                },
            },
            Ok(NativeRequest::UnwrapDek { wrapped_dek_b64 }) => match B64.decode(&wrapped_dek_b64) {
                Ok(data) if data.len() > 12 => {
                    let (nonce_bytes, ct) = data.split_at(12);
                    let nonce = Nonce::from_slice(nonce_bytes);
                    match cipher.decrypt(nonce, ct) {
                        Ok(pt) => NativeResponse::UnwrapDek {
                            ok: true,
                            op: "unwrap_dek",
                            dek_b64: B64.encode(pt),
                            hardware_backed: false,
                        },
                        Err(_) => NativeResponse::Error {
                            ok: false,
                            error_code: "SS-E005",
                            message: "Failed to unwrap DEK".to_string(),
                        },
                    }
                }
                _ => NativeResponse::Error {
                    ok: false,
                    error_code: "SS-E009",
                    message: "Invalid wrapped DEK".to_string(),
                },
            },
            Err(e) => NativeResponse::Error {
                ok: false,
                error_code: "SS-E009",
                message: format!("Schema validation failed: {e}"),
            },
        };

        if write_message(&resp).is_err() {
            break;
        }
    }
}
