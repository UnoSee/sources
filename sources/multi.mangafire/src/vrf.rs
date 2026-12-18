// Request signing and response decryption used by the mangafire.to v2 api.
//
// Requests carry `vrf=utl.<window>.<mac>`, where `window` is the current unix time divided
// into 10 minute buckets (base36) and `mac` is the first 12 bytes of
// HMAC-SHA256(window + "\n" + path_and_query), base64url encoded.
//
// Responses with the `x-enc: 1` header are a 12 byte nonce followed by AES-256-GCM
// ciphertext; the plaintext is raw-deflate compressed JSON.
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
use aidoku::{
	Result,
	alloc::{String, Vec},
	imports::std::current_date,
	prelude::*,
};
use base64::{
	Engine as _,
	engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use hmac::{Hmac, Mac};
use sha2::Sha256;

const HMAC_KEY: &str = "CUoPicmCTcHDmGfeWtN2wBc/T0hVTTvtgIcy3nATLpY=";
const AES_KEY: &str = "tgzq6LAD+dLkTijNlryQsEHGdbBaIGK7rUYDLuJ4Psc=";
const WINDOW_SECONDS: i64 = 600;
const MAC_LEN: usize = 12;
const NONCE_LEN: usize = 12;

fn to_base36(mut value: u64) -> String {
	const DIGITS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
	if value == 0 {
		return "0".into();
	}
	let mut out = Vec::new();
	while value > 0 {
		out.push(DIGITS[(value % 36) as usize]);
		value /= 36;
	}
	out.reverse();
	String::from_utf8(out).unwrap_or_default()
}

/// Signs a request path (including `/api/v2` and the query string) for the given unix time.
pub fn sign_at(path: &str, timestamp: i64) -> String {
	let window = to_base36((timestamp.max(0) / WINDOW_SECONDS) as u64);
	let key = STANDARD.decode(HMAC_KEY).expect("valid hmac key");
	let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).expect("hmac accepts any key length");
	mac.update(window.as_bytes());
	mac.update(b"\n");
	mac.update(path.as_bytes());
	let digest = mac.finalize().into_bytes();
	format!(
		"utl.{window}.{}",
		URL_SAFE_NO_PAD.encode(&digest[..MAC_LEN])
	)
}

/// Signs a request path for the current time.
pub fn sign(path: &str) -> String {
	sign_at(path, current_date())
}

/// Decrypts and inflates an encrypted api response body.
pub fn decrypt(data: &[u8]) -> Result<Vec<u8>> {
	if data.len() <= NONCE_LEN {
		bail!("Encrypted response is too short");
	}
	let key = STANDARD.decode(AES_KEY).expect("valid aes key");
	let cipher = Aes256Gcm::new_from_slice(&key).expect("aes key is 32 bytes");
	let (nonce, ciphertext) = data.split_at(NONCE_LEN);
	let compressed = cipher
		.decrypt(Nonce::from_slice(nonce), ciphertext)
		.map_err(|_| error!("Failed to decrypt response"))?;
	miniz_oxide::inflate::decompress_to_vec(&compressed)
		.map_err(|_| error!("Failed to decompress response"))
}

#[cfg(test)]
mod tests {
	use super::*;
	use aidoku_test::aidoku_test;

	#[aidoku_test]
	fn base36() {
		assert_eq!(to_base36(0), "0");
		assert_eq!(to_base36(2995888), "1s7n4");
	}

	#[aidoku_test]
	fn signs_titles_query() {
		// value produced by the website for the same path and time window
		assert_eq!(
			sign_at("/api/v2/titles?page=5&limit=30&sort=hot", 1797532869),
			"utl.1s7n4.Mb-a2v0OWo30Zcht"
		);
	}

	#[aidoku_test]
	fn decrypts_response() {
		// encrypted body of an unauthenticated `/api/v2/me` response
		let body = STANDARD
			.decode("gt/teoqAid2fiutL/ey3f1XRaIo/yvLBhDRYcwtNakmJgu1I9ri6nnKCrw==")
			.unwrap();
		assert_eq!(decrypt(&body).unwrap(), b"{\"data\":null}");
	}
}
