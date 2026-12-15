use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{debug, info_span};

pub const DELEGATION_HEADER: &str = "X-Sentinel-Delegation";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DelegationError {
    #[error("{0}")]
    InvalidInput(String),
    #[error("Malformed X-Sentinel-Delegation token")]
    MalformedToken,
    #[error("Invalid X-Sentinel-Delegation HMAC-SHA256 signature")]
    InvalidSignature,
    #[error("X-Sentinel-Delegation token has expired")]
    Expired,
    #[error("Delegation depth {depth} exceeds max_depth {max_depth}")]
    DepthExceeded { depth: u32, max_depth: u32 },
    #[error("Agent invocation loop detected: '{0}' already exists in agent_chain")]
    CycleDetected(String),
    #[error("Missing X-Sentinel-Delegation header")]
    MissingHeader,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DelegationChain {
    pub root_principal: String,
    pub origin_role: String,
    pub tenant_id: String,
    pub workflow_id: String,
    pub delegation_depth: u32,
    pub max_depth: u32,
    pub agent_chain: Vec<String>,
    pub allowed_scopes: Vec<String>,
    pub hitl_approved: bool,
    pub expires_at_unix: i64,
}

impl DelegationChain {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        root_principal: impl Into<String>,
        origin_role: impl Into<String>,
        tenant_id: impl Into<String>,
        workflow_id: impl Into<String>,
        allowed_scopes: Vec<String>,
        max_depth: u32,
        ttl_seconds: i64,
        hitl_approved: bool,
    ) -> Result<Self, DelegationError> {
        let root = root_principal.into().trim().to_string();
        if root.is_empty() {
            return Err(DelegationError::InvalidInput("root_principal is required".into()));
        }
        if max_depth < 1 {
            return Err(DelegationError::InvalidInput("max_depth must be >= 1".into()));
        }
        let scopes = if allowed_scopes.is_empty() {
            vec![
                "order_work".into(),
                "get_update".into(),
                "check_completion".into(),
                "invoke_tool".into(),
            ]
        } else {
            allowed_scopes
        };
        Ok(Self {
            root_principal: root,
            origin_role: origin_role.into().trim().to_string(),
            tenant_id: tenant_id.into().trim().to_string(),
            workflow_id: workflow_id.into().trim().to_string(),
            delegation_depth: 0,
            max_depth,
            agent_chain: Vec::new(),
            allowed_scopes: scopes,
            hitl_approved,
            expires_at_unix: now_unix() + ttl_seconds.max(30),
        })
    }

    pub fn next_hop(
        &self,
        calling_agent_id: &str,
        attenuate_scopes: Option<&[String]>,
        hitl_approved: Option<bool>,
    ) -> Result<Self, DelegationError> {
        let agent = calling_agent_id.trim();
        if agent.is_empty() {
            return Err(DelegationError::InvalidInput("calling_agent_id is required".into()));
        }
        if self.agent_chain.iter().any(|a| a == agent) {
            return Err(DelegationError::CycleDetected(agent.to_string()));
        }
        let next_depth = self.delegation_depth.saturating_add(1);
        if next_depth > self.max_depth {
            return Err(DelegationError::DepthExceeded {
                depth: next_depth,
                max_depth: self.max_depth,
            });
        }
        let next_scopes = match attenuate_scopes {
            Some(req) => self
                .allowed_scopes
                .iter()
                .filter(|s| req.iter().any(|r| r == *s))
                .cloned()
                .collect(),
            None => self.allowed_scopes.clone(),
        };
        let mut next_chain = self.agent_chain.clone();
        next_chain.push(agent.to_string());
        Ok(Self {
            root_principal: self.root_principal.clone(),
            origin_role: self.origin_role.clone(),
            tenant_id: self.tenant_id.clone(),
            workflow_id: self.workflow_id.clone(),
            delegation_depth: next_depth,
            max_depth: self.max_depth,
            agent_chain: next_chain,
            allowed_scopes: next_scopes,
            hitl_approved: match hitl_approved {
                Some(v) => self.hitl_approved || v,
                None => self.hitl_approved,
            },
            expires_at_unix: self.expires_at_unix,
        })
    }

    pub fn sign(&self, secret: &[u8]) -> Result<String, DelegationError> {
        let json_bytes = serde_json::to_vec(self).map_err(|_| DelegationError::MalformedToken)?;
        let payload_b64 = b64url_encode(&json_bytes);
        let sig = hmac_sha256(secret, payload_b64.as_bytes());
        Ok(format!("{payload_b64}.{}", b64url_encode(&sig)))
    }

    pub fn to_headers(&self, secret: &[u8]) -> Result<HashMap<String, String>, DelegationError> {
        let mut map = HashMap::new();
        map.insert(DELEGATION_HEADER.to_string(), self.sign(secret)?);
        Ok(map)
    }

    pub fn verify(token: &str, secret: &[u8]) -> Result<Self, DelegationError> {
        Self::verify_at(token, secret, now_unix())
    }

    pub fn verify_at(token: &str, secret: &[u8], now: i64) -> Result<Self, DelegationError> {
        let _span = info_span!("sentinel.sdk.delegation.verify").entered();
        let (payload_b64, sig_b64) = token
            .trim()
            .split_once('.')
            .ok_or(DelegationError::MalformedToken)?;
        let provided = b64url_decode(sig_b64).ok_or(DelegationError::MalformedToken)?;
        let expected = hmac_sha256(secret, payload_b64.as_bytes());
        if !constant_time_eq(&provided, &expected) {
            return Err(DelegationError::InvalidSignature);
        }
        let payload_bytes = b64url_decode(payload_b64).ok_or(DelegationError::MalformedToken)?;
        let parsed: Self =
            serde_json::from_slice(&payload_bytes).map_err(|_| DelegationError::MalformedToken)?;
        if parsed.expires_at_unix > 0 && now > parsed.expires_at_unix {
            return Err(DelegationError::Expired);
        }
        if parsed.delegation_depth > parsed.max_depth {
            return Err(DelegationError::DepthExceeded {
                depth: parsed.delegation_depth,
                max_depth: parsed.max_depth,
            });
        }
        debug!(
            sentinel.delegation.depth = parsed.delegation_depth,
            sentinel.delegation.root_principal = %parsed.root_principal,
            sentinel.delegation.workflow_id = %parsed.workflow_id,
            "Verified Sentinel delegation chain"
        );
        Ok(parsed)
    }

    pub fn from_headers(
        headers: &HashMap<String, String>,
        secret: &[u8],
    ) -> Result<Self, DelegationError> {
        for (k, v) in headers {
            if k.eq_ignore_ascii_case(DELEGATION_HEADER) {
                return Self::verify(v, secret);
            }
        }
        Err(DelegationError::MissingHeader)
    }

    pub fn to_sentinel_context(&self, delegation_signed: bool) -> Value {
        json!({
            "workflow_id": self.workflow_id,
            "delegation_depth": self.delegation_depth,
            "origin_role": self.origin_role,
            "hitl_approved": self.hitl_approved,
            "delegation_signed": delegation_signed,
            "root_principal": self.root_principal,
            "agent_chain": self.agent_chain,
            "allowed_scopes": self.allowed_scopes
        })
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// Pure-Rust FIPS 180-4 SHA-256 + RFC 2104 HMAC-SHA256 + RFC 4648 base64url (zero extra crates)
fn sha256(input: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (input.len() as u64) * 8;
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut i_pad = [0x36u8; 64];
    let mut o_pad = [0x5cu8; 64];
    for i in 0..64 {
        i_pad[i] ^= key_block[i];
        o_pad[i] ^= key_block[i];
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&i_pad);
    inner.extend_from_slice(data);
    let inner_hash = sha256(&inner);

    let mut outer = Vec::with_capacity(96);
    outer.extend_from_slice(&o_pad);
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

fn b64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
    }
    out
}

fn b64url_decode(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let n = (val(bytes[i])? << 18)
            | (val(bytes[i + 1])? << 12)
            | (val(bytes[i + 2])? << 6)
            | val(bytes[i + 3])?;
        out.push(((n >> 16) & 255) as u8);
        out.push(((n >> 8) & 255) as u8);
        out.push((n & 255) as u8);
        i += 4;
    }
    let rem = bytes.len() - i;
    if rem == 2 {
        let n = (val(bytes[i])? << 18) | (val(bytes[i + 1])? << 12);
        out.push(((n >> 16) & 255) as u8);
    } else if rem == 3 {
        let n = (val(bytes[i])? << 18) | (val(bytes[i + 1])? << 12) | (val(bytes[i + 2])? << 6);
        out.push(((n >> 16) & 255) as u8);
        out.push(((n >> 8) & 255) as u8);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"sentinel-sdk-delegation-secret";

    #[test]
    fn start_hop_attenuate_sign_and_verify() {
        let root = DelegationChain::start(
            "User::alice",
            "admin",
            "tenant_acme",
            "wf_42",
            vec!["order_work".into(), "get_update".into()],
            2,
            600,
            false,
        )
        .expect("start ok");

        let hop1 = root
            .next_hop("orchestrator", Some(&["get_update".into(), "cancel_work".into()]), Some(true))
            .expect("hop1 ok");
        assert_eq!(hop1.delegation_depth, 1);
        assert_eq!(hop1.agent_chain, vec!["orchestrator"]);
        assert_eq!(hop1.allowed_scopes, vec!["get_update"]); // cancel_work stripped
        assert!(hop1.hitl_approved);

        let headers = hop1.to_headers(SECRET).expect("headers ok");
        let verified = DelegationChain::from_headers(&headers, SECRET).expect("verify ok");
        assert_eq!(verified, hop1);

        let ctx = verified.to_sentinel_context(true);
        assert_eq!(ctx["delegation_depth"], json!(1));
        assert_eq!(ctx["hitl_approved"], json!(true));
    }

    #[test]
    fn rejects_cycle_depth_overflow_tamper_and_expiry() {
        let root = DelegationChain::start("User::bob", "dev", "t1", "wf1", vec![], 1, 600, false)
            .expect("start ok");
        let hop1 = root.next_hop("agent-a", None, None).expect("hop1 ok");

        assert_eq!(
            hop1.next_hop("agent-a", None, None),
            Err(DelegationError::CycleDetected("agent-a".into()))
        );
        assert_eq!(
            hop1.next_hop("agent-b", None, None),
            Err(DelegationError::DepthExceeded { depth: 2, max_depth: 1 })
        );

        let token = hop1.sign(SECRET).expect("sign ok");
        assert_eq!(
            DelegationChain::verify(&format!("{token}X"), SECRET),
            Err(DelegationError::InvalidSignature)
        );
        assert_eq!(
            DelegationChain::verify_at(&token, SECRET, hop1.expires_at_unix + 10),
            Err(DelegationError::Expired)
        );
    }
}
