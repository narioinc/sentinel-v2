use crate::config::model::JwtVerifierConfig;
use anyhow::{anyhow, Context, Result};
use arc_swap::ArcSwap;
use base64::Engine;
use jsonwebtoken::jwk::{JwkSet, KeyAlgorithm};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

pub struct JwtVerifierRegistry {
    verifiers: HashMap<String, Arc<JwtVerifierInstance>>,
}

struct CachedJwks {
    jwks: JwkSet,
    fetched_at: Instant,
}

pub struct JwtVerifierInstance {
    pub config: JwtVerifierConfig,
    http: reqwest::Client,
    cache: ArcSwap<Option<CachedJwks>>,
    refresh_lock: Mutex<()>,
}

impl JwtVerifierRegistry {
    pub fn new(configs: &HashMap<String, JwtVerifierConfig>) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("Failed to build HTTP client for JWKS")?;

        let mut verifiers = HashMap::new();
        for (name, cfg) in configs {
            verifiers.insert(
                name.clone(),
                Arc::new(JwtVerifierInstance {
                    config: cfg.clone(),
                    http: http.clone(),
                    cache: ArcSwap::from_pointee(None),
                    refresh_lock: Mutex::new(()),
                }),
            );
        }
        Ok(Self { verifiers })
    }

    pub fn get(&self, name: &str) -> Option<&Arc<JwtVerifierInstance>> {
        self.verifiers.get(name)
    }
}

impl JwtVerifierInstance {
    /// Extract raw JWT token from HTTP headers or cookies according to verifier.source config.
    pub fn extract_raw_token(
        &self,
        headers: &HashMap<String, String>,
        cookies: &HashMap<String, String>,
    ) -> Option<String> {
        let raw = if let Some(header_name) = &self.config.source.header {
            headers.get(&header_name.to_ascii_lowercase()).cloned()
        } else {
            None
        }
        .or_else(|| {
            self.config
                .source
                .cookie
                .as_ref()
                .and_then(|c| cookies.get(c).cloned())
        })?;

        let trimmed = raw.trim();
        let token = if let Some(prefix) = &self.config.source.strip_prefix {
            if let Some(rest) = trimmed.strip_prefix(prefix.as_str()) {
                rest.trim().to_string()
            } else if trimmed
                .to_ascii_lowercase()
                .starts_with(&prefix.to_ascii_lowercase())
            {
                trimmed[prefix.len()..].trim().to_string()
            } else {
                return None;
            }
        } else {
            trimmed.to_string()
        };

        if token.is_empty() {
            None
        } else {
            Some(token)
        }
    }

    /// Verify (or decode if verify_signature == false) a JWT and return its JSON claims object.
    pub async fn verify_and_decode(&self, token: &str) -> Result<Value> {
        if !self.config.verify_signature {
            return decode_unverified_payload(token);
        }

        let header = decode_header(token).context("Invalid JWT header")?;
        if !is_allowed_asymmetric_alg(header.alg) {
            return Err(anyhow!(
                "JWT algorithm '{:?}' is not allowed; only asymmetric algorithms (RS256/384/512, ES256/384, EdDSA) are permitted",
                header.alg
            ));
        }

        let jwks = self.get_or_fetch_jwks(header.kid.as_deref()).await?;

        let jwk = if let Some(kid) = &header.kid {
            jwks.find(kid)
                .ok_or_else(|| anyhow!("No matching JWK found for kid '{kid}'"))?
        } else {
            jwks.keys
                .first()
                .ok_or_else(|| anyhow!("JWKS endpoint returned no keys"))?
        };

        if let Some(jwk_alg) = jwk.common.key_algorithm {
            if !key_alg_matches(jwk_alg, header.alg) {
                return Err(anyhow!(
                    "JWT header alg '{:?}' does not match JWK key algorithm '{:?}'",
                    header.alg,
                    jwk_alg
                ));
            }
        }

        let decoding_key =
            DecodingKey::from_jwk(jwk).context("Failed to construct DecodingKey from JWK")?;

        let mut validation = Validation::new(header.alg);
        validation.validate_exp = true;
        validation.validate_nbf = true;
        if let Some(iss) = &self.config.issuer {
            validation.set_issuer(&[iss]);
        }
        if let Some(aud) = &self.config.audience {
            validation.set_audience(&[aud]);
        } else {
            validation.validate_aud = false;
        }

        let data = decode::<Value>(token, &decoding_key, &validation)
            .context("JWT signature or claims validation failed")?;
        Ok(data.claims)
    }

    async fn get_or_fetch_jwks(&self, required_kid: Option<&str>) -> Result<JwkSet> {
        let ttl = Duration::from_secs(self.config.jwks_refresh_seconds);
        if let Some(cached) = self.cache.load().as_ref() {
            let fresh = cached.fetched_at.elapsed() < ttl;
            let has_kid = required_kid.is_none_or(|k| cached.jwks.find(k).is_some());
            if fresh && has_kid {
                return Ok(cached.jwks.clone());
            }
        }

        let _guard = self.refresh_lock.lock().await;
        // Double-check after acquiring lock
        if let Some(cached) = self.cache.load().as_ref() {
            let fresh = cached.fetched_at.elapsed() < ttl;
            let has_kid = required_kid.is_none_or(|k| cached.jwks.find(k).is_some());
            if fresh && has_kid {
                return Ok(cached.jwks.clone());
            }
        }

        let uri = self
            .config
            .jwks_uri
            .as_deref()
            .ok_or_else(|| anyhow!("jwks_uri is not configured"))?;

        let resp = self
            .http
            .get(uri)
            .send()
            .await
            .with_context(|| format!("Failed to fetch JWKS from {uri}"))?;
        if !resp.status().is_success() {
            return Err(anyhow!(
                "JWKS endpoint {uri} returned HTTP {}",
                resp.status()
            ));
        }

        let jwks: JwkSet = resp.json().await.context("Failed to parse JWKS JSON")?;
        self.cache.store(Arc::new(Some(CachedJwks {
            jwks: jwks.clone(),
            fetched_at: Instant::now(),
        })));
        Ok(jwks)
    }
}

/// Decode JWT payload segment without verifying signature (ONLY when verify_signature: false).
fn decode_unverified_payload(token: &str) -> Result<Value> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(anyhow!("Malformed JWT: expected 3 dot-separated segments"));
    }
    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[1])
        .context("Failed to base64url-decode JWT payload")?;
    let val: Value =
        serde_json::from_slice(&payload_bytes).context("JWT payload is not valid JSON")?;
    Ok(val)
}

/// Resolve a dot-separated claim path (e.g. `realm_access.roles` or `sub`) from JWT claims.
pub fn resolve_claim_path<'a>(claims: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = claims;
    for segment in path.split('.') {
        current = current.get(segment)?;
    }
    Some(current)
}

fn is_allowed_asymmetric_alg(alg: Algorithm) -> bool {
    matches!(
        alg,
        Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::ES256
            | Algorithm::ES384
            | Algorithm::EdDSA
    )
}

fn key_alg_matches(jwk_alg: KeyAlgorithm, header_alg: Algorithm) -> bool {
    matches!(
        (jwk_alg, header_alg),
        (KeyAlgorithm::RS256, Algorithm::RS256)
            | (KeyAlgorithm::RS384, Algorithm::RS384)
            | (KeyAlgorithm::RS512, Algorithm::RS512)
            | (KeyAlgorithm::ES256, Algorithm::ES256)
            | (KeyAlgorithm::ES384, Algorithm::ES384)
            | (KeyAlgorithm::EdDSA, Algorithm::EdDSA)
    )
}
