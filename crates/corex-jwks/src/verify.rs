use std::fmt;

use jsonwebtoken::{decode, decode_header, Algorithm, Validation};

use crate::jwk::Jwk;

/// Asymmetric algorithms accepted on the JWKS path.
///
/// `ES512` is deliberately absent: the `jsonwebtoken` crate does not implement
/// it, so it is reported as unsupported rather than silently mishandled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Alg {
    Rs256,
    Rs384,
    Rs512,
    Ps256,
    Ps384,
    Ps512,
    Es256,
    Es384,
    EdDsa,
}

impl Alg {
    pub const ALL: [Alg; 9] = [
        Alg::Rs256,
        Alg::Rs384,
        Alg::Rs512,
        Alg::Ps256,
        Alg::Ps384,
        Alg::Ps512,
        Alg::Es256,
        Alg::Es384,
        Alg::EdDsa,
    ];

    /// Case-insensitive parse of a policy/JWT algorithm name.
    pub fn parse(name: &str) -> Option<Alg> {
        match name.trim().to_ascii_lowercase().as_str() {
            "rs256" => Some(Alg::Rs256),
            "rs384" => Some(Alg::Rs384),
            "rs512" => Some(Alg::Rs512),
            "ps256" => Some(Alg::Ps256),
            "ps384" => Some(Alg::Ps384),
            "ps512" => Some(Alg::Ps512),
            "es256" => Some(Alg::Es256),
            "es384" => Some(Alg::Es384),
            "eddsa" => Some(Alg::EdDsa),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Alg::Rs256 => "RS256",
            Alg::Rs384 => "RS384",
            Alg::Rs512 => "RS512",
            Alg::Ps256 => "PS256",
            Alg::Ps384 => "PS384",
            Alg::Ps512 => "PS512",
            Alg::Es256 => "ES256",
            Alg::Es384 => "ES384",
            Alg::EdDsa => "EdDSA",
        }
    }

    fn jwt(self) -> Algorithm {
        match self {
            Alg::Rs256 => Algorithm::RS256,
            Alg::Rs384 => Algorithm::RS384,
            Alg::Rs512 => Algorithm::RS512,
            Alg::Ps256 => Algorithm::PS256,
            Alg::Ps384 => Algorithm::PS384,
            Alg::Ps512 => Algorithm::PS512,
            Alg::Es256 => Algorithm::ES256,
            Alg::Es384 => Algorithm::ES384,
            Alg::EdDsa => Algorithm::EdDSA,
        }
    }

    fn from_jwt(alg: Algorithm) -> Option<Alg> {
        Some(match alg {
            Algorithm::RS256 => Alg::Rs256,
            Algorithm::RS384 => Alg::Rs384,
            Algorithm::RS512 => Alg::Rs512,
            Algorithm::PS256 => Alg::Ps256,
            Algorithm::PS384 => Alg::Ps384,
            Algorithm::PS512 => Alg::Ps512,
            Algorithm::ES256 => Alg::Es256,
            Algorithm::ES384 => Alg::Es384,
            Algorithm::EdDSA => Alg::EdDsa,
            _ => return None,
        })
    }

    /// Does this JWK have the key type (and curve) this algorithm needs?
    fn key_matches(self, jwk: &Jwk) -> bool {
        match self {
            Alg::Rs256 | Alg::Rs384 | Alg::Rs512 | Alg::Ps256 | Alg::Ps384 | Alg::Ps512 => {
                jwk.kty == "RSA"
            }
            Alg::Es256 => jwk.kty == "EC" && jwk.crv.as_deref() == Some("P-256"),
            Alg::Es384 => jwk.kty == "EC" && jwk.crv.as_deref() == Some("P-384"),
            Alg::EdDsa => jwk.kty == "OKP" && jwk.crv.as_deref() == Some("Ed25519"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct VerifyOpts<'a> {
    /// Algorithms the policy allows. Empty means every [`Alg`].
    pub allowed_algs: &'a [Alg],
    pub issuer: Option<&'a str>,
    /// Required `aud`. `None` rejects any token that carries an `aud` claim
    /// (a token minted for another service must not be accepted here).
    pub audience: Option<&'a str>,
    /// Skip the `aud` check entirely; only for callers that validate the
    /// audience themselves after `verify` returns the claims.
    pub skip_audience: bool,
    /// Missing `exp` fails verification when true; when false `exp` is still
    /// enforced if present.
    pub require_exp: bool,
    pub leeway_secs: u64,
}

impl Default for VerifyOpts<'_> {
    fn default() -> Self {
        Self {
            allowed_algs: &[],
            issuer: None,
            audience: None,
            skip_audience: false,
            require_exp: true,
            leeway_secs: 30,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    Malformed(String),
    /// `none`, `HS*`, `ES512`, or an algorithm the policy does not allow.
    AlgorithmNotAllowed(String),
    /// Token names a `kid` that is not in the key set, or the key set is
    /// ambiguous for a token without `kid`.
    KeyNotFound,
    /// The matching JWK cannot verify this algorithm (kty/crv/alg/use).
    KeyMismatch(String),
    Invalid(String),
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VerifyError::Malformed(m) => write!(f, "malformed token: {m}"),
            VerifyError::AlgorithmNotAllowed(a) => write!(f, "algorithm {a} is not allowed"),
            VerifyError::KeyNotFound => write!(f, "no matching signing key"),
            VerifyError::KeyMismatch(m) => write!(f, "signing key mismatch: {m}"),
            VerifyError::Invalid(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for VerifyError {}

/// Verify `token` against `keys` and return its claims.
pub fn verify(
    token: &str,
    keys: &[Jwk],
    opts: &VerifyOpts<'_>,
) -> Result<serde_json::Value, VerifyError> {
    let header = decode_header(token).map_err(|e| {
        // `none` and unknown algorithms fail here; keep the message short.
        VerifyError::Malformed(e.to_string())
    })?;
    let alg = Alg::from_jwt(header.alg)
        .ok_or_else(|| VerifyError::AlgorithmNotAllowed(format!("{:?}", header.alg)))?;
    if !opts.allowed_algs.is_empty() && !opts.allowed_algs.contains(&alg) {
        return Err(VerifyError::AlgorithmNotAllowed(alg.name().to_string()));
    }

    let jwk = match header.kid.as_deref() {
        // A token that names a key must match that key.
        Some(kid) => keys
            .iter()
            .find(|k| k.kid.as_deref() == Some(kid))
            .ok_or(VerifyError::KeyNotFound)?,
        // No kid: unambiguous only for a single-key set.
        None if keys.len() == 1 => &keys[0],
        None => return Err(VerifyError::KeyNotFound),
    };

    if let Some(u) = jwk.use_.as_deref() {
        if u != "sig" {
            return Err(VerifyError::KeyMismatch(format!("key use is {u}")));
        }
    }
    if let Some(a) = jwk.alg.as_deref() {
        if !a.eq_ignore_ascii_case(alg.name()) {
            return Err(VerifyError::KeyMismatch(format!(
                "key is restricted to {a}, token uses {}",
                alg.name()
            )));
        }
    }
    if !alg.key_matches(jwk) {
        return Err(VerifyError::KeyMismatch(format!(
            "{} key cannot verify {}",
            jwk.kty,
            alg.name()
        )));
    }
    let decoding_key = jwk
        .decoding_key()
        .ok_or_else(|| VerifyError::KeyMismatch("unusable key material".into()))?;

    let mut validation = Validation::new(alg.jwt());
    validation.leeway = opts.leeway_secs;
    validation.validate_exp = true;
    validation.validate_nbf = true;
    if !opts.require_exp {
        validation.required_spec_claims.clear();
    }
    if let Some(iss) = opts.issuer {
        validation.set_issuer(&[iss]);
    }
    if opts.skip_audience {
        validation.validate_aud = false;
    } else if let Some(aud) = opts.audience {
        validation.set_audience(&[aud]);
    }

    decode::<serde_json::Value>(token, &decoding_key, &validation)
        .map(|d| d.claims)
        .map_err(|e| VerifyError::Invalid(e.to_string()))
}
