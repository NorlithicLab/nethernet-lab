//! Identity assertion data shapes. JWT signing/verification lands in a
//! later pass — this is just the structure carried in SDP's `a=identity`
//! attribute, as base64-encoded JSON.

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RemoteIdentity {
    pub assertion: IdentityAssertion,
    #[serde(rename = "idp")]
    pub provider: IdentityProvider,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct IdentityAssertion {
    pub fingerprints: String,
    pub token: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct IdentityProvider {
    pub domain: String,
    pub protocol: String,
}

impl RemoteIdentity {
    pub fn is_valid(&self) -> bool {
        let valid_jws = |s: &str| !s.is_empty() && s.matches('.').count() == 2;
        valid_jws(&self.assertion.token)
            && valid_jws(&self.assertion.fingerprints)
            && self.provider.protocol == "default"
    }
}
