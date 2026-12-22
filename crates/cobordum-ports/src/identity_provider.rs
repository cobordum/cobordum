//! Sign-in through an external OpenID Connect provider.
use async_trait::async_trait;
use cobordum_domain::error::DomainResult;
use cobordum_domain::oidc::IdTokenClaims;

/// Values that tie the provider's answer to the browser that asked.
#[derive(Clone, Copy)]
pub struct AuthorizationRequest<'a> {
    pub redirect_uri: &'a str,
    pub state: &'a str,
    pub nonce: &'a str,
    /// PKCE S256 challenge.
    pub code_challenge: &'a str,
}

impl std::fmt::Debug for AuthorizationRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthorizationRequest")
            .field("redirect_uri", &self.redirect_uri)
            .finish_non_exhaustive()
    }
}

#[async_trait]
pub trait IdentityProviderPort: Send + Sync {
    /// The page to which the browser is sent.
    async fn authorization_url(&self, request: AuthorizationRequest<'_>) -> DomainResult<String>;

    /// Exchange a code for the claims of an ID token whose signature is valid.
    /// The caller must still validate the claims themselves.
    async fn redeem_code(
        &self,
        code: &str,
        redirect_uri: &str,
        code_verifier: &str,
    ) -> DomainResult<IdTokenClaims>;
}
