//! Sign-in through an OpenID Connect provider, from the browser's side.
use super::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cobordum_adapters::oidc::OidcIdentityProvider;
use cobordum_app::context::{OidcSettings, OidcSignIn};
use reqwest::{Response, StatusCode, header};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Mutex;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

async fn spawn_server_configured(adjust: impl FnOnce(&mut AppDeps)) -> (SocketAddr, Application) {
    let store = Arc::new(UnifiedSqlStore::connect("sqlite::memory:").await.unwrap());
    spawn_server_with(true, store, adjust).await
}

const CLIENT: &str = "cobordum";
const SECRET: &str = "s3cret/+";

/// What the provider will say about the user, and what it was last asked.
#[derive(Default)]
struct Answers {
    claims: Value,
    userinfo: Option<Value>,
    token_request: HashMap<String, String>,
    authorization: Option<String>,
}

struct Fixture {
    provider: MockServer,
    answers: Arc<Mutex<Answers>>,
    base: String,
    app: Application,
    client: reqwest::Client,
}

/// A browser that has been sent to the provider.
struct Visit {
    cookie: String,
    sent: HashMap<String, String>,
}

async fn json_at(server: &MockServer, at: &str, body: Value) {
    Mock::given(method("GET"))
        .and(path(at))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(server)
        .await;
}

impl Fixture {
    async fn new(change: impl FnOnce(&mut OidcSignIn, &mut AppConfig)) -> Self {
        let provider = MockServer::start().await;
        let issuer = provider.uri();
        let document = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(document.as_ref()).unwrap();
        let x = URL_SAFE_NO_PAD.encode(key.public_key());
        json_at(
            &provider,
            "/.well-known/openid-configuration",
            json!({
                "issuer": issuer,
                "authorization_endpoint": format!("{issuer}/authorize?tenant=1"),
                "token_endpoint": format!("{issuer}/token"),
                "jwks_uri": format!("{issuer}/keys"),
                "userinfo_endpoint": format!("{issuer}/userinfo"),
            }),
        )
        .await;
        json_at(
            &provider,
            "/keys",
            json!({"keys": [{"kty": "future"}, {"kty": "OKP", "crv": "Ed25519", "x": x}]}),
        )
        .await;
        let answers = Arc::new(Mutex::new(Answers::default()));
        let state = answers.clone();
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(move |request: &Request| {
                let mut answers = state.lock().unwrap();
                answers.token_request = url::form_urlencoded::parse(&request.body)
                    .into_owned()
                    .collect();
                answers.authorization = request
                    .headers
                    .get("authorization")
                    .map(|v| v.to_str().unwrap().to_owned());
                if answers.token_request["code"] != "good" {
                    return ResponseTemplate::new(400)
                        .set_body_json(json!({"error": "invalid_grant"}));
                }
                let part = |v: &Value| URL_SAFE_NO_PAD.encode(v.to_string());
                let signed = format!(
                    "{}.{}",
                    part(&json!({"alg": "EdDSA"})),
                    part(&answers.claims)
                );
                let signature = URL_SAFE_NO_PAD.encode(key.sign(signed.as_bytes()));
                ResponseTemplate::new(200).set_body_json(json!({
                    "access_token": "for-userinfo", "token_type": "Bearer",
                    "id_token": format!("{signed}.{signature}"),
                }))
            })
            .mount(&provider)
            .await;
        let state = answers.clone();
        Mock::given(method("GET"))
            .and(path("/userinfo"))
            .and(wiremock::matchers::header(
                "authorization",
                "Bearer for-userinfo",
            ))
            .respond_with(move |_: &Request| match &state.lock().unwrap().userinfo {
                Some(info) => ResponseTemplate::new(200).set_body_json(info),
                None => ResponseTemplate::new(500),
            })
            .mount(&provider)
            .await;

        let mut sign_in = OidcSignIn {
            client_id: CLIENT.to_owned(),
            allowed_domains: Vec::new(),
            signup_enabled: true,
        };
        let (addr, app) = spawn_server_configured(|deps| {
            change(&mut sign_in, &mut deps.config);
            deps.config.oidc = Some(OidcSettings {
                issuer: issuer.clone(),
                name: "Example".to_owned(),
                sign_in: Some(sign_in),
            });
            let policy = deps.config.ssrf_policy.clone();
            let adapter =
                OidcIdentityProvider::new(policy, &issuer, CLIENT, Some(SECRET.to_owned()));
            deps.identity_provider = Some(Arc::new(adapter.unwrap()));
        })
        .await;
        Self {
            provider,
            answers,
            base: format!("http://{addr}"),
            app,
            client: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
        }
    }

    async fn visit(&self, return_to: &str) -> Visit {
        let url = format!("{}/api/auth/oidc/start{return_to}", self.base);
        let response = self.client.get(url).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        let location = url::Url::parse(response.headers()["location"].to_str().unwrap()).unwrap();
        let sent: HashMap<_, _> = location.query_pairs().into_owned().collect();
        let cookie = cookies(&response).remove(0);
        // Set before the provider answers, so a test can still change it.
        let now = chrono::Utc::now().timestamp();
        self.answers.lock().unwrap().claims = json!({
            "iss": self.provider.uri(), "sub": "ada-1", "aud": CLIENT, "nonce": sent["nonce"],
            "iat": now, "exp": now + 300,
            "email": "Ada@example.com", "email_verified": true, "name": "Ada",
        });
        Visit { cookie, sent }
    }

    async fn come_back(&self, visit: &Visit, query: &[(&str, &str)]) -> Response {
        self.client
            .get(format!("{}/api/auth/oidc/callback", self.base))
            .query(query)
            .header(header::COOKIE, visit.cookie.split(';').next().unwrap())
            .send()
            .await
            .unwrap()
    }

    /// Sign in after `change` has edited the claims.
    async fn sign_in(&self, change: impl FnOnce(&mut Value)) -> Response {
        let visit = self.visit("").await;
        change(&mut self.answers.lock().unwrap().claims);
        self.come_back(&visit, &[("code", "good"), ("state", &visit.sent["state"])])
            .await
    }

    async fn user(&self, change: impl FnOnce(&mut Value)) -> Value {
        let response = self.sign_in(change).await;
        assert_eq!(response.status(), StatusCode::OK);
        response.json::<Value>().await.unwrap()["user"].clone()
    }

    async fn rows(&self, kind: &str) -> Vec<cobordum_ports::storage::StoredResource> {
        let store = &self.app.deps.resources;
        store.list(kind, None, None, None, false).await.unwrap()
    }
}

fn cookies(response: &Response) -> Vec<String> {
    let values = response.headers().get_all(header::SET_COOKIE);
    values
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn a_browser_signs_in_and_returns_to_where_it_was() {
    let f = Fixture::new(|_, _| {}).await;
    let visit = f.visit("?return_to=/oauth/authorize?a%3Db").await;
    assert!(visit.cookie.starts_with("cobordum_oidc="));
    for attribute in ["HttpOnly", "SameSite=Lax", "Max-Age=600"] {
        assert!(visit.cookie.contains(attribute), "{}", visit.cookie);
    }
    let public = &f.app.deps.config.public_url;
    let callback = format!("{public}/api/auth/oidc/callback");
    for (key, value) in [
        ("tenant", "1"),
        ("response_type", "code"),
        ("client_id", CLIENT),
        ("redirect_uri", callback.as_str()),
        ("scope", "openid email profile"),
        ("code_challenge_method", "S256"),
    ] {
        assert_eq!(visit.sent[key], value);
    }
    // Leaving for the provider stores nothing, and the cookie hides its contents.
    for secret in ["nonce", "state"] {
        assert!(!visit.cookie.contains(&visit.sent[secret]));
    }
    let issuer = f.provider.uri();
    let query = [
        ("code", "good"),
        ("state", visit.sent["state"].as_str()),
        ("iss", issuer.as_str()),
    ];
    let response = f.come_back(&visit, &query).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()["location"], "/oauth/authorize?a=b");
    let set = cookies(&response);
    assert!(
        set.iter()
            .any(|c| c.starts_with("cobordum_oidc=;") && c.contains("Max-Age=0"))
    );
    {
        let answers = f.answers.lock().unwrap();
        let verifier = &answers.token_request["code_verifier"];
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier));
        assert_eq!(challenge, visit.sent["code_challenge"]);
        assert_eq!(answers.token_request["redirect_uri"], callback);
        let basic = base64::engine::general_purpose::STANDARD.encode("cobordum:s3cret%2F%2B");
        assert_eq!(answers.authorization, Some(format!("Basic {basic}")));
    }

    let session = set
        .iter()
        .find(|c| c.starts_with("cobordum_session="))
        .unwrap();
    let me = f
        .client
        .get(format!("{}/api/v1/me", f.base))
        .header(header::COOKIE, session.split(';').next().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(me.status(), StatusCode::OK);
    let row = f.rows("browser_session").await.remove(0);
    let expires = row.payload["expires_at"].as_str().unwrap();
    let lifetime = chrono::DateTime::parse_from_rfc3339(expires)
        .unwrap()
        .to_utc()
        - row.created_at;
    assert_eq!(lifetime, chrono::Duration::hours(24));

    let connectors: Value = reqwest::get(format!("{}/api/auth/connectors", f.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let all = connectors["connectors"].as_array().unwrap();
    let oidc = all.iter().find(|c| c["id"] == "oidc_env").unwrap();
    assert_eq!(oidc["sign_in_url"], format!("{public}/api/auth/oidc/start"));

    let away = format!("{}/api/auth/oidc/start?return_to=//evil.test", f.base);
    let refused = f.client.get(away).send().await.unwrap();
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn an_answer_counts_only_in_the_browser_that_asked() {
    let f = Fixture::new(|_, _| {}).await;
    let visit = f.visit("").await;
    let other = f.visit("").await;
    f.answers.lock().unwrap().claims["nonce"] = json!(visit.sent["nonce"]);
    let state = visit.sent["state"].as_str();
    let forged = Visit {
        cookie: "cobordum_oidc=forged".to_owned(),
        sent: HashMap::new(),
    };
    for (browser, query) in [
        (&other, vec![("code", "good"), ("state", state)]),
        (&forged, vec![("code", "good"), ("state", state)]),
        (&visit, vec![("code", "good"), ("state", "")]),
        (
            &visit,
            vec![
                ("code", "good"),
                ("state", state),
                ("iss", "https://evil.test"),
            ],
        ),
        (&visit, vec![("error", "access_denied"), ("state", state)]),
        (&visit, vec![("code", "used"), ("state", state)]),
    ] {
        let response = f.come_back(browser, &query).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{query:?}");
        assert!(cookies(&response).is_empty());
    }
    assert!(f.rows("user").await.is_empty());
    let response = f
        .come_back(&visit, &[("code", "good"), ("state", state)])
        .await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn a_token_for_someone_else_creates_no_account() {
    let f = Fixture::new(|_, _| {}).await;
    for (field, value, status) in [
        ("iss", json!("https://evil.test"), 401),
        ("aud", json!("another-client"), 401),
        ("nonce", json!("replayed"), 401),
        ("exp", json!(1), 401),
        ("email_verified", json!(false), 403),
        ("email_verified", Value::Null, 403),
    ] {
        let response = f.sign_in(|claims| claims[field] = value.clone()).await;
        assert_eq!(response.status(), status, "{field}={value}");
    }
    assert!(f.rows("user").await.is_empty());
}

#[tokio::test]
async fn a_missing_email_comes_from_the_same_subject_at_userinfo() {
    let f = Fixture::new(|_, _| {}).await;
    let remove = |claims: &mut Value| {
        claims.as_object_mut().unwrap().remove("email");
    };
    let info =
        |sub: &str| Some(json!({"sub": sub, "email": "ada@example.com", "email_verified": true}));
    f.answers.lock().unwrap().userinfo = info("eve");
    assert_eq!(f.sign_in(remove).await.status(), StatusCode::UNAUTHORIZED);
    f.answers.lock().unwrap().userinfo = info("ada-1");
    assert_eq!(f.user(remove).await["email"], "ada@example.com");
}

#[tokio::test]
async fn an_identity_keeps_its_account_and_never_takes_another() {
    let f = Fixture::new(|_, _| {}).await;
    let password = "Str0ng!Passw0rd#2026";
    let existing = f
        .app
        .auth_org
        .create_user_with_password("ada@example.com", password, "Ada")
        .await
        .unwrap();
    let linked = f.user(|_| {}).await;
    assert_eq!(linked["id"], existing.user.id.encode());
    // The subject identifies the user, so a new address changes nothing.
    let moved = f
        .user(|claims| claims["email"] = json!("new@example.com"))
        .await;
    assert_eq!(moved["id"], linked["id"]);
    // Someone else who now has the old address does not get the account.
    let taken = f.sign_in(|claims| claims["sub"] = json!("eve-2")).await;
    assert_eq!(taken.status(), StatusCode::FORBIDDEN);
    assert!(
        f.app
            .auth_org
            .login("ada@example.com", password)
            .await
            .is_ok()
    );
    assert_eq!(f.rows("user").await.len(), 1);
    assert_eq!(f.rows("user_identity").await.len(), 1);

    // Deactivation ends the link, and the user can start again.
    let auth = &f.app.auth_org;
    let ctx = auth
        .build_auth_context(PrincipalKind::User, existing.user.id, true)
        .await
        .unwrap();
    auth.deactivate_me(&ctx).await.unwrap();
    assert!(f.rows("user_identity").await.is_empty());
    assert_ne!(f.user(|_| {}).await["id"], linked["id"]);
}

#[tokio::test]
async fn an_account_of_the_provider_never_gains_a_password() {
    let f = Fixture::new(|_, _| {}).await;
    f.user(|_| {}).await;
    let auth = &f.app.auth_org;
    assert_eq!(
        auth.request_password_reset("ada@example.com")
            .await
            .unwrap(),
        None
    );
    assert!(f.rows("auth_verify_token").await.is_empty());
    assert!(auth.login("ada@example.com", "").await.is_err());
}

#[tokio::test]
async fn domains_and_signup_are_enforced_at_every_sign_in() {
    let f = Fixture::new(|sign_in, _| {
        sign_in.allowed_domains = vec!["example.com".to_owned()];
        sign_in.signup_enabled = false;
    })
    .await;
    assert_eq!(f.sign_in(|_| {}).await.status(), StatusCode::FORBIDDEN);
    f.app
        .auth_org
        .create_user_with_password("ada@example.com", "Str0ng!Passw0rd#2026", "Ada")
        .await
        .unwrap();
    f.user(|_| {}).await;
    for email in [
        "ada@sub.example.com",
        "ada@example.com.evil.test",
        "a@example.com@evil.test",
    ] {
        let response = f.sign_in(|claims| claims["email"] = json!(email)).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{email}");
    }
}

#[tokio::test]
async fn simultaneous_first_sign_ins_share_one_account() {
    let f = Fixture::new(|_, _| {}).await;
    let visit = f.visit("").await;
    let query = [("code", "good"), ("state", visit.sent["state"].as_str())];
    let answers = futures::future::join_all((0..6).map(|_| f.come_back(&visit, &query))).await;
    for answer in answers {
        assert_eq!(answer.status(), StatusCode::OK);
    }
    assert_eq!(f.rows("user").await.len(), 1);
    assert_eq!(f.rows("user_identity").await.len(), 1);
}

#[tokio::test]
async fn cookies_of_a_public_server_are_locked_to_it() {
    let f = Fixture::new(|_, config| config.public_url = "https://cobordum.test".to_owned()).await;
    let visit = f.visit("").await;
    assert!(visit.cookie.starts_with("__Host-cobordum_oidc="));
    assert!(visit.cookie.ends_with("; Secure"));
    let state = visit.sent["state"].as_str();
    let plain = Visit {
        cookie: visit.cookie.replace("__Host-", ""),
        sent: HashMap::new(),
    };
    let query = [("code", "good"), ("state", state)];
    let refused = f.come_back(&plain, &query).await;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(f.come_back(&visit, &query).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn sign_in_routes_do_not_exist_without_a_client() {
    let (addr, _) = spawn_server_configured(|deps| {
        deps.config.oidc = Some(OidcSettings {
            issuer: "https://id.example.com".to_owned(),
            name: "Example".to_owned(),
            sign_in: None,
        });
    })
    .await;
    let get = |at: &str| reqwest::get(format!("http://{addr}/api/auth/{at}"));
    assert_eq!(
        get("oidc/start").await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
    let body = get("connectors").await.unwrap().text().await.unwrap();
    assert!(body.contains("https://id.example.com") && !body.contains("sign_in_url"));
}
