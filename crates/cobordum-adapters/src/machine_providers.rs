//! Unified Machine Pool Sandbox Provider Adapter covering all 14 Cobordum providers:
//! agent37, arker, blaxel, boxd, createos, daytona, docker, e2b, freestyle, modal, novita, superserve, tenki, unikraft.
//! `endpoint` names those that need a gateway of the operator.

use async_trait::async_trait;
use cobordum_domain::error::{DomainError, DomainResult, ErrorCode};
use cobordum_domain::machine::SandboxProviderKind;
use cobordum_domain::ssrf::SsrfPolicy;
use cobordum_ports::machine_provider::{
    LocalExecPort, MachinePoolProviderPort, ProviderRuntimeState, ProvisionError, ProvisionOutcome,
    ProvisionRequest,
};
use reqwest::{Method, RequestBuilder, StatusCode};
use std::collections::BTreeMap;
use std::process::Stdio;
use std::time::Duration;
mod child;
pub use child::{Captured, PIPE_GRACE, PipeCapture, SupervisedChild};

/// Hard output ceiling (1 MiB) for local isolated command execution so a noisy child can never OOM the host.
pub const MAX_LOCAL_EXEC_OUTPUT_BYTES: usize = 1_048_576;
const MAX_PROVIDER_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct UnifiedMachinePoolProvider {
    client: reqwest::Client,
    ssrf: SsrfPolicy,
    allow_simulated_providers: bool,
    docker_socket: Option<reqwest::Client>,
}

/// Where the requests for one pool go.
struct Route<'a> {
    base: String,
    /// The operator's Docker socket. Address rules do not apply to it.
    socket: Option<&'a reqwest::Client>,
}

#[derive(Debug, Clone, Copy)]
enum ProviderAuthKind {
    Bearer,
    XApiKey,
    BlaxelDualBearer,
    ModalKeySecret,
}

#[derive(Debug, Clone, Copy)]
struct GenericProviderSpec {
    auth: ProviderAuthKind,
    health_path: &'static str,
    create_path: &'static str,
    instance_prefix: &'static str,
    wake_suffix: &'static str,
    wake_method: &'static str,
}

impl UnifiedMachinePoolProvider {
    pub fn new(ssrf: SsrfPolicy) -> DomainResult<Self> {
        let client = crate::ssrf_http::build_ssrf_safe_client(
            ssrf.clone(),
            Duration::from_secs(30),
            "cobordum-machine-pool/1.0",
        )?;
        Ok(Self {
            client,
            ssrf,
            allow_simulated_providers: false,
            docker_socket: None,
        })
    }

    /// Lets Docker pools without an endpoint of their own use this socket.
    /// Access to it is root access to the Docker host, so only the operator
    /// may name it, never a pool.
    pub fn with_docker_socket(mut self, socket: &str) -> DomainResult<Self> {
        let path = socket.strip_prefix("unix://").unwrap_or(socket);
        if !path.starts_with('/') {
            return Err(DomainError::validation(
                "COBORDUM_DOCKER_SOCKET must be the absolute path of a Unix socket",
            ));
        }
        self.docker_socket = Some(crate::ssrf_http::build_unix_socket_client(
            path,
            Duration::from_secs(30),
            "cobordum-machine-pool/1.0",
        )?);
        Ok(self)
    }

    /// Explicitly opts in to `provider_config["mode"] == "local_simulated"` for offline CI/dev.
    /// Defaults to `false` so untrusted configs can never bypass real sandbox provisioning.
    pub fn with_simulated_providers(mut self, allow: bool) -> Self {
        self.allow_simulated_providers = allow;
        self
    }

    fn check_simulated_mode(&self, cfg: &serde_json::Value) -> DomainResult<bool> {
        if cfg.get("mode").and_then(serde_json::Value::as_str) == Some("local_simulated") {
            if self.allow_simulated_providers {
                return Ok(true);
            }
            return Err(DomainError::forbidden(
                "local_simulated machine provider mode is disabled on this control plane",
            ));
        }
        Ok(false)
    }

    fn configured_endpoint(cfg: &serde_json::Value) -> Option<&str> {
        cfg.get("api_base_url")
            .or_else(|| cfg.get("base_url"))
            .or_else(|| cfg.get("endpoint_url"))
            .or_else(|| cfg.get("endpoint"))
            .and_then(serde_json::Value::as_str)
    }

    fn endpoint(provider: SandboxProviderKind, cfg: &serde_json::Value) -> DomainResult<String> {
        if let Some(url) = Self::configured_endpoint(cfg) {
            return Ok(url.to_owned());
        }
        let default = match provider {
            SandboxProviderKind::Agent37 => "https://api.agent37.com",
            SandboxProviderKind::Blaxel => "https://api.blaxel.ai",
            SandboxProviderKind::Daytona => "https://app.daytona.io/api",
            SandboxProviderKind::Docker => "https://127.0.0.1:2376",
            SandboxProviderKind::E2b => "https://api.e2b.app",
            SandboxProviderKind::Novita => "https://api.us-phx-1.sandbox.novita.ai",
            SandboxProviderKind::Superserve => "https://api.superserve.ai",
            SandboxProviderKind::Unikraft => "https://api.fra.unikraft.cloud",
            // Their public APIs are gRPC only, or a sandbox cannot get the
            // daemon's variables when it is created. A gateway could offer the
            // requests below.
            SandboxProviderKind::Arker
            | SandboxProviderKind::Boxd
            | SandboxProviderKind::Createos
            | SandboxProviderKind::Freestyle
            | SandboxProviderKind::Modal
            | SandboxProviderKind::Tenki => {
                return Err(DomainError::validation(format!(
                    "the public API of {provider:?} cannot start a machine; set api_base_url to a compatible gateway or choose another provider"
                )));
            }
        };
        Ok(default.to_owned())
    }

    fn route(
        &self,
        provider: SandboxProviderKind,
        cfg: &serde_json::Value,
    ) -> DomainResult<Route<'_>> {
        if provider == SandboxProviderKind::Docker
            && Self::configured_endpoint(cfg).is_none()
            && let Some(socket) = &self.docker_socket
        {
            return Ok(Route {
                // Only the Host header uses this name.
                base: "http://docker".to_owned(),
                socket: Some(socket),
            });
        }
        let endpoint = Self::endpoint(provider, cfg)?;
        self.ssrf
            .validate_endpoint_url(&endpoint, "machine_pool_provider")?;
        Ok(Route {
            base: endpoint.trim_end_matches('/').to_owned(),
            socket: None,
        })
    }

    fn target(&self, route: &Route<'_>, url: &str) -> DomainResult<(reqwest::Client, url::Url)> {
        if let Some(socket) = route.socket {
            let url = url::Url::parse(url).map_err(|e| DomainError::validation(e.to_string()))?;
            return Ok((socket.clone(), url));
        }
        let url = self
            .ssrf
            .validate_endpoint_url(url, "machine_pool_provider")?;
        Ok((self.client_for_url(&url)?, url))
    }

    fn unreachable(
        route: &Route<'_>,
        provider: SandboxProviderKind,
        action: &str,
        error: &reqwest::Error,
    ) -> DomainError {
        let reason = if route.socket.is_some() && error.is_connect() {
            "the server cannot open its Docker socket; check that Docker is running and that COBORDUM_DOCKER_SOCKET names a socket the server may use".to_owned()
        } else {
            error.to_string()
        };
        DomainError::new(
            ErrorCode::UpstreamUnavailable,
            format!("provider {provider:?} {action} failed: {reason}"),
        )
    }

    fn provider_spec(provider: SandboxProviderKind) -> GenericProviderSpec {
        match provider {
            SandboxProviderKind::Docker => GenericProviderSpec {
                auth: ProviderAuthKind::Bearer,
                health_path: "/_ping",
                create_path: "/containers/create",
                instance_prefix: "/containers",
                wake_suffix: "/start",
                wake_method: "POST",
            },
            SandboxProviderKind::E2b => GenericProviderSpec {
                auth: ProviderAuthKind::XApiKey,
                health_path: "/sandboxes",
                create_path: "/sandboxes",
                instance_prefix: "/sandboxes",
                wake_suffix: "/resume",
                wake_method: "POST",
            },
            SandboxProviderKind::Daytona => GenericProviderSpec {
                auth: ProviderAuthKind::Bearer,
                health_path: "/sandbox",
                create_path: "/sandbox",
                instance_prefix: "/sandbox",
                wake_suffix: "/start",
                wake_method: "POST",
            },
            SandboxProviderKind::Unikraft => GenericProviderSpec {
                auth: ProviderAuthKind::Bearer,
                health_path: "/v1/instances",
                create_path: "/v1/instances",
                instance_prefix: "/v1/instances",
                wake_suffix: "/start",
                wake_method: "PUT",
            },
            SandboxProviderKind::Freestyle => GenericProviderSpec {
                auth: ProviderAuthKind::Bearer,
                health_path: "/vms",
                create_path: "/vms",
                instance_prefix: "/vms",
                wake_suffix: "/start",
                wake_method: "POST",
            },
            SandboxProviderKind::Agent37 => GenericProviderSpec {
                auth: ProviderAuthKind::Bearer,
                health_path: "/v1/instances",
                create_path: "/v1/instances",
                instance_prefix: "/v1/instances",
                wake_suffix: "/start",
                wake_method: "POST",
            },
            SandboxProviderKind::Arker => GenericProviderSpec {
                auth: ProviderAuthKind::Bearer,
                health_path: "/v1/machines",
                create_path: "/v1/machines",
                instance_prefix: "/v1/machines",
                wake_suffix: "/wake",
                wake_method: "POST",
            },
            SandboxProviderKind::Blaxel => GenericProviderSpec {
                auth: ProviderAuthKind::BlaxelDualBearer,
                health_path: "/v0/sandboxes",
                create_path: "/v0/sandboxes",
                instance_prefix: "/v0/sandboxes",
                wake_suffix: "/resume",
                wake_method: "POST",
            },
            SandboxProviderKind::Boxd => GenericProviderSpec {
                auth: ProviderAuthKind::Bearer,
                health_path: "/v1/boxes",
                create_path: "/v1/boxes",
                instance_prefix: "/v1/boxes",
                wake_suffix: "/start",
                wake_method: "POST",
            },
            SandboxProviderKind::Createos => GenericProviderSpec {
                auth: ProviderAuthKind::Bearer,
                health_path: "/v1/sandboxes",
                create_path: "/v1/sandboxes",
                instance_prefix: "/v1/sandboxes",
                wake_suffix: "/wake",
                wake_method: "POST",
            },
            SandboxProviderKind::Modal => GenericProviderSpec {
                auth: ProviderAuthKind::ModalKeySecret,
                health_path: "/v1/sandboxes",
                create_path: "/v1/sandboxes",
                instance_prefix: "/v1/sandboxes",
                wake_suffix: "/start",
                wake_method: "POST",
            },
            SandboxProviderKind::Novita => GenericProviderSpec {
                auth: ProviderAuthKind::XApiKey,
                health_path: "/sandboxes",
                create_path: "/sandboxes",
                instance_prefix: "/sandboxes",
                wake_suffix: "/resume",
                wake_method: "POST",
            },
            SandboxProviderKind::Superserve => GenericProviderSpec {
                auth: ProviderAuthKind::XApiKey,
                health_path: "/sandboxes",
                create_path: "/sandboxes",
                instance_prefix: "/sandboxes",
                wake_suffix: "/resume",
                wake_method: "POST",
            },
            SandboxProviderKind::Tenki => GenericProviderSpec {
                auth: ProviderAuthKind::Bearer,
                health_path: "/v1/runners",
                create_path: "/v1/runners",
                instance_prefix: "/v1/runners",
                wake_suffix: "/start",
                wake_method: "POST",
            },
        }
    }

    fn extract_primary_token(credentials: Option<&serde_json::Value>) -> Option<&str> {
        let creds = credentials?;
        creds
            .get("value")
            .or_else(|| creds.get("api_key"))
            .or_else(|| creds.get("token"))
            .or_else(|| creds.get("bearer_token"))
            .or_else(|| creds.get("secret"))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
    }

    fn apply_auth(
        req: RequestBuilder,
        auth: ProviderAuthKind,
        credentials: Option<&serde_json::Value>,
    ) -> RequestBuilder {
        match auth {
            ProviderAuthKind::Bearer => {
                if let Some(tok) = Self::extract_primary_token(credentials) {
                    req.header("Authorization", format!("Bearer {tok}"))
                } else {
                    req
                }
            }
            ProviderAuthKind::XApiKey => {
                if let Some(tok) = Self::extract_primary_token(credentials) {
                    req.header("X-API-Key", tok)
                } else {
                    req
                }
            }
            ProviderAuthKind::BlaxelDualBearer => {
                if let Some(tok) = Self::extract_primary_token(credentials) {
                    req.header("X-Blaxel-Authorization", format!("Bearer {tok}"))
                        .header("Authorization", format!("Bearer {tok}"))
                } else {
                    req
                }
            }
            ProviderAuthKind::ModalKeySecret => {
                let mut r = req;
                if let Some(creds) = credentials {
                    let key = creds
                        .get("token_id")
                        .or_else(|| creds.get("modal_key"))
                        .and_then(serde_json::Value::as_str);
                    let secret = creds
                        .get("token_secret")
                        .or_else(|| creds.get("modal_secret"))
                        .and_then(serde_json::Value::as_str);
                    if let (Some(k), Some(s)) = (key, secret) {
                        r = r.header("Modal-Key", k).header("Modal-Secret", s);
                    } else if let Some(tok) = Self::extract_primary_token(credentials) {
                        r = r.header("Authorization", format!("Bearer {tok}"));
                    }
                }
                r
            }
        }
    }

    /// The address of the process API inside an E2B sandbox. A self-hosted
    /// installation names its own domain in the response.
    fn e2b_process_url(base: &str, sandbox: &serde_json::Value, id: &str) -> DomainResult<String> {
        let api = url::Url::parse(base).map_err(|e| DomainError::validation(e.to_string()))?;
        let domain = sandbox["domain"]
            .as_str()
            .filter(|domain| !domain.is_empty())
            .or_else(|| api.host_str().and_then(|host| host.strip_prefix("api.")))
            .ok_or_else(|| {
                DomainError::new(
                    ErrorCode::UpstreamUnavailable,
                    "E2B did not return the domain of the sandbox",
                )
            })?;
        Ok(format!("https://49983-{id}.{domain}/process.Process/Start"))
    }

    async fn start_e2b_daemon(
        &self,
        base: &str,
        sandbox: &serde_json::Value,
        id: &str,
        token: &str,
    ) -> DomainResult<()> {
        let url = Self::e2b_process_url(base, sandbox, id)?;
        self.run_in_e2b(&url, token, START_DAEMON).await
    }

    /// E2B gives the variables of a sandbox only to commands started through
    /// this API, not to a process that the template started. The API uses the
    /// streaming Connect protocol: each message has a flag byte and a length.
    async fn run_in_e2b(&self, url: &str, token: &str, script: &str) -> DomainResult<()> {
        let failed = |message: String| {
            DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("could not start cobordum-daemon in the E2B sandbox: {message}"),
            )
        };
        let parsed = self
            .ssrf
            .validate_endpoint_url(url, "machine_pool_provider")?;
        let message = serde_json::json!({"process": {"cmd": "/bin/sh", "args": ["-c", script]}});
        let message = message.to_string();
        let mut body = vec![0];
        body.extend((message.len() as u32).to_be_bytes());
        body.extend(message.as_bytes());
        let response = self
            .client_for_url(&parsed)?
            .post(parsed.as_str())
            .header("Content-Type", "application/connect+json")
            .header("Connect-Protocol-Version", "1")
            .header("X-Access-Token", token)
            .body(body)
            .send()
            .await
            .map_err(|e| failed(e.without_url().to_string()))?;
        if !response.status().is_success() {
            return Err(failed(format!("HTTP {}", response.status())));
        }
        let stream = crate::ssrf_http::read_bounded_response(response, 64 * 1024).await?;
        let mut rest = &stream[..];
        while let Some((head, tail)) = rest.split_first_chunk::<5>() {
            let length = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
            let Some((message, next)) = tail.split_at_checked(length) else {
                break;
            };
            rest = next;
            let Ok(message) = serde_json::from_slice::<serde_json::Value>(message) else {
                break;
            };
            let end = &message["event"]["end"];
            if end.is_object() {
                // The protocol omits a zero.
                return match end["exitCode"].as_i64().unwrap_or(0) {
                    0 if end["exited"] == true => Ok(()),
                    127 => Err(failed("the template does not contain it".to_owned())),
                    0 => Err(failed("the command was stopped".to_owned())),
                    code => Err(failed(format!("exit code {code}"))),
                };
            }
        }
        Err(failed("the response ended early".to_owned()))
    }

    fn build_env_map(req: &ProvisionRequest) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        for (k, v) in &req.env {
            map.insert(k.clone(), v.clone());
        }
        // Always inject daemon credentials and control plane URL into every provisioned sandbox.
        map.insert(
            "COBORDUM_MACHINE_TOKEN".to_owned(),
            req.daemon_token.clone(),
        );
        map.insert("COBORDUM_API_URL".to_owned(), req.control_plane_url.clone());
        map
    }

    fn build_env_list(req: &ProvisionRequest) -> Vec<String> {
        Self::build_env_map(req)
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect()
    }

    async fn read_provider_json(resp: reqwest::Response) -> DomainResult<serde_json::Value> {
        let bytes =
            crate::ssrf_http::read_bounded_response(resp, MAX_PROVIDER_RESPONSE_BYTES).await?;
        serde_json::from_slice(&bytes).map_err(|_| {
            DomainError::new(
                ErrorCode::UpstreamUnavailable,
                "provider returned invalid JSON",
            )
        })
    }

    fn client_for_url(&self, url: &url::Url) -> DomainResult<reqwest::Client> {
        if self.ssrf.has_port_scoped_allowlist_entries() {
            crate::ssrf_http::build_ssrf_safe_client_for_url_with_ua(
                &self.ssrf,
                url,
                Duration::from_secs(30),
                "cobordum-machine-pool/1.0",
            )
        } else {
            Ok(self.client.clone())
        }
    }

    fn validate_resource_id(id: &str) -> DomainResult<()> {
        if id.is_empty()
            || id.len() > 256
            || id == "."
            || id.contains("..")
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
        {
            return Err(DomainError::validation(
                "invalid provider_resource_id for sandbox operation",
            ));
        }
        Ok(())
    }

    fn parse_runtime_state(
        provider: SandboxProviderKind,
        body: &serde_json::Value,
    ) -> ProviderRuntimeState {
        if provider == SandboxProviderKind::Docker
            && let Some(state_obj) = body.get("State")
        {
            // A paused Docker container can still report Running=true.
            // Ambiguous observations must never trigger protective cleanup.
            if state_obj.get("Dead").and_then(serde_json::Value::as_bool) == Some(true) {
                return ProviderRuntimeState::Terminated;
            }
            if state_obj.get("Paused").and_then(serde_json::Value::as_bool) == Some(true) {
                return ProviderRuntimeState::Inactive;
            }
            if state_obj
                .get("Restarting")
                .and_then(serde_json::Value::as_bool)
                == Some(true)
            {
                return ProviderRuntimeState::Transitional;
            }
            let running = state_obj
                .get("Running")
                .and_then(serde_json::Value::as_bool);
            if let Some(st) = state_obj.get("Status").and_then(serde_json::Value::as_str) {
                let state = map_runtime_state_str(st);
                return if state == ProviderRuntimeState::Running && running == Some(false) {
                    ProviderRuntimeState::Unknown
                } else {
                    state
                };
            }
            return if running == Some(true) {
                ProviderRuntimeState::Running
            } else {
                ProviderRuntimeState::Unknown
            };
        }

        let candidate = body
            .pointer("/data/instances/0/state")
            .or_else(|| body.pointer("/data/instances/0/status"))
            .or_else(|| body.pointer("/instance/state"))
            .or_else(|| body.pointer("/instance/status"))
            .or_else(|| body.pointer("/sandbox/state"))
            .or_else(|| body.pointer("/sandbox/status"))
            .or_else(|| body.pointer("/vm/state"))
            .or_else(|| body.pointer("/vm/status"))
            .or_else(|| body.pointer("/data/state"))
            .or_else(|| body.pointer("/data/status"))
            .or_else(|| body.get("state"))
            .or_else(|| body.get("status"))
            .and_then(serde_json::Value::as_str);

        // A sandbox ID establishes identity only. Runtime protection
        // requires a positive observation before requesting deletion.
        candidate.map_or(ProviderRuntimeState::Unknown, map_runtime_state_str)
    }

    fn build_provision_payload(req: &ProvisionRequest) -> DomainResult<serde_json::Value> {
        let env_map = Self::build_env_map(req);
        let cfg = &req.provider_config;
        let image = cfg
            .get("image")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("ghcr.io/cobordum/sandbox:latest");

        Ok(match req.provider {
            SandboxProviderKind::Docker => serde_json::json!({
                "Image": image,
                "Env": Self::build_env_list(req),
                "Labels": {
                    "cobordum.machine_id": req.machine_id.to_string(),
                    "cobordum.installation_id": req.installation_id.to_string(),
                    "cobordum.allocation_name": req.allocation_name,
                },
                "HostConfig": {
                    "Memory": (req.memory_mb as u64).saturating_mul(1024 * 1024),
                    "NanoCpus": (req.cpu as u64).saturating_mul(1_000_000_000),
                },
            }),
            SandboxProviderKind::E2b | SandboxProviderKind::Novita => {
                let template_id = cfg
                    .get("template_id")
                    .or_else(|| cfg.get("templateID"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("base");
                serde_json::json!({
                    "templateID": template_id,
                    // Without it, the sandbox ends after seconds (E2B) or minutes.
                    "timeout": cfg
                        .get("timeout_seconds")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(SANDBOX_LIFETIME_SECONDS),
                    "envVars": env_map,
                    // Without a token, anyone who knows the ID could run commands.
                    "secure": true,
                    "metadata": {
                        "machine_id": req.machine_id.to_string(),
                        "installation_id": req.installation_id.to_string(),
                        "allocation_name": req.allocation_name,
                        "cpu": req.cpu.to_string(),
                        "memory_mb": req.memory_mb.to_string(),
                    },
                })
            }
            SandboxProviderKind::Daytona => serde_json::json!({
                "name": req.allocation_name,
                "buildInfo": { "dockerfileContent": format!("FROM {image}\n") },
                "env": env_map,
                "cpu": req.cpu,
                // In whole GB.
                "memory": req.memory_mb.div_ceil(1024),
                // Daytona does not see the daemon's work as activity. The idle
                // timeout of the pool applies instead.
                "autoStopInterval": 0,
                "labels": {
                    "cobordum.machine_id": req.machine_id.to_string(),
                },
            }),
            SandboxProviderKind::Unikraft => serde_json::json!({
                "name": req.allocation_name,
                "image": image,
                "vcpus": req.cpu,
                "memory_mb": req.memory_mb,
                "env": env_map,
                "autostart": true,
            }),
            SandboxProviderKind::Freestyle => serde_json::json!({
                "name": req.allocation_name,
                "image": image,
                "cpu": req.cpu,
                "memory_mb": req.memory_mb,
                "env": env_map,
            }),
            SandboxProviderKind::Blaxel => {
                let envs: Vec<serde_json::Value> = env_map
                    .iter()
                    .map(|(k, v)| serde_json::json!({"name": k, "value": v}))
                    .collect();
                serde_json::json!({
                    "metadata": {
                        "name": req.allocation_name,
                        "labels": {
                            "cobordum.machine_id": req.machine_id.to_string(),
                        },
                    },
                    "spec": {
                        "runtime": {
                            "image": image,
                            "memory": req.memory_mb,
                            "envs": envs,
                        }
                    }
                })
            }
            SandboxProviderKind::Arker => serde_json::json!({
                "name": req.allocation_name,
                "image": image,
                "vcpu": req.cpu,
                "memory_mb": req.memory_mb,
                "env": env_map,
            }),
            SandboxProviderKind::Agent37 => {
                let (cpu, memory_gb) = agent37_shape(req.cpu, req.memory_mb)?;
                let mut body = serde_json::json!({
                    "name": req.allocation_name,
                    "resources": { "cpu": cpu, "memory": memory_gb },
                    "env": env_map,
                    "metadata": { "machine_id": req.machine_id.to_string() },
                });
                // Here an image is a registered template.
                if let Some(template) = cfg.get("image") {
                    body["template"] = template.clone();
                }
                body
            }
            SandboxProviderKind::Superserve => {
                let mut body = serde_json::json!({
                    "name": req.allocation_name,
                    "env_vars": env_map,
                    // The template sets the size. A request with a size fails
                    // for every template that does not declare a range.
                    "metadata": {
                        "machine_id": req.machine_id.to_string(),
                        "cpu": req.cpu.to_string(),
                        "memory_mb": req.memory_mb.to_string(),
                    },
                });
                if let Some(template) = cfg.get("image") {
                    body["from_template"] = template.clone();
                }
                body
            }
            SandboxProviderKind::Boxd
            | SandboxProviderKind::Createos
            | SandboxProviderKind::Modal
            | SandboxProviderKind::Tenki => serde_json::json!({
                "name": req.allocation_name,
                "image": image,
                "cpu": req.cpu,
                "memory_mb": req.memory_mb,
                "env": env_map,
                "control_plane_url": req.control_plane_url,
                "metadata": {
                    "machine_id": req.machine_id.to_string(),
                    "installation_id": req.installation_id.to_string(),
                },
            }),
        })
    }

    fn extract_provision_outcome(
        provider: SandboxProviderKind,
        body: &serde_json::Value,
    ) -> DomainResult<ProvisionOutcome> {
        let id = match provider {
            SandboxProviderKind::Docker => body
                .get("Id")
                .or_else(|| body.get("id"))
                .and_then(serde_json::Value::as_str),
            SandboxProviderKind::E2b | SandboxProviderKind::Novita => body
                .get("sandboxID")
                .or_else(|| body.get("sandbox_id"))
                .or_else(|| body.get("id"))
                .and_then(serde_json::Value::as_str),
            SandboxProviderKind::Unikraft => body
                .pointer("/data/instances/0/uuid")
                .or_else(|| body.get("uuid"))
                .or_else(|| body.get("id"))
                .and_then(serde_json::Value::as_str),
            SandboxProviderKind::Freestyle => body
                .get("id")
                .or_else(|| body.get("vmId"))
                .or_else(|| body.get("vm_id"))
                .and_then(serde_json::Value::as_str),
            SandboxProviderKind::Blaxel => body
                .pointer("/metadata/name")
                .or_else(|| body.get("id"))
                .and_then(serde_json::Value::as_str),
            _ => body
                .get("id")
                .or_else(|| body.get("sandbox_id"))
                .or_else(|| body.get("instance_id"))
                .or_else(|| body.get("uuid"))
                .or_else(|| body.pointer("/data/id"))
                .and_then(serde_json::Value::as_str),
        }
        .ok_or_else(|| {
            DomainError::new(
                ErrorCode::UpstreamUnavailable,
                "provider did not return a resource ID",
            )
        })?;
        Self::validate_resource_id(id).map_err(|_| {
            DomainError::new(
                ErrorCode::UpstreamUnavailable,
                "provider returned an invalid resource ID",
            )
        })?;

        let sandbox_url = body
            .get("url")
            .or_else(|| body.get("sandbox_url"))
            .or_else(|| body.get("sandboxUrl"))
            .or_else(|| body.pointer("/data/instances/0/dns"))
            .or_else(|| body.pointer("/data/url"))
            .or_else(|| body.pointer("/metadata/url"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);

        Ok(ProvisionOutcome {
            provider_resource_id: id.to_owned(),
            sandbox_url,
        })
    }
}

/// The smallest size on Agent37's list that fits, in cores and GB. It refuses
/// every other size.
fn agent37_shape(cpu: u32, memory_mb: u32) -> DomainResult<(u32, u32)> {
    [(2, 4), (4, 8), (4, 16), (4, 32)]
        .into_iter()
        .find(|&(cores, gb)| cpu <= cores && memory_mb <= gb * 1024)
        .ok_or_else(|| DomainError::validation("Agent37 offers at most 4 CPUs and 32 GB of memory"))
}

/// Outlives the request that starts it. The daemon reconnects by itself.
const START_DAEMON: &str = "command -v cobordum-daemon >/dev/null || exit 127
nohup cobordum-daemon </dev/null >/tmp/cobordum-daemon.log 2>&1 &";

/// The longest lifetime that every E2B plan accepts.
const SANDBOX_LIFETIME_SECONDS: u64 = 3600;

fn map_runtime_state_str(raw: &str) -> ProviderRuntimeState {
    match raw.trim().to_ascii_lowercase().as_str() {
        "running" | "started" | "active" | "ready" | "online" | "healthy" => {
            ProviderRuntimeState::Running
        }
        "stopped" | "paused" | "suspended" | "sleeping" | "standby" | "inactive" | "exited"
        | "created" => ProviderRuntimeState::Inactive,
        "starting" | "provisioning" | "creating" | "pending" | "building" | "waking"
        | "restarting" | "stopping" | "draining" => ProviderRuntimeState::Transitional,
        "terminated" | "deleted" | "destroyed" | "dead" | "failed" | "error" | "removing" => {
            ProviderRuntimeState::Terminated
        }
        _ => ProviderRuntimeState::Unknown,
    }
}

#[async_trait]
impl MachinePoolProviderPort for UnifiedMachinePoolProvider {
    async fn check_connection(
        &self,
        provider: SandboxProviderKind,
        provider_config: &serde_json::Value,
        credentials: Option<&serde_json::Value>,
    ) -> DomainResult<()> {
        if self.check_simulated_mode(provider_config)? {
            return Ok(());
        }
        let route = self.route(provider, provider_config)?;
        let base = &route.base;
        let spec = Self::provider_spec(provider);
        let url = format!("{base}{}", spec.health_path);
        let (client, parsed) = self.target(&route, &url)?;

        let http_req = Self::apply_auth(client.get(parsed.as_str()), spec.auth, credentials);
        let resp = http_req
            .send()
            .await
            .map_err(|e| Self::unreachable(&route, provider, "health check", &e))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(DomainError::new(
                if status.is_client_error() && !matches!(status.as_u16(), 408 | 429) {
                    ErrorCode::Unprocessable
                } else {
                    ErrorCode::UpstreamUnavailable
                },
                format!("provider {provider:?} check_connection HTTP {status}"),
            ));
        }
        let _ = crate::ssrf_http::read_bounded_response(resp, 64 * 1024).await;
        Ok(())
    }

    async fn provision(&self, req: ProvisionRequest) -> Result<ProvisionOutcome, ProvisionError> {
        if self.check_simulated_mode(&req.provider_config)? {
            return Ok(ProvisionOutcome {
                provider_resource_id: req.allocation_name,
                sandbox_url: Some(format!("https://{}.local.sandbox", req.machine_id)),
            });
        }
        let route = self.route(req.provider, &req.provider_config)?;
        let base = &route.base;
        let spec = Self::provider_spec(req.provider);
        let create_url = format!("{base}{}", spec.create_path);
        let (client, parsed_create) = self.target(&route, &create_url)?;

        let payload = Self::build_provision_payload(&req)?;
        let mut builder = client.post(parsed_create.as_str()).json(&payload);
        if req.provider == SandboxProviderKind::Docker {
            builder = builder.query(&[("name", req.allocation_name.as_str())]);
        }
        builder = Self::apply_auth(builder, spec.auth, req.credentials.as_ref());

        // The resource may exist although no usable response arrived.
        let ambiguous = |error: DomainError| ProvisionError {
            error,
            pending_cleanup: req
                .provider
                .resource_id_is_allocation_name()
                .then(|| req.allocation_name.clone()),
        };
        let resp = builder.send().await.map_err(|e| {
            let error = Self::unreachable(&route, req.provider, "provision request", &e);
            if e.is_connect() {
                error.into()
            } else {
                ambiguous(error)
            }
        })?;
        let status = resp.status();
        if !status.is_success() {
            let reason =
                if req.provider == SandboxProviderKind::Docker && status == StatusCode::NOT_FOUND {
                    ": the Docker host does not have the image, so pull or build it there first"
                } else {
                    ""
                };
            let error = DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!(
                    "provider {:?} provision failed with HTTP {status}{reason}",
                    req.provider
                ),
            );
            return Err(
                if status.is_server_error() || status == StatusCode::REQUEST_TIMEOUT {
                    ambiguous(error)
                } else {
                    error.into()
                },
            );
        }
        let body = Self::read_provider_json(resp).await.map_err(ambiguous)?;
        let outcome = Self::extract_provision_outcome(req.provider, &body).map_err(ambiguous)?;

        // A Docker create acknowledgement identifies a stopped resource.
        // On failed start, compensate only for the ID actually returned.
        if req.provider == SandboxProviderKind::Docker
            && let Err(start) = self
                .wake(
                    req.provider,
                    &req.provider_config,
                    req.credentials.as_ref(),
                    &outcome.provider_resource_id,
                    None,
                )
                .await
        {
            if let Err(cleanup) = self
                .delete(
                    req.provider,
                    &req.provider_config,
                    req.credentials.as_ref(),
                    &outcome.provider_resource_id,
                )
                .await
            {
                tracing::warn!(id = %outcome.provider_resource_id, code = ?cleanup.code, "docker rollback failed");
                return Err(ProvisionError {
                    error: DomainError::new(
                        ErrorCode::UpstreamUnavailable,
                        "docker start and initial cleanup failed",
                    ),
                    pending_cleanup: Some(outcome.provider_resource_id),
                });
            }
            return Err(start.into());
        }

        if req.provider == SandboxProviderKind::E2b
            && let Some(token) = body["envdAccessToken"].as_str()
            && let Err(error) = self
                .start_e2b_daemon(base, &body, &outcome.provider_resource_id, token)
                .await
        {
            // Nothing can use a sandbox without a daemon.
            let removed = self
                .delete(
                    req.provider,
                    &req.provider_config,
                    req.credentials.as_ref(),
                    &outcome.provider_resource_id,
                )
                .await;
            return Err(ProvisionError {
                error,
                pending_cleanup: removed.is_err().then_some(outcome.provider_resource_id),
            });
        }

        Ok(outcome)
    }

    async fn delete(
        &self,
        provider: SandboxProviderKind,
        provider_config: &serde_json::Value,
        credentials: Option<&serde_json::Value>,
        provider_resource_id: &str,
    ) -> DomainResult<()> {
        if self.check_simulated_mode(provider_config)? {
            return Ok(());
        }
        Self::validate_resource_id(provider_resource_id)?;
        let route = self.route(provider, provider_config)?;
        let base = &route.base;
        let spec = Self::provider_spec(provider);
        let url = if provider == SandboxProviderKind::Docker {
            format!("{base}/containers/{provider_resource_id}?force=true")
        } else {
            format!("{base}{}/{provider_resource_id}", spec.instance_prefix)
        };
        let (client, parsed) = self.target(&route, &url)?;

        let http_req = Self::apply_auth(client.delete(parsed.as_str()), spec.auth, credentials);
        let resp = http_req
            .send()
            .await
            .map_err(|e| Self::unreachable(&route, provider, "delete", &e))?;
        let status = resp.status();
        // 404 is treated as idempotent success; all other non-2xx statuses propagate errors.
        if status == StatusCode::NOT_FOUND || status.is_success() {
            let _ = crate::ssrf_http::read_bounded_response(resp, 64 * 1024).await;
            return Ok(());
        }
        Err(DomainError::new(
            ErrorCode::UpstreamUnavailable,
            format!("provider {provider:?} delete HTTP {status}"),
        ))
    }

    async fn wake(
        &self,
        provider: SandboxProviderKind,
        provider_config: &serde_json::Value,
        credentials: Option<&serde_json::Value>,
        provider_resource_id: &str,
        sandbox_url: Option<&str>,
    ) -> DomainResult<()> {
        if self.check_simulated_mode(provider_config)? {
            return Ok(());
        }
        Self::validate_resource_id(provider_resource_id)?;
        let route = self.route(provider, provider_config)?;
        let base = &route.base;
        let spec = Self::provider_spec(provider);
        let url = if provider == SandboxProviderKind::Blaxel {
            // Only the API of the sandbox itself can resume it.
            let host = sandbox_url.ok_or_else(|| {
                DomainError::validation("Blaxel did not return a URL for this machine")
            })?;
            format!("{}{}", host.trim_end_matches('/'), spec.wake_suffix)
        } else {
            format!(
                "{base}{}/{provider_resource_id}{}",
                spec.instance_prefix, spec.wake_suffix
            )
        };
        let (client, parsed) = self.target(&route, &url)?;
        // The request carries the API key, so a stored URL must not name
        // any other host.
        if provider == SandboxProviderKind::Blaxel
            && url::Url::parse(base).is_ok_and(|base| base.origin() != parsed.origin())
            && !(parsed.scheme() == "https"
                && parsed
                    .host_str()
                    .is_some_and(|host| host.ends_with(".bl.run")))
        {
            return Err(DomainError::validation(
                "the machine's URL is not a Blaxel sandbox",
            ));
        }
        let method = if spec.wake_method == "PUT" {
            Method::PUT
        } else {
            Method::POST
        };
        let http_req = Self::apply_auth(
            client.request(method, parsed.as_str()),
            spec.auth,
            credentials,
        );
        let resp = http_req
            .send()
            .await
            .map_err(|e| Self::unreachable(&route, provider, "wake", &e))?;
        let status = resp.status();
        if status.is_success()
            || (provider == SandboxProviderKind::Docker && status == StatusCode::NOT_MODIFIED)
        {
            let _ = crate::ssrf_http::read_bounded_response(resp, 64 * 1024).await;
            return Ok(());
        }
        Err(DomainError::new(
            ErrorCode::UpstreamUnavailable,
            format!("provider {provider:?} wake HTTP {status}"),
        ))
    }

    async fn observe_runtime(
        &self,
        provider: SandboxProviderKind,
        provider_config: &serde_json::Value,
        credentials: Option<&serde_json::Value>,
        provider_resource_id: &str,
    ) -> DomainResult<ProviderRuntimeState> {
        if self.check_simulated_mode(provider_config)? {
            return Ok(ProviderRuntimeState::Running);
        }
        Self::validate_resource_id(provider_resource_id)?;
        let route = self.route(provider, provider_config)?;
        let base = &route.base;
        let spec = Self::provider_spec(provider);
        let url = if provider == SandboxProviderKind::Docker {
            format!("{base}/containers/{provider_resource_id}/json")
        } else {
            format!("{base}{}/{provider_resource_id}", spec.instance_prefix)
        };
        let (client, parsed) = self.target(&route, &url)?;

        let http_req = Self::apply_auth(client.get(parsed.as_str()), spec.auth, credentials);
        let resp = http_req
            .send()
            .await
            .map_err(|e| Self::unreachable(&route, provider, "observe_runtime", &e))?;
        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            let _ = crate::ssrf_http::read_bounded_response(resp, 64 * 1024).await;
            return Ok(ProviderRuntimeState::Terminated);
        }
        if !status.is_success() {
            return Err(DomainError::new(
                ErrorCode::UpstreamUnavailable,
                format!("provider {provider:?} observe_runtime HTTP {status}"),
            ));
        }
        let body = Self::read_provider_json(resp).await?;
        Ok(Self::parse_runtime_state(provider, &body))
    }
}

/// Isolated local-process execution adapter implementing `LocalExecPort` (strictly gated by config).
#[derive(Debug, Clone, Default)]
pub struct TokioLocalExecAdapter;

impl TokioLocalExecAdapter {
    async fn run_command_inner(
        &self,
        agent_id: cobordum_domain::public_id::PublicId,
        shell: &str,
        command: &str,
        cwd: Option<&str>,
        timeout_secs: u64,
    ) -> DomainResult<(i32, String)> {
        let parent_dir = std::env::temp_dir().join(format!("cobordum-exec-{}", std::process::id()));
        if let Ok(meta) = std::fs::symlink_metadata(&parent_dir)
            && (meta.file_type().is_symlink() || !meta.is_dir())
        {
            return Err(DomainError::internal(
                "refusing symlink or non-directory exec parent path",
            ));
        }
        tokio::fs::create_dir_all(&parent_dir)
            .await
            .map_err(|e| DomainError::internal(format!("failed creating exec parent dir: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&parent_dir, std::fs::Permissions::from_mode(0o700)).map_err(
                |e| DomainError::internal(format!("failed restricting exec parent dir perms: {e}")),
            )?;
        }

        let isolated_dir = parent_dir.join(agent_id.encode());
        if let Ok(meta) = std::fs::symlink_metadata(&isolated_dir)
            && (meta.file_type().is_symlink() || !meta.is_dir())
        {
            return Err(DomainError::internal(
                "refusing symlink or non-directory isolated exec path",
            ));
        }
        tokio::fs::create_dir_all(&isolated_dir)
            .await
            .map_err(|e| {
                DomainError::internal(format!("failed creating isolated exec dir: {e}"))
            })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&isolated_dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| {
                    DomainError::internal(format!(
                        "failed restricting isolated exec dir perms: {e}"
                    ))
                })?;
        }

        let effective_cwd = match cwd.map(str::trim).filter(|s| !s.is_empty()) {
            Some(dir) => std::path::PathBuf::from(dir),
            None => isolated_dir.clone(),
        };

        #[cfg(unix)]
        let mut cmd = {
            let bin = match shell {
                "bash" => "bash",
                "zsh" => "zsh",
                _ => "/bin/sh",
            };
            let mut c = tokio::process::Command::new(bin);
            c.env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", &isolated_dir)
                .arg("-c")
                .arg(command);
            c
        };
        #[cfg(windows)]
        let mut cmd = {
            let sys_root = std::env::var("SYSTEMROOT").unwrap_or_else(|_| r"C:\Windows".to_owned());
            let mut c = if matches!(shell, "powershell" | "pwsh") {
                let ps_bin = format!(r"{sys_root}\System32\WindowsPowerShell\v1.0\powershell.exe");
                let mut p = tokio::process::Command::new(ps_bin);
                p.args(["-NoProfile", "-NonInteractive", "-Command", command]);
                p
            } else {
                let cmd_bin = format!(r"{sys_root}\System32\cmd.exe");
                let mut p = tokio::process::Command::new(cmd_bin);
                p.args(["/C", command]);
                p
            };
            c.env_clear();
            for sys_key in ["SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP"] {
                if let Ok(val) = std::env::var(sys_key) {
                    c.env(sys_key, val);
                }
            }
            c.env(
                "PATH",
                format!(r"{sys_root}\System32;{sys_root};{sys_root}\System32\Wbem"),
            )
            .env("USERPROFILE", &isolated_dir);
            c
        };

        cmd.current_dir(&effective_cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = SupervisedChild::spawn(&mut cmd)
            .map_err(|e| DomainError::internal(format!("command spawn failed: {e}")))?;
        let stdout = PipeCapture::start(child.take_stdout(), MAX_LOCAL_EXEC_OUTPUT_BYTES);
        let stderr = PipeCapture::start(child.take_stderr(), MAX_LOCAL_EXEC_OUTPUT_BYTES / 4);

        let timeout = Duration::from_secs(timeout_secs.clamp(1, 300));
        // The command decides when it is done, not whoever inherited its pipes.
        match tokio::time::timeout(timeout, child.exited()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                let _ = child.terminate().await;
                return Err(DomainError::internal(format!("command exec failed: {e}")));
            }
            Err(_) => {
                let _ = child.terminate().await;
                return Err(DomainError::internal(format!(
                    "command timed out after {timeout_secs}s"
                )));
            }
        }
        let grace = tokio::time::Instant::now() + PIPE_GRACE;
        let (out, err) = tokio::join!(stdout.finish(grace), stderr.finish(grace));
        if out.open || err.open {
            // Nobody can stop a leftover job after this call returns.
            child.kill_group();
        }
        let status = child
            .wait()
            .await
            .map_err(|e| DomainError::internal(format!("command exec failed: {e}")))?;

        let stdout = String::from_utf8_lossy(&out.bytes).replace('\0', "\u{2400}");
        let stderr = String::from_utf8_lossy(&err.bytes).replace('\0', "\u{2400}");
        let mut combined = if stderr.is_empty() {
            stdout
        } else {
            format!("{stdout}\n[stderr]\n{stderr}")
        };
        if combined.len() > MAX_LOCAL_EXEC_OUTPUT_BYTES {
            let mut end = MAX_LOCAL_EXEC_OUTPUT_BYTES;
            while end > 0 && !combined.is_char_boundary(end) {
                end -= 1;
            }
            combined.truncate(end);
            combined.push_str("\n[output truncated at 1 MiB]");
        } else if out.truncated || err.truncated {
            combined.push_str("\n[output truncated at 1 MiB]");
        }
        if out.open || err.open {
            combined
                .push_str("\n[background processes still held the output open and were stopped]");
        }
        Ok((status.code().unwrap_or(-1), combined))
    }
}

#[async_trait]
impl LocalExecPort for TokioLocalExecAdapter {
    async fn run_command(
        &self,
        agent_id: cobordum_domain::public_id::PublicId,
        shell: &str,
        command: &str,
        timeout_secs: u64,
    ) -> DomainResult<(i32, String)> {
        self.run_command_inner(agent_id, shell, command, None, timeout_secs)
            .await
    }

    async fn run_command_with_cwd(
        &self,
        agent_id: cobordum_domain::public_id::PublicId,
        shell: &str,
        command: &str,
        cwd: Option<&str>,
        timeout_seconds: u64,
    ) -> DomainResult<(i32, String)> {
        self.run_command_inner(agent_id, shell, command, cwd, timeout_seconds)
            .await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use cobordum_domain::public_id::{IdKind, PublicId};
    use uuid::Uuid;
    use wiremock::matchers::{body_partial_json, header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn loopback_ssrf() -> SsrfPolicy {
        SsrfPolicy {
            allowlist: vec![],
            allow_loopback: true,
        }
    }

    fn sample_req(provider: SandboxProviderKind, base_url: &str) -> ProvisionRequest {
        ProvisionRequest {
            installation_id: Uuid::now_v7(),
            machine_id: Uuid::now_v7(),
            allocation_name: "cobordum-mch-test1".to_owned(),
            provider,
            provider_config: serde_json::json!({ "api_base_url": base_url, "image": "alpine:latest" }),
            credentials: Some(serde_json::json!({ "value": "secret-api-key" })),
            cpu: 2,
            memory_mb: 1024,
            daemon_token: "cbdm_test_token_123".to_owned(),
            control_plane_url: "https://cp.cobordum.dev/api/v1".to_owned(),
            env: vec![("CUSTOM_VAR".to_owned(), "hello".to_owned())],
        }
    }

    #[test]
    fn ambiguous_runtime_observations_do_not_imply_running() {
        use ProviderRuntimeState::{Inactive, Running, Terminated, Transitional, Unknown};
        use serde_json::json;
        let parse = UnifiedMachinePoolProvider::parse_runtime_state;
        assert_eq!(
            parse(SandboxProviderKind::E2b, &json!({"sandboxID":"example"})),
            Unknown
        );
        for (fields, expected) in [
            (json!({"Running":true,"Paused":true}), Inactive),
            (json!({"Running":true,"Restarting":true}), Transitional),
            (json!({"Running":true,"Dead":true}), Terminated),
            (json!({"Running":false,"Status":"running"}), Unknown),
            (json!({"Running":true,"Status":"running"}), Running),
        ] {
            assert_eq!(
                parse(SandboxProviderKind::Docker, &json!({"State":fields})),
                expected
            );
        }
    }

    #[tokio::test]
    async fn simulated_mode_is_blocked_by_default_and_gated_by_builder() {
        let strict = UnifiedMachinePoolProvider::new(loopback_ssrf()).unwrap();
        let mut req = sample_req(SandboxProviderKind::Docker, "http://127.0.0.1:9");
        req.provider_config = serde_json::json!({ "mode": "local_simulated" });

        assert!(strict.provision(req.clone()).await.is_err());
        assert!(
            strict
                .check_connection(SandboxProviderKind::Docker, &req.provider_config, None)
                .await
                .is_err()
        );

        let allowed = strict.with_simulated_providers(true);
        let outcome = allowed.provision(req.clone()).await.unwrap();
        assert_eq!(outcome.provider_resource_id, "cobordum-mch-test1");
        assert_eq!(
            allowed
                .observe_runtime(
                    SandboxProviderKind::Docker,
                    &req.provider_config,
                    None,
                    "id1"
                )
                .await
                .unwrap(),
            ProviderRuntimeState::Running
        );
    }

    #[tokio::test]
    async fn docker_full_lifecycle_injects_daemon_env_and_handles_404_delete() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/_ping"))
            .respond_with(ResponseTemplate::new(200).set_body_string("OK"))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/containers/create"))
            .and(query_param("name", "cobordum-mch-test1"))
            .and(body_partial_json(serde_json::json!({
                "Image": "alpine:latest",
                "HostConfig": {
                    "Memory": 1024u64 * 1024 * 1024,
                    "NanoCpus": 2_000_000_000u64,
                }
            })))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "Id": "ctr_abc123"
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/containers/ctr_abc123/start"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/containers/ctr_abc123/json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "State": { "Status": "running", "Running": true }
            })))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/containers/ctr_abc123"))
            .and(query_param("force", "true"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let provider = UnifiedMachinePoolProvider::new(loopback_ssrf()).unwrap();
        let req = sample_req(SandboxProviderKind::Docker, &server.uri());
        let cfg = req.provider_config.clone();
        let creds = req.credentials.clone();

        provider
            .check_connection(SandboxProviderKind::Docker, &cfg, creds.as_ref())
            .await
            .unwrap();
        let out = provider.provision(req).await.unwrap();
        assert_eq!(out.provider_resource_id, "ctr_abc123");

        // Verify env injection in captured create request
        let received = server.received_requests().await.unwrap();
        let create_req = received
            .iter()
            .find(|r| r.url.path() == "/containers/create")
            .unwrap();
        let create_json: serde_json::Value = serde_json::from_slice(&create_req.body).unwrap();
        let env_arr = create_json["Env"].as_array().unwrap();
        assert!(
            env_arr
                .iter()
                .any(|v| v == "COBORDUM_MACHINE_TOKEN=cbdm_test_token_123")
        );
        assert!(
            env_arr
                .iter()
                .any(|v| v == "COBORDUM_API_URL=https://cp.cobordum.dev/api/v1")
        );

        let st = provider
            .observe_runtime(
                SandboxProviderKind::Docker,
                &cfg,
                creds.as_ref(),
                "ctr_abc123",
            )
            .await
            .unwrap();
        assert_eq!(st, ProviderRuntimeState::Running);

        provider
            .wake(
                SandboxProviderKind::Docker,
                &cfg,
                creds.as_ref(),
                "ctr_abc123",
                None,
            )
            .await
            .unwrap();
        // 404 delete is idempotent Ok
        provider
            .delete(
                SandboxProviderKind::Docker,
                &cfg,
                creds.as_ref(),
                "ctr_abc123",
            )
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn docker_pools_without_an_endpoint_use_the_socket_of_the_operator() {
        use wiremock::matchers::{any, path_regex};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("docker.sock");
        let engine = MockServer::start().await;
        let box_state = serde_json::json!({"Id": "box", "State": {"Status": "running"}});
        Mock::given(path_regex("^/containers/create$"))
            .and(body_partial_json(
                serde_json::json!({"Image": "missing:latest"}),
            ))
            .respond_with(ResponseTemplate::new(404))
            .mount(&engine)
            .await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_json(box_state))
            .mount(&engine)
            .await;
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let address = *engine.address();
        tokio::spawn(async move {
            while let Ok((mut from, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut to = tokio::net::TcpStream::connect(address).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut from, &mut to).await;
                });
            }
        });
        let seen = async || {
            let calls = engine.received_requests().await.unwrap();
            let line = |r: &wiremock::Request| {
                let query = r.url.query().map(|q| format!("?{q}")).unwrap_or_default();
                format!("{} {}{query}", r.method, r.url.path())
            };
            calls.iter().map(line).collect::<Vec<_>>()
        };

        // The rules for network addresses block all local ones here.
        let strict = || UnifiedMachinePoolProvider::new(SsrfPolicy::default()).unwrap();
        let docker = SandboxProviderKind::Docker;
        let provider = strict().with_docker_socket(path.to_str().unwrap()).unwrap();
        let mut req = sample_req(docker, "");
        let cfg = serde_json::json!({"image": "alpine:latest"});
        req.provider_config = cfg.clone();
        provider.check_connection(docker, &cfg, None).await.unwrap();
        let id = provider
            .provision(req.clone())
            .await
            .unwrap()
            .provider_resource_id;
        let state = provider.observe_runtime(docker, &cfg, None, &id).await;
        assert_eq!(state.unwrap(), ProviderRuntimeState::Running);
        provider.delete(docker, &cfg, None, &id).await.unwrap();
        assert_eq!(
            seen().await,
            [
                "GET /_ping",
                "POST /containers/create?name=cobordum-mch-test1",
                "POST /containers/box/start",
                "GET /containers/box/json",
                "DELETE /containers/box?force=true",
            ]
        );

        req.provider_config = serde_json::json!({"image": "missing:latest"});
        let failure = provider.provision(req).await.unwrap_err();
        assert!(failure.error.message.contains("does not have the image"));
        assert_eq!(failure.pending_cleanup, None);

        // Another provider, or a pool with an endpoint, never gets the socket.
        let before = seen().await;
        for (kind, url) in [
            (docker, "http://127.0.0.1:9".to_owned()),
            (docker, format!("unix://{}", path.display())),
            (SandboxProviderKind::E2b, "http://127.0.0.1:9".to_owned()),
        ] {
            let cfg = serde_json::json!({"api_base_url": url});
            let refused = provider.check_connection(kind, &cfg, None).await;
            assert_eq!(refused.unwrap_err().code, ErrorCode::ValidationFailed);
        }
        assert_eq!(seen().await, before);

        let gone = format!("unix://{}/gone.sock", dir.path().display());
        let provider = strict().with_docker_socket(&gone).unwrap();
        let error = provider.check_connection(docker, &cfg, None).await;
        assert!(error.unwrap_err().message.contains("Docker socket"));
        assert!(strict().with_docker_socket("docker.sock").is_err());
        assert!(strict().with_docker_socket("tcp://127.0.0.1:2375").is_err());
    }

    #[tokio::test]
    async fn cloud_requests_match_the_published_provider_schemas() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "sandboxID": "sbx", "id": "sbx"
            })))
            .mount(&server)
            .await;
        let provider = UnifiedMachinePoolProvider::new(loopback_ssrf()).unwrap();
        let mut req = sample_req(SandboxProviderKind::E2b, &server.uri());
        provider.provision(req.clone()).await.unwrap();
        req.provider_config["timeout_seconds"] = serde_json::json!(86_400);
        provider.provision(req).await.unwrap();
        let mut req = sample_req(SandboxProviderKind::Daytona, &server.uri());
        req.memory_mb = 1536;
        req.provider_config["image"] = serde_json::json!("example/box:1");
        provider.provision(req.clone()).await.unwrap();
        let sent: Vec<serde_json::Value> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| r.body_json().unwrap())
            .collect();
        assert_eq!(sent[0]["timeout"], 3600);
        assert_eq!(sent[1]["timeout"], 86_400);
        assert_eq!(sent[2]["cpu"], req.cpu);
        assert_eq!(sent[2]["memory"], 2);
        assert_eq!(sent[2]["autoStopInterval"], 0);
        assert_eq!(
            sent[2]["buildInfo"]["dockerfileContent"],
            "FROM example/box:1\n"
        );
    }

    #[tokio::test]
    async fn cloud_paths_headers_and_ids_match_the_published_apis() {
        let server = MockServer::start().await;
        let provider = UnifiedMachinePoolProvider::new(loopback_ssrf()).unwrap();
        for (kind, at, (name, value), reply) in [
            (
                SandboxProviderKind::Agent37,
                "/v1/instances",
                ("Authorization", "Bearer secret-api-key"),
                serde_json::json!({"id": "box", "status": "running"}),
            ),
            (
                SandboxProviderKind::Novita,
                "/sandboxes",
                ("X-API-KEY", "secret-api-key"),
                serde_json::json!({"sandboxID": "box", "state": "running"}),
            ),
            (
                SandboxProviderKind::Superserve,
                "/sandboxes",
                ("X-API-Key", "secret-api-key"),
                serde_json::json!({"id": "box", "status": "active"}),
            ),
        ] {
            server.reset().await;
            for (verb, at) in [("POST", at.to_owned()), ("GET", format!("{at}/box"))] {
                Mock::given(method(verb))
                    .and(path(at))
                    .and(header(name, value))
                    .respond_with(ResponseTemplate::new(200).set_body_json(&reply))
                    .mount(&server)
                    .await;
            }
            let mut req = sample_req(kind, &server.uri());
            req.memory_mb = 1536;
            let created = provider.provision(req.clone()).await.unwrap();
            assert_eq!(created.provider_resource_id, "box");
            let state = provider
                .observe_runtime(kind, &req.provider_config, req.credentials.as_ref(), "box")
                .await
                .unwrap();
            assert_eq!(state, ProviderRuntimeState::Running);
            let sent = server.received_requests().await.unwrap();
            let sent: serde_json::Value = sent[0].body_json().unwrap();
            let (env, size) = match kind {
                SandboxProviderKind::Agent37 => {
                    let size = serde_json::json!({"cpu": 2, "memory": 4});
                    assert_eq!(sent["template"], "alpine:latest");
                    (&sent["env"], sent["resources"] == size)
                }
                SandboxProviderKind::Novita => {
                    assert_eq!(sent["templateID"], "base");
                    (&sent["envVars"], sent["timeout"] == 3600)
                }
                _ => {
                    assert_eq!(sent["from_template"], "alpine:latest");
                    let size = sent.get("vcpu").is_none() && sent.get("memory_mib").is_none();
                    (&sent["env_vars"], size)
                }
            };
            assert!(size, "{sent}");
            assert_eq!(env["COBORDUM_MACHINE_TOKEN"], "cbdm_test_token_123");
        }
    }

    #[test]
    fn e2b_process_address_uses_the_domain_of_the_sandbox() {
        let url = |base: &str, sandbox: serde_json::Value| {
            UnifiedMachinePoolProvider::e2b_process_url(base, &sandbox, "box").ok()
        };
        let at = |domain: &str| Some(format!("https://49983-box.{domain}/process.Process/Start"));
        let api = "https://api.e2b.app";
        assert_eq!(url(api, serde_json::json!({"domain": null})), at("e2b.app"));
        assert_eq!(
            url(api, serde_json::json!({"domain": "e2b.example"})),
            at("e2b.example")
        );
        assert_eq!(url("https://gateway.example", serde_json::json!({})), None);
    }

    /// The answers were recorded from E2B's process API.
    #[tokio::test]
    async fn e2b_daemon_start_needs_a_successful_end_event() {
        let frame = |flag: u8, message: &str| {
            let mut frame = vec![flag];
            frame.extend((message.len() as u32).to_be_bytes());
            frame.extend(message.as_bytes());
            frame
        };
        let start = frame(0, r#"{"event":{"start":{"pid":1544}}}"#);
        let end = |fields: &str| {
            let end = format!(r#"{{"event":{{"end":{{{fields}}}}}}}"#);
            [start.clone(), frame(0, &end), frame(2, "{}")].concat()
        };
        let ok = end(r#""exited":true,"status":"exit status 0""#);
        let cut = ok[..start.len() + 20].to_vec();
        let failed = |code: u8| end(&format!(r#""exitCode":{code},"exited":true"#));
        let provider = UnifiedMachinePoolProvider::new(SsrfPolicy {
            allow_loopback: true,
            ..Default::default()
        })
        .unwrap();
        for (status, answer, expected) in [
            (200, ok, None),
            (200, failed(127), Some("template does not contain it")),
            (200, failed(1), Some("exit code 1")),
            (
                200,
                end(r#""exited":false,"status":"signal: killed""#),
                Some("was stopped"),
            ),
            (200, cut, Some("ended early")),
            (
                200,
                frame(2, r#"{"error":{"code":"internal"}}"#),
                Some("ended early"),
            ),
            (401, Vec::new(), Some("HTTP 401")),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/process.Process/Start"))
                .and(header("X-Access-Token", "sandbox-token"))
                .and(header("Content-Type", "application/connect+json"))
                .respond_with(ResponseTemplate::new(status).set_body_bytes(answer))
                .mount(&server)
                .await;
            let url = format!("{}/process.Process/Start", server.uri());
            let result = provider
                .run_in_e2b(&url, "sandbox-token", START_DAEMON)
                .await;
            match expected {
                None => result.unwrap(),
                Some(text) => {
                    let message = result.unwrap_err().message;
                    assert!(message.contains(text), "{message}");
                }
            }
            let sent = server.received_requests().await.unwrap();
            let (head, message) = sent[0].body.split_at(5);
            assert_eq!(head[0], 0);
            assert_eq!(head[1..], (message.len() as u32).to_be_bytes());
            let message: serde_json::Value = serde_json::from_slice(message).unwrap();
            assert_eq!(message["process"]["args"][1], START_DAEMON);
        }
    }

    #[tokio::test]
    async fn an_e2b_sandbox_without_a_daemon_is_removed_or_kept_for_cleanup() {
        let provider = UnifiedMachinePoolProvider::new(SsrfPolicy {
            allow_loopback: true,
            ..Default::default()
        })
        .unwrap();
        for (status, left) in [(204, None), (500, Some("box"))] {
            let server = MockServer::start().await;
            // The process API of this sandbox cannot be found.
            let created = serde_json::json!({"sandboxID": "box", "envdAccessToken": "token"});
            Mock::given(method("POST"))
                .and(path("/sandboxes"))
                .respond_with(ResponseTemplate::new(201).set_body_json(created))
                .mount(&server)
                .await;
            Mock::given(method("DELETE"))
                .and(path("/sandboxes/box"))
                .respond_with(ResponseTemplate::new(status))
                .expect(1)
                .mount(&server)
                .await;
            let failure = provider
                .provision(sample_req(SandboxProviderKind::E2b, &server.uri()))
                .await
                .unwrap_err();
            assert_eq!(failure.pending_cleanup.as_deref(), left);
            let sent = server.received_requests().await.unwrap();
            let sent: serde_json::Value = sent[0].body_json().unwrap();
            assert_eq!(sent["secure"], true);
        }
    }

    #[test]
    fn agent37_gets_the_smallest_listed_size_that_fits() {
        for (cpu, memory_mb, shape) in [
            (1, 512, (2, 4)),
            (2, 4096, (2, 4)),
            (2, 4097, (4, 8)),
            (3, 1024, (4, 8)),
            (4, 32_768, (4, 32)),
        ] {
            assert_eq!(agent37_shape(cpu, memory_mb).unwrap(), shape);
        }
        assert!(agent37_shape(5, 1024).is_err());
        assert!(agent37_shape(2, 32_769).is_err());
    }

    #[tokio::test]
    async fn providers_without_a_usable_public_api_need_a_gateway() {
        let provider = UnifiedMachinePoolProvider::new(loopback_ssrf()).unwrap();
        for kind in [
            SandboxProviderKind::Arker,
            SandboxProviderKind::Boxd,
            SandboxProviderKind::Createos,
            SandboxProviderKind::Freestyle,
            SandboxProviderKind::Modal,
            SandboxProviderKind::Tenki,
        ] {
            let error = provider
                .check_connection(kind, &serde_json::json!({}), None)
                .await
                .unwrap_err();
            assert_eq!(error.code, ErrorCode::ValidationFailed);
            assert!(error.message.contains("api_base_url"), "{error}");
        }
    }

    #[tokio::test]
    async fn a_blaxel_machine_is_resumed_through_its_own_host() {
        let server = MockServer::start().await;
        let provider = UnifiedMachinePoolProvider::new(loopback_ssrf()).unwrap();
        let own = format!("{}/own", server.uri());
        Mock::given(method("POST"))
            .and(path("/v0/sandboxes"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "metadata": {"name": "box", "url": own}
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/own/resume"))
            .and(header("Authorization", "Bearer secret-api-key"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        let kind = SandboxProviderKind::Blaxel;
        let req = sample_req(kind, &server.uri());
        let created = provider.provision(req.clone()).await.unwrap();
        assert_eq!(created.sandbox_url.as_deref(), Some(own.as_str()));
        let wake = async |url: Option<&str>| {
            let (config, key) = (&req.provider_config, req.credentials.as_ref());
            provider.wake(kind, config, key, "box", url).await
        };
        wake(Some(&own)).await.unwrap();
        for refused in [
            None,
            Some("https://bl.run.example.com"),
            Some("https://8.8.8.8"),
        ] {
            let error = wake(refused).await.unwrap_err();
            assert_eq!(error.code, ErrorCode::ValidationFailed, "{refused:?}");
        }
    }

    #[tokio::test]
    async fn e2b_and_unikraft_drivers_use_provider_specific_headers_and_methods() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/sandboxes"))
            .and(header("X-API-Key", "secret-api-key"))
            .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
                "sandboxID": "sbx_e2b_99"
            })))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/v1/instances/uk-uuid-1/start"))
            .and(header("Authorization", "Bearer secret-api-key"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let provider = UnifiedMachinePoolProvider::new(loopback_ssrf()).unwrap();
        let e2b_req = sample_req(SandboxProviderKind::E2b, &server.uri());
        let out = provider.provision(e2b_req).await.unwrap();
        assert_eq!(out.provider_resource_id, "sbx_e2b_99");

        let uk_cfg = serde_json::json!({ "api_base_url": server.uri() });
        let uk_creds = serde_json::json!({ "value": "secret-api-key" });
        provider
            .wake(
                SandboxProviderKind::Unikraft,
                &uk_cfg,
                Some(&uk_creds),
                "uk-uuid-1",
                None,
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn local_exec_caps_noisy_output_and_kills_on_timeout() {
        let adapter = TokioLocalExecAdapter;
        let aid = PublicId::new(IdKind::Agent);
        let (code, out) = adapter
            .run_command(aid, "sh", "echo hello_world", 5)
            .await
            .unwrap();
        assert_eq!(code, 0);
        assert!(out.contains("hello_world"));

        let sleep_cmd = if cfg!(windows) {
            "ping -n 11 127.0.0.1 >NUL"
        } else {
            "sleep 10"
        };
        let err = adapter
            .run_command(aid, "sh", sleep_cmd, 1)
            .await
            .unwrap_err();
        assert!(err.message.contains("timed out"));

        // Verify run_command_with_cwd honors custom working directory
        let custom_dir = tempfile::tempdir().unwrap();
        let pwd_cmd = if cfg!(windows) { "cd" } else { "pwd" };
        let (code2, out2) = adapter
            .run_command_with_cwd(
                aid,
                "sh",
                pwd_cmd,
                Some(&custom_dir.path().display().to_string()),
                5,
            )
            .await
            .unwrap();
        assert_eq!(code2, 0);
        let expected_name = custom_dir
            .path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(out2.contains(&expected_name));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn local_exec_returns_when_the_command_exits_and_stops_its_background_job() {
        let started = std::time::Instant::now();
        let (code, out) = TokioLocalExecAdapter
            .run_command(
                PublicId::new(IdKind::Agent),
                "sh",
                "sleep 30 & echo started $!; exit 3",
                20,
            )
            .await
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_eq!(code, 3);
        let job = out
            .strip_prefix("started ")
            .and_then(|rest| rest.lines().next())
            .unwrap();
        assert!(out.contains("were stopped"), "{out}");
        let alive = || {
            std::process::Command::new("kill")
                .args(["-0", job])
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success()
        };
        // Its adoptive parent reaps it a moment later.
        for _ in 0..50 {
            if !alive() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("background job {job} is still running");
    }

    #[tokio::test]
    async fn failed_docker_start_rolls_back_only_the_returned_resource() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/containers/create"))
            .respond_with(
                ResponseTemplate::new(201).set_body_json(serde_json::json!({"Id":"fixture_23"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/containers/fixture_23/start"))
            .respond_with(ResponseTemplate::new(500).set_body_string("private-provider-response"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/containers/fixture_23"))
            .and(query_param("force", "true"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        let provider = UnifiedMachinePoolProvider::new(loopback_ssrf()).unwrap();
        let err = provider
            .provision(sample_req(SandboxProviderKind::Docker, &server.uri()))
            .await
            .unwrap_err();
        assert_eq!(err.error.code, ErrorCode::UpstreamUnavailable);
        assert!(!err.error.message.contains("private-provider-response"));
    }

    #[tokio::test]
    async fn malformed_success_never_starts_an_assumed_resource() {
        for body in ["not-json", "{}", r#"{"Id":"."}"#, r#"{"Id":"bad/id"}"#] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path("/containers/create"))
                .respond_with(ResponseTemplate::new(201).set_body_string(body))
                .expect(1)
                .mount(&server)
                .await;
            let provider = UnifiedMachinePoolProvider::new(loopback_ssrf()).unwrap();
            let err = provider
                .provision(sample_req(SandboxProviderKind::Docker, &server.uri()))
                .await
                .unwrap_err();
            assert_eq!(err.error.code, ErrorCode::UpstreamUnavailable);
            // The container may exist. Docker also finds it by its name.
            let name = sample_req(SandboxProviderKind::Docker, "").allocation_name;
            assert_eq!(err.pending_cleanup, Some(name));
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
        }
    }

    #[tokio::test]
    async fn only_an_ambiguous_docker_create_leaves_a_resource_to_clean_up() {
        let provider = UnifiedMachinePoolProvider::new(loopback_ssrf()).unwrap();
        for (kind, status, pending) in [
            (SandboxProviderKind::Docker, 500, true),
            (SandboxProviderKind::Docker, 408, true),
            (SandboxProviderKind::Docker, 404, false),
            (SandboxProviderKind::Docker, 409, false),
            (SandboxProviderKind::E2b, 503, false),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(status))
                .mount(&server)
                .await;
            let err = provider
                .provision(sample_req(kind, &server.uri()))
                .await
                .unwrap_err();
            assert_eq!(err.pending_cleanup.is_some(), pending, "{kind:?} {status}");
        }
        // Nothing was sent, so nothing can exist.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", closed.local_addr().unwrap());
        drop(closed);
        let err = provider
            .provision(sample_req(SandboxProviderKind::Docker, &url))
            .await
            .unwrap_err();
        assert_eq!(err.pending_cleanup, None);
    }

    #[test]
    fn resource_id_validation_and_endpoint_config_aliases() {
        assert!(UnifiedMachinePoolProvider::validate_resource_id("ctr_123-abc:v1.0").is_ok());
        for bad in ["", ".", "a/b", "a..b", "id#frag", "id%20x", "id\\x", "a b"] {
            assert!(
                UnifiedMachinePoolProvider::validate_resource_id(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
        for key in ["api_base_url", "base_url", "endpoint_url", "endpoint"] {
            let cfg = serde_json::json!({ key: "https://custom.provider.example" });
            assert_eq!(
                UnifiedMachinePoolProvider::endpoint(SandboxProviderKind::Daytona, &cfg).unwrap(),
                "https://custom.provider.example"
            );
        }
    }
}
