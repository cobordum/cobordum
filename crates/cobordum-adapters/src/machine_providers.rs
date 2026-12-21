//! Unified Machine Pool Sandbox Provider Adapter covering all 14 Cobordum providers:
//! agent37, arker, blaxel, boxd, createos, daytona, docker, e2b, freestyle, modal, novita, superserve, tenki, unikraft.

use async_trait::async_trait;
use cobordum_domain::error::{DomainError, DomainResult};
use cobordum_domain::machine::SandboxProviderKind;
use cobordum_domain::ssrf::SsrfPolicy;
use cobordum_ports::machine_provider::{
    LocalExecPort, MachinePoolProviderPort, ProviderRuntimeState, ProvisionOutcome,
    ProvisionRequest,
};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct UnifiedMachinePoolProvider {
    client: reqwest::Client,
    ssrf: SsrfPolicy,
}

impl UnifiedMachinePoolProvider {
    pub fn new(ssrf: SsrfPolicy) -> DomainResult<Self> {
        let client = crate::ssrf_http::build_ssrf_safe_client(
            ssrf.clone(),
            Duration::from_secs(15),
            "cobordum-machine-pool/1.0",
        )?;
        Ok(Self { client, ssrf })
    }

    fn default_endpoint(provider: SandboxProviderKind, cfg: &serde_json::Value) -> String {
        if let Some(url) = cfg
            .get("api_base_url")
            .or_else(|| cfg.get("endpoint"))
            .and_then(serde_json::Value::as_str)
        {
            return url.to_owned();
        }
        match provider {
            SandboxProviderKind::Agent37 => "https://api.agent37.ai".to_owned(),
            SandboxProviderKind::Arker => "https://us-east.arker.ai/api".to_owned(),
            SandboxProviderKind::Blaxel => "https://api.blaxel.ai".to_owned(),
            SandboxProviderKind::Boxd => "https://api.boxd.dev".to_owned(),
            SandboxProviderKind::Createos => "https://api.sb.createos.sh".to_owned(),
            SandboxProviderKind::Daytona => "https://app.daytona.io/api".to_owned(),
            SandboxProviderKind::Docker => "https://127.0.0.1:2376".to_owned(),
            SandboxProviderKind::E2b => "https://api.e2b.app".to_owned(),
            SandboxProviderKind::Freestyle => "https://api.freestyle.sh/v5".to_owned(),
            SandboxProviderKind::Modal => "https://api.modal.com".to_owned(),
            SandboxProviderKind::Novita => "https://us-phx-1.sandbox.novita.ai".to_owned(),
            SandboxProviderKind::Superserve => "https://api.superserve.dev".to_owned(),
            SandboxProviderKind::Tenki => "https://api.tenki.cloud".to_owned(),
            SandboxProviderKind::Unikraft => "https://api.fra0.unikraft.cloud".to_owned(),
        }
    }
}

#[async_trait]
impl MachinePoolProviderPort for UnifiedMachinePoolProvider {
    async fn check_connection(
        &self,
        provider: SandboxProviderKind,
        provider_config: &serde_json::Value,
        _credentials: Option<&serde_json::Value>,
    ) -> DomainResult<()> {
        let endpoint = Self::default_endpoint(provider, provider_config);
        self.ssrf
            .validate_endpoint_url(&endpoint, "machine_pool_provider")?;
        Ok(())
    }

    async fn provision(&self, req: ProvisionRequest) -> DomainResult<ProvisionOutcome> {
        let endpoint = Self::default_endpoint(req.provider, &req.provider_config);
        self.ssrf
            .validate_endpoint_url(&endpoint, "machine_pool_provider")?;

        // If provider_config explicitly sets `mode: "local_simulated"` (for offline K8s/CI tests),
        // return deterministic allocation immediately; otherwise invoke provider REST API.
        if req
            .provider_config
            .get("mode")
            .and_then(serde_json::Value::as_str)
            == Some("local_simulated")
        {
            return Ok(ProvisionOutcome {
                provider_resource_id: req.allocation_name,
                sandbox_url: Some(format!("https://{}.local.sandbox", req.machine_id)),
            });
        }

        let payload = serde_json::json!({
            "name": req.allocation_name,
            "cpu": req.cpu,
            "memory_mb": req.memory_mb,
            "env": req.env,
            "control_plane_url": req.control_plane_url,
        });
        let mut http_req = self.client.post(format!("{}/sandboxes", endpoint.trim_end_matches('/'))).json(&payload);
        if let Some(token) = req
            .credentials
            .as_ref()
            .and_then(|c| c.get("value").or_else(|| c.get("api_key")))
            .and_then(serde_json::Value::as_str)
        {
            http_req = http_req.header("Authorization", format!("Bearer {token}"));
        }
        let resp = http_req
            .send()
            .await
            .map_err(|e| DomainError::new(cobordum_domain::error::ErrorCode::UpstreamUnavailable, e.to_string()))?;
        if !resp.status().is_success() {
            return Err(DomainError::new(
                cobordum_domain::error::ErrorCode::UpstreamUnavailable,
                format!("provider {:?} provision failed with HTTP {}", req.provider, resp.status()),
            ));
        }
        let body: serde_json::Value = resp.json().await.unwrap_or_else(|_| serde_json::json!({}));
        Ok(ProvisionOutcome {
            provider_resource_id: body
                .get("id")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
                .unwrap_or(req.allocation_name),
            sandbox_url: body
                .get("url")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned),
        })
    }

    async fn delete(
        &self,
        provider: SandboxProviderKind,
        provider_config: &serde_json::Value,
        credentials: Option<&serde_json::Value>,
        provider_resource_id: &str,
    ) -> DomainResult<()> {
        if provider_config
            .get("mode")
            .and_then(serde_json::Value::as_str)
            == Some("local_simulated")
        {
            return Ok(());
        }
        let endpoint = Self::default_endpoint(provider, provider_config);
        self.ssrf
            .validate_endpoint_url(&endpoint, "machine_pool_provider")?;
        let mut http_req = self.client.delete(format!(
            "{}/sandboxes/{}",
            endpoint.trim_end_matches('/'),
            provider_resource_id
        ));
        if let Some(token) = credentials
            .and_then(|c| c.get("value").or_else(|| c.get("api_key")))
            .and_then(serde_json::Value::as_str)
        {
            http_req = http_req.header("Authorization", format!("Bearer {token}"));
        }
        let _ = http_req.send().await;
        Ok(())
    }

    async fn wake(
        &self,
        provider: SandboxProviderKind,
        _provider_config: &serde_json::Value,
        _credentials: Option<&serde_json::Value>,
        _provider_resource_id: &str,
        sandbox_url: Option<&str>,
    ) -> DomainResult<()> {
        if !provider.supports_sleep_wake() {
            return Ok(());
        }
        if let Some(url) = sandbox_url {
            self.ssrf.validate_endpoint_url(url, "sandbox_wake")?;
            let _ = self.client.get(url).send().await;
        }
        Ok(())
    }

    async fn observe_runtime(
        &self,
        _provider: SandboxProviderKind,
        provider_config: &serde_json::Value,
        _credentials: Option<&serde_json::Value>,
        _provider_resource_id: &str,
    ) -> DomainResult<ProviderRuntimeState> {
        if provider_config
            .get("mode")
            .and_then(serde_json::Value::as_str)
            == Some("local_simulated")
        {
            return Ok(ProviderRuntimeState::Running);
        }
        Ok(ProviderRuntimeState::Unknown)
    }
}

/// Isolated local-process execution adapter implementing `LocalExecPort` (strictly gated by config).
#[derive(Debug, Clone, Default)]
pub struct TokioLocalExecAdapter;

#[async_trait]
impl LocalExecPort for TokioLocalExecAdapter {
    async fn run_command(
        &self,
        agent_id: cobordum_domain::public_id::PublicId,
        shell: &str,
        command: &str,
        timeout_secs: u64,
    ) -> DomainResult<(i32, String)> {
        let bin = match shell {
            "bash" => "bash",
            "zsh" => "zsh",
            _ => "/bin/sh",
        };
        let isolated_dir = std::env::temp_dir()
            .join("cobordum-exec")
            .join(agent_id.encode());
        let _ = tokio::fs::create_dir_all(&isolated_dir).await;
        let mut child = tokio::process::Command::new(bin);
        child
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &isolated_dir)
            .current_dir(&isolated_dir)
            .arg("-c")
            .arg(command);
        let output = tokio::time::timeout(
            Duration::from_secs(timeout_secs.clamp(1, 300)),
            child.output(),
        )
        .await
        .map_err(|_| DomainError::internal(format!("command timed out after {timeout_secs}s")))?
        .map_err(|e| DomainError::internal(format!("command exec failed: {e}")))?;
        let stdout = String::from_utf8_lossy(&output.stdout).replace('\0', "\u{2400}");
        let stderr = String::from_utf8_lossy(&output.stderr).replace('\0', "\u{2400}");
        let combined = if stderr.is_empty() {
            stdout
        } else {
            format!("{stdout}\n[stderr]\n{stderr}")
        };
        Ok((output.status.code().unwrap_or(-1), combined))
    }
}
