//! Thin wrapper around the `docker` CLI. Every invocation passes arguments as an array
//! (never through a host shell) and carries an explicit timeout.

use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

pub const STATUS_TIMEOUT: Duration = Duration::from_secs(10);
pub const START_TIMEOUT: Duration = Duration::from_secs(60);
pub const PAUSE_TIMEOUT: Duration = Duration::from_secs(60);
pub const CREATE_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone)]
pub struct DockerOutput {
    pub success: bool,
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl DockerOutput {
    pub fn error_text(&self) -> String {
        let text = self.stderr.trim();
        if !text.is_empty() {
            return text.to_string();
        }
        let text = self.stdout.trim();
        if !text.is_empty() {
            return text.to_string();
        }
        match self.code {
            Some(code) => format!("docker exited with code {code}"),
            None => "docker exited without a status code".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DockerClient {
    program: String,
    config_dir: Option<std::path::PathBuf>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct HostLimitSupport {
    pub memory: bool,
    pub cpu: bool,
}

#[derive(Debug, Clone)]
pub struct NetworkInfo {
    pub subnet: String,
    pub gateway: String,
    pub bridge: String,
    pub ipv6_subnet: Option<String>,
    pub ipv6_gateway: Option<String>,
    pub enable_ipv6: bool,
}

fn canonical_ip_string(raw: &str) -> Option<String> {
    raw.trim().parse::<std::net::IpAddr>().ok().map(|ip| ip.to_string())
}

fn canonical_cidr_string(raw: &str) -> Option<String> {
    let (addr, prefix) = raw.trim().split_once('/')?;
    let prefix: u8 = prefix.trim().parse().ok()?;
    match addr.trim().parse::<std::net::IpAddr>().ok()? {
        std::net::IpAddr::V4(v4) => {
            if prefix > 32 {
                return None;
            }
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix)) };
            Some(format!("{}/{}", std::net::Ipv4Addr::from(u32::from(v4) & mask), prefix))
        }
        std::net::IpAddr::V6(v6) => {
            if prefix > 128 {
                return None;
            }
            let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - u32::from(prefix)) };
            Some(format!("{}/{}", std::net::Ipv6Addr::from(u128::from(v6) & mask), prefix))
        }
    }
}

fn first_usable_ipv6(cidr: &str) -> Option<String> {
    let (network, prefix) = cidr.trim().split_once('/')?;
    let addr = network.trim().parse::<std::net::Ipv6Addr>().ok()?;
    let prefix: u8 = prefix.trim().parse().ok()?;
    if prefix > 128 {
        return None;
    }
    let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - u32::from(prefix)) };
    let bits = (u128::from(addr) & mask) | 1;
    Some(std::net::Ipv6Addr::from(bits).to_string())
}

impl DockerClient {
    pub fn new(program: impl Into<String>) -> Self {
        Self { program: program.into(), config_dir: None }
    }

    pub fn with_config_dir(
        program: impl Into<String>,
        config_dir: Option<std::path::PathBuf>,
    ) -> Self {
        Self { program: program.into(), config_dir }
    }

    /// Run `docker <args...>` with captured stdout/stderr and a hard timeout.
    pub async fn run(&self, args: &[&str], timeout: Duration) -> Result<DockerOutput, String> {
        let mut cmd = Command::new(&self.program);
        if let Some(dir) = &self.config_dir {
            cmd.env("DOCKER_CONFIG", dir);
        }
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(unix)]
        cmd.process_group(0);
        let label = args.first().copied().unwrap_or("command").to_string();
        let output = tokio::time::timeout(timeout, cmd.output()).await;
        match output {
            Err(_) => Err(format!(
                "docker {label} timed out after {}s",
                timeout.as_secs()
            )),
            Ok(Err(err)) => Err(format!("failed to run docker {label}: {err}")),
            Ok(Ok(output)) => Ok(DockerOutput {
                success: output.status.success(),
                code: output.status.code(),
                stdout: String::from_utf8_lossy(&output.stdout).trim_end().to_string(),
                stderr: String::from_utf8_lossy(&output.stderr).trim_end().to_string(),
            }),
        }
    }

    pub async fn run_checked(&self, args: &[&str], timeout: Duration) -> Result<DockerOutput, String> {
        let out = self.run(args, timeout).await?;
        if out.success {
            Ok(out)
        } else {
            Err(out.error_text())
        }
    }

    /// `docker info --format '{{json .}}'`; returns the parsed JSON and host limit support.
    pub async fn info_json(&self) -> Result<(serde_json::Value, HostLimitSupport), String> {
        let out = self
            .run(&["info", "--format", "{{json .}}"], STATUS_TIMEOUT)
            .await?;
        if !out.success {
            return Err(out.error_text());
        }
        let value: serde_json::Value = serde_json::from_str(out.stdout.trim())
            .map_err(|err| format!("invalid docker info JSON: {err}"))?;
        let support = HostLimitSupport {
            memory: value
                .get("MemoryLimit")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
            cpu: value
                .get("CpuCfsQuota")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
                && value
                    .get("CpuCfsPeriod")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
        };
        Ok((value, support))
    }

    pub async fn image_exists(&self, image: &str) -> Result<bool, String> {
        let out = self.run(&["image", "inspect", image], STATUS_TIMEOUT).await?;
        if out.success {
            Ok(true)
        } else {
            let text = out.error_text().to_ascii_lowercase();
            if text.contains("no such image")
                || text.contains("no such object")
                || text.contains("not found")
            {
                Ok(false)
            } else {
                Err(out.error_text())
            }
        }
    }

    pub async fn container_status(&self, name: &str) -> Result<Option<String>, String> {
        let out = self
            .run(&["inspect", "--format", "{{.State.Status}}", name], STATUS_TIMEOUT)
            .await?;
        if out.success {
            let status = out.stdout.trim();
            if status.is_empty() {
                Ok(None)
            } else {
                Ok(Some(status.to_string()))
            }
        } else {
            let text = out.error_text().to_ascii_lowercase();
            if text.contains("no such object")
                || text.contains("no such container")
                || text.contains("not found")
            {
                Ok(None)
            } else {
                Err(out.error_text())
            }
        }
    }

    pub async fn network_inspect(&self, name: &str) -> Result<Option<NetworkInfo>, String> {
        let out = self.run(&["network", "inspect", name], STATUS_TIMEOUT).await?;
        if !out.success {
            let text = out.error_text().to_ascii_lowercase();
            if text.contains("no such network") || text.contains("not found") {
                return Ok(None);
            }
            return Err(out.error_text());
        }
        let value: serde_json::Value = serde_json::from_str(out.stdout.trim())
            .map_err(|err| format!("invalid docker network inspect JSON: {err}"))?;
        let first = value
            .as_array()
            .and_then(|items| items.first())
            .ok_or_else(|| "docker network inspect returned an empty list".to_string())?;
        let id = first
            .get("Id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string();
        let enable_ipv6 = first
            .get("EnableIPv6")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let mut subnet = String::new();
        let mut gateway = String::new();
        let mut ipv6_subnet: Option<String> = None;
        let mut ipv6_gateway: Option<String> = None;
        if let Some(configs) = first
            .get("IPAM")
            .and_then(|v| v.get("Config"))
            .and_then(serde_json::Value::as_array)
        {
            for config in configs {
                let entry_subnet = config
                    .get("Subnet")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .trim();
                if entry_subnet.is_empty() {
                    continue;
                }
                let entry_gateway = config
                    .get("Gateway")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if entry_subnet.contains(':') {
                    if ipv6_subnet.is_none() {
                        let canonical_subnet = canonical_cidr_string(entry_subnet)
                            .unwrap_or_else(|| entry_subnet.to_string());
                        ipv6_gateway = if !entry_gateway.is_empty() {
                            Some(canonical_ip_string(&entry_gateway).unwrap_or(entry_gateway))
                        } else {
                            first_usable_ipv6(&canonical_subnet)
                        };
                        ipv6_subnet = Some(canonical_subnet);
                    }
                } else if subnet.is_empty() {
                    subnet = canonical_cidr_string(entry_subnet)
                        .unwrap_or_else(|| entry_subnet.to_string());
                    gateway = if !entry_gateway.is_empty() {
                        canonical_ip_string(&entry_gateway).unwrap_or(entry_gateway)
                    } else {
                        entry_gateway
                    };
                }
            }
        }
        if id.is_empty() || subnet.is_empty() {
            return Err("docker network inspect missing id/subnet".to_string());
        }
        let short: String = id.chars().take(12).collect();
        let bridge = format!("br-{short}");
        Ok(Some(NetworkInfo {
            subnet,
            gateway,
            bridge,
            ipv6_subnet,
            ipv6_gateway,
            enable_ipv6,
        }))
    }

    pub async fn create_network(&self, name: &str, project_id: &str) -> Result<NetworkInfo, String> {
        let label = format!("oxsy.project_env={project_id}");
        let args = [
            "network",
            "create",
            "--driver",
            "bridge",
            // Explicitly disable IPv6 assignment instead of relying on Docker's daemon
            // default. Current Docker (29.x) supports --ipv6=false; IPv6 firewall rules are
            // still installed as defense in depth for link-local and pre-existing networks.
            "--ipv6=false",
            "--label",
            &label,
            name,
        ];
        let out = self.run(&args, CREATE_TIMEOUT).await?;
        if !out.success {
            // A previous creation may have succeeded concurrently; inspect before failing.
            if let Some(info) = self.network_inspect(name).await? {
                return Ok(info);
            }
            return Err(out.error_text());
        }
        self.network_inspect(name)
            .await?
            .ok_or_else(|| format!("docker network {name} missing after create"))
    }

    pub async fn create_container(&self, args: &[String]) -> Result<(), String> {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = self.run(&refs, CREATE_TIMEOUT).await?;
        if out.success {
            Ok(())
        } else {
            Err(out.error_text())
        }
    }

    pub async fn start_container(&self, name: &str) -> Result<(), String> {
        self.run_checked(&["start", name], START_TIMEOUT).await.map(|_| ())
    }

    pub async fn pause_container(&self, name: &str) -> Result<(), String> {
        self.run_checked(&["pause", name], PAUSE_TIMEOUT).await.map(|_| ())
    }

    pub async fn unpause_container(&self, name: &str) -> Result<(), String> {
        self.run_checked(&["unpause", name], START_TIMEOUT).await.map(|_| ())
    }

    pub async fn restart_container(&self, name: &str) -> Result<(), String> {
        self.run_checked(&["restart", name], START_TIMEOUT).await.map(|_| ())
    }

    pub async fn remove_container_force(&self, name: &str) -> Result<(), String> {
        let out = self.run(&["rm", "-f", name], START_TIMEOUT).await?;
        if out.success {
            Ok(())
        } else {
            let text = out.error_text().to_ascii_lowercase();
            if text.contains("no such container") || text.contains("no such object") {
                Ok(())
            } else {
                Err(out.error_text())
            }
        }
    }

    pub async fn remove_network(&self, name: &str) -> Result<(), String> {
        let out = self.run(&["network", "rm", name], START_TIMEOUT).await?;
        if out.success {
            Ok(())
        } else {
            let text = out.error_text().to_ascii_lowercase();
            if text.contains("no such network") || text.contains("not found") {
                Ok(())
            } else {
                Err(out.error_text())
            }
        }
    }

    pub async fn logs_tail(&self, name: &str, lines: usize) -> Result<Vec<String>, String> {
        let tail = lines.to_string();
        let out = self.run(&["logs", "--tail", &tail, name], STATUS_TIMEOUT).await?;
        if !out.success {
            return Err(out.error_text());
        }
        let mut all: Vec<String> = Vec::new();
        all.extend(out.stdout.lines().map(str::to_string));
        all.extend(out.stderr.lines().map(str::to_string));
        if all.len() > lines {
            all = all.split_off(all.len() - lines);
        }
        Ok(all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_addresses_are_canonicalized() {
        assert_eq!(
            canonical_ip_string("fd00:0d4f:f732:0001:0:0:0:1").as_deref(),
            Some("fd00:d4f:f732:1::1")
        );
        assert_eq!(
            canonical_ip_string("0db8:0000:0000:0000:0000:0000:0000:0001").as_deref(),
            Some("db8::1")
        );
        assert_eq!(
            canonical_ip_string("172.31.0.1").as_deref(),
            Some("172.31.0.1")
        );
        assert_eq!(
            canonical_cidr_string("fd00:0d4f:f732:0001::1/64").as_deref(),
            Some("fd00:d4f:f732:1::/64")
        );
        assert_eq!(
            canonical_cidr_string("172.31.1.2/16").as_deref(),
            Some("172.31.0.0/16")
        );
        assert_eq!(canonical_cidr_string("not-a-cidr"), None);
        assert_eq!(canonical_ip_string("fd00:0d4f::1:2:3:4:5:6"), None);
    }
}
