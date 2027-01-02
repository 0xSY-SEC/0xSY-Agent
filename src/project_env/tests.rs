use super::*;
use crate::scope::ScopePolicy;
use crate::tools::contract::Tool;
use crate::tools::util::test_support::TempDir;
use serde_json::json;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

async fn run_program(program: &str, args: &[&str]) -> (bool, String, String) {
    match tokio::process::Command::new(program).args(args).output().await {
        Ok(output) => (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).trim().to_string(),
            String::from_utf8_lossy(&output.stderr).trim().to_string(),
        ),
        Err(err) => (false, String::new(), err.to_string()),
    }
}

async fn docker_inspect(name: &str) -> Result<serde_json::Value, String> {
    let (ok, stdout, stderr) = run_program("docker", &["inspect", name]).await;
    if !ok {
        return Err(if stderr.is_empty() { stdout } else { stderr });
    }
    let value: serde_json::Value = serde_json::from_str(&stdout)
        .map_err(|err| format!("invalid inspect JSON: {err}"))?;
    value
        .as_array()
        .and_then(|items| items.first())
        .cloned()
        .ok_or_else(|| "docker inspect returned empty list".to_string())
}

async fn docker_ready(label: &str) -> bool {
    let client = DockerClient::new("docker");
    if let Err(err) = client.info_json().await {
        eprintln!("SKIP {label}: Docker unavailable: {err}");
        return false;
    }
    match client.image_exists("busybox").await {
        Ok(true) => {}
        Ok(false) => {
            eprintln!("SKIP {label}: busybox image not available");
            return false;
        }
        Err(err) => {
            eprintln!("SKIP {label}: {err}");
            return false;
        }
    }
    let (ok, _stdout, stderr) = run_program("iptables", &["-L", "DOCKER-USER"]).await;
    if !ok {
        eprintln!("SKIP {label}: iptables unavailable: {stderr}");
        return false;
    }
    for chain in ["INPUT", "DOCKER-USER"] {
        let (ok, _stdout, stderr) = run_program("ip6tables", &["-S", chain]).await;
        if !ok {
            eprintln!("SKIP {label}: ip6tables unavailable for {chain}: {stderr}");
            return false;
        }
    }
    true
}

async fn create_ipv6_test_network(
    network: &str,
    project_id: &str,
    ipv6_subnet: &str,
    ipv6_gateway: &str,
) -> bool {
    let label = format!("oxsy.project_env={project_id}");
    let (ok, stdout, stderr) = run_program(
        "docker",
        &[
            "network",
            "create",
            "--driver",
            "bridge",
            "--ipv6",
            "--subnet",
            ipv6_subnet,
            "--gateway",
            ipv6_gateway,
            "--label",
            &label,
            network,
        ],
    )
    .await;
    if !ok {
        let text = if stderr.is_empty() { stdout } else { stderr };
        eprintln!("SKIP ipv6 test network {network}: {text}");
    }
    ok
}

fn ipv6_fixture() -> (String, String) {
    let hex = uuid::Uuid::new_v4().simple().to_string();
    let a = u16::from_str_radix(&hex[0..4], 16).unwrap();
    let b = u16::from_str_radix(&hex[4..8], 16).unwrap();
    let subnet = format!("fd00:{a:x}:{b:x}:1::/64");
    let gateway = format!("fd00:{a:x}:{b:x}:1::1");
    (subnet, gateway)
}

async fn start_ipv6_http_server() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("[::]:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let body = "ipv6-ok";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    (port, handle)
}

fn test_manager(dir: &TempDir, image: &str, idle_minutes: u64) -> Arc<ProjectEnvManager> {
    let config = ProjectEnvConfig {
        enabled: true,
        image: image.to_string(),
        idle_minutes,
        state_path: dir.path().join("project_env.json"),
        container_prefix: TEST_CONTAINER_PREFIX.to_string(),
        docker_program: "docker".to_string(),
        docker_config_dir: Some(dir.path().join("docker-config")),
        iptables_program: "iptables".to_string(),
        dockerfile_path: dir.path().join("Dockerfile"),
        build_context_dir: dir.path().to_path_buf(),
        platform_ports: Vec::new(),
        exec_shell: vec!["sh".to_string(), "-c".to_string()],
        exec_ready_timeout: Duration::from_secs(10),
    };
    Arc::new(ProjectEnvManager::new(config))
}

fn unique_id(prefix: &str) -> String {
    format!("{prefix}-{}", &uuid::Uuid::new_v4().simple().to_string()[..8])
}

struct EnvGuard {
    manager: Arc<ProjectEnvManager>,
    id: String,
    container: String,
    network: String,
}

impl EnvGuard {
    fn new(manager: &Arc<ProjectEnvManager>, id: &str) -> Self {
        let config = manager.config_snapshot();
        Self {
            manager: Arc::clone(manager),
            id: id.to_string(),
            container: container_name_for(&config.container_prefix, id).unwrap_or_default(),
            network: network_name_for(&config.container_prefix, id),
        }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        let config = self.manager.config_snapshot();
        super::workspace::cleanup_workspace_mount(&config, &self.id);
        let manager = Arc::clone(&self.manager);
        let id = self.id.clone();
        let container = self.container.clone();
        let network = self.network.clone();
        let thread_config = config.clone();
        let _ = std::thread::spawn(move || {
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                let _ = rt.block_on(manager.remove_project(&id));
                // Belt-and-braces cleanup in case the test panicked while the manager state
                // was inconsistent or remove_project returned early.
                let _ = rt.block_on(super::network::cleanup_rules(
                    &thread_config.iptables_program,
                    &manager.ip6tables_program(),
                    &id,
                    None,
                    None,
                ));
            }
            let _ = std::process::Command::new("docker")
                .args(["rm", "-f", &container])
                .output();
            let _ = std::process::Command::new("docker")
                .args(["network", "rm", &network])
                .output();
            super::workspace::cleanup_workspace_mount(&thread_config, &id);
        })
        .join();
    }
}

struct GlobalManagerGuard;

impl GlobalManagerGuard {
    fn set(manager: &Arc<ProjectEnvManager>) -> Self {
        set_global_manager(Arc::clone(manager));
        Self
    }
}

impl Drop for GlobalManagerGuard {
    fn drop(&mut self) {
        clear_global_manager();
    }
}

async fn wait_status(
    manager: &ProjectEnvManager,
    id: &str,
    target: EnvStatus,
    secs: u64,
) -> ProjectEnvStatus {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        let status = manager.status(id);
        if status.status == target {
            return status;
        }
        if matches!(status.status, EnvStatus::Failed | EnvStatus::Unavailable) {
            panic!(
                "expected {:?}, got {:?} ({:?})",
                target, status.status, status.reason
            );
        }
        if Instant::now() >= deadline {
            panic!(
                "timed out waiting for {:?}, current {:?} ({:?})",
                target, status.status, status.reason
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_terminal(manager: &ProjectEnvManager, id: &str, secs: u64) -> ProjectEnvStatus {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        let status = manager.status(id);
        if matches!(
            status.status,
            EnvStatus::Failed | EnvStatus::Unavailable | EnvStatus::Running | EnvStatus::Paused | EnvStatus::NotEnabled
        ) {
            return status;
        }
        if Instant::now() >= deadline {
            panic!(
                "timed out waiting for terminal state, current {:?} ({:?})",
                status.status, status.reason
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn project_env_lifecycle_pause_resume_restart_and_remove() {
    if !docker_ready("lifecycle").await {
        return;
    }
    let dir = TempDir::new("project-env-lifecycle");
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let manager = test_manager(&dir, "busybox", 30);
    let id = unique_id("life");
    let guard = EnvGuard::new(&manager, &id);

    let initial = manager
        .register_new_project(&id, &work, None, Some(true))
        .await
        .unwrap();
    assert_eq!(initial.status, EnvStatus::Creating);
    let running = wait_status(&manager, &id, EnvStatus::Running, 20).await;
    assert!(running.enabled);
    assert_eq!(
        running.container_name.as_deref(),
        Some(guard.container.as_str())
    );
    assert!(guard.container.starts_with(TEST_CONTAINER_PREFIX));
    assert!(running.last_executed_at_ms.is_none());

    let inspect = docker_inspect(&guard.container).await.unwrap();
    assert_eq!(inspect["Config"]["WorkingDir"], "/workspace");
    assert_eq!(inspect["Config"]["User"], "1000:1000");
    assert_eq!(inspect["HostConfig"]["Privileged"], false);
    assert!(inspect["HostConfig"]["ReadonlyRootfs"].as_bool().unwrap_or(false));
    assert_eq!(inspect["HostConfig"]["PidsLimit"], 512);
    let mut mounted_workspace = false;
    for mount in inspect["Mounts"].as_array().into_iter().flatten() {
        let source = mount["Source"].as_str().unwrap_or_default();
        let destination = mount["Destination"].as_str().unwrap_or_default();
        assert!(!source.contains("docker.sock"), "docker socket must never be mounted");
        if destination == "/workspace" {
            mounted_workspace = true;
            assert_eq!(mount["RW"], true, "workspace must be read-write");
            let expected = std::fs::canonicalize(&work).unwrap();
            let actual = std::fs::canonicalize(source).unwrap_or_else(|_| PathBuf::from(source));
            let is_idmapped_mount = source.contains("project_env_mounts");
            assert!(
                actual == expected || is_idmapped_mount,
                "workspace must bind the project directory (directly or via idmapped mount): source={source} expected={}",
                expected.display()
            );
        }
    }
    assert!(mounted_workspace, "workspace bind mount missing: {inspect}");
    let (_, support) = DockerClient::new("docker").info_json().await.unwrap();
    if support.memory {
        assert_eq!(inspect["HostConfig"]["Memory"], 4u64 * 1024 * 1024 * 1024);
    }
    if support.cpu {
        assert_eq!(inspect["HostConfig"]["NanoCpus"], 4_000_000_000u64);
    }

    // Default (no scope) firewall chain blocks metadata/unsafe IPv4 ranges in both chains
    // but does not default-drop.
    let state = manager.state_snapshot(&id).unwrap();
    let (forward_chain, ipv4_input_chain) = network::chain_names(&id);
    let (_, chain_dump, _) = run_program("iptables", &["-S", &forward_chain]).await;
    let (_, input_chain_dump, _) = run_program("iptables", &["-S", &ipv4_input_chain]).await;
    for dest in ["169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8", "127.0.0.0/8"] {
        assert!(chain_dump.contains(dest), "no-scope forward chain missing {dest}: {chain_dump}");
        assert!(
            input_chain_dump.contains(dest),
            "no-scope input chain missing {dest}: {input_chain_dump}"
        );
    }
    let default_drop = format!(
        "-A {forward_chain} -s {} -j DROP",
        state.subnet.clone().unwrap_or_default()
    );
    assert!(!chain_dump.contains(&default_drop), "no-scope must not default drop: {chain_dump}");
    // Project networks must explicitly disable IPv6 assignment.
    let (net_ok, net_enable_ipv6, net_err) = run_program(
        "docker",
        &["network", "inspect", &guard.network, "--format", "{{json .EnableIPv6}}"],
    )
    .await;
    assert!(
        net_ok && net_enable_ipv6.trim() == "false",
        "project network must have EnableIPv6=false: ok={net_ok} out={net_enable_ipv6} err={net_err}"
    );
    // IPv6 defense-in-depth chains and bridge jumps are installed even for IPv4-only networks.
    let (_, v6_chain, _) = run_program("ip6tables", &["-S", &forward_chain]).await;
    assert!(v6_chain.contains("fd00:ec2::254/128"), "{v6_chain}");
    assert!(v6_chain.contains("fe80::/10"), "{v6_chain}");
    assert!(v6_chain.contains("fe80::a9fe:a9fe/128"), "{v6_chain}");
    assert!(v6_chain.contains("::ffff:169.254.169.254/128"), "{v6_chain}");
    let bridge = state.bridge.clone().expect("bridge name");
    let (_, v6_user_chain, _) = run_program("ip6tables", &["-S", "DOCKER-USER"]).await;
    assert!(
        v6_user_chain.contains(&format!("-i {bridge} -j {forward_chain}")),
        "ip6tables DOCKER-USER jump missing: {v6_user_chain}"
    );
    let (_, v6_input, _) = run_program("ip6tables", &["-S", "INPUT"]).await;
    let (_, input_chain_name) = network::chain_names(&id);
    assert!(
        v6_input.contains(&format!("-i {bridge} -j {input_chain_name}")),
        "ip6tables INPUT jump missing: {v6_input}"
    );

    let paused = manager.stop_project(&id).await.unwrap();
    assert_eq!(paused.status, EnvStatus::Paused);
    let inspect = docker_inspect(&guard.container).await.unwrap();
    assert_eq!(inspect["State"]["Status"], "paused");

    let resumed = manager.start_project(&id, &work, None).await.unwrap();
    assert_eq!(resumed.status, EnvStatus::Running);
    let inspect = docker_inspect(&guard.container).await.unwrap();
    assert_eq!(inspect["State"]["Status"], "running");

    let restarted = manager.restart_project(&id, &work, None).await.unwrap();
    assert_eq!(restarted.status, EnvStatus::Running);
    let logs = manager.container_logs(&id).await.unwrap();
    assert_eq!(logs.project_id, id);
    assert_eq!(logs.container_name, guard.container);
    assert_eq!(logs.count, logs.lines.len());

    manager.remove_project(&id).await.unwrap();
    assert_eq!(manager.status(&id).status, EnvStatus::NotEnabled);
    assert!(docker_inspect(&guard.container).await.is_err());
    let (_, _, net_err) = run_program("docker", &["network", "inspect", &guard.network]).await;
    assert!(!net_err.is_empty() || true);
    let (ok, _, _) = run_program("docker", &["network", "inspect", &guard.network]).await;
    assert!(!ok, "project network must be deleted");
    for chain in [&forward_chain, &input_chain_name] {
        let (exists, _, _) = run_program("ip6tables", &["-S", chain]).await;
        assert!(!exists, "ip6tables chain {chain} must be removed");
    }
    let (_, v6_user_after, _) = run_program("ip6tables", &["-S", "DOCKER-USER"]).await;
    assert!(!v6_user_after.contains(&forward_chain), "ip6tables DOCKER-USER jump must be removed: {v6_user_after}");
    let (_, v6_input_after, _) = run_program("ip6tables", &["-S", "INPUT"]).await;
    assert!(!v6_input_after.contains(&input_chain_name), "ip6tables INPUT jump must be removed: {v6_input_after}");
}

#[tokio::test]
async fn project_env_missing_image_marks_unavailable_without_container() {
    if !docker_ready("missing image").await {
        return;
    }
    let dir = TempDir::new("project-env-missing-image");
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let manager = test_manager(&dir, "oxsy-test-does-not-exist-image", 30);
    let id = unique_id("missing");
    let guard = EnvGuard::new(&manager, &id);
    let status = manager
        .register_new_project(&id, &work, None, Some(true))
        .await
        .unwrap();
    assert_eq!(status.status, EnvStatus::Unavailable);
    assert!(status.enabled);
    assert!(status.reason.as_deref().unwrap_or("").contains("oxsy-test-does-not-exist-image"));
    assert!(docker_inspect(&guard.container).await.is_err());

    let auto_id = unique_id("missing-auto");
    let auto_guard = EnvGuard::new(&manager, &auto_id);
    let auto = manager
        .register_new_project(&auto_id, &work, None, None)
        .await
        .unwrap();
    assert_eq!(auto.status, EnvStatus::Unavailable);
    assert!(!auto.enabled);
    assert!(auto.reason.as_deref().unwrap_or("").contains("oxsy-test-does-not-exist-image"));
    assert!(docker_inspect(&auto_guard.container).await.is_err());
}

#[tokio::test]
async fn project_env_create_failure_records_reason() {
    if !docker_ready("create failure").await {
        return;
    }
    let dir = TempDir::new("project-env-create-failure");
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let mut config = ProjectEnvConfig {
        enabled: true,
        image: "busybox".to_string(),
        idle_minutes: 30,
        state_path: dir.path().join("project_env.json"),
        container_prefix: TEST_CONTAINER_PREFIX.to_string(),
        docker_program: "docker".to_string(),
        docker_config_dir: Some(dir.path().join("docker-config")),
        // `false` succeeds docker create/start but fails every iptables call.
        iptables_program: "false".to_string(),
        dockerfile_path: dir.path().join("Dockerfile"),
        build_context_dir: dir.path().to_path_buf(),
        platform_ports: Vec::new(),
        exec_shell: vec!["sh".to_string(), "-c".to_string()],
        exec_ready_timeout: Duration::from_secs(5),
    };
    config.container_prefix = TEST_CONTAINER_PREFIX.to_string();
    let manager = Arc::new(ProjectEnvManager::new(config));
    let id = unique_id("fail");
    let guard = EnvGuard::new(&manager, &id);
    manager
        .register_new_project(&id, &work, None, Some(true))
        .await
        .unwrap();
    let status = wait_terminal(&manager, &id, 15).await;
    assert_eq!(status.status, EnvStatus::Failed, "{status:?}");
    assert!(
        status.reason.as_deref().unwrap_or("").contains("网络规则"),
        "expected network-rule failure reason, got {:?}",
        status.reason
    );
    assert!(docker_inspect(&guard.container).await.is_ok());
}

#[tokio::test]
async fn project_env_creation_wait_timeout_returns_ready_error() {
    let dir = TempDir::new("project-env-wait-timeout");
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let config = ProjectEnvConfig {
        enabled: true,
        image: "busybox".to_string(),
        idle_minutes: 30,
        state_path: dir.path().join("project_env.json"),
        container_prefix: TEST_CONTAINER_PREFIX.to_string(),
        docker_program: "docker".to_string(),
        docker_config_dir: Some(dir.path().join("docker-config")),
        iptables_program: "iptables".to_string(),
        dockerfile_path: dir.path().join("Dockerfile"),
        build_context_dir: dir.path().to_path_buf(),
        platform_ports: Vec::new(),
        exec_shell: vec!["sh".to_string(), "-c".to_string()],
        exec_ready_timeout: Duration::from_millis(150),
    };
    let manager = Arc::new(ProjectEnvManager::new(config));
    let id = unique_id("wait");
    let container = container_name_for(TEST_CONTAINER_PREFIX, &id).unwrap();
    manager.set_state(
        &id,
        ProjectState {
            enabled: true,
            status: EnvStatus::Creating,
            container_name: Some(container),
            ..ProjectState::default()
        },
    );
    let guard = EnvGuard::new(&manager, &id);
    let started = Instant::now();
    let err = manager
        .ensure_exec_target(&id, &work, None)
        .await
        .expect_err("stuck creating state must time out");
    assert!(started.elapsed() >= Duration::from_millis(100));
    assert!(matches!(err, ProjectEnvError::Unavailable(_)));
    let message = err.to_string();
    assert!(
        message.contains("not ready") && message.contains("still being created"),
        "{message}"
    );
    let _ = guard;
}

#[tokio::test]
async fn project_env_idle_sweep_pauses_and_zero_disables() {
    if !docker_ready("idle sweep").await {
        return;
    }
    let dir = TempDir::new("project-env-idle");
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let manager = test_manager(&dir, "busybox", 1);
    let id = unique_id("idle");
    let _guard = EnvGuard::new(&manager, &id);
    manager
        .register_new_project(&id, &work, None, Some(true))
        .await
        .unwrap();
    wait_status(&manager, &id, EnvStatus::Running, 20).await;
    let state = manager.state_snapshot(&id).unwrap();
    let last = state.last_activity_at_ms.unwrap_or(now_unix_ms());
    manager.sweep_idle_once(last + 61_000).await;
    assert_eq!(manager.status(&id).status, EnvStatus::Paused);

    let resumed = manager.start_project(&id, &work, None).await.unwrap();
    assert_eq!(resumed.status, EnvStatus::Running);
    manager.update_runtime_config(true, "busybox".to_string(), 0);
    manager.sweep_idle_once(u64::MAX / 2).await;
    assert_eq!(manager.status(&id).status, EnvStatus::Running);
}

#[tokio::test]
async fn project_env_scope_rules_are_applied_updated_on_restart_and_allow_platform_ports() {
    if !docker_ready("scope rules").await {
        return;
    }
    let dir = TempDir::new("project-env-scope");
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();

    // Start a host HTTP server on a random port; allow it as a platform port.
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", 0)).await.unwrap();
    let platform_port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            use tokio::io::AsyncWriteExt;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });
    // A second unauthorized port on the same host must remain blocked by the INPUT rules.
    let blocked_listener = tokio::net::TcpListener::bind(("0.0.0.0", 0)).await.unwrap();
    let blocked_port = blocked_listener.local_addr().unwrap().port();
    let blocked_server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = blocked_listener.accept().await else { break };
            use tokio::io::AsyncWriteExt;
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nno").await;
        }
    });

    let mut config = ProjectEnvConfig {
        enabled: true,
        image: "busybox".to_string(),
        idle_minutes: 30,
        state_path: dir.path().join("project_env.json"),
        container_prefix: TEST_CONTAINER_PREFIX.to_string(),
        docker_program: "docker".to_string(),
        docker_config_dir: Some(dir.path().join("docker-config")),
        iptables_program: "iptables".to_string(),
        dockerfile_path: dir.path().join("Dockerfile"),
        build_context_dir: dir.path().to_path_buf(),
        platform_ports: vec![platform_port],
        exec_shell: vec!["sh".to_string(), "-c".to_string()],
        exec_ready_timeout: Duration::from_secs(10),
    };
    config.container_prefix = TEST_CONTAINER_PREFIX.to_string();
    let manager = Arc::new(ProjectEnvManager::new(config));
    let id = unique_id("scope");
    let guard = EnvGuard::new(&manager, &id);
    let scope = ScopePolicy {
        ips: vec!["10.1.2.3".to_string()],
        ..ScopePolicy::default()
    };
    manager
        .register_new_project(&id, &work, Some(&scope), Some(true))
        .await
        .unwrap();
    wait_status(&manager, &id, EnvStatus::Running, 20).await;

    let state = manager.state_snapshot(&id).unwrap();
    let subnet = state.subnet.clone().unwrap();
    let (forward_chain, _) = network::chain_names(&id);
    let (_, dump, _) = run_program("iptables", &["-S", &forward_chain]).await;
    assert!(dump.contains("10.1.2.3/32"), "{dump}");
    assert!(
        dump.contains(&format!("-A {forward_chain} -s {subnet} -j DROP")),
        "scope rules must default drop: {dump}"
    );
    for dest in ["169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8", "127.0.0.0/8"] {
        assert!(dump.contains(dest), "scope forward chain missing baseline block {dest}: {dump}");
    }

    // Platform port reachable from the container, non-platform port blocked.
    let (ok, stdout, stderr) = run_program(
        "docker",
        &[
            "exec",
            &guard.container,
            "wget",
            "-T",
            "2",
            "-qO-",
            &format!("http://host.docker.internal:{platform_port}/"),
        ],
    )
    .await;
    assert!(ok && stdout.contains("ok"), "platform port should be allowed: stdout={stdout} stderr={stderr}");
    let (blocked_ok, _, _) = run_program(
        "docker",
        &[
            "exec",
            &guard.container,
            "wget",
            "-T",
            "1",
            "-qO-",
            &format!("http://host.docker.internal:{blocked_port}/"),
        ],
    )
    .await;
    assert!(!blocked_ok, "non-platform host port must be blocked under scope");

    // Restart with a changed scope replaces the old rules.
    let new_scope = ScopePolicy {
        ips: vec!["10.9.9.9".to_string()],
        ..ScopePolicy::default()
    };
    let restarted = manager
        .restart_project(&id, &work, Some(&new_scope))
        .await
        .unwrap();
    assert_eq!(restarted.status, EnvStatus::Running);
    let (_, dump, _) = run_program("iptables", &["-S", &forward_chain]).await;
    assert!(dump.contains("10.9.9.9/32"), "{dump}");
    assert!(!dump.contains("10.1.2.3/32"), "old scope rule must be removed: {dump}");

    server.abort();
    blocked_server.abort();
}

fn tool_ctx(work: &Path, project_id: Option<&str>) -> crate::tools::contract::ToolContext {
    crate::tools::contract::ToolContext {
        cwd: work.to_path_buf(),
        bash_timeout_ms: 15_000,
        max_result_size_chars: 30_000,
        tool_output_dir: work.join("tool-output"),
        parent_agent: None,
        parent_tool_use_id: None,
        subagent_event_tx: None,
        skills: None,
        tasks: None,
        tools: None,
        session_id: Some("sess-project-env-test".to_string()),
        project_id: project_id.map(str::to_string),
        caller_id: None,
        traffic: None,
    }
}

async fn container_process_list(container: &str) -> String {
    let script = "for p in /proc/[0-9]*; do c=$(tr '\\0' ' ' < \"$p/cmdline\" 2>/dev/null); [ -n \"$c\" ] && echo \"$c\"; done";
    let (_, stdout, _) = run_program("docker", &["exec", container, "sh", "-c", script]).await;
    stdout
}

#[tokio::test]
async fn project_env_bash_executes_in_container_and_cancels_processes() {
    if !docker_ready("bash container").await {
        return;
    }
    let _global_lock = global_test_lock().lock().await;
    let dir = TempDir::new("project-env-bash");
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(work.join("hello.txt"), "from-host").unwrap();
    let manager = test_manager(&dir, "busybox", 30);
    let id = unique_id("bash");
    let guard = EnvGuard::new(&manager, &id);
    manager
        .register_new_project(&id, &work, None, Some(true))
        .await
        .unwrap();
    wait_status(&manager, &id, EnvStatus::Running, 20).await;
    let _global_manager = GlobalManagerGuard::set(&manager);

    // Basic execution: /workspace cwd, host file visible, last_executed_at updated.
    let ctx = tool_ctx(&work, Some(&id));
    let result = crate::tools::bash::BashTool::new()
        .call(json!({"command": "pwd; cat hello.txt"}), &ctx)
        .await
        .unwrap();
    assert!(!result.is_error, "{}", result.content);
    assert!(result.content.contains("/workspace"), "{}", result.content);
    assert!(result.content.contains("from-host"), "{}", result.content);
    assert!(
        manager
            .status(&id)
            .last_executed_at_ms
            .is_some_and(|t| t > 0)
    );

    // Foreground cancel kills the process inside the container.
    let flag = Arc::new(AtomicBool::new(false));
    let provider: Arc<dyn crate::providers::LlmProvider> =
        Arc::new(crate::agents::testing::ScriptedProvider::new(Vec::new()));
    let mut parent = crate::agents::testing::parent_context(
        provider,
        crate::tools::registry::ToolRegistry::new(),
        &work,
        crate::agents::registry::AgentRegistry::with_user_dir(&work, None),
    );
    parent.cancel_flag = Some(Arc::clone(&flag));
    let mut cancel_ctx = ctx.clone();
    cancel_ctx.parent_agent = Some(Arc::new(
        crate::agents::runtime::ParentAgentState::from_context(&parent),
    ));
    let trigger = Arc::clone(&flag);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(250)).await;
        trigger.store(true, Ordering::SeqCst);
    });
    let result = crate::tools::bash::BashTool::new()
        .call(json!({"command": "sleep 30"}), &cancel_ctx)
        .await
        .unwrap();
    assert!(result.is_error, "{}", result.content);
    assert!(result.content.contains("[cancelled after"), "{}", result.content);
    let mut gone = false;
    for _ in 0..30 {
        if !container_process_list(&guard.container).await.contains("sleep 30") {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(gone, "cancelled container process survived: {}", container_process_list(&guard.container).await);
    assert_eq!(manager.status(&id).status, EnvStatus::Running);

    // Background task stop also kills the process inside the container.
    let _home = crate::config::test_support::IsolatedOxsyHome::new("project-env-cancel").await;
    let registry = Arc::new(crate::tasks::TaskRegistry::new());
    let mut bg_ctx = ctx.clone();
    bg_ctx.tasks = Some(Arc::clone(&registry));
    let started = crate::tools::bash::BashTool::new()
        .call(
            json!({"command": "sleep 30", "run_in_background": true}),
            &bg_ctx,
        )
        .await
        .unwrap();
    assert!(!started.is_error, "{}", started.content);
    let task_id = started
        .content
        .lines()
        .find_map(|line| line.strip_prefix("task_id: "))
        .unwrap()
        .trim()
        .to_string();
    let mut running = false;
    for _ in 0..30 {
        if container_process_list(&guard.container).await.contains("sleep 30") {
            running = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(running, "background container command did not start");
    let stop = crate::tools::task_stop::TaskStopTool::new()
        .call(json!({"task_id": task_id}), &bg_ctx)
        .await
        .unwrap();
    assert!(!stop.is_error, "{}", stop.content);
    let mut gone = false;
    for _ in 0..40 {
        if !container_process_list(&guard.container).await.contains("sleep 30") {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(gone, "stopped background container process survived");
}

#[tokio::test]
async fn project_env_non_enabled_project_keeps_host_behavior_and_subagent_inherits_container() {
    if !docker_ready("host/subagent").await {
        return;
    }
    let _global_lock = global_test_lock().lock().await;
    let dir = TempDir::new("project-env-host");
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let manager = test_manager(&dir, "busybox", 30);
    let id = unique_id("inherit");
    let _guard = EnvGuard::new(&manager, &id);
    manager
        .register_new_project(&id, &work, None, Some(true))
        .await
        .unwrap();
    wait_status(&manager, &id, EnvStatus::Running, 20).await;
    let _global_manager = GlobalManagerGuard::set(&manager);

    // Project without an enabled environment still executes on the host.
    let host_ctx = tool_ctx(&work, Some("plain-host-project"));
    let result = crate::tools::bash::BashTool::new()
        .call(json!({"command": "pwd"}), &host_ctx)
        .await
        .unwrap();
    assert!(!result.is_error, "{}", result.content);
    let expected = std::fs::canonicalize(&work).unwrap();
    assert!(
        result.content.contains(&expected.display().to_string()),
        "expected host cwd {}, got {}",
        expected.display(),
        result.content
    );

    // A derived subagent context keeps the same project id and executes in the same container.
    let provider: Arc<dyn crate::providers::LlmProvider> =
        Arc::new(crate::agents::testing::ScriptedProvider::new(Vec::new()));
    let mut parent = crate::agents::testing::parent_context(
        provider,
        crate::tools::registry::ToolRegistry::new(),
        &work,
        crate::agents::registry::AgentRegistry::with_user_dir(&work, None),
    );
    parent.session_id = "sess-env-parent".to_string();
    parent.tool_ctx.session_id = Some(parent.session_id.clone());
    parent.tool_ctx.project_id = Some(id.clone());
    parent.session_dir = work.join("sessions");
    let parent_state = crate::agents::runtime::ParentAgentState::from_context(&parent);
    let def = parent
        .agents
        .get("general-purpose")
        .expect("builtin general-purpose agent");
    let child = crate::agents::runtime::derive_child_context(
        &parent_state,
        def,
        "do work",
        "agent-env-child",
    );
    assert_eq!(child.tool_ctx.project_id.as_deref(), Some(id.as_str()));
    let result = crate::tools::bash::BashTool::new()
        .call(json!({"command": "pwd"}), &child.tool_ctx)
        .await
        .unwrap();
    assert!(!result.is_error, "{}", result.content);
    assert!(
        result.content.contains("/workspace"),
        "subagent should run in the shared container: {}",
        result.content
    );
}

#[tokio::test]
async fn project_env_startup_reconcile_isolates_failures_and_restores_existing_containers() {
    if !docker_ready("startup reconcile").await {
        return;
    }
    let dir = TempDir::new("project-env-startup");
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let manager = test_manager(&dir, "busybox", 30);
    let good_id = unique_id("startup-ok");
    let bad_id = unique_id("startup-bad");
    let good_guard = EnvGuard::new(&manager, &good_id);
    let _bad_guard = EnvGuard::new(&manager, &bad_id);
    for id in [&good_id, &bad_id] {
        let container = container_name_for(TEST_CONTAINER_PREFIX, id).unwrap();
        manager.set_state(
            id,
            ProjectState {
                enabled: true,
                status: EnvStatus::Creating,
                container_name: Some(container),
                ..ProjectState::default()
            },
        );
        manager.set_enabled_persisted(id, true);
    }
    manager
        .reconcile_startup(vec![
            (bad_id.clone(), dir.path().join("does-not-exist"), None),
            (good_id.clone(), work.clone(), None),
        ])
        .await;
    assert!(
        matches!(
            manager.status(&bad_id).status,
            EnvStatus::Failed | EnvStatus::Unavailable
        ),
        "bad project should fail independently: {:?}",
        manager.status(&bad_id)
    );
    assert_eq!(manager.status(&good_id).status, EnvStatus::Running);
    assert!(docker_inspect(&good_guard.container).await.is_ok());

    // A new manager instance (service restart) reloads persisted enabled projects and
    // reuses/restarts the existing container while re-applying rules.
    let config = manager.config_snapshot();
    let restarted_manager = Arc::new(ProjectEnvManager::new(config));
    assert_eq!(restarted_manager.status(&good_id).status, EnvStatus::Creating);
    restarted_manager
        .reconcile_startup(vec![(good_id.clone(), work.clone(), None)])
        .await;
    assert_eq!(restarted_manager.status(&good_id).status, EnvStatus::Running);
    assert_eq!(
        restarted_manager
            .status(&good_id)
            .container_name
            .as_deref(),
        Some(good_guard.container.as_str())
    );
    let (startup_forward, _) = network::chain_names(&good_id);
    let (_, startup_v6, _) = run_program("ip6tables", &["-S", &startup_forward]).await;
    assert!(startup_v6.contains("fd00:ec2::254/128"), "startup reconcile must reapply IPv6 rules: {startup_v6}");
    let (_, startup_v6_user, _) = run_program("ip6tables", &["-S", "DOCKER-USER"]).await;
    assert!(
        startup_v6_user.contains(&startup_forward),
        "startup reconcile must reinstall IPv6 DOCKER-USER jump: {startup_v6_user}"
    );
    restarted_manager.remove_project(&good_id).await.unwrap();
    manager.remove_project(&bad_id).await.unwrap();
}

#[tokio::test]
async fn project_env_build_reports_missing_dockerfile_and_tracks_build_output() {
    if !docker_ready("build").await {
        return;
    }
    let dir = TempDir::new("project-env-build");
    let missing_manager = test_manager(&dir, "busybox", 30);
    let err = missing_manager
        .start_build()
        .await
        .expect_err("missing Dockerfile must fail");
    assert!(matches!(err, ProjectEnvError::MissingDockerfile(_)), "{err:?}");
    assert!(matches!(
        missing_manager.build_task("build-nope"),
        Err(ProjectEnvError::BuildNotFound(_))
    ));

    // Same-time single-build guard at the BuildManager level.
    let build_manager = Arc::new(super::build::BuildManager::new());
    let dockerfile = dir.path().join("Dockerfile");
    std::fs::write(&dockerfile, "FROM busybox\n").unwrap();
    let first = build_manager
        .begin("oxsy-test-build-conflict", &dockerfile, dir.path())
        .unwrap();
    assert_eq!(first.status, super::BuildStatus::Running);
    let second = build_manager.begin("oxsy-test-build-conflict", &dockerfile, dir.path());
    assert!(matches!(second, Err(ProjectEnvError::BuildInProgress(_))));

    // Real local build based on the preloaded busybox image (no external pull).
    let image = unique_id("buildimage");
    let config = ProjectEnvConfig {
        enabled: true,
        image: image.clone(),
        idle_minutes: 30,
        state_path: dir.path().join("project_env_build_state.json"),
        container_prefix: TEST_CONTAINER_PREFIX.to_string(),
        docker_program: "docker".to_string(),
        docker_config_dir: Some(dir.path().join("docker-config")),
        iptables_program: "iptables".to_string(),
        dockerfile_path: dockerfile.clone(),
        build_context_dir: dir.path().to_path_buf(),
        platform_ports: Vec::new(),
        exec_shell: vec!["sh".to_string(), "-c".to_string()],
        exec_ready_timeout: Duration::from_secs(5),
    };
    let manager = Arc::new(ProjectEnvManager::new(config));
    let task = manager.start_build().await.unwrap();
    assert_eq!(task.status, super::BuildStatus::Running);
    let deadline = Instant::now() + Duration::from_secs(30);
    let finished = loop {
        let current = manager.build_task(&task.task_id).unwrap();
        if current.status != super::BuildStatus::Running {
            break current;
        }
        assert!(Instant::now() < deadline, "docker build did not finish: {current:?}");
        tokio::time::sleep(Duration::from_millis(150)).await;
    };
    let _ = run_program("docker", &["rmi", "-f", &image]).await;
    assert_eq!(
        finished.status,
        super::BuildStatus::Succeeded,
        "build failed: {:?} output={:?}",
        finished.error,
        finished.output
    );
    assert!(finished.output.len() <= super::build::MAX_BUILD_OUTPUT_LINES);
    assert!(finished.finished_at_ms.is_some());
}

#[tokio::test]
async fn project_env_bash_passes_proxy_env_and_container_reaches_host_relay() {
    use crate::traffic::{TrafficConfig, TrafficFilter, TrafficStore};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    if !docker_ready("bash proxy").await {
        return;
    }
    let _global_lock = global_test_lock().lock().await;
    let dir = TempDir::new("project-env-proxy");
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let manager = test_manager(&dir, "busybox", 30);
    let id = unique_id("proxy");
    let _guard = EnvGuard::new(&manager, &id);
    manager
        .register_new_project(&id, &work, None, Some(true))
        .await
        .unwrap();
    wait_status(&manager, &id, EnvStatus::Running, 20).await;
    let gateway = manager
        .state_snapshot(&id)
        .and_then(|s| s.gateway)
        .expect("container network gateway");
    let scope = ScopePolicy {
        cidrs: vec![format!("{gateway}/32")],
        ..ScopePolicy::default()
    };
    let restarted = manager
        .restart_project(&id, &work, Some(&scope))
        .await
        .unwrap();
    assert_eq!(restarted.status, EnvStatus::Running);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let upstream_port = listener.local_addr().unwrap().port();
    let upstream = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let _ = stream.read(&mut buf).await;
                let body = "captured-from-container-relay";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let _global_manager = GlobalManagerGuard::set(&manager);
    let store = Arc::new(TrafficStore::new(TrafficConfig::default()));
    let mut ctx = tool_ctx(&work, Some(&id));
    ctx.caller_id = Some("agent-proxy".to_string());
    ctx.traffic = Some(Arc::clone(&store));
    let ctx = crate::tools::contract::tool_ctx_with_test_scope(ctx, scope);
    let url = format!("http://{gateway}:{upstream_port}/from-container");
    let command = format!(
        "printf 'PROXY=%s\\n' \"$HTTP_PROXY\"; wget -T 5 -qO- {url}"
    );
    let result = crate::tools::bash::BashTool::new()
        .call(json!({"command": command}), &ctx)
        .await
        .unwrap();
    assert!(
        !result.is_error,
        "container proxy request failed: {}",
        result.content
    );
    assert!(
        result.content.contains("PROXY=http://host.docker.internal:"),
        "proxy env missing: {}",
        result.content
    );
    assert!(
        result.content.contains("captured-from-container-relay"),
        "relay response missing: {}",
        result.content
    );
    let rows = store.query(&TrafficFilter::default());
    assert_eq!(rows.len(), 1, "container request must go through proxy: {rows:?}");
    assert_eq!(rows[0].url, url);
    assert_eq!(rows[0].status, Some(200));
    upstream.abort();
}

#[tokio::test]
async fn project_env_ipv6_scope_blocks_out_of_scope_allows_authorized_and_cleans_up() {
    if !docker_ready("ipv6 scope").await {
        return;
    }
    let dir = TempDir::new("project-env-v6scope");
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let manager = test_manager(&dir, "busybox", 30);
    let id = unique_id("v6scope");
    let guard = EnvGuard::new(&manager, &id);
    let (subnet, gateway) = ipv6_fixture();
    if !create_ipv6_test_network(&guard.network, &id, &subnet, &gateway).await {
        return;
    }
    let (port, server) = start_ipv6_http_server().await;
    let url = format!("http://[{gateway}]:{port}/");

    let out_of_scope = ScopePolicy {
        cidrs: vec!["fd00:ffff:ffff:ffff::1/128".to_string()],
        ..ScopePolicy::default()
    };
    manager
        .register_new_project(&id, &work, Some(&out_of_scope), Some(true))
        .await
        .unwrap();
    wait_status(&manager, &id, EnvStatus::Running, 20).await;
    let state = manager.state_snapshot(&id).unwrap();
    assert_eq!(state.ipv6_subnet.as_deref(), Some(subnet.as_str()));
    assert_eq!(state.ipv6_gateway.as_deref(), Some(gateway.as_str()));
    let bridge = state.bridge.clone().expect("bridge");

    // IPv6 PF/PI chains and both jumps exist; metadata/debug addresses are always blocked.
    let (forward_chain, input_chain) = network::chain_names(&id);
    let (_, pf_dump, _) = run_program("ip6tables", &["-S", &forward_chain]).await;
    assert!(pf_dump.contains("fd00:ec2::254/128"), "{pf_dump}");
    assert!(pf_dump.contains("fe80::a9fe:a9fe/128"), "{pf_dump}");
    assert!(pf_dump.contains("::ffff:169.254.169.254/128"), "{pf_dump}");
    assert!(pf_dump.contains("fe80::/10"), "{pf_dump}");
    assert!(
        pf_dump.contains(&format!("-A {forward_chain} -j DROP")),
        "scope must default-drop IPv6: {pf_dump}"
    );
    let (_, pi_dump, _) = run_program("ip6tables", &["-S", &input_chain]).await;
    assert!(pi_dump.contains("fd00:ec2::254/128"), "{pi_dump}");
    assert!(
        pi_dump.contains(&format!("-A {input_chain} -j DROP")),
        "scope must default-drop IPv6 on INPUT: {pi_dump}"
    );
    let (_, user_dump, _) = run_program("ip6tables", &["-S", "DOCKER-USER"]).await;
    assert!(
        user_dump.contains(&format!("-i {bridge} -j {forward_chain}")),
        "IPv6 DOCKER-USER jump missing: {user_dump}"
    );
    let (_, input_parent, _) = run_program("ip6tables", &["-S", "INPUT"]).await;
    assert!(
        input_parent.contains(&format!("-i {bridge} -j {input_chain}")),
        "IPv6 INPUT jump missing: {input_parent}"
    );

    // Out-of-scope IPv6 host target is blocked.
    let (ok, stdout, stderr) = run_program(
        "docker",
        &["exec", &guard.container, "wget", "-T", "2", "-qO-", &url],
    )
    .await;
    assert!(
        !ok && !stdout.contains("ipv6-ok"),
        "out-of-scope IPv6 must fail: stdout={stdout} stderr={stderr}"
    );

    // Authorized IPv6 destination is reachable after restart re-applies rules.
    // Cover both an IPv6 address (`ips`) and an IPv6 CIDR range (`cidrs`).
    let allowed = ScopePolicy {
        cidrs: vec![subnet.clone()],
        ips: vec![gateway.clone()],
        ..ScopePolicy::default()
    };
    let restarted = manager
        .restart_project(&id, &work, Some(&allowed))
        .await
        .unwrap();
    assert_eq!(restarted.status, EnvStatus::Running);
    let (_, pi_allowed, _) = run_program("ip6tables", &["-S", &input_chain]).await;
    let range_rule = ["-d ", subnet.as_str(), " -j ACCEPT"].concat();
    let address_rule = ["-d ", gateway.as_str(), "/128 -j ACCEPT"].concat();
    assert!(
        pi_allowed.contains(&range_rule),
        "authorized IPv6 CIDR range must be allowed: {pi_allowed}"
    );
    assert!(
        pi_allowed.contains(&address_rule),
        "authorized IPv6 address must be allowed: {pi_allowed}"
    );
    assert!(
        !pi_allowed.contains("fd00:ffff:ffff:ffff::1/128"),
        "old IPv6 scope rule must be gone: {pi_allowed}"
    );
    let (ok, stdout, stderr) = run_program(
        "docker",
        &["exec", &guard.container, "wget", "-T", "3", "-qO-", &url],
    )
    .await;
    assert!(
        ok && stdout.contains("ipv6-ok"),
        "authorized IPv6 target must succeed: stdout={stdout} stderr={stderr}"
    );

    // Deleting the project removes both IPv6 chains and both jump rules.
    manager.remove_project(&id).await.unwrap();
    for chain in [&forward_chain, &input_chain] {
        let (exists, _, _) = run_program("ip6tables", &["-S", chain]).await;
        assert!(!exists, "ip6tables chain {chain} must be removed");
    }
    let (_, user_after, _) = run_program("ip6tables", &["-S", "DOCKER-USER"]).await;
    assert!(
        !user_after.contains(&forward_chain) && !user_after.contains(&input_chain),
        "IPv6 DOCKER-USER jumps must be removed: {user_after}"
    );
    let (_, input_after, _) = run_program("ip6tables", &["-S", "INPUT"]).await;
    assert!(
        !input_after.contains(&forward_chain) && !input_after.contains(&input_chain),
        "IPv6 INPUT jumps must be removed: {input_after}"
    );
    server.abort();
}

#[tokio::test]
async fn project_env_ipv6_without_scope_blocks_management_address() {
    if !docker_ready("ipv6 no scope").await {
        return;
    }
    let dir = TempDir::new("project-env-v6noscope");
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let manager = test_manager(&dir, "busybox", 30);
    let id = unique_id("v6none");
    let guard = EnvGuard::new(&manager, &id);
    let (subnet, gateway) = ipv6_fixture();
    if !create_ipv6_test_network(&guard.network, &id, &subnet, &gateway).await {
        return;
    }
    manager
        .register_new_project(&id, &work, None, Some(true))
        .await
        .unwrap();
    wait_status(&manager, &id, EnvStatus::Running, 20).await;
    let state = manager.state_snapshot(&id).unwrap();
    assert_eq!(state.ipv6_gateway.as_deref(), Some(gateway.as_str()));
    let (_, input_chain) = network::chain_names(&id);
    let (_, pi_dump, _) = run_program("ip6tables", &["-S", &input_chain]).await;
    assert!(pi_dump.contains("fd00:ec2::254/128"), "{pi_dump}");
    assert!(pi_dump.contains("fe80::a9fe:a9fe/128"), "{pi_dump}");
    assert!(pi_dump.contains("fe80::/10"), "{pi_dump}");
    assert!(pi_dump.contains("::1/128"), "{pi_dump}");
    assert!(
        pi_dump.contains(&format!("-d {gateway}/128 -j DROP")),
        "no-scope must block host-local management IPv6 gateway: {pi_dump}"
    );

    let (port, server) = start_ipv6_http_server().await;
    let url = format!("http://[{gateway}]:{port}/");
    let (ok, stdout, stderr) = run_program(
        "docker",
        &["exec", &guard.container, "wget", "-T", "2", "-qO-", &url],
    )
    .await;
    assert!(
        !ok && !stdout.contains("ipv6-ok"),
        "no-scope IPv6 management address must be blocked: stdout={stdout} stderr={stderr}"
    );

    manager.remove_project(&id).await.unwrap();
    let (_, user_after, _) = run_program("ip6tables", &["-S", "DOCKER-USER"]).await;
    assert!(!user_after.contains(&input_chain));
    let (_, input_after, _) = run_program("ip6tables", &["-S", "INPUT"]).await;
    assert!(!input_after.contains(&input_chain));
    server.abort();
}

#[tokio::test]
async fn project_env_ip6tables_unavailable_fails_creation_without_containers() {
    if !docker_ready("ip6tables fail closed").await {
        return;
    }
    let dir = TempDir::new("project-env-v6fail");
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let manager = test_manager(&dir, "busybox", 30);
    manager.set_ip6tables_program("oxsy-test-missing-ip6tables");
    let id = unique_id("v6fail");
    let guard = EnvGuard::new(&manager, &id);
    manager
        .register_new_project(&id, &work, None, Some(true))
        .await
        .unwrap();
    let terminal = wait_terminal(&manager, &id, 10).await;
    assert_eq!(terminal.status, EnvStatus::Failed, "{terminal:?}");
    let reason = terminal.reason.unwrap_or_default();
    assert!(
        reason.contains("IPv6") && reason.contains("ip6tables"),
        "failure must explain missing IPv6 firewall: {reason}"
    );
    assert!(
        docker_inspect(&guard.container).await.is_err(),
        "container must not be created when ip6tables is unavailable"
    );
    let (net_exists, _, _) = run_program("docker", &["network", "inspect", &guard.network]).await;
    assert!(
        !net_exists,
        "project network must not be created when ip6tables is unavailable"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn project_env_container_security_restrictions_and_file_ownership() {
    use std::os::unix::fs::MetadataExt;

    if !docker_ready("container security").await {
        return;
    }
    let dir = TempDir::new("project-env-sec");
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let manager = test_manager(&dir, "busybox", 30);
    let id = unique_id("sec");
    let guard = EnvGuard::new(&manager, &id);
    manager
        .register_new_project(&id, &work, None, Some(true))
        .await
        .unwrap();
    wait_status(&manager, &id, EnvStatus::Running, 20).await;

    let host_uid = run_program("id", &["-u"]).await.1;
    let host_gid = run_program("id", &["-g"]).await.1;
    assert!(!host_uid.is_empty() && !host_gid.is_empty());
    let host_uid_num: u32 = host_uid.parse().unwrap();
    let host_gid_num: u32 = host_gid.parse().unwrap();

    // Inspect container launch configuration.
    let inspect = docker_inspect(&guard.container).await.unwrap();
    assert_eq!(inspect["Config"]["User"], "1000:1000");
    assert_eq!(inspect["HostConfig"]["Privileged"], false);
    assert_eq!(inspect["HostConfig"]["ReadonlyRootfs"], true);
    assert_eq!(inspect["HostConfig"]["PidsLimit"], 512);
    let cap_drop = inspect["HostConfig"]["CapDrop"].as_array().cloned().unwrap_or_default();
    assert!(
        cap_drop.iter().any(|value| value.as_str() == Some("ALL")),
        "CapDrop must contain ALL: {cap_drop:?}"
    );
    let cap_add = inspect["HostConfig"]["CapAdd"].as_array().cloned().unwrap_or_default();
    assert!(cap_add.is_empty(), "no extra capabilities should be added: {cap_add:?}");
    let security_opt = inspect["HostConfig"]["SecurityOpt"].as_array().cloned().unwrap_or_default();
    assert!(
        security_opt
            .iter()
            .any(|value| value.as_str().is_some_and(|v| v.contains("no-new-privileges"))),
        "no-new-privileges must be configured: {security_opt:?}"
    );
    let tmpfs = inspect["HostConfig"]["Tmpfs"].as_object().cloned().unwrap_or_default();
    let tmp_tmpfs = tmpfs.get("/tmp").and_then(|v| v.as_str()).unwrap_or_default();
    assert!(tmp_tmpfs.contains("size=256m"), "/tmp tmpfs must be bounded: {tmpfs:?}");
    assert!(tmpfs.contains_key("/home/oxsy/.config"), "home config tmpfs missing: {tmpfs:?}");
    assert!(tmpfs.contains_key("/home/oxsy/.cache"), "home cache tmpfs missing: {tmpfs:?}");
    assert!(tmpfs.contains_key("/home/oxsy/.dirsearch"), "dirsearch tmpfs missing: {tmpfs:?}");

    // Runtime user, capabilities and no-new-privileges.
    let (ok, out, stderr) = run_program(
        "docker",
        &[
            "exec",
            &guard.container,
            "sh",
            "-c",
            "id -u; id -g; grep '^CapEff:' /proc/self/status; grep '^NoNewPrivs:' /proc/self/status",
        ],
    )
    .await;
    assert!(ok, "container identity query failed: {stderr}");
    let lines: Vec<&str> = out.lines().map(str::trim).collect();
    assert_eq!(lines.first().copied(), Some("1000"), "container uid must be 1000: {out}");
    assert_eq!(lines.get(1).copied(), Some("1000"), "container gid must be 1000: {out}");
    assert!(
        out.contains("0000000000000000"),
        "effective capabilities must be empty: {out}"
    );
    assert!(
        out.contains("NoNewPrivs:\t1") || out.contains("NoNewPrivs: 1"),
        "no-new-privileges flag: {out}"
    );

    // Privilege-requiring operation must fail.
    let (priv_ok, _, _) = run_program(
        "docker",
        &[
            "exec",
            &guard.container,
            "sh",
            "-c",
            "touch /tmp/priv-test && chown 0:0 /tmp/priv-test",
        ],
    )
    .await;
    assert!(!priv_ok, "chown to root must fail inside the container");

    // Read-only root filesystem: other locations are not writable, /workspace and /tmp are.
    for path in ["/etc/oxsy-ro-test", "/usr/local/lib/oxsy-ro-test", "/home/oxsy/oxsy-ro-test"] {
        let (write_ok, _, _) = run_program(
            "docker",
            &["exec", &guard.container, "sh", "-c", &["touch ", path].concat()],
        )
        .await;
        assert!(!write_ok, "root filesystem location {path} must be read-only");
    }
    let (tmp_ok, _, stderr) = run_program(
        "docker",
        &["exec", &guard.container, "sh", "-c", "echo tmp-ok > /tmp/oxsy-write-test"],
    )
    .await;
    assert!(tmp_ok, "/tmp must stay writable: {stderr}");
    let (df_ok, df_out, df_err) = run_program("docker", &["exec", &guard.container, "df", "-m", "/tmp"]).await;
    assert!(df_ok && df_out.contains("256"), "/tmp tmpfs size should be 256 MB: {df_out} {df_err}");

    // File created in /workspace is owned by the host service user, while the container
    // sees it as its unprivileged uid 1000 (idmapped workspace mount).
    let (ok, _, stderr) = run_program(
        "docker",
        &[
            "exec",
            &guard.container,
            "sh",
            "-c",
            "echo created-by-agent > /workspace/agent-created.txt",
        ],
    )
    .await;
    assert!(ok, "container file write failed: {stderr}");
    let (_, view, _) = run_program(
        "docker",
        &[
            "exec",
            &guard.container,
            "stat",
            "-c",
            "%u:%g",
            "/workspace/agent-created.txt",
        ],
    )
    .await;
    assert_eq!(view.trim(), "1000:1000", "container view should be uid 1000");
    let metadata = std::fs::metadata(work.join("agent-created.txt")).unwrap();
    assert_eq!(metadata.uid(), host_uid_num, "host owner uid must match service user");
    assert_eq!(metadata.gid(), host_gid_num, "host owner gid must match service user");
    manager.remove_project(&id).await.unwrap();
}

#[tokio::test]
async fn project_env_pentest_tools_work_under_security_restrictions() {
    if !docker_ready("pentest tools").await {
        return;
    }
    let (img_ok, _, _) = run_program("docker", &["image", "inspect", "oxsy-agent/project-env"]).await;
    if !img_ok {
        eprintln!("SKIP pentest tools: oxsy-agent/project-env image not available");
        return;
    }
    let dir = TempDir::new("project-env-tools");
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let manager = test_manager(&dir, "oxsy-agent/project-env", 30);
    let id = unique_id("tools");
    let guard = EnvGuard::new(&manager, &id);
    manager
        .register_new_project(&id, &work, None, Some(true))
        .await
        .unwrap();
    wait_status(&manager, &id, EnvStatus::Running, 20).await;

    let versions: [(&str, &str, &str); 7] = [
        ("nuclei", "nuclei -version", "Nuclei Engine Version: v3.11.1"),
        ("httpx", "httpx -version", "1.13.1"),
        ("nmap", "nmap --version", "Nmap version 7.93"),
        ("ffuf", "ffuf -V", "ffuf version: 1.1.0"),
        ("sqlmap", "sqlmap --version", "1.7.2"),
        ("whatweb", "whatweb --version", "WhatWeb version 0.5.5"),
        ("dirsearch", "dirsearch --version", "dirsearch v0.4.2"),
    ];
    for (name, command, expected) in versions {
        let result = tokio::time::timeout(
            Duration::from_secs(30),
            run_program("docker", &["exec", &guard.container, "sh", "-c", command]),
        )
        .await;
        let (ok, stdout, stderr) = match result {
            Ok(value) => value,
            Err(_) => panic!("{name} version command timed out"),
        };
        let combined = [stdout.as_str(), " ", stderr.as_str()].concat();
        assert!(ok, "{name} version command failed: {combined}");
        assert!(
            combined.contains(expected),
            "{name} version output missing {expected:?}: {combined}"
        );
        if name == "nuclei" {
            assert!(
                !combined.contains("ERR") && !combined.contains("read-only"),
                "nuclei version must not emit write errors under read-only rootfs: {combined}"
            );
        }
    }

    // Nuclei must still read its templates from the read-only home directory without
    // failing to write config/cache files.
    let result = tokio::time::timeout(
        Duration::from_secs(40),
        run_program(
            "docker",
            &["exec", &guard.container, "sh", "-c", "nuclei -tl"],
        ),
    )
    .await;
    let (ok, stdout, stderr) = match result {
        Ok(value) => value,
        Err(_) => panic!("nuclei -tl timed out"),
    };
    let combined = [stdout.as_str(), " ", stderr.as_str()].concat();
    assert!(ok, "nuclei -tl failed: {combined}");
    assert!(
        stdout.contains("/home/oxsy/nuclei-templates/"),
        "nuclei must read home templates: {combined}"
    );
    assert!(
        !combined.contains("ERR")
            && !combined.contains("read-only")
            && !combined.contains("failed to write"),
        "nuclei -tl must not emit write/read errors: {combined}"
    );

    manager.remove_project(&id).await.unwrap();
}

#[tokio::test]
async fn project_env_cleanup_runs_when_a_test_panics_mid_run() {
    if !docker_ready("panic cleanup").await {
        return;
    }
    let dir = TempDir::new("project-env-panic-cleanup");
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let manager = test_manager(&dir, "busybox", 30);
    let id = unique_id("panic");
    let config = manager.config_snapshot();
    let container = container_name_for(&config.container_prefix, &id).unwrap();
    let network = network_name_for(&config.container_prefix, &id);
    let (forward_chain, input_chain) = network::chain_names(&id);
    let mount_path = super::workspace::mount_path(&config, &id);

    let caught = futures_util::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(async {
        let _guard = EnvGuard::new(&manager, &id);
        manager
            .register_new_project(&id, &work, None, Some(true))
            .await
            .unwrap();
        wait_status(&manager, &id, EnvStatus::Running, 20).await;
        panic!("intentional panic to verify RAII cleanup");
    }))
    .await;
    assert!(caught.is_err(), "the simulated test panic must be caught");

    assert!(docker_inspect(&container).await.is_err(), "container must be cleaned up after panic");
    let (net_exists, _, _) = run_program("docker", &["network", "inspect", &network]).await;
    assert!(!net_exists, "network must be cleaned up after panic");
    for chain in [&forward_chain, &input_chain] {
        let (v4_exists, _, _) = run_program("iptables", &["-S", chain]).await;
        assert!(!v4_exists, "iptables chain {chain} must be cleaned up after panic");
        let (v6_exists, _, _) = run_program("ip6tables", &["-S", chain]).await;
        assert!(!v6_exists, "ip6tables chain {chain} must be cleaned up after panic");
    }
    let (_, user_chain, _) = run_program("ip6tables", &["-S", "DOCKER-USER"]).await;
    assert!(!user_chain.contains(&forward_chain), "IPv6 DOCKER-USER jump left after panic: {user_chain}");
    let (_, input_chain_dump, _) = run_program("ip6tables", &["-S", "INPUT"]).await;
    assert!(!input_chain_dump.contains(&input_chain), "IPv6 INPUT jump left after panic: {input_chain_dump}");
    assert!(!super::workspace::is_mounted(&mount_path), "idmapped workspace mount left after panic");
    assert!(!mount_path.exists(), "workspace mount directory left after panic");
}
