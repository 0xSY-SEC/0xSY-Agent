//! Workspace bind mounts for project containers.
//!
//! Containers always run as the unprivileged image user `1000:1000`. File ownership on the
//! host is kept aligned with the host service user through an idmapped bind mount
//! (`X-mount.idmap=b:<host_uid>:1000:1`): inside the container the workspace appears owned
//! by uid/gid 1000, while files created there are owned by the host service user (for
//! example root:root when the service runs as root). Docker's per-container `--userns`
//! option only accepts `host` with the current daemon configuration (no `userns-remap`),
//! so this mount-level mapping is used instead.
//!
//! When the workspace filesystem does not support idmapped mounts (notably WSL's v9fs
//! `/mnt/d` drive), the mount attempt is rolled back and the working directory is bind
//! mounted directly; on v9fs files are exposed world-writable and map to the service user
//! on the host, so uid 1000 can still write.

use super::ProjectEnvConfig;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const CONTAINER_UID: u32 = 1000;
pub const CONTAINER_GID: u32 = 1000;
pub const CONTAINER_USER: &str = "1000:1000";

pub const MOUNT_DIR_NAME: &str = "project_env_mounts";

fn mount_base(config: &ProjectEnvConfig, project_id: &str) -> PathBuf {
    let root = config
        .state_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(std::env::temp_dir);
    root.join(MOUNT_DIR_NAME).join(project_id)
}

pub fn mount_path(config: &ProjectEnvConfig, project_id: &str) -> PathBuf {
    mount_base(config, project_id).join("workspace")
}

fn escape_mountinfo_path(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "\\134")
        .replace(' ', "\\040")
        .replace('\t', "\\011")
        .replace('\n', "\\012")
}

pub fn is_mounted(path: &Path) -> bool {
    let Ok(info) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
    let target = escape_mountinfo_path(path);
    info.lines()
        .any(|line| line.split_whitespace().nth(4) == Some(target.as_str()))
}

fn unmount(path: &Path) {
    if !is_mounted(path) {
        return;
    }
    let status = Command::new("umount").arg(path).status();
    let ok = status.map(|s| s.success()).unwrap_or(false);
    if !ok {
        let _ = Command::new("umount").arg("-l").arg(path).status();
    }
}

/// Best-effort cleanup of the host-side workspace mount for a project.
pub fn cleanup_workspace_mount(config: &ProjectEnvConfig, project_id: &str) {
    let base = mount_base(config, project_id);
    let workspace = base.join("workspace");
    if is_mounted(&workspace) {
        unmount(&workspace);
    }
    if base.exists()
        && let Err(err) = std::fs::remove_dir_all(&base)
    {
        tracing::warn!(
            project_id = %project_id,
            path = %base.display(),
            %err,
            "failed to remove project workspace mount directory"
        );
    }
}

/// Prepare the host bind source mounted at `/workspace`.
///
/// Returns the idmapped mount path when available, otherwise falls back to the original
/// project directory (direct bind). The container still runs as uid/gid 1000 in both cases.
pub fn prepare_workspace_mount(
    config: &ProjectEnvConfig,
    project_id: &str,
    cwd: &Path,
    host_uid: u32,
    host_gid: u32,
) -> PathBuf {
    let base = mount_base(config, project_id);
    let target = mount_path(config, project_id);
    if is_mounted(&target) {
        unmount(&target);
    }
    if let Err(err) = std::fs::create_dir_all(&target) {
        tracing::warn!(
            project_id = %project_id,
            path = %target.display(),
            %err,
            "failed to create workspace mount point; falling back to direct bind"
        );
        return cwd.to_path_buf();
    }
    let bind = Command::new("mount")
        .arg("--bind")
        .arg(cwd)
        .arg(&target)
        .status();
    if !bind.map(|s| s.success()).unwrap_or(false) {
        tracing::warn!(
            project_id = %project_id,
            cwd = %cwd.display(),
            "workspace bind mount failed; falling back to direct bind"
        );
        let _ = std::fs::remove_dir_all(&base);
        return cwd.to_path_buf();
    }

    let idmap_option = if host_uid == host_gid {
        format!("X-mount.idmap=b:{host_uid}:{CONTAINER_UID}:1")
    } else {
        format!(
            "X-mount.idmap=u:{host_uid}:{CONTAINER_UID}:1,X-mount.idmap=g:{host_gid}:{CONTAINER_GID}:1"
        )
    };
    let remount_option = format!("remount,{idmap_option}");
    let remount = Command::new("mount")
        .arg("-o")
        .arg(&remount_option)
        .arg(&target)
        .status();
    if !remount.map(|s| s.success()).unwrap_or(false) {
        // WSL v9fs (and some network filesystems) do not support idmapped mounts. Remove
        // the plain bind and fall back to mounting the workspace directly.
        tracing::warn!(
            project_id = %project_id,
            cwd = %cwd.display(),
            "idmapped workspace mount unavailable for this filesystem; falling back to direct bind (uid 1000 must be able to write through filesystem permissions)"
        );
        unmount(&target);
        let _ = std::fs::remove_dir_all(&base);
        return cwd.to_path_buf();
    }
    target
}
