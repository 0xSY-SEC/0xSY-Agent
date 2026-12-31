"""Chromium executable discovery and process lifecycle for the sidecar.

The sidecar launches Chromium itself (instead of letting browser-use launch it)
so the exact flags, debugging port and user-data-dir are under our control and
the same process can be observed by the CDP traffic capture websocket.

Process-tree handling:

* POSIX (Linux/macOS): Chrome runs in its own session / process group
  (``start_new_session=True``); cleanup sends SIGTERM to the whole group, waits
  ~2 s, then SIGKILLs the group and reaps the process with ``wait()``.
* Windows: Chrome is started with ``CREATE_NEW_PROCESS_GROUP`` and placed in a
  ``KILL_ON_JOB_CLOSE`` Job Object so hard-killing the sidecar still reaps Chrome;
  explicit cleanup kills the tree with ``taskkill /PID <pid> /T /F`` and closes the job.

An external Chrome attached through ``cdp_url`` is never killed.
"""

from __future__ import annotations

import base64
import glob
import json
import logging
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger("oxsy_browser.chrome")

# Bypass any http_proxy/https_proxy env vars when talking to a local CDP endpoint.
_LOCAL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

_KNOWN_LINUX_PATHS = (
    "/usr/bin/google-chrome-stable",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/usr/local/bin/chromium",
    "/snap/bin/chromium",
)

_ENV_OVERRIDES = ("OXSY_CHROME_PATH", "CHROME_PATH", "BROWSER_USE_EXECUTABLE_PATH")

_REV_RE = re.compile(r"/(?:chromium|chromium_headless_shell)-(\d+)/")

_TERMINATE_GRACE_S = 2.0


class ChromiumNotFoundError(RuntimeError):
    """Raised when no usable Chromium/Chrome binary can be located."""


@dataclass
class ChromeInstance:
    proc: subprocess.Popen
    cdp_url: str
    port: int
    version: dict


def free_port() -> int:
    """Return a currently free TCP port on 127.0.0.1."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _rev_key(path: str) -> int:
    match = _REV_RE.search(path.replace("\\", "/"))
    return int(match.group(1)) if match else -1


def _usable(path: str | Path) -> bool:
    p = Path(path)
    return p.is_file() and os.access(str(p), os.X_OK)


def _playwright_cache_dirs() -> list[Path]:
    dirs: list[Path] = []
    pw_env = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "").strip()
    if pw_env and pw_env != "0":
        dirs.append(Path(pw_env).expanduser())
    home = Path.home()
    if sys.platform == "win32":
        local = os.environ.get("LOCALAPPDATA", "").strip()
        if local:
            dirs.append(Path(local) / "ms-playwright")
        dirs.append(home / "AppData" / "Local" / "ms-playwright")
    elif sys.platform == "darwin":
        dirs.append(home / "Library" / "Caches" / "ms-playwright")
    else:
        dirs.append(home / ".cache" / "ms-playwright")
    return dirs


def _playwright_patterns() -> tuple[str, ...]:
    if sys.platform == "win32":
        return (
            "chromium-*/chrome-win*/chrome.exe",
            "chromium_headless_shell-*/chrome-headless-shell-win*/chrome-headless-shell.exe",
        )
    if sys.platform == "darwin":
        return (
            "chromium-*/chrome-mac*/Chromium.app/Contents/MacOS/Chromium",
            "chromium-*/chrome-mac*/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
            "chromium_headless_shell-*/chrome-mac*/chrome-headless-shell",
        )
    return (
        "chromium-*/chrome-linux*/chrome",
        "chromium_headless_shell-*/chrome-linux*/chrome-headless-shell",
    )


def _system_candidates() -> tuple[str, ...]:
    if sys.platform == "win32":
        candidates: list[str] = []
        for env_name in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
            base = os.environ.get(env_name, "").strip()
            if base:
                candidates.append(os.path.join(base, "Google", "Chrome", "Application", "chrome.exe"))
                candidates.append(os.path.join(base, "Chromium", "Application", "chrome.exe"))
        return tuple(candidates)
    if sys.platform == "darwin":
        return (
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        )
    return _KNOWN_LINUX_PATHS


def _path_lookup_names() -> tuple[str, ...]:
    if sys.platform == "win32":
        return ("chrome", "chrome.exe", "chromium", "chromium.exe", "msedge", "msedge.exe")
    if sys.platform == "darwin":
        return ("google-chrome", "chromium", "chrome")
    return ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome")


def find_chromium() -> tuple[str, str]:
    """Locate a Chromium/Chrome executable.

    Search order:
      1. explicit env vars OXSY_CHROME_PATH / CHROME_PATH / BROWSER_USE_EXECUTABLE_PATH
      2. Playwright browser cache (``playwright install chromium``), newest revision first:
         Linux ``chromium-*/chrome-linux*/chrome``, Windows ``chromium-*/chrome-win*/chrome.exe``,
         macOS ``chromium-*/chrome-mac*/...`` (then the headless-shell variants)
      3. well-known system paths and ``PATH`` lookups

    Returns ``(executable_path, source)``.
    """
    for env_name in _ENV_OVERRIDES:
        value = os.environ.get(env_name, "").strip()
        if value and _usable(value):
            return value, f"env:{env_name}"

    for cache in _playwright_cache_dirs():
        if not cache.is_dir():
            continue
        for pattern in _playwright_patterns():
            matches = sorted(glob.glob(str(cache / pattern)), key=_rev_key, reverse=True)
            for match in matches:
                if _usable(match):
                    return match, "playwright-cache"

    for candidate in _system_candidates():
        if _usable(candidate):
            return candidate, "system"
    for name in _path_lookup_names():
        found = shutil.which(name)
        if found and _usable(found):
            return found, "which"

    raise ChromiumNotFoundError(
        "No Chromium/Chrome executable found. Install Playwright's Chromium with:\n"
        "  cd <repo>/browser && uv run playwright install chromium --with-deps\n"
        "or set OXSY_CHROME_PATH / CHROME_PATH to a Chrome/Chromium binary."
    )


def http_get_json(url: str, timeout: float = 2.0) -> dict:
    """GET a JSON document from a local CDP endpoint (proxy env vars ignored)."""
    with _LOCAL_OPENER.open(url, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def wait_for_cdp(base_url: str, proc: subprocess.Popen, timeout: float = 30.0) -> dict:
    """Poll ``<base_url>/json/version`` until Chrome's DevTools endpoint answers."""
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        code = proc.poll()
        if code is not None:
            raise RuntimeError(
                f"Chromium exited early with code {code} before the CDP endpoint {base_url} came up "
                "(is user_data_dir already in use by another Chrome instance?)"
            )
        try:
            return http_get_json(base_url + "/json/version", timeout=1.0)
        except Exception as exc:  # not up yet
            last_error = exc
            time.sleep(0.1)
    raise RuntimeError(
        f"Timed out after {timeout:.0f}s waiting for {base_url}/json/version ({last_error})"
    )


def build_chrome_args(
    executable: str,
    port: int,
    user_data_dir: str,
    headless: bool = True,
    window_size: tuple[int, int] = (1280, 800),
    proxy_url: str | None = None,
) -> list[str]:
    width, height = int(window_size[0]), int(window_size[1])
    args = [
        executable,
        f"--remote-debugging-port={port}",
        f"--user-data-dir={user_data_dir}",
    ]
    if headless:
        args.append("--headless=new")
    if proxy_url:
        # Force every TCP connection (including loopback and WebSocket handshakes) through the
        # sidecar's policy-enforcing local proxy. `<-loopback>` removes Chromium's implicit
        # loopback proxy bypass. Also keep WebRTC off direct UDP paths where supported.
        args += [
            f"--proxy-server={proxy_url}",
            "--proxy-bypass-list=<-loopback>",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        ]
    args += [
        "--no-sandbox",
        "--disable-dev-shm-usage",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
        f"--window-size={width},{height}",
        "about:blank",
    ]
    return args


_PR_SET_PDEATHSIG = 1


def _linux_pdeathsig_preexec() -> None:
    """Ask the kernel to SIGKILL Chrome if the sidecar process dies (even via SIGKILL).

    Chrome is started with ``start_new_session=True`` (its own session/process group so
    ``killpg`` can clean its renderer/GPU children), which means it is outside the sidecar's
    process group and would otherwise survive a hard-killed sidecar as an orphan holding
    the profile lock. ``PR_SET_PDEATHSIG`` ties its lifetime to the sidecar's main thread.
    """
    try:
        import ctypes

        ctypes.CDLL(None).prctl(_PR_SET_PDEATHSIG, signal.SIGKILL)
    except Exception:
        pass


def launch_chromium(
    executable: str,
    user_data_dir: str,
    headless: bool = True,
    window_size: tuple[int, int] = (1280, 800),
    timeout: float = 30.0,
    attempts: int = 3,
    proxy_url: str | None = None,
) -> ChromeInstance:
    """Launch Chromium headless on a free local debugging port and wait for CDP."""
    last_error: Exception | None = None
    for attempt in range(1, attempts + 1):
        port = free_port()
        args = build_chrome_args(
            executable,
            port,
            user_data_dir,
            headless=headless,
            window_size=window_size,
            proxy_url=proxy_url,
        )
        logger.info("launching Chromium (attempt %d, port %d): %s", attempt, port, " ".join(args))
        popen_kwargs: dict = dict(
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
        if sys.platform == "win32":
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        else:
            popen_kwargs["start_new_session"] = True  # own session/process group for killpg cleanup
            if sys.platform.startswith("linux"):
                # Hard-killing the sidecar must not leave Chrome orphaned (own session group).
                popen_kwargs["preexec_fn"] = _linux_pdeathsig_preexec
        proc = subprocess.Popen(args, **popen_kwargs)
        if sys.platform == "win32":
            _win_assign_kill_on_close_job(proc)
        cdp_url = f"http://127.0.0.1:{port}"
        try:
            version = wait_for_cdp(cdp_url, proc, timeout=timeout)
        except Exception as exc:
            last_error = exc
            terminate_process(proc)
            continue
        return ChromeInstance(proc=proc, cdp_url=cdp_url, port=port, version=version)
    raise RuntimeError(f"Failed to launch Chromium after {attempts} attempt(s): {last_error}")


_WIN_JOBS: dict[int, int] = {}


def _win_assign_kill_on_close_job(proc: subprocess.Popen) -> None:
    """Put a self-launched Chrome into a Job Object with KILL_ON_JOB_CLOSE.

    On Windows ``TerminateProcess`` (what ``Popen.terminate()`` / ``os.kill(pid, SIGTERM)``
    call) cannot be caught by the dying process, so Python handlers/atexit cannot run.
    Holding a Job Object handle inside the sidecar with KILL_ON_JOB_CLOSE makes the Windows
    kernel terminate the whole Chrome tree if the sidecar is hard-killed or crashes, while
    ``terminate_process`` explicitly closes the handle after normal teardown.

    Best-effort: failure (e.g. restrictive outer Job) never blocks launching Chrome.
    """
    import ctypes
    from ctypes import wintypes

    job_object_limit_kill_on_job_close = 0x00002000
    job_object_extended_limit_information = 9

    class _BasicLimitInfo(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _IoCounters(ctypes.Structure):
        _fields_ = [(n, ctypes.c_ulonglong) for n in (
            "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
            "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
        )]

    class _ExtendedLimitInfo(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _BasicLimitInfo),
            ("IoInfo", _IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    k32 = ctypes.windll.kernel32
    k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    k32.CreateJobObjectW.restype = wintypes.HANDLE
    k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    k32.SetInformationJobObject.restype = wintypes.BOOL
    k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    k32.AssignProcessToJobObject.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL

    job = None
    try:
        job = k32.CreateJobObjectW(None, None)
        if not job:
            raise ctypes.WinError(ctypes.get_last_error())
        info = _ExtendedLimitInfo()
        info.BasicLimitInformation.LimitFlags = job_object_limit_kill_on_job_close
        if not k32.SetInformationJobObject(
            job, job_object_extended_limit_information, ctypes.byref(info), ctypes.sizeof(info)
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        # Windows 8+ supports nested jobs, so Chrome's own per-process jobs nest inside ours.
        if not k32.AssignProcessToJobObject(job, wintypes.HANDLE(int(proc._handle))):
            raise ctypes.WinError(ctypes.get_last_error())
    except Exception as exc:
        logger.debug("AssignProcessToJobObject for pid %s failed: %s", proc.pid, exc)
        if job:
            k32.CloseHandle(job)
        return
    _WIN_JOBS[proc.pid] = int(job)


def _win_close_job_for_pid(pid: int) -> None:
    """Close the Job Object handle kept for ``pid`` (terminating any stragglers still in it)."""
    handle = _WIN_JOBS.pop(pid, None)
    if not handle:
        return
    try:
        import ctypes
        from ctypes import wintypes

        k32 = ctypes.windll.kernel32
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        k32.CloseHandle(wintypes.HANDLE(handle))
    except Exception as exc:
        logger.debug("closing Chrome Job Object handle failed for pid %s: %s", pid, exc)


def _win_pid_alive(pid: int) -> bool:
    """Side-effect-free liveness check (never calls ``os.kill(pid, 0)``, which kills on Windows)."""
    if pid <= 0:
        return False
    import ctypes
    from ctypes import wintypes

    synchronize = 0x00100000
    process_query_limited_information = 0x00001000
    wait_timeout = 0x00000102
    error_access_denied = 5

    k32 = ctypes.windll.kernel32
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    k32.WaitForSingleObject.restype = wintypes.DWORD
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL

    handle = k32.OpenProcess(synchronize | process_query_limited_information, False, int(pid))
    if not handle:
        # Access denied still implies a process object exists; invalid parameter means no such PID.
        return ctypes.get_last_error() == error_access_denied
    try:
        # WAIT_TIMEOUT (0x102) means the process object is still unsignaled -> running.
        return k32.WaitForSingleObject(handle, 0) == wait_timeout
    finally:
        k32.CloseHandle(handle)


def _proc_state_from_stat(text: str) -> str | None:
    """Parse the single-letter process state from ``/proc/<pid>/stat`` content.

    Format: ``pid (comm) state ...`` where ``comm`` may contain spaces/parentheses, so the
    state is the first token after the last ``)``.
    """
    if not text:
        return None
    idx = text.rfind(")")
    if idx == -1:
        return None
    rest = text[idx + 1 :].strip()
    return rest[0] if rest else None


def _linux_proc_state(pid: int) -> str | None:
    try:
        return _proc_state_from_stat(Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return None


def _pid_alive(pid: int) -> bool:
    if sys.platform == "win32":
        try:
            return _win_pid_alive(pid)
        except Exception:
            return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except Exception:
        return False
    # Zombies still answer kill(pid, 0) but are not running; treating them as alive made
    # startup wait 3s and log warnings for already-exited Chrome children.
    state = _linux_proc_state(pid)
    if state in ("Z", "X", "x"):
        return False
    return True


def _kill_pid_tree(pid: int, grace: float = _TERMINATE_GRACE_S) -> None:
    """Terminate an arbitrary (possibly orphaned) Chrome process tree."""
    if sys.platform == "win32":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
                check=False,
            )
        except Exception:
            pass
        deadline = time.monotonic() + max(grace, 5.0)
        while time.monotonic() < deadline and _pid_alive(pid):
            time.sleep(0.05)
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    except Exception:
        pass
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline:
        if not _pid_alive(pid):
            return
        time.sleep(0.05)
    try:
        os.kill(pid, signal.SIGKILL)
    except Exception:
        pass
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        if not _pid_alive(pid):
            return
        time.sleep(0.05)


def terminate_process(proc: subprocess.Popen | None, timeout: float = _TERMINATE_GRACE_S) -> None:
    """Terminate a Chromium process tree: SIGTERM (grace ~2 s), then SIGKILL, then reap."""
    if proc is None:
        return
    if sys.platform == "win32":
        if proc.poll() is None:
            try:
                subprocess.run(
                    ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=15,
                    check=False,
                )
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        try:
            proc.wait(timeout=5.0)
        except Exception:
            pass
        # Closing the KILL_ON_JOB_CLOSE handle also sweeps any child still alive in the job.
        _win_close_job_for_pid(proc.pid)
        return

    # POSIX: Chrome was started with start_new_session=True, so pgid == pid.
    if proc.poll() is None:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except Exception:
            try:
                proc.terminate()
            except Exception:
                pass
        try:
            proc.wait(timeout=timeout)
        except Exception:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                proc.wait(timeout=3.0)
            except Exception:
                pass
    else:
        try:
            proc.wait(timeout=1.0)
        except Exception:
            pass
    # The leader may be reaped while renderers/crashpad children still live in its process group.
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except Exception:
        pass


# --------------------------------------------------------------------------- stale profile cleanup


_WIN_SCAN_PS = r"""
$ProgressPreference = 'SilentlyContinue'
$needle = $env:OXSY_UDD_SCAN
if (-not $needle) { exit 0 }
$esc = [regex]::Escape($needle)
# Chrome writes --user-data-dir=<p>, --user-data-dir="<p>" or "--user-data-dir=<p>" depending on quoting.
$pat = '"?--user-data-dir=(?:"' + $esc + '"|' + $esc + ')(?=\s|"|$)'
Get-CimInstance Win32_Process -Filter "Name='chrome.exe' OR Name='chromium.exe' OR Name='chrome-headless-shell.exe'" | ForEach-Object {
  $cmd = $_.CommandLine
  if (-not $cmd -or $_.ProcessId -eq $PID) { return }
  if ($cmd -match $pat) {
    $isChild = 0
    if ($cmd -match '(^|\s)--type=') { $isChild = 1 }
    Write-Output ("{0} {1}" -f $_.ProcessId, $isChild)
  }
}
"""


def _linux_argv_matches_profile(argv: list[str], target: str) -> bool:
    """Exact argv match for ``--user-data-dir=<target>`` (never a raw substring match)."""
    needle = f"--user-data-dir={target}"
    for i, arg in enumerate(argv):
        if arg == needle:
            return True
        if arg == "--user-data-dir" and i + 1 < len(argv) and argv[i + 1] == target:
            return True
    return False


def _linux_exe_is_chrome(pid: int) -> bool:
    """Whether ``/proc/<pid>/exe`` basename looks like a Chrome/Chromium executable."""
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
    except Exception:
        return False
    name = os.path.basename(exe).lower()
    return any(tok in name for tok in ("chrome", "chromium", "headless_shell", "headless-shell"))


def find_processes_for_user_data_dir(user_data_dir: str) -> list[int]:
    """Return PIDs of Chrome processes whose command line uses ``--user-data-dir=<dir>``."""
    target = str(Path(user_data_dir).expanduser().resolve())
    pids: list[int] = []
    if sys.platform == "win32":
        # Filter to Chrome executables so the scanning PowerShell process never matches itself
        # via its own command line. Pass the path via env + regex-escaped literal match so
        # brackets/spaces/CJK in paths and optional quote positions all work.
        env = dict(os.environ, OXSY_UDD_SCAN=target)
        encoded = base64.b64encode(_WIN_SCAN_PS.encode("utf-16-le")).decode("ascii")
        try:
            out = subprocess.run(
                ["powershell", "-NoProfile", "-EncodedCommand", encoded],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
                env=env,
            )
            roots: list[int] = []
            children: list[int] = []
            for line in out.stdout.splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[0].isdigit():
                    pid = int(parts[0])
                    if pid in (os.getpid(),) or pid in roots or pid in children:
                        continue
                    if parts[1] == "1":
                        children.append(pid)
                    else:
                        roots.append(pid)
            # Browser roots first: taskkill /T on a root reaps its children; leftover children next.
            pids = roots + children
        except Exception as exc:
            logger.debug("Windows orphan process scan failed: %s", exc)
        return pids
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return pids
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == os.getpid():
            continue
        # Never match zombie/dead processes or non-Chrome executables (e.g. an editor/script
        # whose argv merely contains the --user-data-dir string).
        state = _linux_proc_state(pid)
        if state in ("Z", "X", "x"):
            continue
        if not _linux_exe_is_chrome(pid):
            continue
        try:
            raw = (entry / "cmdline").read_bytes()
        except Exception:
            continue
        if not raw:
            continue
        argv = [part.decode("utf-8", errors="replace") for part in raw.split(b"\0") if part]
        if _linux_argv_matches_profile(argv, target):
            pids.append(pid)
    return pids


PROFILE_MARKER_NAME = ".oxsy-sidecar-profile"


def mark_user_data_dir(user_data_dir: str) -> None:
    """Mark a user-data-dir as sidecar-managed so later cleanup may touch it.

    ``prepare_user_data_dir`` only kills matching Chrome processes and removes ``Singleton*``
    locks from directories carrying this marker, so pointing ``user_data_dir`` at a user's real
    Chrome profile never kills their browser or deletes its lock files.
    """
    try:
        base = Path(user_data_dir).expanduser().resolve()
        base.mkdir(parents=True, exist_ok=True)
        (base / PROFILE_MARKER_NAME).write_text("oxsy-sidecar\n", encoding="utf-8")
    except Exception as exc:
        logger.debug("could not write profile marker in %s: %s", user_data_dir, exc)


def is_within_profile_root(user_data_dir: str, profiles_root: str | None) -> bool:
    """Whether ``user_data_dir`` is strictly inside the sidecar-managed ``profiles_root``.

    Directories outside that root (for example a user's own Chrome profile) and the root
    itself are never considered sidecar-managed. Both paths are resolved first, so a symlink
    under the root that points elsewhere cannot be marked or cleaned either.
    """
    if not profiles_root:
        return False
    try:
        root = Path(str(profiles_root)).expanduser().resolve()
        target = Path(str(user_data_dir)).expanduser().resolve()
    except Exception:
        return False
    if target == root:
        return False
    return root in target.parents


def prepare_user_data_dir(user_data_dir: str, profiles_root: str | None = None) -> None:
    """Prepare a reused ``user_data_dir`` before launching Chrome.

    Only sidecar-managed profiles are touched: directories carrying the
    :data:`PROFILE_MARKER_NAME` marker, plus legacy (older-version) existing directories that
    live strictly inside the sidecar's own ``profiles_root`` — those receive the marker on
    first use so they become eligible for cleanup. An arbitrary directory outside the root
    (e.g. the user's real Chrome profile) is left completely untouched — no marker is written,
    no process is killed and no ``Singleton*`` lock file is removed.

    1. Mark legacy profiles under the sidecar-owned root (if unmarked).
    2. If leftover (orphan) Chrome processes reference this user_data_dir, kill them first
       (they would otherwise hijack our launch and talk on their own debugging port).
    3. Only after confirming no live process references the directory, remove stale
       ``Singleton*`` lock files so Chrome starts cleanly.
    """
    target = str(Path(user_data_dir).expanduser().resolve())
    base = Path(target)
    if not (base / PROFILE_MARKER_NAME).is_file():
        if base.is_dir() and is_within_profile_root(target, profiles_root):
            logger.info("marking legacy sidecar-managed profile %s", target)
            mark_user_data_dir(target)
        else:
            logger.info(
                "user_data_dir %s is not a sidecar-managed profile; skipping orphan-process/lock cleanup",
                target,
            )
            return
    pids = find_processes_for_user_data_dir(target)
    if pids:
        logger.info("killing %d leftover Chrome process(es) using %s: %s", len(pids), target, pids)
        if sys.platform == "win32":
            # Re-scan and also kill child PIDs directly: crashpad/GPU children sometimes survive
            # briefly or are re-parented away from the browser root after taskkill /T.
            deadline = time.monotonic() + 12.0
            current = pids
            while current and time.monotonic() < deadline:
                for pid in current:
                    _kill_pid_tree(pid, grace=1.0)
                time.sleep(0.2)
                current = find_processes_for_user_data_dir(target)
        else:
            for pid in pids:
                _kill_pid_tree(pid)
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and find_processes_for_user_data_dir(target):
                time.sleep(0.1)
        remaining = find_processes_for_user_data_dir(target)
        if remaining:
            logger.warning("leftover Chrome processes still alive for %s: %s", target, remaining)
            return
    if not base.is_dir():
        return
    removed = 0
    for lock in base.glob("Singleton*"):
        try:
            if lock.is_dir() and not lock.is_symlink():
                shutil.rmtree(lock, ignore_errors=True)
            else:
                lock.unlink()
            removed += 1
        except Exception as exc:
            logger.debug("could not remove lock file %s: %s", lock, exc)
    if removed:
        logger.info("removed %d stale Singleton* lock file(s) from %s", removed, target)
