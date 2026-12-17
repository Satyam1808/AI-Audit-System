"""
Docker-based execution for external audit tools.

Design goals:
  - NEVER install scanner tools on the host. Everything runs inside a
    Docker container: `docker run --rm -v <target>:/target:ro <image> ...`.
  - Images are pulled (or built) lazily, on demand, from the Toolkit API.
  - Every call is fail-safe: missing Docker daemon, missing image, or a
    tool crash returns (exit_code, stdout, stderr) — never raises.

Two image families:
  1. COMMUNITY: pulled straight from Docker Hub (gitleaks, trivy, nuclei...).
  2. TOOLBOX: built locally from deploy/toolbox/Dockerfile — a single
     Python image bundling bandit / semgrep / pip-audit / picklescan /
     modelscan, since those projects publish no official images.
"""

import asyncio
import os
import shutil
import subprocess
import threading
from typing import Any, Dict, List, Optional, Tuple

# Where the toolbox build context lives (deploy/toolbox at the repo root).
TOOLBOX_CONTEXT = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "..", "deploy", "toolbox")
)
TOOLBOX_IMAGE = os.getenv("AUDIT_TOOLBOX_IMAGE", "ai-audit-toolbox:latest")
GARAK_IMAGE = os.getenv("AUDIT_GARAK_IMAGE", "ai-audit-garak:latest")

# Tools that ship inside the locally-built toolbox image.
TOOLBOX_BINARIES = [
    "bandit",
    "semgrep",
    "pip-audit",
    "picklescan",
    "modelscan",
    "garak",
    "promptfoo",
    "pyrit",
    "nemoguardrails",
]

COMMUNITY_IMAGES: Dict[str, str] = {
    "gitleaks": "zricethezav/gitleaks:latest",
    "trivy": "aquasec/trivy:latest",
    "nuclei": "projectdiscovery/nuclei:latest",
    "nmap": "instrumentisto/nmap:latest",
}

# In-memory pull/build job registry {job_id: {...}}
_pull_jobs: Dict[str, Dict[str, Any]] = {}
_pull_lock = threading.Lock()

_docker_state: Dict[str, Any] = {"checked": False, "available": False, "error": None}


def docker_available() -> Dict[str, Any]:
    """Checks for a working Docker daemon. Result is cached."""
    if _docker_state["checked"]:
        return _docker_state
    _docker_state["checked"] = True
    if not shutil.which("docker"):
        _docker_state["error"] = "docker binary not found on PATH"
        return _docker_state
    try:
        proc = subprocess.run(
            ["docker", "version", "--format", "{{.Server.Version}}"],
            capture_output=True, text=True, timeout=2.5,
        )
        if proc.returncode == 0:
            _docker_state["available"] = True
            _docker_state["server_version"] = (proc.stdout or "").strip()
        else:
            _docker_state["error"] = (proc.stderr or "daemon not reachable").strip()[:200]
    except Exception as exc:
        _docker_state["error"] = f"{type(exc).__name__}: {exc}"
    return _docker_state


def reset_docker_check():
    _docker_state["checked"] = False
    _docker_state["available"] = False
    _docker_state["error"] = None


def normalize_host_path(path: str) -> str:
    """Convert a Windows path to the form Docker Desktop accepts for -v."""
    p = os.path.abspath(path)
    p = p.replace("\\", "/")
    return p


def image_present(image: str) -> bool:
    if not docker_available()["available"]:
        return False
    try:
        proc = subprocess.run(
            ["docker", "image", "inspect", image],
            capture_output=True, text=True, timeout=3.0,
        )
        return proc.returncode == 0
    except Exception:
        return False


def run_container(
    image: str,
    args: List[str],
    mount_path: Optional[str] = None,
    mount_target: str = "/target",
    network: str = "none",
    timeout: int = 240,
    extra: Optional[List[str]] = None,
) -> Tuple[int, str, str]:
    """
    Runs a one-shot tool container. Returns (rc, stdout, stderr).
    Never raises — transport errors come back as rc=127 with a note.
    """
    if not docker_available()["available"]:
        return 127, "", f"docker unavailable: {docker_available().get('error')}"
    if not image_present(image):
        return 127, "", f"image '{image}' not pulled - pull it from the Toolkit page"

    cmd: List[str] = ["docker", "run", "--rm"]
    if network:
        cmd += ["--network", network]
    if mount_path:
        cmd += ["-v", f"{normalize_host_path(mount_path)}:{mount_target}:ro"]
    if extra:
        cmd += extra
    cmd.append(image)
    cmd += args

    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired:
        return 124, "", f"container timed out after {timeout}s"
    except Exception as exc:  # noqa: BLE001
        return 127, "", f"{type(exc).__name__}: {exc}"


async def run_container_async(
    image: str,
    args: List[str],
    mount_path: Optional[str] = None,
    mount_target: str = "/target",
    network: str = "none",
    timeout: int = 240,
    extra: Optional[List[str]] = None,
) -> Tuple[int, str, str]:
    """Async wrapper around the synchronous run_container so Docker
    subprocess work runs in a worker thread and never blocks the event loop."""
    return await asyncio.to_thread(
        run_container, image, args, mount_path, mount_target, network, timeout, extra
    )


def run_toolbox(binary: str, args: List[str], mount_path: Optional[str] = None, timeout: int = 240, network: str = "none") -> Tuple[int, str, str]:
    """Run a binary that lives inside the toolbox image."""
    return run_container(TOOLBOX_IMAGE, [binary] + args, mount_path=mount_path, timeout=timeout, network=network)


async def run_toolbox_async(binary: str, args: List[str], mount_path: Optional[str] = None, timeout: int = 240, network: str = "none") -> Tuple[int, str, str]:
    """Async wrapper around run_toolbox so scans don't block the event loop."""
    return await asyncio.to_thread(
        run_container, TOOLBOX_IMAGE, [binary] + args, mount_path, "/target", network, timeout, None
    )


# ---------------------------------------------------------------- pulls
def _pull_or_build(tool_id: str, job: Dict[str, Any]):
    def log(line: str):
        with _pull_lock:
            job["logs"].append(line)

    try:
        if tool_id in COMMUNITY_IMAGES:
            image = COMMUNITY_IMAGES[tool_id]
            log(f"$ docker pull {image}")
            proc = subprocess.run(
                ["docker", "pull", image],
                capture_output=True, text=True, timeout=900,
            )
            log((proc.stdout or proc.stderr or "").strip()[-1500:])
            if proc.returncode != 0:
                raise RuntimeError(f"docker pull failed: {(proc.stderr or '')[:300]}")

        elif tool_id in TOOLBOX_BINARIES or tool_id == "toolbox":
            log(f"$ docker build -t {TOOLBOX_IMAGE} {TOOLBOX_CONTEXT}")
            proc = subprocess.run(
                ["docker", "build", "-t", TOOLBOX_IMAGE, TOOLBOX_CONTEXT],
                capture_output=True, text=True, timeout=1800,
            )
            log((proc.stdout or "")[-1500:])
            if proc.returncode != 0:
                raise RuntimeError(f"docker build failed: {(proc.stderr or '')[-500:]}")

        else:
            raise RuntimeError(f"no docker image known for tool '{tool_id}'")

        job["status"] = "done"
        log("OK - image ready.")
    except Exception as exc:  # noqa: BLE001
        job["status"] = "error"
        log(f"ERROR: {exc}")
    finally:
        job["done"] = True


def start_pull(tool_id: str) -> Dict[str, Any]:
    """Starts a background docker pull/build. Returns the job record."""
    if not docker_available()["available"]:
        return {"status": "error", "error": f"docker unavailable: {docker_available().get('error')}"}

    with _pull_lock:
        job_id = f"{tool_id}"
        existing = _pull_jobs.get(job_id)
        if existing and not existing.get("done"):
            return existing  # already running
        job = {"tool": tool_id, "status": "running", "logs": [], "done": False}
        _pull_jobs[job_id] = job

    thread = threading.Thread(target=_pull_or_build, args=(tool_id, job), daemon=True)
    thread.start()
    return job


def get_pull_jobs() -> Dict[str, Any]:
    with _pull_lock:
        return {k: {"status": v["status"], "logs": v["logs"][-25:], "done": v["done"]}
                for k, v in _pull_jobs.items()}
