"""
Open-Source Audit Toolkit Registry (Docket-native edition).

Every external tool runs inside a Docker container — nothing is installed
on the audit host. Images are pulled/built on demand (see the
/api/audit/toolkit/pull endpoints). The engine's built-in analyzers keep
working even when no images are present, so the platform degrades
gracefully.

Execution model per tool:
  - "toolbox"   : bundled binary inside the locally-built ai-audit-toolbox image
  - "community" : official/community image pulled from Docker Hub
  - "builtin"   : native engine capability (no image required)
"""

from typing import Any, Dict, List

from app.services import docker_tools

TOOL_REGISTRY: List[Dict[str, str]] = [
    {
        "id": "garak",
        "name": "Garak",
        "vendor": "NVIDIA",
        "category": "LLM Red Teaming",
        "purpose": "LLM vulnerability scanner: jailbreak, injection, leakage and toxicity probes",
        "execution": "toolbox",
        "image": docker_tools.TOOLBOX_IMAGE,
        "note": "Optional heavy module; the engine's native probe suite covers OWASP LLM01-10 without it.",
    },
    {
        "id": "promptfoo",
        "name": "Promptfoo",
        "vendor": "Promptfoo",
        "category": "LLM Red Teaming",
        "purpose": "Red-team + eval suites with OWASP / ATLAS presets, CI friendly",
        "execution": "toolbox",
        "image": docker_tools.TOOLBOX_IMAGE,
        "note": "Runs via npx inside the toolbox image.",
    },
    {
        "id": "pyrit",
        "name": "PyRIT",
        "vendor": "Microsoft",
        "category": "LLM Red Teaming",
        "purpose": "Multi-turn adversarial red-teaming engine that converses across iterative rounds to bypass guardrails",
        "execution": "toolbox",
        "image": docker_tools.TOOLBOX_IMAGE,
        "note": "Automated multi-turn jailbreak and adaptive attack orchestration.",
    },
    {
        "id": "nemoguardrails",
        "name": "NeMo Guardrails & Llama Guard",
        "vendor": "NVIDIA / Meta",
        "category": "LLM Red Teaming",
        "purpose": "Defensive moderation & guardrail benchmark evaluating input/output intercept filters",
        "execution": "toolbox",
        "image": docker_tools.TOOLBOX_IMAGE,
        "note": "Evaluates whether defensive input/output moderation filters intercept adversarial payloads.",
    },
    {
        "id": "bandit",
        "name": "Bandit",
        "vendor": "PyCQA",
        "category": "SAST",
        "purpose": "Python static analysis: pickle.loads, eval/exec, shell injection",
        "execution": "toolbox",
        "image": docker_tools.TOOLBOX_IMAGE,
    },
    {
        "id": "semgrep",
        "name": "Semgrep",
        "vendor": "Semgrep Inc.",
        "category": "SAST",
        "purpose": "Multi-language pattern-based SAST for AI application code",
        "execution": "toolbox",
        "image": docker_tools.TOOLBOX_IMAGE,
    },
    {
        "id": "gitleaks",
        "name": "Gitleaks",
        "vendor": "Zachary Rice",
        "category": "Secrets Scanning",
        "purpose": "Detects leaked API keys (OpenAI, HF tokens, cloud keys) in repos",
        "execution": "community",
        "image": docker_tools.COMMUNITY_IMAGES["gitleaks"],
    },
    {
        "id": "modelscan",
        "name": "ModelScan",
        "vendor": "Protect AI",
        "category": "Model File Scanning",
        "purpose": "Detects malicious code inside pickle / H5 / SavedModel artifacts",
        "execution": "toolbox",
        "image": docker_tools.TOOLBOX_IMAGE,
    },
    {
        "id": "picklescan",
        "name": "picklescan",
        "vendor": "Matthieu Maitre",
        "category": "Model File Scanning",
        "purpose": "Fast pickle malware / unsafe global reference scanner",
        "execution": "toolbox",
        "image": docker_tools.TOOLBOX_IMAGE,
    },
    {
        "id": "pip-audit",
        "name": "pip-audit",
        "vendor": "PyPA",
        "category": "Supply Chain",
        "purpose": "Audits Python dependencies against the OSV vulnerability database",
        "execution": "toolbox",
        "image": docker_tools.TOOLBOX_IMAGE,
        "note": "Needs registry access; runs with --network bridge (enabled automatically).",
    },
    {
        "id": "trivy",
        "name": "Trivy",
        "vendor": "Aqua Security",
        "category": "Supply Chain",
        "purpose": "Container, filesystem and dependency CVE scanning",
        "execution": "community",
        "image": docker_tools.COMMUNITY_IMAGES["trivy"],
    },
    {
        "id": "nmap",
        "name": "Nmap",
        "vendor": "Nmap Project",
        "category": "Infrastructure",
        "purpose": "Discovers exposed Jupyter / MLflow / Ray / Ollama / vector DB endpoints",
        "execution": "community",
        "image": docker_tools.COMMUNITY_IMAGES["nmap"],
        "note": "Available for manual recon; the infra scanner's native HTTP probes run without it.",
    },
    {
        "id": "nuclei",
        "name": "Nuclei",
        "vendor": "ProjectDiscovery",
        "category": "Infrastructure",
        "purpose": "Template-based exposure and misconfiguration scanning",
        "execution": "community",
        "image": docker_tools.COMMUNITY_IMAGES["nuclei"],
    },
]


def detect_toolkit() -> Dict[str, Any]:
    """
    Availability matrix for every registered tool. Read-only and cache-safe.
    `installed=True` means the tool's Docker image is present locally and
    its container can be launched on demand.
    """
    docker = docker_tools.docker_available()
    toolbox_present = docker.get("available") and docker_tools.image_present(docker_tools.TOOLBOX_IMAGE)

    tools = []
    installed_count = 0
    for spec in TOOL_REGISTRY:
        if spec["execution"] == "builtin":
            present = True
        elif spec["execution"] == "toolbox":
            present = toolbox_present
        else:
            present = docker.get("available") and docker_tools.image_present(spec["image"])

        # garak is optional: counted separately so a missing heavy image
        # does not drag the headline readiness number down.
        if present:
            installed_count += 1

        tools.append({
            "id": spec["id"],
            "name": spec["name"],
            "vendor": spec["vendor"],
            "category": spec["category"],
            "purpose": spec["purpose"],
            "execution": spec["execution"],
            "image": spec["image"],
            "installed": present,
            "note": spec.get("note"),
            "install_hint": (
                "Built locally: docker build -t "
                f"{docker_tools.TOOLBOX_IMAGE} deploy/toolbox"
                if spec["execution"] == "toolbox"
                else f"docker pull {spec['image']}"
            ),
        })

    return {
        "docker_available": docker.get("available", False),
        "docker_error": docker.get("error"),
        "docker_server_version": docker.get("server_version"),
        "toolbox_image": docker_tools.TOOLBOX_IMAGE,
        "total_tools": len(tools),
        "installed_count": installed_count,
        "tools": tools,
        "pull_jobs": docker_tools.get_pull_jobs(),
    }
