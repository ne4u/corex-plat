#!/usr/bin/env python3
"""Classify changed files into the container images their content affects.

The script is intentionally dependency-free so it can run in a minimal
workflow job before any Python project tooling is installed. It writes dynamic
matrix outputs consumed by ci.yml and publish-images.yml.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass


@dataclass(frozen=True)
class ContainerImage:
    key: str
    image: str
    context: str
    dockerfile: str

    def matrix_entry(self) -> dict[str, str]:
        return {
            "name": self.key,
            "image": self.image,
            "context": self.context,
            "file": self.dockerfile,
        }


IMAGES = (
    ContainerImage("api", "corex-plat-api", ".", "backend/Dockerfile"),
    ContainerImage("frontend", "corex-plat-frontend", "frontend", "frontend/Dockerfile"),
    ContainerImage("angie", "corex-plat-angie", ".", "angie/Dockerfile"),
    ContainerImage("haproxy", "corex-plat-haproxy", ".", "haproxy/Dockerfile"),
    ContainerImage("policy-agent", "corex-plat-policy-agent", ".", "policy-agent/Dockerfile"),
    ContainerImage("mcp-gateway-rs", "corex-plat-mcp-gateway-rs", ".", "mcp-gateway-rs/Dockerfile"),
    ContainerImage("mcp-server", "corex-plat-mcp-server", ".", "mcp-server/Dockerfile"),
    ContainerImage("xdp-guard", "corex-plat-xdp-guard", ".", "xdp-guard/Dockerfile"),
)
IMAGE_BY_KEY = {image.key: image for image in IMAGES}
ROOT_CONTEXT_IMAGE_KEYS = {"api", "angie", "haproxy", "mcp-server", "policy-agent", "mcp-gateway-rs", "xdp-guard"}
ZERO_SHA = "0" * 40
SHA_RE = re.compile(r"[0-9a-fA-F]{40}\Z")
GHCR_REGISTRY = "ghcr.io/ne4u"

FRONTEND_EXACT_EXCLUDES = {
    ".env",
    ".env.example",
    ".git",
    ".gitignore",
    "README.md",
    "vitest.config.ts",
    "src/test-setup.ts",
    "src/vitest-globals.d.ts",
}
FRONTEND_DIRECTORY_EXCLUDES = (
    "node_modules",
    "dist",
    ".git",
    "src/pages/__tests__",
)


def valid_sha(value: object) -> bool:
    return isinstance(value, str) and bool(SHA_RE.fullmatch(value))


def is_under(path: str, directory: str) -> bool:
    return path == directory or path.startswith(f"{directory}/")


def root_context_excluded(path: str) -> bool:
    """Approximate the root .dockerignore rules relevant to copied inputs."""
    parts = path.split("/")
    basename = parts[-1]
    if any(part in {"__pycache__", "__tests__", "target"} for part in parts):
        return True
    if ".test." in basename or ".spec." in basename:
        return True
    if basename.endswith((".pyc", ".pyo")):
        return True
    return False


def is_api_input(path: str) -> bool:
    if path in {"backend/Dockerfile", "backend/entrypoint.sh", "requirements.txt"}:
        return True
    if root_context_excluded(path):
        return False
    return any(path.startswith(prefix) for prefix in ("backend/app/", "shared/"))


def is_frontend_input(path: str) -> bool:
    if not path.startswith("frontend/"):
        return False
    rel = path.removeprefix("frontend/")
    if rel in {"Dockerfile", ".dockerignore"}:
        return True
    if rel in FRONTEND_EXACT_EXCLUDES:
        return False
    if any(is_under(rel, directory) for directory in FRONTEND_DIRECTORY_EXCLUDES):
        return False
    if rel.startswith("src/") and ".test." in rel.rsplit("/", 1)[-1]:
        return False
    return True


def is_haproxy_input(path: str) -> bool:
    """Inputs to the corex-plat-haproxy image (root-context Dockerfile)."""
    if not path.startswith("haproxy/"):
        return False
    if root_context_excluded(path):
        return False
    rel = path.removeprefix("haproxy/")
    return rel == "Dockerfile" or ("/" not in rel and rel.endswith((".sh", ".py", ".cfg")))


def is_angie_input(path: str) -> bool:
    """Inputs to the corex-plat-angie image (root-context Dockerfile).

    Everything the Dockerfile COPYs lives under angie/; docs and cached
    files are not image inputs.
    """
    if not path.startswith("angie/"):
        return False
    if root_context_excluded(path):
        return False
    rel = path.removeprefix("angie/")
    return rel == "Dockerfile" or ("/" not in rel and rel.endswith((".sh", ".py")))


def is_shared_crate_input(path: str) -> bool:
    """Shared in-repo Rust crates (crates/corex-*) used by several images."""
    if not is_under(path, "crates"):
        return False
    parts = path.split("/")
    if "target" in parts or ".git" in parts:
        return False
    return not path.endswith(".md")


def is_policy_agent_input(path: str) -> bool:
    """Inputs to the corex-plat-policy-agent image (repo-root context build)."""
    if is_shared_crate_input(path):
        return True
    if not path.startswith("policy-agent/"):
        return False
    if root_context_excluded(path):
        return False
    rel = path.removeprefix("policy-agent/")
    if rel in {"Dockerfile", ".dockerignore", "Cargo.toml", "Cargo.lock"}:
        return True
    if "/" not in rel:
        return False
    top = rel.split("/", 1)[0]
    if top in {"target", "tests", ".git"}:
        return False
    return top in {"src", "vendor", "crates"}


def is_mcp_gateway_rs_input(path: str) -> bool:
    if is_shared_crate_input(path):
        return True
    if not path.startswith("mcp-gateway-rs/"):
        return False
    rel = path.removeprefix("mcp-gateway-rs/")
    if rel in {"Dockerfile", ".dockerignore"}:
        return True
    if is_under(rel, "target") or is_under(rel, ".claude") or is_under(rel, ".devin"):
        return False
    if "/" not in rel and rel.endswith(".md"):
        return False
    return True


XDP_GUARD_SHARED_FILES = {"shared/ja4t-golden.json"}


def is_xdp_guard_input(path: str) -> bool:
    """Inputs to the corex-plat-xdp-guard image (repo-root context build).

    The Dockerfile copies the shared crates, the loader and its BPF C source,
    and the JA4T golden vectors (compiled into the encoder tests).
    """
    if is_shared_crate_input(path) or path in XDP_GUARD_SHARED_FILES:
        return True
    if not path.startswith("xdp-guard/"):
        return False
    if root_context_excluded(path):
        return False
    rel = path.removeprefix("xdp-guard/")
    if "/" not in rel:
        return rel in {"Dockerfile", "Cargo.toml", "Cargo.lock", "build.rs", ".dockerignore"}
    return rel.split("/", 1)[0] in {"src", "bpf"}


def is_mcp_server_input(path: str) -> bool:
    return path.startswith("mcp-server/") and not root_context_excluded(path)


def is_pipeline_input(path: str, workflow: str) -> bool:
    if path == "scripts/container_image_matrix.py":
        return True
    if workflow == "ci" and path == ".github/workflows/ci.yml":
        return True
    if workflow == "publish" and path == ".github/workflows/publish-images.yml":
        return True
    return False


def impacted_images(changed_files: list[str] | None, workflow: str) -> list[str]:
    """Return impacted image keys in stable IMAGES order.

    changed_files=None means the comparison was unavailable or intentionally
    disabled (for example workflow_dispatch), so fail closed to all images.
    """
    if changed_files is None:
        return [image.key for image in IMAGES]

    impacted: set[str] = set()
    for raw_path in changed_files:
        path = raw_path.removeprefix("./")
        if not path:
            continue
        if is_pipeline_input(path, workflow):
            impacted.update(IMAGE_BY_KEY)
        if path == ".dockerignore":
            impacted.update(ROOT_CONTEXT_IMAGE_KEYS)
        if is_api_input(path):
            impacted.add("api")
        if is_frontend_input(path):
            impacted.add("frontend")
        if is_angie_input(path):
            impacted.add("angie")
        if is_haproxy_input(path):
            impacted.add("haproxy")
        if is_policy_agent_input(path):
            impacted.add("policy-agent")
        if is_mcp_gateway_rs_input(path):
            impacted.add("mcp-gateway-rs")
        if is_mcp_server_input(path):
            impacted.add("mcp-server")
        if is_xdp_guard_input(path):
            impacted.add("xdp-guard")

    return [image.key for image in IMAGES if image.key in impacted]


# `crates` is the shared in-repo workspace (corex-jwks, corex-ssrf, corex-xdp);
# a change there also re-checks every consumer.
RUST_WORKSPACES = ("policy-agent", "mcp-gateway-rs", "crates", "xdp-guard")


def is_rust_workspace_input(path: str, workspace: str) -> bool:
    """Inputs to the cargo checks/tests for a Rust workspace.

    Broader than the image-input classifiers: tests, docs-adjacent sources and
    anything else under the workspace can affect `cargo check`/`cargo test`,
    so only build output and VCS metadata are ignored.
    """
    if is_under(path, f"{workspace}/target") or is_under(path, f"{workspace}/.git"):
        return False
    if is_under(path, workspace):
        return True
    if workspace in {"policy-agent", "mcp-gateway-rs", "xdp-guard"} and is_shared_crate_input(path):
        return True
    if workspace in {"crates", "xdp-guard"} and path in XDP_GUARD_SHARED_FILES:
        # corex-xdp's encoder tests and the BPF_PROG_TEST_RUN suite both
        # include_str! the shared JA4T golden vectors.
        return True
    if workspace == "policy-agent":
        # tests/vpatch_packs.rs compiles and replays the bundled virtual-patch
        # packs with the agent's WAF engine.
        return is_under(path, "backend/app/threat_intel/vpatch")
    if workspace == "mcp-gateway-rs":
        # crates/core/tests/cross_compat.rs shells out to the Python backend's
        # `app.services.mcp_secrets` (and the Settings it imports), and the
        # scan crate ports `shared/*_core.py`.
        return (
            is_under(path, "backend/app/core")
            or path == "backend/app/services/mcp_secrets.py"
            or is_under(path, "shared")
            or path == "requirements.txt"
        )
    return False


def impacted_rust_workspaces(changed_files: list[str] | None, workflow: str) -> list[str]:
    """Return Rust workspaces whose CI checks must run, in stable order.

    changed_files=None fails closed to every workspace.
    """
    if changed_files is None:
        return list(RUST_WORKSPACES)

    impacted: set[str] = set()
    for raw_path in changed_files:
        path = raw_path.removeprefix("./")
        if not path:
            continue
        if is_pipeline_input(path, workflow):
            impacted.update(RUST_WORKSPACES)
            continue
        for workspace in RUST_WORKSPACES:
            if is_rust_workspace_input(path, workspace):
                impacted.add(workspace)
    return [ws for ws in RUST_WORKSPACES if ws in impacted]


def matrix_rows(impacted_keys: list[str]) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    impacted = set(impacted_keys)
    build_rows = [image.matrix_entry() for image in IMAGES if image.key in impacted]
    publish_rows = []
    for image in IMAGES:
        row = image.matrix_entry()
        row["action"] = "build" if image.key in impacted else "copy"
        publish_rows.append(row)
    return build_rows, publish_rows


def read_event_payload() -> dict:
    event_path = os.environ.get("GITHUB_EVENT_PATH", "")
    if not event_path:
        return {}
    try:
        with open(event_path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, json.JSONDecodeError):
        return {}


def ensure_commit(sha: str) -> None:
    if subprocess.run(
        ["git", "cat-file", "-e", f"{sha}^{{commit}}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    ).returncode == 0:
        return
    subprocess.run(
        ["git", "fetch", "--no-tags", "--depth=1", "origin", sha],
        check=True,
        capture_output=True,
        text=True,
    )


def comparison_base(event_name: str, payload: dict) -> str | None:
    if event_name == "push":
        return payload.get("before")
    if event_name == "pull_request":
        pull_request = payload.get("pull_request") or {}
        base = pull_request.get("base") or {}
        return base.get("sha")
    return None


def changed_files_from_git(event_name: str, payload: dict, head_sha: str) -> list[str] | None:
    """Return changed paths, or None to fail closed to all images."""
    base_sha = comparison_base(event_name, payload)
    if event_name not in {"push", "pull_request"}:
        return None
    if not valid_sha(base_sha) or base_sha.lower() == ZERO_SHA or not valid_sha(head_sha):
        return None

    assert base_sha is not None
    try:
        ensure_commit(base_sha)
        ensure_commit(head_sha)
        result = subprocess.run(
            ["git", "diff", "--name-only", "-z", "--no-renames", base_sha, head_sha],
            check=True,
            capture_output=True,
        )
    except subprocess.CalledProcessError as exc:
        stderr = exc.stderr.decode("utf-8", errors="replace").strip() if isinstance(exc.stderr, bytes) else ""
        print(f"Unable to diff container inputs ({stderr}); selecting all images.", file=sys.stderr)
        return None

    names = result.stdout.decode("utf-8", errors="surrogateescape").split("\0")
    return [name for name in names if name]


def compact_json(value: object) -> str:
    return json.dumps(value, separators=(",", ":"))


def write_outputs(
    impacted_keys: list[str],
    build_rows: list[dict[str, str]],
    publish_rows: list[dict[str, str]],
    head_sha: str,
    previous_sha: str | None,
    rust_rows: list[dict[str, str]] | None = None,
) -> None:
    rust_rows = rust_rows or []
    lines = [
        f"any={'true' if impacted_keys else 'false'}",
        f"build_matrix={compact_json(build_rows)}",
        f"rust_matrix={compact_json(rust_rows)}",
        f"any_rust={'true' if rust_rows else 'false'}",
        f"publish_matrix={compact_json(publish_rows)}",
        f"short_sha={head_sha[:12] if valid_sha(head_sha) else ''}",
        f"previous_short_sha={previous_sha[:12] if valid_sha(previous_sha) else ''}",
    ]
    output_path = os.environ.get("GITHUB_OUTPUT")
    if output_path:
        with open(output_path, "a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    else:
        print("\n".join(lines))


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate path-aware container image matrices.")
    parser.add_argument("--workflow", choices=("ci", "publish"), required=True)
    args = parser.parse_args()

    event_name = os.environ.get("GITHUB_EVENT_NAME", "")
    head_sha = os.environ.get("GITHUB_SHA", "")
    payload = read_event_payload()
    changed_files = changed_files_from_git(event_name, payload, head_sha)
    impacted_keys = impacted_images(changed_files, args.workflow)
    build_rows, publish_rows = matrix_rows(impacted_keys)
    rust_rows = [{"workspace": ws} for ws in impacted_rust_workspaces(changed_files, args.workflow)]

    print(f"Impacted Rust workspaces: {', '.join(r['workspace'] for r in rust_rows) if rust_rows else 'none'}")
    copied_keys = [row["name"] for row in publish_rows if row["action"] == "copy"]
    print(f"Impacted container images: {', '.join(impacted_keys) if impacted_keys else 'none'}")
    print(f"Copy-forward container images: {', '.join(copied_keys) if copied_keys else 'none'}")

    write_outputs(
        impacted_keys,
        build_rows,
        publish_rows,
        head_sha,
        comparison_base(event_name, payload),
        rust_rows,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
