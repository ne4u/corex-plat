#!/usr/bin/env python3
"""Unit tests for container_image_matrix.py's pure classification logic."""
from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("container_image_matrix.py")
spec = importlib.util.spec_from_file_location("container_image_matrix", SCRIPT)
assert spec is not None and spec.loader is not None
matrix = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = matrix
spec.loader.exec_module(matrix)

ALL_IMAGES = {image.key for image in matrix.IMAGES}


class ImpactedImagesTests(unittest.TestCase):
    def impacted(self, files, workflow="ci"):
        return set(matrix.impacted_images(files, workflow))

    def test_docs_only_change_impacts_nothing(self):
        self.assertEqual(self.impacted(["README.md"]), set())
        self.assertEqual(self.impacted(["docs/deployment.md", "AGENTS.md"]), set())

    def test_backend_inputs_impact_api_only(self):
        cases = [
            "requirements.txt",
            "backend/Dockerfile",
            "backend/entrypoint.sh",
            "backend/app/main.py",
            "shared/example.py",
            "shared/dlp_core.py",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertEqual(self.impacted([path]), {"api"})

    def test_backend_tests_do_not_impact_api_image(self):
        self.assertEqual(self.impacted(["backend/tests/api/test_example.py"]), set())

    def test_frontend_inputs_impact_frontend_only(self):
        cases = [
            "frontend/Dockerfile",
            "frontend/.dockerignore",
            "frontend/package.json",
            "frontend/package-lock.json",
            "frontend/src/App.tsx",
            "frontend/public/locales/en/pages.json",
            "frontend/angie.conf",
            "frontend/entrypoint.sh",
            "frontend/vite.config.ts",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertEqual(self.impacted([path]), {"frontend"})

    def test_frontend_ignored_files_impact_nothing(self):
        cases = [
            "frontend/vitest.config.ts",
            "frontend/src/test-setup.ts",
            "frontend/src/vitest-globals.d.ts",
            "frontend/src/foo.test.tsx",
            "frontend/src/pages/foo.test.ts",
            "frontend/src/pages/__tests__/Dashboard.test.tsx",
            "frontend/dist/bundle.js",
            "frontend/node_modules/pkg/index.js",
            "frontend/README.md",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertEqual(self.impacted([path]), set())

    def test_haproxy_inputs_impact_haproxy_only(self):
        cases = [
            "haproxy/Dockerfile",
            "haproxy/entrypoint.sh",
            "haproxy/keepalived_notify.sh",
            "haproxy/receiver.py",
            "haproxy/acme_http01.py",
            "haproxy/haproxy.cfg",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertEqual(self.impacted([path]), {"haproxy"})

    def test_angie_inputs_impact_angie_only(self):
        cases = [
            "angie/Dockerfile",
            "angie/entrypoint.sh",
            "angie/keepalived_notify.sh",
            "angie/receiver.py",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertEqual(self.impacted([path]), {"angie"})

    def test_angie_non_image_files_impact_nothing(self):
        cases = [
            "angie/README.md",
            "angie/notes.txt",
            "angie/subdir/nested.sh",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertEqual(self.impacted([path]), set())

    def test_policy_agent_inputs_impact_agent_only(self):
        cases = [
            "policy-agent/Dockerfile",
            "policy-agent/.dockerignore",
            "policy-agent/Cargo.toml",
            "policy-agent/Cargo.lock",
            "policy-agent/src/main.rs",
            "policy-agent/src/modules/waf.rs",
            "policy-agent/vendor/xngin-rs/src/lib.rs",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertEqual(self.impacted([path]), {"policy-agent"})

    def test_shared_crates_impact_every_rust_image(self):
        for path in ["crates/corex-jwks/src/lib.rs", "crates/corex-ssrf/Cargo.toml", "crates/Cargo.toml"]:
            with self.subTest(path=path):
                self.assertEqual(self.impacted([path]), {"policy-agent", "mcp-gateway-rs", "xdp-guard"})
        for path in ["crates/corex-jwks/README.md", "crates/target/debug/x", "crates/corex-jwks/target/x"]:
            with self.subTest(path=path):
                self.assertEqual(self.impacted([path]), set())

    def test_xdp_guard_inputs_impact_sidecar_only(self):
        cases = [
            "xdp-guard/Dockerfile",
            "xdp-guard/Cargo.toml",
            "xdp-guard/Cargo.lock",
            "xdp-guard/build.rs",
            "xdp-guard/src/main.rs",
            "xdp-guard/bpf/xdp_guard.bpf.c",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertEqual(self.impacted([path]), {"xdp-guard"})
        # The backend image ships shared/ too.
        self.assertEqual(self.impacted(["shared/ja4t-golden.json"]), {"api", "xdp-guard"})

    def test_xdp_guard_non_image_files_impact_nothing(self):
        for path in ["xdp-guard/README.md", "xdp-guard/target/release/xdp-guard", "xdp-guard/tests/prog_test_run.rs"]:
            with self.subTest(path=path):
                self.assertEqual(self.impacted([path]), set())

    def test_policy_agent_non_image_files_impact_nothing(self):
        cases = [
            "policy-agent/README.md",
            "policy-agent/target/release/policy-agent",
            "policy-agent/tests/test_something.rs",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertEqual(self.impacted([path]), set())

    def test_mcp_gateway_rs_inputs_impact_gateway_only(self):
        cases = [
            "mcp-gateway-rs/Dockerfile",
            "mcp-gateway-rs/.dockerignore",
            "mcp-gateway-rs/Cargo.toml",
            "mcp-gateway-rs/Cargo.lock",
            "mcp-gateway-rs/crates/proxy/src/lib.rs",
        ]
        for path in cases:
            with self.subTest(path=path):
                self.assertEqual(self.impacted([path]), {"mcp-gateway-rs"})

    def test_mcp_gateway_rs_ignored_files_impact_nothing(self):
        self.assertEqual(self.impacted(["mcp-gateway-rs/CUTOVER.md"]), set())
        self.assertEqual(self.impacted(["mcp-gateway-rs/target/release/mcp-gateway"]), set())

    def test_mcp_server_inputs_impact_mcp_server_only(self):
        self.assertEqual(self.impacted(["mcp-server/server.py"]), {"mcp-server"})
        self.assertEqual(self.impacted(["mcp-server/Dockerfile"]), {"mcp-server"})
        self.assertEqual(self.impacted(["mcp-server/requirements.txt"]), {"mcp-server"})

    def test_root_dockerignore_impacts_root_context_images(self):
        self.assertEqual(
            self.impacted([".dockerignore"]),
            {"api", "angie", "haproxy", "mcp-server", "policy-agent", "mcp-gateway-rs", "xdp-guard"},
        )

    def test_multiple_impacts_are_union(self):
        self.assertEqual(
            self.impacted(["backend/app/main.py", "frontend/src/App.tsx"]),
            {"api", "frontend"},
        )

    def test_none_fails_closed_to_all_images(self):
        self.assertEqual(self.impacted(None), ALL_IMAGES)

    def test_ci_workflow_change_impacts_all_only_for_ci(self):
        self.assertEqual(self.impacted([".github/workflows/ci.yml"], "ci"), ALL_IMAGES)
        self.assertEqual(self.impacted([".github/workflows/ci.yml"], "publish"), set())

    def test_publish_workflow_change_impacts_all_only_for_publish(self):
        self.assertEqual(self.impacted([".github/workflows/publish-images.yml"], "publish"), ALL_IMAGES)
        self.assertEqual(self.impacted([".github/workflows/publish-images.yml"], "ci"), set())

    def test_classifier_change_impacts_all_in_both_workflows(self):
        self.assertEqual(self.impacted(["scripts/container_image_matrix.py"], "ci"), ALL_IMAGES)
        self.assertEqual(self.impacted(["scripts/container_image_matrix.py"], "publish"), ALL_IMAGES)


class RustWorkspaceTests(unittest.TestCase):
    def rust(self, files, workflow="ci"):
        return set(matrix.impacted_rust_workspaces(files, workflow))

    def test_unrelated_changes_skip_rust(self):
        self.assertEqual(self.rust(["frontend/src/App.tsx", "backend/app/api/v1/settings.py", "README.md"]), set())

    def test_policy_agent_changes_only_policy_agent(self):
        for path in ["policy-agent/src/main.rs", "policy-agent/tests/x.rs", "policy-agent/README.md"]:
            with self.subTest(path=path):
                self.assertEqual(self.rust([path]), {"policy-agent"})

    def test_vpatch_packs_run_policy_agent_tests(self):
        for path in [
            "backend/app/threat_intel/vpatch/log4shell-obfuscation/rules.conf",
            "backend/app/threat_intel/vpatch/nextjs-cve-2025-29927/tests.json",
        ]:
            with self.subTest(path=path):
                self.assertEqual(self.rust([path]), {"policy-agent"})
        self.assertEqual(self.rust(["backend/app/threat_intel/lists/cloud_asns.txt"]), set())

    def test_build_output_ignored(self):
        self.assertEqual(self.rust(["policy-agent/target/x", "mcp-gateway-rs/target/x"]), set())

    def test_gateway_inputs(self):
        for path in [
            "mcp-gateway-rs/crates/core/src/lib.rs",
            "backend/app/services/mcp_secrets.py",
            "backend/app/core/config.py",
            "shared/dlp_core.py",
            "requirements.txt",
        ]:
            with self.subTest(path=path):
                self.assertEqual(self.rust([path]), {"mcp-gateway-rs"})

    def test_shared_crates_run_consumers_and_own_workspace(self):
        self.assertEqual(
            self.rust(["crates/corex-jwks/src/verify.rs"]),
            {"policy-agent", "mcp-gateway-rs", "crates", "xdp-guard"},
        )

    def test_xdp_guard_workspace_inputs(self):
        for path in ["xdp-guard/src/runtime.rs", "xdp-guard/bpf/xdp_guard.bpf.c", "xdp-guard/tests/prog_test_run.rs"]:
            with self.subTest(path=path):
                self.assertEqual(self.rust([path]), {"xdp-guard"})
        self.assertEqual(self.rust(["shared/ja4t-golden.json"]), {"crates", "xdp-guard", "mcp-gateway-rs"})
        self.assertEqual(self.rust(["xdp-guard/target/x"]), set())

    def test_pipeline_and_fail_closed_run_all(self):
        both = {"policy-agent", "mcp-gateway-rs", "crates", "xdp-guard"}
        self.assertEqual(self.rust(None), both)
        self.assertEqual(self.rust([".github/workflows/ci.yml"]), both)
        self.assertEqual(self.rust(["scripts/container_image_matrix.py"], "publish"), both)
        self.assertEqual(self.rust([".github/workflows/ci.yml"], "publish"), set())


class MatrixRowsTests(unittest.TestCase):
    def test_no_impacts_builds_nothing_and_copies_everything(self):
        build_rows, publish_rows = matrix.matrix_rows([])
        self.assertEqual(build_rows, [])
        self.assertEqual(len(publish_rows), len(matrix.IMAGES))
        self.assertEqual({row["action"] for row in publish_rows}, {"copy"})

    def test_impacted_rows_are_build_and_others_copy(self):
        build_rows, publish_rows = matrix.matrix_rows(["api", "angie"])
        self.assertEqual([row["name"] for row in build_rows], ["api", "angie"])
        actions = {row["name"]: row["action"] for row in publish_rows}
        self.assertEqual(actions["api"], "build")
        self.assertEqual(actions["angie"], "build")
        self.assertEqual(actions["frontend"], "copy")
        self.assertEqual(actions["policy-agent"], "copy")
        self.assertEqual(actions["mcp-gateway-rs"], "copy")
        self.assertEqual(actions["mcp-server"], "copy")
        self.assertEqual(actions["xdp-guard"], "copy")

    def test_matrix_rows_contain_build_metadata(self):
        build_rows, publish_rows = matrix.matrix_rows(["frontend"])
        row = build_rows[0]
        self.assertEqual(row["image"], "corex-plat-frontend")
        self.assertEqual(row["context"], "frontend")
        self.assertEqual(row["file"], "frontend/Dockerfile")
        self.assertIn("context", publish_rows[1])
        self.assertIn("file", publish_rows[1])

    def test_rust_images_use_repo_root_context(self):
        build_rows, _ = matrix.matrix_rows(["policy-agent", "mcp-gateway-rs"])
        self.assertEqual([r["context"] for r in build_rows], [".", "."])
        self.assertEqual(build_rows[1]["file"], "mcp-gateway-rs/Dockerfile")

    def test_xdp_guard_row_uses_repo_root_context(self):
        build_rows, _ = matrix.matrix_rows(["xdp-guard"])
        row = build_rows[0]
        self.assertEqual(row["image"], "corex-plat-xdp-guard")
        self.assertEqual(row["context"], ".")
        self.assertEqual(row["file"], "xdp-guard/Dockerfile")

    def test_policy_agent_row_uses_own_context(self):
        build_rows, _ = matrix.matrix_rows(["policy-agent"])
        row = build_rows[0]
        self.assertEqual(row["image"], "corex-plat-policy-agent")
        self.assertEqual(row["context"], ".")
        self.assertEqual(row["file"], "policy-agent/Dockerfile")


if __name__ == "__main__":
    unittest.main(verbosity=2)
