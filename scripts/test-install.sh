#!/usr/bin/env bash
# Structural tests for install.sh. These tests use a local source archive and
# --no-deploy, so Docker is not required.

set -euo pipefail
IFS=$'\n\t'

REPO_ROOT=$(cd "$(dirname "$0")/.." && pwd)
TMP_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/corex-install-test.XXXXXX")
# Some macOS versions expose TMPDIR with a trailing slash; normalize so exact
# path assertions match install.sh's normalized DATA_DIR.
TMP_ROOT=$(printf '%s' "$TMP_ROOT" | sed 's#//*#/#g')
TEST_COMMIT="0123456789abcdef0123456789abcdef01234567"
ARCHIVE="$TMP_ROOT/corex-source.tar.gz"

cleanup() {
    rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

assert_file() {
    [ -f "$1" ] || fail "expected file to exist: $1"
}

assert_dir() {
    [ -d "$1" ] || fail "expected directory to exist: $1"
}

assert_symlink() {
    [ -L "$1" ] || fail "expected symlink to exist: $1"
}

assert_nonempty_env() {
    local key="$1" file="$2" value
    value=$(sed -n -E "s/^[[:space:]]*${key}=(.*)$/\1/p" "$file" | tail -n 1)
    [ -n "$value" ] || fail "expected non-empty $key in $file"
}

assert_env_value() {
    local key="$1" expected="$2" file="$3" actual
    actual=$(sed -n -E "s/^[[:space:]]*${key}=(.*)$/\1/p" "$file" | tail -n 1)
    # Values with spaces/special characters are dotenv-quoted by install.sh.
    actual=${actual%\"}
    actual=${actual#\"}
    [ "$actual" = "$expected" ] || fail "expected $key=$expected in $file, got $actual"
}

assert_no_env_key() {
    local key="$1" file="$2"
    if grep -q -E "^[[:space:]]*${key}=" "$file"; then
        fail "did not expect $key in $file"
    fi
}

file_mode() {
    stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"
}

run_installer() {
    env \
        COREX_COMMIT="$TEST_COMMIT" \
        COREX_ARCHIVE_URL="file://$ARCHIVE" \
        "$REPO_ROOT/install.sh" "$@"
}

make_archive() {
    tar -czf "$ARCHIVE" \
        --exclude='./.git' \
        --exclude='./.env' \
        --exclude='./.env.bak' \
        --exclude='./data' \
        --exclude='./certs' \
        --exclude='./frontend/node_modules' \
        --exclude='./frontend/dist' \
        --exclude='./__pycache__' \
        --exclude='./backend/__pycache__' \
        --exclude='./backend/app/__pycache__' \
        --exclude='./.pytest_cache' \
        --exclude='./.ruff_cache' \
        --exclude='./*/target' \
        --exclude='./mcp-gateway-rs/target' \
        -C "$REPO_ROOT" .
    [ -s "$ARCHIVE" ] || fail "fixture archive was not created"
}

test_fresh_install() {
    local install_dir="$TMP_ROOT/install-one" env_file release_env current_target mode secret_before

    run_installer --path "$install_dir" --target compose --no-deploy >/tmp/corex-install-test-install.log 2>&1 || {
        cat /tmp/corex-install-test-install.log >&2
        fail "fresh install failed"
    }

    env_file="$install_dir/.env"
    assert_file "$env_file"
    assert_dir "$install_dir/data"
    assert_dir "$install_dir/releases"
    assert_symlink "$install_dir/current"
    assert_file "$install_dir/.corex-install-state"
    assert_file "$install_dir/corex-install.sh"
    assert_file "$install_dir/initial-admin-password"
    grep -q 'No existing coreX installation detected' /tmp/corex-install-test-install.log \
        || fail "fresh auto-install detection message was not printed"

    mode=$(file_mode "$env_file")
    [ "$mode" = "600" ] || fail "expected .env mode 600, got $mode"

    assert_env_value DATA_DIR "$install_dir/data" "$env_file"
    assert_dir "$install_dir/data/postgresql"
    [ ! -e "$install_dir/data/postgres" ] || fail "fresh install created the legacy data/postgres directory"
    for key in \
        SECRET_KEY POSTGRES_PASSWORD VALKEY_PASSWORD DATAPLANE_API_PASSWORD \
        CAP_ADMIN_KEY MCP_SECRETS_KEY MCP_ADMIN_TOKEN COREX_MCP_TOKEN MCP_SERVICE_TOKEN VECTOR_SECRETS_KEY ADMIN_PASSWORD
    do
        assert_nonempty_env "$key" "$env_file"
    done

    current_target=$(readlink "$install_dir/current")
    case "$current_target" in
        "$install_dir"/releases/*) ;;
        *) fail "current symlink points at unexpected target: $current_target" ;;
    esac
    release_env="$current_target/.env"
    assert_symlink "$release_env"

    grep -q "COMMIT=$TEST_COMMIT" "$install_dir/.corex-install-state" \
        || fail "state file does not contain the expected commit"

    grep -Fq "VALKEY_URL=\${CAP_VALKEY_URL:-redis://\${VALKEY_PASSWORD:+:\${VALKEY_PASSWORD}@}valkey:6379}" \
        "$current_target/docker-compose.yml" \
        || fail "compose cap service does not pass Valkey credentials"
    grep -Fq "VALKEY_URL=\${CAP_VALKEY_URL:-redis://\${VALKEY_PASSWORD:+:\${VALKEY_PASSWORD}@}valkey:6379}" \
        "$current_target/docker-swarm.yml" \
        || fail "swarm cap service does not pass Valkey credentials"

    secret_before=$(sed -n -E 's/^SECRET_KEY=(.*)$/\1/p' "$env_file" | tail -n 1)
    printf '%s' "$secret_before" >"$TMP_ROOT/secret-before"
}

test_update_preserves_env() {
    local install_dir="$TMP_ROOT/install-one" env_file secret_before secret_after

    env_file="$install_dir/.env"
    printf 'CUSTOM_INSTALLER_TEST=preserve-me\n' >>"$env_file"

    # Remove one stock key so the update merge path has something to restore.
    awk '$0 !~ /^RATE_LIMIT_REQUESTS=/' "$env_file" >"$TMP_ROOT/env-trimmed"
    cat "$TMP_ROOT/env-trimmed" >"$env_file"
    assert_no_env_key RATE_LIMIT_REQUESTS "$env_file"

    run_installer update --path "$install_dir" --no-deploy >/tmp/corex-install-test-update.log 2>&1 || {
        cat /tmp/corex-install-test-update.log >&2
        fail "update failed"
    }

    assert_env_value CUSTOM_INSTALLER_TEST preserve-me "$env_file"
    assert_nonempty_env RATE_LIMIT_REQUESTS "$env_file"

    secret_before=$(cat "$TMP_ROOT/secret-before")
    secret_after=$(sed -n -E 's/^SECRET_KEY=(.*)$/\1/p' "$env_file" | tail -n 1)
    [ "$secret_before" = "$secret_after" ] || fail "update changed SECRET_KEY"
}


test_auto_detects_existing_install_as_update() {
    local install_dir="$TMP_ROOT/install-one"

    run_installer --path "$install_dir" --no-deploy >/tmp/corex-install-test-auto-update.log 2>&1 || {
        cat /tmp/corex-install-test-auto-update.log >&2
        fail "auto-detected update failed"
    }

    grep -q 'Existing coreX installation detected' /tmp/corex-install-test-auto-update.log \
        || fail "existing installation auto-detection message was not printed"
    grep -q 'coreX Manager update completed' /tmp/corex-install-test-auto-update.log \
        || fail "auto-detected command did not complete as an update"
}

test_upgrade_alias() {
    local install_dir="$TMP_ROOT/install-one"

    run_installer upgrade --path "$install_dir" --no-deploy >/tmp/corex-install-test-upgrade.log 2>&1 || {
        cat /tmp/corex-install-test-upgrade.log >&2
        fail "upgrade alias failed"
    }

    grep -q 'coreX Manager update completed' /tmp/corex-install-test-upgrade.log \
        || fail "upgrade alias did not complete as an update"
}

test_missing_requirement_reports_os_package_command() {
    local bin_dir="$TMP_ROOT/missing-bin" cmd rc log_file="$TMP_ROOT/missing-requirement.log"
    mkdir -p "$bin_dir"
    for cmd in curl tar sed uname; do
        ln -s "$(command -v "$cmd")" "$bin_dir/$cmd" || fail "unable to link $cmd"
    done

    set +e
    PATH="$bin_dir" /bin/bash "$REPO_ROOT/install.sh" --path "$TMP_ROOT/missing-req-install" --no-deploy \
        >"$log_file" 2>&1
    rc=$?
    set -e

    [ "$rc" -ne 0 ] || fail "installer unexpectedly succeeded with awk missing"
    grep -q 'missing required prerequisite(s): awk' "$log_file" \
        || fail "missing awk was not reported"
    grep -q 'Detected OS:' "$log_file" || fail "detected OS was not reported"
    grep -q 'install' "$log_file" || fail "package install command was not reported"
}

test_legacy_env_migration() {
    local install_dir="$TMP_ROOT/install-legacy" env_file

    mkdir -p "$install_dir"
    cat >"$install_dir/.env" <<'EOF'
DATA_DIR=./data
SECRET_KEY=legacy-secret
POSTGRES_PASSWORD=legacy-postgres
ADMIN_PASSWORD=legacy-admin
CUSTOM_LEGACY_KEY=legacy-custom
EOF

    run_installer --path "$install_dir" --target compose --no-deploy >/tmp/corex-install-test-legacy.log 2>&1 || {
        cat /tmp/corex-install-test-legacy.log >&2
        fail "legacy install migration failed"
    }

    env_file="$install_dir/.env"
    assert_env_value DATA_DIR "$install_dir/data" "$env_file"
    assert_env_value SECRET_KEY legacy-secret "$env_file"
    assert_env_value POSTGRES_PASSWORD legacy-postgres "$env_file"
    assert_env_value ADMIN_PASSWORD legacy-admin "$env_file"
    assert_env_value CUSTOM_LEGACY_KEY legacy-custom "$env_file"
    assert_nonempty_env RATE_LIMIT_REQUESTS "$env_file"
    grep -q 'Existing coreX installation detected' /tmp/corex-install-test-legacy.log \
        || fail "legacy .env was not detected as an existing installation"
}

# ---------------------------------------------------------------------------
# Docker shim integration tests
#
# A fake `docker` binary is prepended to PATH so full deploy-mode installer
# runs can be tested without a Docker daemon. The shim logs every invocation
# (plus the image pinning env vars the installer injects) to $DOCKER_SHIM_LOG
# and simulates prebuilt manifest presence via $DOCKER_SHIM_MANIFEST_OK.
# ---------------------------------------------------------------------------

make_docker_shim() {
    local shim_dir="$1"
    mkdir -p "$shim_dir"
    cat >"$shim_dir/docker" <<'SHIM'
#!/usr/bin/env bash
{
    printf 'docker'
    printf ' %s' "$@"
    if [ "${1:-}" = "compose" ] && [ -n "${COREX_IMAGE_TAG:-}" ]; then
        printf ' [tag=%s registry=%s]' "$COREX_IMAGE_TAG" "${COREX_IMAGE_REGISTRY:-}"
    fi
    if [ "${1:-}" = "stack" ] && [ -n "${SWARM_API_IMAGE:-}" ]; then
        printf ' [api-image=%s]' "$SWARM_API_IMAGE"
    fi
    printf '\n'
} >>"${DOCKER_SHIM_LOG:?DOCKER_SHIM_LOG is not set}"

case "${1:-}" in
    info)
        # swarm_check_prerequisites parses this as the Swarm local node state.
        printf 'active\n'
        exit 0
        ;;
    manifest)
        if [ "${DOCKER_SHIM_MANIFEST_OK:-1}" = "1" ]; then
            printf '{"schemaVersion": 2}\n'
            exit 0
        fi
        printf 'no such manifest\n' >&2
        exit 1
        ;;
    volume)
        if [ "${2:-}" = "ls" ]; then
            case " $* " in
                *" label=com.docker.stack.namespace=corex "*) printf '%s\n' corex_stale-data corex_vector-data ;;
            esac
        fi
        exit 0
        ;;
    stack)
        case "${2:-}" in
            ls) printf 'corex\n' ;;
            services) printf 'corex_api 1/1\n' ;;
        esac
        exit 0
        ;;
    service)
        if [ "${2:-}" = "inspect" ] && [ -n "${DOCKER_SHIM_PG_SERVICE_IMAGE:-}" ]; then
            printf '%s\n' "$DOCKER_SHIM_PG_SERVICE_IMAGE"
        fi
        exit 0
        ;;
    exec)
        case " $* " in
            *" psql "*) [ "${DOCKER_SHIM_FAIL_PSQL:-0}" != "1" ] || exit 1 ;;
        esac
        exit 0
        ;;
esac
exit 0
SHIM
    chmod +x "$shim_dir/docker"

    # Log curl invocations and simulate a healthy local API. Non-health curl
    # calls (notably the file:// source-archive download) delegate to the real
    # curl binary captured by run_installer_with_shim before PATH is shimmed.
    cat >"$shim_dir/curl" <<'SHIM'
#!/usr/bin/env bash
curl_log="${DOCKER_SHIM_LOG:?DOCKER_SHIM_LOG is not set}.curl"
{
    printf 'curl'
    printf ' %s' "$@"
    printf '\n'
} >>"$curl_log"

for arg in "$@"; do
    case "$arg" in
        https://127.0.0.1:8000/*)
            printf '{"status":"ok"}\n'
            exit 0
            ;;
    esac
done

exec "${COREX_REAL_CURL:?COREX_REAL_CURL is not set}" "$@"
SHIM
    chmod +x "$shim_dir/curl"
}

# Run install.sh as a child process with the shimmed PATH and fixture env.
# Returns the installer's exit code without triggering the caller's set -e.
run_installer_with_shim() {
    local shim_dir="$1" shim_log="$2" manifest_ok="$3"
    shift 3
    local saved_path="$PATH" rc real_curl installer_script
    real_curl=$(command -v curl) || fail "curl is required for installer shim tests"
    installer_script="${COREX_INSTALLER_SCRIPT:-$REPO_ROOT/install.sh}"
    export COREX_REAL_CURL="$real_curl"
    export PATH="$shim_dir:$PATH"
    export DOCKER_SHIM_LOG="$shim_log" DOCKER_SHIM_MANIFEST_OK="$manifest_ok"
    env COREX_COMMIT="${COMMIT_OVERRIDE:-$TEST_COMMIT}" COREX_ARCHIVE_URL="file://$ARCHIVE" \
        "$installer_script" "$@" && rc=0 || rc=$?
    export PATH="$saved_path"
    unset DOCKER_SHIM_LOG DOCKER_SHIM_MANIFEST_OK COREX_REAL_CURL
    return "$rc"
}

# The prebuilt image tag is the 12-char short SHA of the resolved commit.
TEST_SHORT_SHA=$(printf '%s' "$TEST_COMMIT" | cut -c1-12)

test_prebuilt_pulls_instead_of_building() {
    local install_dir="$TMP_ROOT/install-prebuilt" shim_dir="$TMP_ROOT/shim-prebuilt" \
        shim_log="$TMP_ROOT/shim-prebuilt.log" run_log="$TMP_ROOT/prebuilt-install.log" rc

    make_docker_shim "$shim_dir"
    : >"$shim_log"

    run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        install --path "$install_dir" --target compose --skip-health-check \
        >"$run_log" 2>&1 && rc=0 || rc=$?

    if [ "$rc" -ne 0 ]; then
        cat "$run_log" >&2
        fail "prebuilt install run failed"
    fi

    grep -q 'Prebuilt images found for this commit' "$run_log" \
        || fail "prebuilt detection message missing"
    grep -q "manifest inspect ghcr.io/ne4u/corex-plat-api:$TEST_SHORT_SHA" "$shim_log" \
        || fail "installer did not probe the prebuilt manifest for the commit tag"
    grep -q -E '^docker compose .* pull \[tag='"$TEST_SHORT_SHA"' registry=ghcr\.io/ne4u\]$' "$shim_log" \
        || fail "compose pull with pinned image env not found in shim log"
    if grep -q -E '^docker compose .* build' "$shim_log"; then
        fail "compose build ran even though prebuilt images were available"
    fi
}

test_health_check_uses_versioned_api_endpoint() {
    local install_dir="$TMP_ROOT/install-health-check" shim_dir="$TMP_ROOT/shim-health-check" \
        shim_log="$TMP_ROOT/shim-health-check.log" run_log="$TMP_ROOT/health-check-install.log" \
        curl_log rc

    make_docker_shim "$shim_dir"
    : >"$shim_log"

    # Deliberately do not pass --skip-health-check: the curl shim simulates the
    # API and records the exact URL the installer probes.
    run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        install --path "$install_dir" --target compose \
        >"$run_log" 2>&1 && rc=0 || rc=$?

    if [ "$rc" -ne 0 ]; then
        cat "$run_log" >&2
        fail "health-check install run failed"
    fi

    curl_log="$shim_log.curl"
    assert_file "$curl_log"
    grep -q 'https://127\.0\.0\.1:8000/api/v1/health' "$curl_log" \
        || fail "installer did not probe the versioned API health endpoint"
    if grep -q 'https://127\.0\.0\.1:8000/health' "$curl_log"; then
        fail "installer probed the nonexistent unversioned /health endpoint"
    fi
    grep -q 'API is healthy\.' "$run_log" \
        || fail "installer did not report a successful API health check"
}

test_missing_prebuilt_falls_back_to_build() {
    local install_dir="$TMP_ROOT/install-fallback" shim_dir="$TMP_ROOT/shim-fallback" \
        shim_log="$TMP_ROOT/shim-fallback.log" run_log="$TMP_ROOT/fallback-install.log" rc

    make_docker_shim "$shim_dir"
    : >"$shim_log"

    run_installer_with_shim "$shim_dir" "$shim_log" 0 \
        install --path "$install_dir" --target compose --skip-health-check \
        >"$run_log" 2>&1 && rc=0 || rc=$?

    if [ "$rc" -ne 0 ]; then
        cat "$run_log" >&2
        fail "fallback install run failed"
    fi

    grep -q 'falling back to local build' "$run_log" \
        || fail "fallback message missing"
    grep -q -E '^docker compose .* build' "$shim_log" \
        || fail "compose build did not run in fallback mode"
}

test_build_local_forces_build() {
    local install_dir="$TMP_ROOT/install-build-local" shim_dir="$TMP_ROOT/shim-build-local" \
        shim_log="$TMP_ROOT/shim-build-local.log" run_log="$TMP_ROOT/build-local-install.log" rc

    make_docker_shim "$shim_dir"
    : >"$shim_log"

    run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        install --path "$install_dir" --target compose --skip-health-check --build-local \
        >"$run_log" 2>&1 && rc=0 || rc=$?

    if [ "$rc" -ne 0 ]; then
        cat "$run_log" >&2
        fail "--build-local install run failed"
    fi

    grep -q -E '^docker compose .* build' "$shim_log" \
        || fail "compose build did not run with --build-local"
    if grep -q 'manifest inspect' "$shim_log"; then
        fail "prebuilt detection should be skipped entirely with --build-local"
    fi
}

test_swarm_prebuilt_deploys_ghcr_refs() {
    local install_dir="$TMP_ROOT/install-swarm-prebuilt" shim_dir="$TMP_ROOT/shim-swarm" \
        shim_log="$TMP_ROOT/shim-swarm.log" run_log="$TMP_ROOT/swarm-install.log" rc

    make_docker_shim "$shim_dir"
    : >"$shim_log"

    run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        install --path "$install_dir" --target swarm --skip-health-check \
        >"$run_log" 2>&1 && rc=0 || rc=$?

    if [ "$rc" -ne 0 ]; then
        cat "$run_log" >&2
        fail "swarm prebuilt install run failed"
    fi

    grep -q 'Using prebuilt images' "$run_log" \
        || fail "swarm prebuilt message missing"
    grep -q "api-image=ghcr.io/ne4u/corex-plat-api:$TEST_SHORT_SHA" "$shim_log" \
        || fail "swarm deploy did not use the prebuilt GHCR image ref"
    if grep -q -E '^docker build' "$shim_log"; then
        fail "swarm built images locally even though prebuilt images were available"
    fi
}

test_skip_build_pins_previous_commit_tag() {
    local install_dir="$TMP_ROOT/install-skip-build" shim_dir="$TMP_ROOT/shim-skip-build"         shim_log="$TMP_ROOT/shim-skip-build.log" run_log="$TMP_ROOT/skip-build-update.log" rc
    local new_commit="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

    make_docker_shim "$shim_dir"
    : >"$shim_log"

    # Initial install at TEST_COMMIT, then update to a different commit with
    # --skip-build. No images are built or pulled for the new commit, so the
    # compose invocations must pin the original commit's tag — those are the
    # only images guaranteed to exist locally.
    run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        install --path "$install_dir" --target compose --skip-health-check \
        >"$TMP_ROOT/skip-build-install.log" 2>&1 && rc=0 || rc=$?
    [ "$rc" -eq 0 ] || { cat "$TMP_ROOT/skip-build-install.log" >&2; fail "initial install failed"; }

    : >"$shim_log"
    COMMIT_OVERRIDE="$new_commit" run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        update --path "$install_dir" --target compose --skip-health-check --skip-build \
        >"$run_log" 2>&1 && rc=0 || rc=$?
    unset COMMIT_OVERRIDE

    if [ "$rc" -ne 0 ]; then
        cat "$run_log" >&2
        fail "--skip-build update run failed"
    fi

    grep -q -E '^docker compose .* up .* \[tag='"$TEST_SHORT_SHA"' ' "$shim_log" \
        || fail "--skip-build update did not pin the previously deployed commit tag"
    if grep -q 'manifest inspect' "$shim_log"; then
        fail "prebuilt detection should not run with --skip-build"
    fi
}

test_compose_uninstall_removes_installation() {
    local install_dir="$TMP_ROOT/install-uninstall-compose" shim_dir="$TMP_ROOT/shim-uninstall-compose" \
        shim_log="$TMP_ROOT/shim-uninstall-compose.log" run_log="$TMP_ROOT/uninstall-compose.log" \
        install_log="$TMP_ROOT/uninstall-compose-install.log" curl_log rc

    run_installer install --path "$install_dir" --target compose --no-deploy >"$install_log" 2>&1 || {
        cat "$install_log" >&2
        fail "compose uninstall fixture install failed"
    }

    make_docker_shim "$shim_dir"
    : >"$shim_log"

    COREX_INSTALLER_SCRIPT="$install_dir/corex-install.sh" run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        uninstall --path "$install_dir" --yes \
        >"$run_log" 2>&1 && rc=0 || rc=$?

    if [ "$rc" -ne 0 ]; then
        cat "$run_log" >&2
        fail "compose uninstall run failed"
    fi

    [ ! -e "$install_dir" ] || fail "compose uninstall did not remove the installation root"
    grep -q -E '^docker compose .* down -v --remove-orphans' "$shim_log" \
        || fail "compose uninstall did not run docker compose down -v --remove-orphans"
    grep -q 'coreX Manager uninstall completed' "$run_log" \
        || fail "compose uninstall completion message missing"
    if grep -q 'manifest inspect' "$shim_log"; then
        fail "uninstall probed prebuilt image manifests"
    fi
    if grep -q -E 'Resolved |Downloading source archive' "$run_log"; then
        fail "uninstall resolved or downloaded a source release"
    fi
    curl_log="$shim_log.curl"
    if [ -e "$curl_log" ] && [ -s "$curl_log" ]; then
        fail "uninstall invoked curl"
    fi
}

test_uninstall_confirmation_prompt() {
    local install_dir="$TMP_ROOT/install-uninstall-prompt" shim_dir="$TMP_ROOT/shim-uninstall-prompt" \
        shim_log="$TMP_ROOT/shim-uninstall-prompt.log" install_log="$TMP_ROOT/uninstall-prompt-install.log" \
        missing_log="$TMP_ROOT/uninstall-missing.log" wrong_log="$TMP_ROOT/uninstall-wrong.log" \
        accept_log="$TMP_ROOT/uninstall-accept.log" missing_rc wrong_rc accept_rc

    run_installer install --path "$install_dir" --target compose --no-deploy >"$install_log" 2>&1 || {
        cat "$install_log" >&2
        fail "prompt uninstall fixture install failed"
    }

    make_docker_shim "$shim_dir"
    : >"$shim_log"

    set +e
    run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        uninstall --path "$install_dir" </dev/null >"$missing_log" 2>&1
    missing_rc=$?
    printf 'wrong\n' | run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        uninstall --path "$install_dir" >"$wrong_log" 2>&1
    wrong_rc=$?
    set -e

    [ "$missing_rc" -ne 0 ] || fail "uninstall succeeded without confirmation input"
    [ "$wrong_rc" -ne 0 ] || fail "uninstall succeeded with an incorrect confirmation"
    grep -q 'uninstall aborted' "$missing_log" || fail "missing confirmation did not abort uninstall"
    grep -q 'uninstall aborted' "$wrong_log" || fail "incorrect confirmation did not abort uninstall"
    assert_dir "$install_dir"
    if grep -q 'down -v' "$shim_log"; then
        fail "compose down ran before uninstall confirmation"
    fi

    : >"$shim_log"
    set +e
    printf 'uninstall\n' | run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        uninstall --path "$install_dir" >"$accept_log" 2>&1
    accept_rc=$?
    set -e

    if [ "$accept_rc" -ne 0 ]; then
        cat "$accept_log" >&2
        fail "confirmed uninstall failed"
    fi
    [ ! -e "$install_dir" ] || fail "confirmed uninstall did not remove the installation root"
    grep -q -E '^docker compose .* down -v --remove-orphans' "$shim_log" \
        || fail "confirmed uninstall did not run compose cleanup"
}

test_swarm_uninstall_removes_stack_and_volumes() {
    local install_dir="$TMP_ROOT/install-uninstall-swarm" shim_dir="$TMP_ROOT/shim-uninstall-swarm" \
        shim_log="$TMP_ROOT/shim-uninstall-swarm.log" run_log="$TMP_ROOT/uninstall-swarm.log" \
        install_log="$TMP_ROOT/uninstall-swarm-install.log" rc

    run_installer install --path "$install_dir" --target swarm --no-deploy >"$install_log" 2>&1 || {
        cat "$install_log" >&2
        fail "swarm uninstall fixture install failed"
    }

    make_docker_shim "$shim_dir"
    : >"$shim_log"

    run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        uninstall --path "$install_dir" --yes \
        >"$run_log" 2>&1 && rc=0 || rc=$?

    if [ "$rc" -ne 0 ]; then
        cat "$run_log" >&2
        fail "swarm uninstall run failed"
    fi

    [ ! -e "$install_dir" ] || fail "swarm uninstall did not remove the installation root"
    grep -q -E '^docker stack rm corex( |$)' "$shim_log" \
        || fail "swarm uninstall did not remove the corex stack"
    grep -q -E '^docker volume rm corex_stale-data( |$)' "$shim_log" \
        || fail "swarm uninstall did not remove the stale-data volume"
    grep -q -E '^docker volume rm corex_vector-data( |$)' "$shim_log" \
        || fail "swarm uninstall did not remove the vector-data volume"
}

test_uninstall_removes_external_data_dir() {
    local install_dir="$TMP_ROOT/install-uninstall-external" external_dir="$TMP_ROOT/external-corex-data" \
        shim_dir="$TMP_ROOT/shim-uninstall-external" shim_log="$TMP_ROOT/shim-uninstall-external.log" \
        run_log="$TMP_ROOT/uninstall-external.log" install_log="$TMP_ROOT/uninstall-external-install.log" rc

    mkdir -p "$install_dir"
    printf 'DATA_DIR=%s\n' "$external_dir" >"$install_dir/.env"
    run_installer install --path "$install_dir" --target compose --no-deploy >"$install_log" 2>&1 || {
        cat "$install_log" >&2
        fail "external-data uninstall fixture install failed"
    }
    assert_dir "$external_dir"
    touch "$external_dir/sentinel"

    make_docker_shim "$shim_dir"
    : >"$shim_log"

    run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        uninstall --path "$install_dir" --yes \
        >"$run_log" 2>&1 && rc=0 || rc=$?

    if [ "$rc" -ne 0 ]; then
        cat "$run_log" >&2
        fail "external-data uninstall run failed"
    fi

    [ ! -e "$install_dir" ] || fail "external-data uninstall did not remove the installation root"
    [ ! -e "$external_dir" ] || fail "external-data uninstall did not remove the external data directory"
    grep -q 'external data directory' "$run_log" \
        || fail "external data directory was not disclosed before uninstall"
}

test_uninstall_rejects_unsafe_data_dir() {
    local install_dir="$TMP_ROOT/install-uninstall-unsafe" run_log="$TMP_ROOT/uninstall-unsafe.log" rc

    mkdir -p "$install_dir"
    printf 'DATA_DIR=/\n' >"$install_dir/.env"
    touch "$install_dir/.corex-install-state"

    set +e
    "$REPO_ROOT/install.sh" uninstall --path "$install_dir" --yes >"$run_log" 2>&1
    rc=$?
    set -e

    [ "$rc" -ne 0 ] || fail "uninstall unexpectedly accepted DATA_DIR=/"
    grep -q 'refusing to remove unsafe data directory' "$run_log" \
        || fail "unsafe DATA_DIR rejection message missing"
    assert_file "$install_dir/.env"
}

test_uninstall_rejects_symlinked_data_dir() {
    local install_dir="$TMP_ROOT/install-uninstall-symlink" real_data="$TMP_ROOT/real-uninstall-data" \
        link_data="$TMP_ROOT/link-uninstall-data" run_log="$TMP_ROOT/uninstall-symlink.log" rc

    mkdir -p "$install_dir" "$real_data"
    ln -s "$real_data" "$link_data"
    printf 'DATA_DIR=%s\n' "$link_data" >"$install_dir/.env"
    touch "$install_dir/.corex-install-state"

    set +e
    "$REPO_ROOT/install.sh" uninstall --path "$install_dir" --yes >"$run_log" 2>&1
    rc=$?
    set -e

    [ "$rc" -ne 0 ] || fail "uninstall unexpectedly accepted a symlinked DATA_DIR"
    grep -q 'refusing to remove symlinked data directory' "$run_log" \
        || fail "symlinked DATA_DIR rejection message missing"
    assert_dir "$real_data"
    assert_symlink "$link_data"
}

test_uninstall_rejects_no_deploy() {
    local run_log="$TMP_ROOT/uninstall-no-deploy.log" rc

    set +e
    "$REPO_ROOT/install.sh" uninstall --path "$TMP_ROOT/install-uninstall-no-deploy" --no-deploy >"$run_log" 2>&1
    rc=$?
    set -e

    [ "$rc" -ne 0 ] || fail "uninstall unexpectedly accepted --no-deploy"
    grep -q -- '--no-deploy cannot be used with uninstall' "$run_log" \
        || fail "--no-deploy uninstall rejection message missing"
}

test_uninstall_missing_installation_is_noop() {
    local install_dir="$TMP_ROOT/install-uninstall-missing" run_log="$TMP_ROOT/uninstall-missing.log"

    "$REPO_ROOT/install.sh" uninstall --path "$install_dir" --yes >"$run_log" 2>&1 || {
        cat "$run_log" >&2
        fail "missing-installation uninstall should be a no-op"
    }
    grep -q 'nothing to uninstall' "$run_log" \
        || fail "missing-installation uninstall did not print a no-op message"
    [ ! -e "$install_dir" ] || fail "missing-installation uninstall created or removed an unrecognized path"
}

test_postgres_image_matches_compose_files() {
    local installer_image file
    installer_image=$(sed -n -E 's/^POSTGRES_IMAGE="([^"]+)"$/\1/p' "$REPO_ROOT/install.sh")
    [ -n "$installer_image" ] || fail "POSTGRES_IMAGE not found in install.sh"
    for file in docker-compose.yml docker-swarm.yml k8s/charts/corex-manager/values.yaml; do
        grep -Eq "^[[:space:]]*image: ${installer_image}$" "$REPO_ROOT/$file" \
            || fail "$file does not use install.sh POSTGRES_IMAGE ($installer_image)"
    done
    grep -Fqx "POSTGRES_IMAGE = \"$installer_image\"" "$REPO_ROOT/deploy.py" \
        || fail "deploy.py POSTGRES_IMAGE does not match install.sh ($installer_image)"
    grep -Fqx "POSTGRES_MAJOR = \"${installer_image//[!0-9]/}\"" "$REPO_ROOT/deploy.py" \
        || fail "deploy.py POSTGRES_MAJOR does not match install.sh ($installer_image)"
    # shellcheck disable=SC2016
    grep -Fqx 'POSTGRES_MIGRATION_MARKER=".corex-pg${POSTGRES_MAJOR}-migrated"' "$REPO_ROOT/install.sh" \
        || fail "install.sh POSTGRES_MIGRATION_MARKER changed; update deploy.py and deploy.md to match"
    grep -Fqx 'POSTGRES_MIGRATION_MARKER = f".corex-pg{POSTGRES_MAJOR}-migrated"' "$REPO_ROOT/deploy.py" \
        || fail "deploy.py POSTGRES_MIGRATION_MARKER does not match install.sh"
    grep -Fq 'postgres-migrate:' "$REPO_ROOT/docker-compose.yml" \
        || fail "docker-compose.yml is missing the postgres-migrate service"
    grep -Fq '.corex-pg19-migrated' "$REPO_ROOT/docker-compose.yml" \
        || fail "docker-compose.yml postgres-migrate does not write .corex-pg19-migrated"
    grep -Fq '.corex-pg19-migrated' "$REPO_ROOT/docker-swarm.yml" \
        || fail "docker-swarm.yml postgres entrypoint does not check .corex-pg19-migrated"
}

# Print the first line number in FILE matching extended regex PATTERN.
first_line() {
    local line
    line=$(grep -n -E -m 1 -- "$1" "$2" | cut -d: -f1)
    [ -n "$line" ] || fail "no line matching '$1' in $2"
    printf '%s' "$line"
}

# Install with the docker shim, then plant a legacy PostgreSQL 16 cluster
# marker where pre-19 releases kept their data.
install_with_legacy_postgres() {
    local install_dir="$1" target="$2" shim_dir="$3" shim_log="$4" rc
    make_docker_shim "$shim_dir"
    : >"$shim_log"
    run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        install --path "$install_dir" --target "$target" --skip-health-check \
        >"$install_dir.install.log" 2>&1 && rc=0 || rc=$?
    [ "$rc" -eq 0 ] || { cat "$install_dir.install.log" >&2; fail "$target fixture install failed"; }
    if grep -q 'postgres:16-alpine' "$shim_log"; then
        fail "fresh $target install attempted a PostgreSQL migration"
    fi
    mkdir -p "$install_dir/data/postgres"
    printf '16\n' >"$install_dir/data/postgres/PG_VERSION"
    : >"$shim_log"
}

test_compose_postgres_major_migration() {
    local install_dir="$TMP_ROOT/install-pg-compose" shim_dir="$TMP_ROOT/shim-pg-compose" \
        shim_log="$TMP_ROOT/shim-pg-compose.log" run_log="$TMP_ROOT/pg-compose-update.log" rc
    local stop_line old_line dump_line new_line restore_line up_line dump_file

    install_with_legacy_postgres "$install_dir" compose "$shim_dir" "$shim_log"

    run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        update --path "$install_dir" --skip-health-check >"$run_log" 2>&1 && rc=0 || rc=$?
    [ "$rc" -eq 0 ] || { cat "$run_log" >&2; fail "compose PostgreSQL migration update failed"; }

    stop_line=$(first_line '^docker compose .* stop( |$)' "$shim_log")
    old_line=$(first_line "^docker run -d --name corex-pg-migrate-[0-9]+ --network none -v $install_dir/data/postgres:/var/lib/postgresql/data postgres:16-alpine$" "$shim_log")
    dump_line=$(first_line '^docker exec corex-pg-migrate-[0-9]+ pg_dump -U haproxy -d haproxy_manager$' "$shim_log")
    new_line=$(first_line "^docker run -d --name corex-pg-migrate-[0-9]+ --network none -e POSTGRES_DB -e POSTGRES_USER -e POSTGRES_PASSWORD -v $install_dir/data/postgresql:/var/lib/postgresql postgres:19-alpine$" "$shim_log")
    restore_line=$(first_line '^docker exec -i corex-pg-migrate-[0-9]+ psql .*-U haproxy -d haproxy_manager$' "$shim_log")
    up_line=$(first_line '^docker compose .* up -d' "$shim_log")
    [ "$stop_line" -lt "$old_line" ] && [ "$old_line" -lt "$dump_line" ] && [ "$dump_line" -lt "$new_line" ] \
        && [ "$new_line" -lt "$restore_line" ] && [ "$restore_line" -lt "$up_line" ] \
        || fail "PostgreSQL migration steps ran out of order"
    if grep -q -- '--entrypoint rm' "$shim_log"; then
        fail "successful migration removed the new PostgreSQL cluster"
    fi

    dump_file=$(find "$install_dir/backups" -name 'postgres-16-to-19.sql.gz' | head -n 1)
    [ -n "$dump_file" ] || fail "migration dump file was not written to backups/"
    [ "$(file_mode "$dump_file")" = "600" ] || fail "migration dump file is not mode 600"
    assert_file "$install_dir/data/postgres/PG_VERSION"
    assert_file "$install_dir/data/postgresql/.corex-pg19-migrated"
    grep -q 'PostgreSQL 19 migration complete' "$run_log" || fail "migration completion message missing"

    # Once the migration has completed, later updates must not migrate again.
    mkdir -p "$install_dir/data/postgresql/19/docker"
    printf '19\n' >"$install_dir/data/postgresql/19/docker/PG_VERSION"
    : >"$shim_log"
    run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        update --path "$install_dir" --skip-health-check >"$run_log" 2>&1 && rc=0 || rc=$?
    [ "$rc" -eq 0 ] || { cat "$run_log" >&2; fail "post-migration update failed"; }
    if grep -q 'corex-pg-migrate' "$shim_log"; then
        fail "update migrated again although the PostgreSQL 19 migration completed"
    fi
}

test_postgres_migration_rebuilds_interrupted_cluster() {
    local install_dir="$TMP_ROOT/install-pg-interrupted" shim_dir="$TMP_ROOT/shim-pg-interrupted" \
        shim_log="$TMP_ROOT/shim-pg-interrupted.log" run_log="$TMP_ROOT/pg-interrupted-update.log" rc
    local stop_line remove_line new_line

    install_with_legacy_postgres "$install_dir" compose "$shim_dir" "$shim_log"
    # initdb wrote PG_VERSION, then the update died before the restore finished.
    mkdir -p "$install_dir/data/postgresql/19/docker"
    printf '19\n' >"$install_dir/data/postgresql/19/docker/PG_VERSION"

    run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        update --path "$install_dir" --skip-health-check >"$run_log" 2>&1 && rc=0 || rc=$?
    [ "$rc" -eq 0 ] || { cat "$run_log" >&2; fail "update after an interrupted migration failed"; }

    grep -q 'discarding the incomplete PostgreSQL 19 cluster' "$run_log" \
        || fail "interrupted PostgreSQL 19 cluster was not reported"
    stop_line=$(first_line '^docker compose .* stop( |$)' "$shim_log")
    remove_line=$(first_line "^docker run --rm --entrypoint rm -v $install_dir/data/postgresql:/var/lib/postgresql postgres:19-alpine -rf /var/lib/postgresql/19$" "$shim_log")
    new_line=$(first_line '^docker run -d --name corex-pg-migrate-[0-9]+ .* postgres:19-alpine$' "$shim_log")
    [ "$stop_line" -lt "$remove_line" ] && [ "$remove_line" -lt "$new_line" ] \
        || fail "interrupted cluster was not removed after stopping services and before re-initializing"
    assert_file "$install_dir/data/postgresql/.corex-pg19-migrated"
}

test_postgres_migration_refuses_skip_backup() {
    local install_dir="$TMP_ROOT/install-pg-skip-backup" shim_dir="$TMP_ROOT/shim-pg-skip-backup" \
        shim_log="$TMP_ROOT/shim-pg-skip-backup.log" run_log="$TMP_ROOT/pg-skip-backup-update.log" rc

    install_with_legacy_postgres "$install_dir" compose "$shim_dir" "$shim_log"

    run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        update --path "$install_dir" --skip-health-check --skip-backup >"$run_log" 2>&1 && rc=0 || rc=$?
    [ "$rc" -ne 0 ] || fail "migration update unexpectedly succeeded with --skip-backup"
    grep -q 'rerun without --skip-backup' "$run_log" || fail "--skip-backup refusal message missing"
    if grep -q -E '^docker compose .* (stop|up)( |$)' "$shim_log"; then
        fail "services were stopped or started despite refusing the migration"
    fi
}

test_postgres_migration_failure_cleans_up() {
    local install_dir="$TMP_ROOT/install-pg-fail" shim_dir="$TMP_ROOT/shim-pg-fail" \
        shim_log="$TMP_ROOT/shim-pg-fail.log" run_log="$TMP_ROOT/pg-fail-update.log" rc

    install_with_legacy_postgres "$install_dir" compose "$shim_dir" "$shim_log"

    DOCKER_SHIM_FAIL_PSQL=1 run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        update --path "$install_dir" --skip-health-check >"$run_log" 2>&1 && rc=0 || rc=$?
    [ "$rc" -ne 0 ] || fail "migration update unexpectedly succeeded after a failed restore"
    grep -q 'restoring .* into PostgreSQL 19 failed' "$run_log" || fail "restore failure message missing"
    grep -q "corex-install.sh update --ref $TEST_COMMIT" "$run_log" || fail "rollback hint missing"
    # One removal is the pre-start cleanup of a stale name; the second is the exit trap.
    [ "$(grep -c -E '^docker rm -f corex-pg-migrate-[0-9]+$' "$shim_log")" -ge 2 ] \
        || fail "temporary PostgreSQL container was not removed after failure"
    grep -q -E "^docker run --rm --entrypoint rm -v $install_dir/data/postgresql:/var/lib/postgresql postgres:19-alpine -rf /var/lib/postgresql/19$" "$shim_log" \
        || fail "incomplete PostgreSQL 19 cluster was not removed after failure"
    if grep -q -E '^docker compose .* up( |$)' "$shim_log"; then
        fail "compose up ran after a failed migration"
    fi
    [ ! -e "$install_dir/data/postgresql/.corex-pg19-migrated" ] \
        || fail "failed migration wrote the completion marker"
    grep -q "COMMIT=$TEST_COMMIT" "$install_dir/.corex-install-state" \
        || fail "failed migration changed installer state"
}

test_swarm_postgres_major_migration() {
    local install_dir="$TMP_ROOT/install-pg-swarm" shim_dir="$TMP_ROOT/shim-pg-swarm" \
        shim_log="$TMP_ROOT/shim-pg-swarm.log" run_log="$TMP_ROOT/pg-swarm-update.log" rc
    local rm_line old_line deploy_line

    install_with_legacy_postgres "$install_dir" swarm "$shim_dir" "$shim_log"

    run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        update --path "$install_dir" --skip-health-check >"$run_log" 2>&1 && rc=0 || rc=$?
    [ "$rc" -eq 0 ] || { cat "$run_log" >&2; fail "swarm PostgreSQL migration update failed"; }

    rm_line=$(first_line '^docker stack rm corex$' "$shim_log")
    old_line=$(first_line 'postgres:16-alpine$' "$shim_log")
    deploy_line=$(first_line '^docker stack deploy ' "$shim_log")
    [ "$rm_line" -lt "$old_line" ] && [ "$old_line" -lt "$deploy_line" ] \
        || fail "swarm PostgreSQL migration steps ran out of order"
}

test_swarm_refuses_remote_legacy_postgres() {
    local install_dir="$TMP_ROOT/install-pg-swarm-remote" shim_dir="$TMP_ROOT/shim-pg-swarm-remote" \
        shim_log="$TMP_ROOT/shim-pg-swarm-remote.log" run_log="$TMP_ROOT/pg-swarm-remote-update.log" rc

    install_with_legacy_postgres "$install_dir" swarm "$shim_dir" "$shim_log"
    rm -rf "$install_dir/data/postgres"

    DOCKER_SHIM_PG_SERVICE_IMAGE="postgres:16-alpine@sha256:0000" run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        update --path "$install_dir" --skip-health-check >"$run_log" 2>&1 && rc=0 || rc=$?
    [ "$rc" -ne 0 ] || fail "swarm update unexpectedly succeeded with remote legacy PostgreSQL data"
    grep -q 'no PostgreSQL data was found' "$run_log" || fail "remote legacy PostgreSQL refusal message missing"
    if grep -q -E '^docker stack (rm|deploy) ' "$shim_log"; then
        fail "swarm stack was changed despite refusing the update"
    fi

    : >"$shim_log"
    DOCKER_SHIM_PG_SERVICE_IMAGE="postgres:19-alpine@sha256:0000" run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        update --path "$install_dir" --skip-health-check >"$run_log" 2>&1 && rc=0 || rc=$?
    [ "$rc" -eq 0 ] || { cat "$run_log" >&2; fail "swarm update failed although postgres already runs version 19"; }
}

make_archive
test_postgres_image_matches_compose_files
test_fresh_install
test_update_preserves_env
test_auto_detects_existing_install_as_update
test_upgrade_alias
test_missing_requirement_reports_os_package_command
test_legacy_env_migration
test_prebuilt_pulls_instead_of_building
test_health_check_uses_versioned_api_endpoint
test_missing_prebuilt_falls_back_to_build
test_build_local_forces_build
test_swarm_prebuilt_deploys_ghcr_refs
test_skip_build_pins_previous_commit_tag
test_compose_postgres_major_migration
test_postgres_migration_rebuilds_interrupted_cluster
test_postgres_migration_refuses_skip_backup
test_postgres_migration_failure_cleans_up
test_swarm_postgres_major_migration
test_swarm_refuses_remote_legacy_postgres
test_compose_uninstall_removes_installation
test_uninstall_confirmation_prompt
test_swarm_uninstall_removes_stack_and_volumes
test_uninstall_removes_external_data_dir
test_uninstall_rejects_unsafe_data_dir
test_uninstall_rejects_symlinked_data_dir
test_uninstall_rejects_no_deploy
test_uninstall_missing_installation_is_noop

printf 'install.sh structural tests passed\n'
