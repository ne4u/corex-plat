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
# macOS reaches TMPDIR through the /var symlink, which install.sh refuses in a
# data directory path.
TMP_ROOT=$(cd "$TMP_ROOT" && pwd -P)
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
    if grep -q 'SEE EVERYTHING' /tmp/corex-install-test-install.log; then
        fail "the logo was printed to a log file"
    fi
    grep -q 'No existing coreX installation detected' /tmp/corex-install-test-install.log \
        || fail "fresh auto-install detection message was not printed"

    mode=$(file_mode "$env_file")
    [ "$mode" = "600" ] || fail "expected .env mode 600, got $mode"

    assert_env_value DATA_DIR "$install_dir/data" "$env_file"
    assert_dir "$install_dir/data/postgresql"
    [ ! -e "$install_dir/data/postgres" ] || fail "fresh install created the legacy data/postgres directory"
    for key in \
        SECRET_KEY POSTGRES_PASSWORD VALKEY_PASSWORD DATAPLANE_API_PASSWORD \
        CAP_ADMIN_KEY MCP_SECRETS_KEY MCP_ADMIN_TOKEN COREX_MCP_TOKEN MCP_SERVICE_TOKEN VECTOR_SECRETS_KEY ADMIN_PASSWORD \
        REMOTE_NODE_API_USER REMOTE_NODE_API_PASSWORD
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
    grep -Fq "REDIS_URL=redis://:\${VALKEY_PASSWORD:-}@valkey:6379" \
        "$current_target/docker-swarm.yml" \
        || fail "swarm cap service does not pass Valkey credentials"

    secret_before=$(sed -n -E 's/^SECRET_KEY=(.*)$/\1/p' "$env_file" | tail -n 1)
    printf '%s' "$secret_before" >"$TMP_ROOT/secret-before"
}

test_data_dir_fresh_install() {
    local install_dir="$TMP_ROOT/install-data-dir" data_dir="$TMP_ROOT/custom data" log_file="$TMP_ROOT/data-dir.log"

    # An empty mount point is accepted, and the path is normalized.
    mkdir -p "$data_dir/lost+found"
    run_installer install --path "$install_dir" --data-dir "$TMP_ROOT/./custom data/" --no-deploy \
        >"$log_file" 2>&1 || {
        cat "$log_file" >&2
        fail "fresh install with --data-dir failed"
    }
    assert_env_value DATA_DIR "$data_dir" "$install_dir/.env"
    assert_nonempty_env SECRET_KEY "$install_dir/.env"
    assert_dir "$data_dir/postgresql"
    [ ! -e "$install_dir/data" ] || fail "--data-dir install also created the default data directory"

    run_installer update --path "$install_dir" --no-deploy >"$log_file" 2>&1 || {
        cat "$log_file" >&2
        fail "update after a --data-dir install failed"
    }
    assert_env_value DATA_DIR "$data_dir" "$install_dir/.env"
    [ ! -e "$install_dir/data" ] || fail "update created the default data directory"
}

test_data_dir_must_work_for_containers() {
    local install_dir="$TMP_ROOT/install-nas" share="$TMP_ROOT/nas-share" bin \
        log_file="$TMP_ROOT/nas.log" kind message
    mkdir -p "$share"
    for kind in acl readonly squash-to-70 squash; do
        bin="$TMP_ROOT/nas-bin-$kind"
        mkdir -p "$bin"
        # The check needs root; these stand-ins act like shares that break it.
        printf '%s\n' '#!/bin/sh' 'echo 0' >"$bin/id"
        printf '%s\n' '#!/bin/sh' 'exit 1' >"$bin/chown"
        case "$kind" in
            acl)
                message='new folders are closed to other users (drwxr-x---'
                # shellcheck disable=SC2016
                printf '%s\n' '#!/bin/sh' "$(command -v mkdir)"' "$@" || exit 1' 'for last; do :; done' \
                    'chmod o-rwx "$last"' >"$bin/mkdir"
                ;;
            readonly)
                message='root cannot create folders there'
                printf '%s\n' '#!/bin/sh' 'exit 1' >"$bin/mkdir"
                ;;
            squash-to-70)
                # Every folder belongs to 70, and only "changing" it to that works.
                message='file owners cannot be changed'
                # shellcheck disable=SC2016
                printf '%s\n' '#!/bin/sh' '[ "$1" = 70:70 ]' >"$bin/chown"
                # shellcheck disable=SC2016
                printf '%s\n' '#!/bin/sh' '[ "$1" != -ldn ] || { echo "drwxr-xr-x 2 70 70 64 Jan 1 00:00 x"; exit; }' \
                    "exec $(command -v ls)"' "$@"' >"$bin/ls"
                ;;
            squash) message='file owners cannot be changed' ;;
        esac
        chmod +x "$bin"/*
        if PATH="$bin:$PATH" run_installer install --path "$install_dir" --data-dir "$share/new/data" --no-deploy \
            >"$log_file" 2>&1; then
            fail "installer accepted a data directory with the problem: $kind"
        fi
        grep -Fq "containers cannot use $share for data: $message" "$log_file" || {
            cat "$log_file" >&2
            fail "wrong message for a data directory with the problem: $kind"
        }
        [ ! -e "$install_dir" ] || fail "rejected data directory left an installation behind ($kind)"
        [ -z "$(ls -A "$share")" ] || fail "the data directory check left files behind ($kind)"
    done

    # An existing installation gets a warning and is updated.
    PATH="$bin:$PATH" run_installer update --path "$TMP_ROOT/install-data-dir" --no-deploy >"$log_file" 2>&1 || {
        cat "$log_file" >&2
        fail "the data directory check blocked an update"
    }
    grep -q 'Warning: containers cannot use .* file owners cannot be changed' "$log_file" \
        || fail "update did not warn about the data directory"
}

test_summary_shows_host_address() {
    local shim_dir="$TMP_ROOT/shim-address" shim_log="$TMP_ROOT/shim-address.log" run_log="$TMP_ROOT/address.log"
    make_docker_shim "$shim_dir"
    printf '%s\n' '#!/bin/sh' 'echo "1.1.1.1 via 192.0.2.1 dev eth0 src 192.0.2.20 uid 0"' >"$shim_dir/ip"
    chmod +x "$shim_dir/ip"
    : >"$shim_log"
    run_installer_with_shim "$shim_dir" "$shim_log" 1 install --path "$TMP_ROOT/install-address" --skip-health-check \
        >"$run_log" 2>&1 || { cat "$run_log" >&2; fail "install for the summary failed"; }
    grep -q 'Web UI: *https://192.0.2.20:3443 ' "$run_log" || fail "summary does not show the host address"

    printf '%s\n' '#!/bin/sh' 'exit 2' >"$shim_dir/ip"
    run_installer_with_shim "$shim_dir" "$shim_log" 1 update --path "$TMP_ROOT/install-address" --skip-backup \
        --skip-health-check >"$run_log" 2>&1 || { cat "$run_log" >&2; fail "update without a default route failed"; }
    grep -q 'Web UI: *https://localhost:3443 ' "$run_log" || fail "summary has no fallback address"
}

test_data_dir_ignores_exported_data_dir() {
    local install_dir="$TMP_ROOT/install-data-dir-env" data_dir="$TMP_ROOT/data-dir-env" \
        shim_dir="$TMP_ROOT/data-dir-shim" log_file="$TMP_ROOT/data-dir-env.log" seen="$TMP_ROOT/data-dir-env.seen"

    mkdir -p "$shim_dir"
    # shellcheck disable=SC2016
    printf '%s\n' '#!/usr/bin/env bash' 'printf "%s\n" "${DATA_DIR-unset}" >>"$DATA_DIR_SEEN"' >"$shim_dir/docker"
    chmod +x "$shim_dir/docker"
    DATA_DIR="$TMP_ROOT/elsewhere" DATA_DIR_SEEN="$seen" PATH="$shim_dir:$PATH" \
        run_installer install --path "$install_dir" --data-dir "$data_dir" --skip-health-check \
        >"$log_file" 2>&1 || {
        cat "$log_file" >&2
        fail "install with an exported DATA_DIR failed"
    }
    [ "$(sort -u "$seen")" = "unset" ] || fail "an exported DATA_DIR reached docker and would override --data-dir"
}

assert_data_dir_rejected() {
    local message="$1" log_file="$TMP_ROOT/data-dir-rejected.log"
    shift
    if run_installer "$@" --no-deploy >"$log_file" 2>&1; then
        fail "installer unexpectedly accepted: $*"
    fi
    grep -Fq -- "$message" "$log_file" || {
        cat "$log_file" >&2
        fail "expected rejection message '$message' for: $*"
    }
}

test_data_dir_rejected_on_existing_install() {
    local install_dir="$TMP_ROOT/install-one" new_data="$TMP_ROOT/never-created" before command

    before=$(cksum <"$install_dir/.env")
    for command in install update upgrade status uninstall; do
        assert_data_dir_rejected 'coreX is already installed' "$command" --path "$install_dir" --data-dir "$new_data"
    done
    assert_data_dir_rejected 'coreX is already installed' --path "$install_dir" --data-dir "$new_data"
    [ "$before" = "$(cksum <"$install_dir/.env")" ] || fail "rejected --data-dir changed .env"
    [ ! -e "$new_data" ] || fail "rejected --data-dir created the directory"
}

test_data_dir_rejects_unusable_paths() {
    local install_dir="$TMP_ROOT/install-data-dir-bad" used="$TMP_ROOT/used-data" link="$TMP_ROOT/link-data"

    mkdir -p "$used"
    touch "$used/keep-me"
    ln -s "$TMP_ROOT/custom data" "$link"

    assert_data_dir_rejected 'not with update' update --path "$install_dir" --data-dir "$TMP_ROOT/x"
    assert_data_dir_rejected 'must be an absolute path' install --path "$install_dir" --data-dir ./data
    assert_data_dir_rejected 'must be an absolute path' install --path "$install_dir" --data-dir ''
    assert_data_dir_rejected 'may only contain' install --path "$install_dir" --data-dir "$TMP_ROOT/a:b"
    assert_data_dir_rejected 'system directory' install --path "$install_dir" --data-dir /srv/
    assert_data_dir_rejected 'system directory' install --path "$install_dir" --data-dir /srv/..
    assert_data_dir_rejected 'system directory' install --path "$install_dir" --data-dir /home/someone
    assert_data_dir_rejected 'may not go through a symlink' install --path "$install_dir" --data-dir "$link/"
    assert_data_dir_rejected 'may not go through a symlink' install --path "$install_dir" --data-dir "$link/new/data"
    [ ! -e "$TMP_ROOT/custom data/new" ] || fail "rejected --data-dir was created through a symlink"
    assert_data_dir_rejected 'may not contain the installation root' install --path "$install_dir" --data-dir "$install_dir"
    assert_data_dir_rejected 'which the installer manages' install --path "$install_dir" --data-dir "$install_dir/releases/data"
    assert_data_dir_rejected 'must be empty' install --path "$install_dir" --data-dir "$used"
    assert_data_dir_rejected 'not a directory' install --path "$install_dir" --data-dir "$used/keep-me"

    assert_file "$used/keep-me"
    [ ! -e "$install_dir" ] || fail "rejected --data-dir left files at the installation root"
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

test_current_follows_updates() {
    local install_dir="$TMP_ROOT/install-one" release
    # install-one was installed once and updated several times by now.
    release=$(sed -n 's/^RELEASE=//p' "$install_dir/.corex-install-state")
    [ "$(readlink "$install_dir/current")" = "$release" ] \
        || fail "current points at $(readlink "$install_dir/current"), not at the deployed release $release"
    [ -z "$(find "$install_dir/releases" -maxdepth 2 -name '.current.tmp.*')" ] \
        || fail "update moved the current symlink into a release"
}

test_env_values_are_data() {
    local install_dir="$TMP_ROOT/install-env-data" shim_dir="$TMP_ROOT/shim-env-data" \
        shim_log="$TMP_ROOT/shim-env-data.log" run_log="$TMP_ROOT/env-data.log" seen="$TMP_ROOT/env-data.seen" \
        data_dir="$TMP_ROOT/data #1" password key

    # shellcheck disable=SC1003,SC2016
    password='a\nb"c$HOME`id` #d\\'
    make_docker_shim "$shim_dir"
    mv "$shim_dir/docker" "$shim_dir/docker-real"
    cat >"$shim_dir/docker" <<SHIM
#!/usr/bin/env bash
if [ "\$1 \$2" = "stack deploy" ]; then
    for key in ADMIN_PASSWORD INJECTED SINGLE COMMENTED DATA_DIR; do printf '%s=%s\n' "\$key" "\${!key-unset}"; done >"$seen"
fi
exec "\$0-real" "\$@"
SHIM
    chmod +x "$shim_dir/docker"
    : >"$shim_log"
    ADMIN_PASSWORD="$password" run_installer install --path "$install_dir" --no-deploy >"$run_log" 2>&1 \
        || fail "install with a special-character password failed"
    # shellcheck disable=SC2016
    printf '%s\n' "INJECTED=\$(touch $TMP_ROOT/injected)" "SINGLE='x \$HOME # y'" 'COMMENTED=plain # note' \
        "DATA_DIR=\"$data_dir\"" 'PATH=/nonexistent' >>"$install_dir/.env"

    run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        update --path "$install_dir" --target swarm --skip-backup --skip-health-check >"$run_log" 2>&1 || {
        cat "$run_log" >&2
        fail "swarm update failed"
    }
    [ ! -e "$TMP_ROOT/injected" ] || fail "a command in .env was executed"
    # shellcheck disable=SC2016
    for key in "ADMIN_PASSWORD=$password" "INJECTED=\$(touch $TMP_ROOT/injected)" 'SINGLE=x $HOME # y' \
        'COMMENTED=plain' "DATA_DIR=$data_dir"; do
        grep -Fxq -- "$key" "$seen" || { cat "$seen" >&2; fail "docker stack deploy did not get $key"; }
    done
    assert_dir "$data_dir/postgresql"
}

test_update_generates_missing_logins() {
    local target install_dir log_file="$TMP_ROOT/missing-logins.log"
    for target in compose swarm; do
        install_dir="$TMP_ROOT/install-logins-$target"
        mkdir -p "$install_dir"
        printf 'SECRET_KEY=\n' >"$install_dir/.env"
        run_installer update --path "$install_dir" --target "$target" --no-deploy >"$log_file" 2>&1 || {
            cat "$log_file" >&2
            fail "$target update with empty secrets failed"
        }
        assert_nonempty_env SECRET_KEY "$install_dir/.env"
    done
    assert_nonempty_env REMOTE_NODE_API_PASSWORD "$install_dir/.env"
    assert_env_value REMOTE_NODE_API_USER admin "$install_dir/.env"
    # Compose peers on other hosts need the same password: do not make one up.
    assert_env_value REMOTE_NODE_API_PASSWORD "" "$TMP_ROOT/install-logins-compose/.env"
}

test_file_modes() {
    local install_dir="$TMP_ROOT/install-modes" shim_dir="$TMP_ROOT/shim-modes" shim_log="$TMP_ROOT/shim-modes.log" \
        run_log="$TMP_ROOT/modes.log" dump
    make_docker_shim "$shim_dir"
    mv "$shim_dir/docker" "$shim_dir/docker-real"
    # shellcheck disable=SC2016
    printf '%s\n' '#!/bin/sh' 'case " $* " in *" ps -q postgres "*) echo cid; exit 0 ;; *" pg_dump "*) echo dump; exit 0 ;; esac' \
        'exec "$0-real" "$@"' >"$shim_dir/docker"
    chmod +x "$shim_dir/docker"
    : >"$shim_log"
    (umask 000 && run_installer install --path "$install_dir" --no-deploy --keep-releases 08 >"$run_log" 2>&1) || {
        cat "$run_log" >&2
        fail "install with umask 000 and --keep-releases 08 failed"
    }
    [ "$(file_mode "$install_dir")" = 755 ] || fail "installation root is $(file_mode "$install_dir")"
    [ "$(file_mode "$install_dir/data")" = 755 ] || fail "data directory is $(file_mode "$install_dir/data")"
    run_installer_with_shim "$shim_dir" "$shim_log" 1 update --path "$install_dir" --skip-health-check >"$run_log" 2>&1 || {
        cat "$run_log" >&2
        fail "update with a database dump failed"
    }
    [ "$(file_mode "$install_dir/.env")" = 600 ] || fail ".env is $(file_mode "$install_dir/.env") after an update"
    [ "$(file_mode "$install_dir/backups")" = 700 ] || fail "backups directory is $(file_mode "$install_dir/backups")"
    dump=$(find "$install_dir/backups" -name postgres.sql.gz)
    assert_file "$dump"
    [ "$(file_mode "$dump")" = 600 ] || fail "database dump is $(file_mode "$dump")"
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
        sleep "${DOCKER_SHIM_MANIFEST_DELAY:-0}"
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
        exit 0
        ;;
    exec)
        case " $* " in
            *" psql "*) [ "${DOCKER_SHIM_FAIL_PSQL:-0}" != "1" ] || exit 1 ;;
        esac
        exit 0
        ;;
    images)
        if [ -n "${DOCKER_SHIM_IMAGES:-}" ]; then
            printf '%s\n' "$DOCKER_SHIM_IMAGES"
        fi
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

# Every other test passes the commit. Here the installer asks GitHub, which
# answers with the whole diff of a commit unless only its ID is requested.
test_resolves_the_commit_of_a_ref() {
    local install_dir="$TMP_ROOT/install-resolve" shim_dir="$TMP_ROOT/shim-resolve" \
        run_log="$TMP_ROOT/resolve.log" real_curl rc

    real_curl=$(command -v curl) || fail "curl is required for this test"
    mkdir -p "$shim_dir"
    cat >"$shim_dir/curl" <<'SHIM'
#!/usr/bin/env bash
case " $* " in
    *" https://api.github.com/repos/ne4u/corex-plat/commits/feature%2Flarge "*) ;;
    *" https://api.github.com/"*) exit 22 ;;
    *) exec "$TEST_REAL_CURL" "$@" ;;
esac
if [ -n "${TEST_ANSWER:-}" ]; then
    printf '%s\n' "$TEST_ANSWER"
elif [[ "$*" == *"application/vnd.github.sha"* ]]; then
    printf '%s' "$TEST_SHA"
else
    printf '{\n  "sha": "%s",\n  "patch": "%01000000d"\n}\n' "$TEST_SHA" 0
fi
SHIM
    chmod +x "$shim_dir/curl"

    # Runs the installer with a ref (and the answer of GitHub) in place of a commit.
    install_ref() {
        env -u COREX_COMMIT PATH="$shim_dir:$PATH" TEST_REAL_CURL="$real_curl" TEST_SHA="$TEST_COMMIT" \
            TEST_ANSWER="${2:-}" COREX_REF="$1" COREX_ARCHIVE_URL="file://$ARCHIVE" \
            "$REPO_ROOT/install.sh" install --path "$install_dir" --no-deploy >"$run_log" 2>&1 && rc=0 || rc=$?
    }

    install_ref feature/large
    [ "$rc" -eq 0 ] || {
        cat "$run_log" >&2
        fail "install of a ref with a large commit stopped with exit code $rc"
    }
    assert_env_value COMMIT "$TEST_COMMIT" "$install_dir/.corex-install-state"
    assert_env_value REF feature/large "$install_dir/.corex-install-state"

    rm -rf "$install_dir"
    install_ref missing
    if [ "$rc" -ne 1 ] || ! grep -q "^Error: unable to resolve ref 'missing'" "$run_log"; then
        cat "$run_log" >&2
        fail "no error for a ref that does not exist"
    fi

    # For example the sign-in page of a proxy.
    install_ref feature/large "<html>$(printf '%0500d' 0)"
    if [ "$rc" -ne 1 ] || ! grep -q "^Error: resolved commit is invalid: '<html>0*'$" "$run_log"; then
        cat "$run_log" >&2
        fail "no error for an answer that is not a commit"
    fi
    [ "$(wc -c <"$run_log")" -lt 300 ] || fail "the error repeats the whole answer"
    [ ! -e "$install_dir/.env" ] || fail "an installation was created without a commit"
}

# A slow step must not look hung to a person, and must not fill a log file with
# control characters.
test_slow_steps_show_a_spinner() {
    local install_dir="$TMP_ROOT/install-spinner" shim_dir="$TMP_ROOT/shim-spinner" \
        shim_log="$TMP_ROOT/shim-spinner.log" run_log="$TMP_ROOT/spinner.log" \
        terminal="$TMP_ROOT/installer-in-terminal" shown rc

    command -v python3 >/dev/null 2>&1 || {
        printf 'skipped: the spinner test needs python3 for a terminal\n'
        return 0
    }
    make_docker_shim "$shim_dir"
    : >"$shim_log"
    cat >"$terminal" <<'SCRIPT'
#!/usr/bin/env python3
import os, pty, sys
status = pty.spawn([os.environ["INSTALLER"]] + sys.argv[1:])
sys.exit(os.WEXITSTATUS(status) if os.WIFEXITED(status) else 1)
SCRIPT
    chmod +x "$terminal"

    INSTALLER="$REPO_ROOT/install.sh" COREX_INSTALLER_SCRIPT="$terminal" \
        TERM=xterm LC_ALL=C DOCKER_SHIM_MANIFEST_DELAY=0.3 \
        run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        install --path "$install_dir" --target compose --skip-health-check \
        >"$run_log" 2>&1 </dev/null && rc=0 || rc=$?
    [ "$rc" -eq 0 ] || {
        cat "$run_log" >&2
        fail "install in a terminal failed"
    }

    shown=$(grep 'Checking for prebuilt images' "$run_log" | tr -cd '\b' | wc -c | tr -d ' ')
    [ "$shown" -ge 5 ] || fail "no spinner while checking for prebuilt images ($shown updates)"
    # What is left on the screen: the message, then the next one on its own line.
    tr -d '\r' <"$run_log" | sed -e "s/.$(printf '\b')//g" -e 's/ *$//' >"$run_log.screen"
    [ "$(grep -A1 -Fx "Checking for prebuilt images at ghcr.io/ne4u (tag $TEST_SHORT_SHA)..." "$run_log.screen" | tail -n 1)" \
        = 'Prebuilt images found for this commit; skipping local build.' ] \
        || fail "the spinner left something on the screen"

    # An error in the middle of a step starts on a line of its own.
    INSTALLER="$REPO_ROOT/install.sh" COREX_INSTALLER_SCRIPT="$terminal" ARCHIVE="$TMP_ROOT/missing.tar.gz" \
        TERM=xterm LC_ALL=C \
        run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        install --path "$install_dir-2" --target compose --skip-health-check \
        >"$run_log" 2>&1 </dev/null && fail "install without a source archive succeeded"
    # curl on macOS returns 0 for a missing file with --retry, so tar may notice.
    grep -Eq '^Error: (failed to download source archive|downloaded source archive is not)' "$run_log" \
        || {
            cat -v "$run_log" >&2
            fail "the error is not on a line of its own"
        }

    run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        update --path "$install_dir" --skip-health-check >"$run_log" 2>&1 \
        || fail "update failed"
    [ "$(tr -cd '\b\r\033' <"$run_log" | wc -c)" -eq 0 ] || fail "control characters in a log file"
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

# Pretend to be a Linux host, so the --enable-xdp checks run anywhere.
make_xdp_host() {
    local shim_dir="$1" kernel="$2" mounts="$3"
    mkdir -p "$shim_dir"
    # shellcheck disable=SC2016
    printf '#!/bin/sh\ncase "$1" in -r) echo "%s" ;; *) echo "%s" ;; esac\n' "$kernel" "${4:-Linux}" >"$shim_dir/uname"
    chmod +x "$shim_dir/uname"
    printf '%s\n' 'sysfs /sys sysfs rw 0 0' "$mounts" >"$shim_dir/mounts"
}

BPFFS_MOUNT='bpf /sys/fs/bpf bpf rw,nosuid 0 0'

test_enable_xdp_install() {
    local install_dir="$TMP_ROOT/install-xdp" shim_dir="$TMP_ROOT/shim-xdp" \
        shim_log="$TMP_ROOT/shim-xdp.log" run_log="$TMP_ROOT/xdp-install.log"

    make_docker_shim "$shim_dir"
    make_xdp_host "$shim_dir" 5.10.0-32-amd64 "$BPFFS_MOUNT"
    : >"$shim_log"
    COREX_PROC_MOUNTS="$shim_dir/mounts" run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        install --path "$install_dir" --enable-xdp --skip-health-check >"$run_log" 2>&1 || {
        cat "$run_log" >&2
        fail "install with --enable-xdp failed"
    }
    assert_env_value COMPOSE_PROFILES xdp "$install_dir/.env"
    assert_env_value XDP_BPFFS_HOST_DIR /sys/fs/bpf/corex-xdp "$install_dir/.env"
    assert_env_value POLICY_AGENT_XDP_CAP BPF "$install_dir/.env"
    grep -q "manifest inspect ghcr.io/ne4u/corex-plat-xdp-guard:$TEST_SHORT_SHA" "$shim_log" \
        || fail "installer did not probe the xdp-guard image"

    # A later update keeps XDP on, and still needs its image, without the flag.
    : >"$shim_log"
    run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        update --path "$install_dir" --skip-backup --skip-health-check >"$run_log" 2>&1 || {
        cat "$run_log" >&2
        fail "update after --enable-xdp failed"
    }
    assert_env_value COMPOSE_PROFILES xdp "$install_dir/.env"
    grep -q 'manifest inspect ghcr.io/ne4u/corex-plat-xdp-guard:' "$shim_log" \
        || fail "update did not probe the xdp-guard image"
}

test_enable_xdp_update_keeps_settings() {
    local install_dir="$TMP_ROOT/install-one" host="$TMP_ROOT/xdp-host" log_file="$TMP_ROOT/xdp-update.log" i

    assert_no_env_key COMPOSE_PROFILES "$install_dir/.env"
    printf '%s\n' 'COMPOSE_PROFILES=extra' 'XDP_BPFFS_HOST_DIR=/sys/fs/bpf' 'POLICY_AGENT_XDP_CAP=CHOWN' \
        'XDP_GUARD_IFACES=eth7' >>"$install_dir/.env"
    make_xdp_host "$host" 6.8.0-45-generic "$BPFFS_MOUNT"
    # The second run must not add the profile again.
    for i in 1 2; do
        COREX_PROC_MOUNTS="$host/mounts" PATH="$host:$PATH" \
            run_installer update --path "$install_dir" --enable-xdp --no-deploy >"$log_file" 2>&1 || {
            cat "$log_file" >&2
            fail "update $i with --enable-xdp failed"
        }
    done
    assert_env_value COMPOSE_PROFILES extra,xdp "$install_dir/.env"
    assert_env_value XDP_BPFFS_HOST_DIR /sys/fs/bpf "$install_dir/.env"
    assert_env_value POLICY_AGENT_XDP_CAP BPF "$install_dir/.env"
    assert_env_value XDP_GUARD_IFACES eth7 "$install_dir/.env"
}

assert_xdp_rejected() {
    local message="$1" host="$2" log_file="$TMP_ROOT/xdp-rejected.log"
    shift 2
    if COREX_PROC_MOUNTS="$host/mounts" PATH="$host:$PATH" run_installer "$@" --enable-xdp >"$log_file" 2>&1; then
        fail "installer unexpectedly accepted --enable-xdp: $*"
    fi
    grep -Fq -- "$message" "$log_file" || {
        cat "$log_file" >&2
        fail "expected rejection message '$message' for --enable-xdp: $*"
    }
}

test_staged_xdp_warns_on_unsupported_docker() {
    local install_dir="$TMP_ROOT/install-xdp" shim_dir="$TMP_ROOT/shim-xdp" \
        shim_log="$TMP_ROOT/shim-xdp.log" run_log="$TMP_ROOT/xdp-staged.log"

    # .env already has the XDP settings; this update does not pass the flag.
    mv "$shim_dir/docker" "$shim_dir/docker-real"
    # shellcheck disable=SC2016
    printf '%s\n' '#!/bin/sh' '[ "$1 $2" != "info --format" ] || { echo "Docker Desktop []"; exit 0; }' \
        'exec "$0-real" "$@"' >"$shim_dir/docker"
    chmod +x "$shim_dir/docker"
    run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        update --path "$install_dir" --skip-backup --skip-health-check >"$run_log" 2>&1 || {
        cat "$run_log" >&2
        fail "saved XDP settings blocked an update"
    }
    grep -q 'does not work with Docker Desktop' "$run_log" || fail "saved XDP settings did not get the Docker check"
}

test_enable_xdp_rejects_unsupported_hosts() {
    local install_dir="$TMP_ROOT/install-xdp-bad" host="$TMP_ROOT/xdp-bad-host" engine

    make_xdp_host "$host" 5.9.16 "$BPFFS_MOUNT"
    assert_xdp_rejected 'kernel 5.10 or newer' "$host" install --path "$install_dir" --no-deploy
    make_xdp_host "$host" 4.18.0-553.el8 "$BPFFS_MOUNT"
    assert_xdp_rejected 'kernel 5.10 or newer' "$host" install --path "$install_dir" --no-deploy
    make_xdp_host "$host" 6.8.0 'tmpfs /sys/fs/bpf tmpfs rw 0 0'
    assert_xdp_rejected 'needs bpffs' "$host" install --path "$install_dir" --no-deploy
    make_xdp_host "$host" 27.3.0 "$BPFFS_MOUNT" Darwin
    assert_xdp_rejected 'needs a Linux host' "$host" install --path "$install_dir" --no-deploy
    make_xdp_host "$host" 6.8.0 "$BPFFS_MOUNT"
    assert_xdp_rejected 'does not support Swarm' "$host" install --target swarm --path "$install_dir" --no-deploy
    assert_xdp_rejected 'cannot be used with uninstall' "$host" uninstall --path "$install_dir"
    assert_xdp_rejected 'cannot be used with status' "$host" status --path "$install_dir"

    for engine in 'Docker Desktop []' 'Ubuntu 24.04 [name=seccomp,profile=builtin name=rootless]'; do
        # shellcheck disable=SC2016
        printf '#!/bin/sh\n[ "$1" != info ] || echo "%s"\n' "$engine" >"$host/docker"
        chmod +x "$host/docker"
        assert_xdp_rejected 'does not work with' "$host" install --path "$install_dir"
    done
    [ ! -e "$install_dir" ] || fail "rejected --enable-xdp left files at the installation root"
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
    # From before the proxy service was called dataplane. It has to go first, as
    # it holds the ports.
    [ "$(grep -n -m1 -x 'docker service rm corex_angie' "$shim_log" | cut -d: -f1)" -lt \
        "$(grep -n -m1 '^docker stack deploy' "$shim_log" | cut -d: -f1)" ] \
        || fail "swarm deploy did not remove the old proxy service first"
}

# Update a Swarm installation. Prints the number of replicas that `docker stack
# deploy` gets. $2: SWARM_ANGIE_REPLICAS in the environment, for which this has to
# run in a subshell.
swarm_replicas() {
    local install_dir="$1" shim_dir="$TMP_ROOT/shim-replicas" run_log="$TMP_ROOT/swarm-replicas.log"
    make_docker_shim "$shim_dir"
    mv "$shim_dir/docker" "$shim_dir/docker-real"
    cat >"$shim_dir/docker" <<SHIM
#!/usr/bin/env bash
if [ "\$1 \$2" = "stack deploy" ]; then
    echo "\$SWARM_ANGIE_REPLICAS \$SWARM_AGENT_REPLICAS \$SWARM_VALKEY_REPLICA_REPLICAS \$SWARM_SENTINEL_REPLICAS" \\
        >"$TMP_ROOT/replicas.seen"
fi
exec "\$0-real" "\$@"
SHIM
    chmod +x "$shim_dir/docker"
    [ $# -eq 1 ] || export SWARM_ANGIE_REPLICAS="$2"
    run_installer_with_shim "$shim_dir" "$TMP_ROOT/shim-replicas.log" 1 \
        update --path "$install_dir" --target swarm --skip-backup --skip-health-check >"$run_log" 2>&1 || {
        cat "$run_log" >&2
        return 1
    }
    cat "$TMP_ROOT/replicas.seen"
}

test_swarm_replicas_come_from_env() {
    local install_dir="$TMP_ROOT/install-swarm-replicas" log_file="$TMP_ROOT/swarm-replicas-install.log" seen

    run_installer install --path "$install_dir" --target swarm --no-deploy >"$log_file" 2>&1 || {
        cat "$log_file" >&2
        fail "swarm replica fixture install failed"
    }
    # .env.example has the numbers for HA, which must not apply without it.
    seen=$(swarm_replicas "$install_dir")
    [ "$seen" = "1 1 0 0" ] || fail "swarm without HA got the replicas $seen"

    sed -i.bak -E 's/^HA_ENABLED=.*/HA_ENABLED=true/; s/^SWARM_ANGIE_REPLICAS=.*/SWARM_ANGIE_REPLICAS=5/
        s/^SWARM_AGENT_REPLICAS=.*/SWARM_AGENT_REPLICAS=/' "$install_dir/.env"
    seen=$(swarm_replicas "$install_dir")
    [ "$seen" = "5 2 1 3" ] || fail "swarm with HA got the replicas $seen"
    seen=$(swarm_replicas "$install_dir" 4)
    [ "$seen" = "4 2 1 3" ] || fail "swarm did not take the replicas from the environment: $seen"
    if seen=$(swarm_replicas "$install_dir" two 2>/dev/null); then
        fail "swarm took a number of replicas that is none"
    fi
    grep -q "SWARM_ANGIE_REPLICAS must be a number, not 'two'" "$TMP_ROOT/swarm-replicas.log" \
        || fail "swarm did not say which number of replicas is wrong"
}

test_swarm_rollback_is_reported() {
    local install_dir="$TMP_ROOT/install-swarm-replicas" shim_dir="$TMP_ROOT/shim-rollback" \
        run_log="$TMP_ROOT/swarm-rollback.log" state

    make_docker_shim "$shim_dir"
    mv "$shim_dir/docker" "$shim_dir/docker-real"
    cat >"$shim_dir/docker" <<SHIM
#!/usr/bin/env bash
if [ "\$1 \$2" = "service inspect" ]; then
    printf '%s\n' "corex_angie \$(cat "$TMP_ROOT/rollback.state")" 'corex_api completed' 'corex_cap '
fi
exec "\$0-real" "\$@"
SHIM
    chmod +x "$shim_dir/docker"
    for state in rollback_completed completed; do
        echo "$state" >"$TMP_ROOT/rollback.state"
        run_installer_with_shim "$shim_dir" "$TMP_ROOT/shim-rollback.log" 1 \
            update --path "$install_dir" --target swarm --skip-backup --skip-health-check >"$run_log" 2>&1 || {
            cat "$run_log" >&2
            fail "swarm update with a service that is $state failed"
        }
        if [ "$state" = completed ]; then
            grep -q 'Swarm services converged' "$run_log" || fail "a finished swarm update was not reported"
        else
            grep -q 'Swarm could not update: corex_angie\.' "$run_log" \
                || { cat "$run_log" >&2; fail "a rolled back swarm service was not reported"; }
        fi
    done
}

test_update_removes_unused_corex_images() {
    local install_dir="$TMP_ROOT/install-prune-images" shim_dir="$TMP_ROOT/shim-prune-images" \
        shim_log="$TMP_ROOT/shim-prune-images.log" run_log="$TMP_ROOT/prune-images.log" rc
    local old_tag="aaaaaaaaaaaa" images

    make_docker_shim "$shim_dir"
    : >"$shim_log"

    run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        install --path "$install_dir" --target compose --skip-health-check \
        >"$TMP_ROOT/prune-images-install.log" 2>&1 && rc=0 || rc=$?
    [ "$rc" -eq 0 ] || { cat "$TMP_ROOT/prune-images-install.log" >&2; fail "image-prune fixture install failed"; }
    if grep -q -E '^docker (images|rmi) ' "$shim_log"; then
        fail "fresh install removed container images"
    fi

    images=$(cat <<EOF
ghcr.io/ne4u/corex-plat-api $old_tag
ghcr.io/ne4u/corex-plat-api $TEST_SHORT_SHA
ghcr.io/ne4u/corex-plat-angie $old_tag
corex-plat-frontend $old_tag
localhost/corex-plat-mcp-server $old_tag
postgres 19-alpine
valkey/valkey 9-alpine
ghcr.io/ne4u/unrelated-api $old_tag
<none> <none>
EOF
)

    : >"$shim_log"
    DOCKER_SHIM_IMAGES="$images" run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        update --path "$install_dir" --target compose --skip-health-check \
        >"$run_log" 2>&1 && rc=0 || rc=$?
    unset DOCKER_SHIM_IMAGES

    if [ "$rc" -ne 0 ]; then
        cat "$run_log" >&2
        fail "compose update with leftover images failed"
    fi

    grep -q "^docker rmi ghcr.io/ne4u/corex-plat-api:$old_tag$" "$shim_log" \
        || fail "update did not remove the previous corex-plat-api image"
    grep -q "^docker rmi ghcr.io/ne4u/corex-plat-angie:$old_tag$" "$shim_log" \
        || fail "update did not remove the previous corex-plat-angie image"
    grep -q "^docker rmi corex-plat-frontend:$old_tag$" "$shim_log" \
        || fail "update did not remove a locally tagged coreX image"
    grep -q "^docker rmi localhost/corex-plat-mcp-server:$old_tag$" "$shim_log" \
        || fail "update did not remove a localhost-prefixed coreX image"
    if grep -q "^docker rmi ghcr.io/ne4u/corex-plat-api:$TEST_SHORT_SHA$" "$shim_log"; then
        fail "update removed the image tag it just deployed"
    fi
    if grep -q -E '^docker rmi (postgres:|valkey/valkey:|ghcr.io/ne4u/unrelated-api:)' "$shim_log"; then
        fail "update removed an image that is not a coreX service image"
    fi
    grep -q 'Removed 4 unused coreX image tag(s).' "$run_log" \
        || fail "update did not report how many unused coreX images it removed"

    # --no-deploy must not talk to the container engine.
    : >"$shim_log"
    DOCKER_SHIM_IMAGES="$images" run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        update --path "$install_dir" --no-deploy \
        >"$run_log" 2>&1 || {
        cat "$run_log" >&2
        fail "--no-deploy update failed"
    }
    unset DOCKER_SHIM_IMAGES
    if grep -q -E '^docker (images|rmi) ' "$shim_log"; then
        fail "--no-deploy update tried to remove container images"
    fi
}

test_podman_update_removes_unused_corex_images() {
    local install_dir="$TMP_ROOT/install-podman-prune" shim_dir="$TMP_ROOT/shim-podman-prune" \
        shim_log="$TMP_ROOT/shim-podman-prune.log" run_log="$TMP_ROOT/podman-prune.log"
    local old_tag="bbbbbbbbbbbb"

    make_host_shim "$shim_dir"
    : >"$shim_log"
    run_host_installer "$shim_dir" "$shim_log" 1 install --path "$install_dir" --target podman --skip-health-check \
        >"$TMP_ROOT/podman-prune-install.log" 2>&1 || {
        cat "$TMP_ROOT/podman-prune-install.log" >&2
        fail "podman image-prune fixture install failed"
    }

    : >"$shim_log"
    DOCKER_SHIM_IMAGES="ghcr.io/ne4u/corex-plat-api $old_tag
ghcr.io/ne4u/corex-plat-api $TEST_SHORT_SHA
postgres 19-alpine" \
        run_host_installer "$shim_dir" "$shim_log" 1 update --path "$install_dir" --skip-health-check \
        >"$run_log" 2>&1 || {
        cat "$run_log" >&2
        fail "podman update with leftover images failed"
    }
    unset DOCKER_SHIM_IMAGES

    grep -q "^podman images --format {{.Repository}} {{.Tag}}$" "$shim_log" \
        || fail "podman update did not list images with podman"
    grep -q "^podman rmi ghcr.io/ne4u/corex-plat-api:$old_tag$" "$shim_log" \
        || fail "podman update did not remove the previous coreX image"
    if grep -q "^podman rmi ghcr.io/ne4u/corex-plat-api:$TEST_SHORT_SHA$" "$shim_log"; then
        fail "podman update removed the image tag it just deployed"
    fi
    if grep -q '^podman rmi postgres:' "$shim_log"; then
        fail "podman update removed the postgres image"
    fi
    if grep -q -E '^docker (images|rmi) ' "$shim_log"; then
        fail "podman update used docker to remove images"
    fi
}

test_swarm_update_removes_unused_corex_images() {
    local install_dir="$TMP_ROOT/install-swarm-prune" shim_dir="$TMP_ROOT/shim-swarm-prune" \
        shim_log="$TMP_ROOT/shim-swarm-prune.log" run_log="$TMP_ROOT/swarm-prune.log"
    local old_tag="cccccccccccc"

    make_docker_shim "$shim_dir"
    : >"$shim_log"
    run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        install --path "$install_dir" --target swarm --skip-health-check \
        >"$TMP_ROOT/swarm-prune-install.log" 2>&1 || {
        cat "$TMP_ROOT/swarm-prune-install.log" >&2
        fail "swarm image-prune fixture install failed"
    }

    : >"$shim_log"
    DOCKER_SHIM_IMAGES="ghcr.io/ne4u/corex-plat-api $old_tag
corex-plat-api $old_tag
ghcr.io/ne4u/corex-plat-api $TEST_SHORT_SHA" \
        run_installer_with_shim "$shim_dir" "$shim_log" 1 \
        update --path "$install_dir" --target swarm --skip-health-check \
        >"$run_log" 2>&1 || {
        cat "$run_log" >&2
        fail "swarm update with leftover images failed"
    }
    unset DOCKER_SHIM_IMAGES

    grep -q "^docker rmi ghcr.io/ne4u/corex-plat-api:$old_tag$" "$shim_log" \
        || fail "swarm update did not remove the previous prebuilt coreX image"
    grep -q "^docker rmi corex-plat-api:$old_tag$" "$shim_log" \
        || fail "swarm update did not remove the previous locally built coreX image"
    if grep -q "^docker rmi ghcr.io/ne4u/corex-plat-api:$TEST_SHORT_SHA$" "$shim_log"; then
        fail "swarm update removed the image tag it just deployed"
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

test_uninstall_finishes_when_data_dir_is_a_mount_point() {
    local install_dir="$TMP_ROOT/install-uninstall-mount" data_dir="$TMP_ROOT/mounted-data" \
        shim_dir="$TMP_ROOT/shim-uninstall-mount" shim_log="$TMP_ROOT/shim-uninstall-mount.log" \
        run_log="$TMP_ROOT/uninstall-mount.log"

    make_docker_shim "$shim_dir"
    : >"$shim_log"
    mkdir -p "$install_dir/current" "$data_dir/postgresql"
    cp "$REPO_ROOT/docker-compose.yml" "$install_dir/current/"
    printf 'DATA_DIR=%s\n' "$data_dir" >"$install_dir/.env"
    # rm empties a mount point, then fails to remove the directory itself.
    cat >"$shim_dir/rm" <<SHIM
#!/bin/sh
for last; do :; done
[ "\$last" = "$data_dir" ] || exec $(command -v rm) "\$@"
[ -e "$TMP_ROOT/rm-keeps-files" ] || find "$data_dir" -mindepth 1 -delete
exit 1
SHIM
    chmod +x "$shim_dir/rm"

    # Files that are left behind still stop the uninstall.
    touch "$TMP_ROOT/rm-keeps-files"
    if run_installer_with_shim "$shim_dir" "$shim_log" 1 uninstall --path "$install_dir" --yes >"$run_log" 2>&1; then
        fail "uninstall ignored data it could not remove"
    fi
    assert_dir "$install_dir"
    rm "$TMP_ROOT/rm-keeps-files"

    run_installer_with_shim "$shim_dir" "$shim_log" 1 uninstall --path "$install_dir" --yes >"$run_log" 2>&1 || {
        cat "$run_log" >&2
        fail "uninstall failed on a data directory that is a mount point"
    }
    grep -q 'probably a mount point' "$run_log" || fail "mount point warning missing"
    [ ! -e "$install_dir" ] || fail "uninstall left the installation root behind"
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

test_uninstall_rejects_symlinked_data_parent() {
    local install_dir="$TMP_ROOT/install-uninstall-parent" real="$TMP_ROOT/real-parent" \
        link="$TMP_ROOT/link-parent" run_log="$TMP_ROOT/uninstall-parent.log"

    mkdir -p "$install_dir" "$real/data"
    ln -s "$real" "$link"
    printf 'DATA_DIR=%s\n' "$link/data" >"$install_dir/.env"

    if "$REPO_ROOT/install.sh" uninstall --path "$install_dir" --yes >"$run_log" 2>&1; then
        fail "uninstall unexpectedly followed a symlinked parent of DATA_DIR"
    fi
    grep -Fq "through symlink $link" "$run_log" || fail "symlinked parent rejection message missing"
    assert_dir "$real/data"
    assert_dir "$install_dir"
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
    local compose_image file
    compose_image=$(sed -n -E 's/^[[:space:]]*image: (postgres:[^[:space:]]+)$/\1/p' "$REPO_ROOT/docker-compose.yml")
    [ -n "$compose_image" ] || fail "postgres image not found in docker-compose.yml"
    [ "$(printf '%s\n' "$compose_image" | wc -l)" -eq 1 ] \
        || fail "docker-compose.yml should reference exactly one postgres image"
    for file in docker-swarm.yml k8s/charts/corex-manager/values.yaml; do
        grep -Eq "^[[:space:]]*image: ${compose_image}$" "$REPO_ROOT/$file" \
            || fail "$file does not use the docker-compose.yml postgres image ($compose_image)"
    done
}

# A Linux host with root, systemd, Podman and Compose, and a python3 that notes
# the calls of corex-host.py instead of running them.
make_host_shim() {
    local shim_dir="$1" program
    make_docker_shim "$shim_dir"
    make_xdp_host "$shim_dir" 6.8.0 "$BPFFS_MOUNT"
    mkdir -p "$shim_dir/systemd"
    # shellcheck disable=SC2016
    printf '#!/bin/sh\necho "${HOST_SHIM_UID:-0}"\n' >"$shim_dir/id"
    # For the check of the data directory, which changes owners as root.
    printf '#!/bin/sh\nexit 0\n' >"$shim_dir/chown"
    # shellcheck disable=SC2016
    printf '%s\n' '#!/bin/sh' '[ "$1" != -ldn ] || { echo "drwxr-xr-x 2 70 70 64 Jan 1 00:00 x"; exit; }' \
        "exec $(command -v ls)"' "$@"' >"$shim_dir/ls"
    cat >"$shim_dir/podman" <<'SHIM'
#!/usr/bin/env bash
printf 'podman %s\n' "$*" >>"$DOCKER_SHIM_LOG"
case "$1" in
    version) printf '%s\n' "${HOST_SHIM_PODMAN:-5.4.2}" ;;
    manifest) [ "$DOCKER_SHIM_MANIFEST_OK" = 1 ] ;;
    images)
        if [ -n "${DOCKER_SHIM_IMAGES:-}" ]; then
            printf '%s\n' "$DOCKER_SHIM_IMAGES"
        fi
        ;;
esac
SHIM
    cat >"$shim_dir/docker-compose" <<'SHIM'
#!/usr/bin/env bash
if [ "$1" = version ]; then
    printf '%s\n' "${HOST_SHIM_COMPOSE:-2.40.0}"
    exit 0
fi
printf 'docker-compose [%s tag=%s] %s\n' "$DOCKER_HOST" "$COREX_IMAGE_TAG" "$*" >>"$DOCKER_SHIM_LOG"
case " $* " in
    *" ps -q postgres "*) echo 0123456789ab ;;
    *" exec -T postgres "*) echo 'the dump' ;;
esac
SHIM
    # shellcheck disable=SC2016
    printf '#!/bin/sh\nprintf "systemctl %%s\\n" "$*" >>"$DOCKER_SHIM_LOG"\n' >"$shim_dir/systemctl"
    cat >"$shim_dir/python3" <<SHIM
#!/usr/bin/env bash
case "\$*" in
    *corex-host.py*) ;;
    *) exec "$(command -v python3)" "\$@" ;;
esac
shift 4
printf 'corex-host [%s:%s] %s\n' "\$COREX_IMAGE_REGISTRY" "\$COREX_IMAGE_TAG" "\$*" >>"\$DOCKER_SHIM_LOG"
[ "\$1" != exec ] || echo 'the dump'
[ "\$1" != status ] || printf '  %-15s %s\n' api running postgres "\${HOST_SHIM_POSTGRES:-running}"
[ "\$1" != "\${HOST_SHIM_FAIL:-}" ]
SHIM
    for program in id chown ls podman docker-compose systemctl python3; do
        chmod +x "$shim_dir/$program"
    done
    # Relative, because the path of a socket can only be about 100 characters.
    (cd "$shim_dir" && python3 -c 'import socket; socket.socket(socket.AF_UNIX).bind("podman.sock")')
}

run_host_installer() {
    local shim_dir="$1"
    COREX_PROC_MOUNTS="$shim_dir/mounts" COREX_SYSTEMD_RUN_DIR="${HOST_SHIM_SYSTEMD:-$shim_dir/systemd}" \
        COREX_PODMAN_SOCKET="$shim_dir/podman.sock" COREX_PODMAN_UNIT="$shim_dir/corex-podman.service" \
        run_installer_with_shim "$@"
}

assert_host_rejected() {
    local message="$1" shim_dir="$2" log_file="$TMP_ROOT/host-rejected.log"
    shift 2
    : >"$TMP_ROOT/host-rejected-shim.log"
    if run_host_installer "$shim_dir" "$TMP_ROOT/host-rejected-shim.log" 1 "$@" >"$log_file" 2>&1; then
        fail "installer unexpectedly accepted: $*"
    fi
    grep -Fq -- "$message" "$log_file" || {
        cat "$log_file" >&2
        fail "expected rejection message '$message' for: $*"
    }
}

# The given lines of a log, in this order.
assert_log_order() {
    local log_file="$1" pattern line last=0
    shift
    for pattern in "$@"; do
        line=$(awk -v last="$last" -v pattern="$pattern" 'NR > last && $0 ~ pattern { print NR; exit }' "$log_file")
        [ -n "$line" ] || {
            cat "$log_file" >&2
            fail "no '$pattern' after line $last of $log_file"
        }
        last=$line
    done
}

test_podman_lifecycle() {
    local install_dir="$TMP_ROOT/install-podman" shim_dir="$TMP_ROOT/shim-podman" \
        shim_log="$TMP_ROOT/shim-podman.log" run_log="$TMP_ROOT/podman.log" compose backup

    make_host_shim "$shim_dir"
    compose="^docker-compose .unix://$shim_dir/podman.sock tag=$TEST_SHORT_SHA. -f docker-compose.yml -f docker-compose.podman.yml"
    : >"$shim_log"
    run_host_installer "$shim_dir" "$shim_log" 1 install --path "$install_dir" --target podman --skip-health-check \
        >"$run_log" 2>&1 || {
        cat "$run_log" >&2
        fail "install with --target podman failed"
    }
    assert_log_order "$shim_log" '^systemctl enable --now podman.socket$' \
        "^podman manifest inspect ghcr.io/ne4u/corex-plat-api:$TEST_SHORT_SHA" \
        "$compose pull$" "$compose up -d --remove-orphans --no-build$" \
        '^systemctl daemon-reload$' '^systemctl enable --now corex-podman.service$'
    grep -q '^TARGET=podman$' "$install_dir/.corex-install-state" || fail "podman target was not saved"
    grep -q "^ExecStart=$shim_dir/podman start --all" "$shim_dir/corex-podman.service" \
        || fail "Podman boot service does not start the containers"
    grep -q "^ExecStop=$shim_dir/podman stop --all" "$shim_dir/corex-podman.service" \
        || fail "Podman boot service does not stop the containers"

    # The saved target needs no flag. Without published images, Podman builds.
    : >"$shim_log"
    run_host_installer "$shim_dir" "$shim_log" 0 update --path "$install_dir" --skip-health-check \
        >"$run_log" 2>&1 || {
        cat "$run_log" >&2
        fail "update of a podman installation failed"
    }
    assert_log_order "$shim_log" "$compose exec -T postgres" "$compose pull --ignore-buildable$" \
        "^podman build .*-t ghcr.io/ne4u/corex-plat-api:$TEST_SHORT_SHA -f backend/Dockerfile [.]$" \
        "^podman build .*-t ghcr.io/ne4u/corex-plat-mcp-server:$TEST_SHORT_SHA " "$compose up -d"
    backup=$(find "$install_dir" -name postgres.sql.gz)
    [ "$(gzip -dc "$backup")" = 'the dump' ] || fail "podman update did not back up the database"

    : >"$shim_log"
    run_host_installer "$shim_dir" "$shim_log" 1 uninstall --path "$install_dir" --yes >"$run_log" 2>&1 || {
        cat "$run_log" >&2
        fail "uninstall of a podman installation failed"
    }
    assert_log_order "$shim_log" ' down -v --remove-orphans$' '^systemctl disable --now corex-podman.service$'
    [ ! -e "$shim_dir/corex-podman.service" ] || fail "podman uninstall left its boot service"
    [ ! -e "$install_dir" ] || fail "podman uninstall left the installation root"
}

test_bare_lifecycle() {
    local install_dir="$TMP_ROOT/install-bare" shim_dir="$TMP_ROOT/shim-bare" \
        shim_log="$TMP_ROOT/shim-bare.log" run_log="$TMP_ROOT/bare.log" host release step

    make_host_shim "$shim_dir"
    host="^corex-host .ghcr.io/ne4u:$TEST_SHORT_SHA."
    : >"$shim_log"
    run_host_installer "$shim_dir" "$shim_log" 1 install --path "$install_dir" --target bare --skip-health-check \
        >"$run_log" 2>&1 || {
        cat "$run_log" >&2
        fail "install with --target bare failed"
    }
    release=$(cd "$install_dir/current" && pwd -P)
    assert_log_order "$shim_log" "$host check$" "$host pull --release .*/releases/" "$host up$" \
        "$host prune --keep .*/releases/"
    grep -q '^TARGET=bare$' "$install_dir/.corex-install-state" || fail "bare target was not saved"
    [ -x "$install_dir/corex-host" ] || fail "bare install did not write the corex-host command"
    if grep -qE '^(docker|podman)' "$shim_log"; then
        fail "bare install used a container engine"
    fi

    if grep -q 'Firewall:' "$run_log"; then
        fail "bare install gave a firewall hint without a firewall"
    fi

    : >"$shim_log"
    printf '#!/bin/sh\nexit 0\n' >"$shim_dir/firewall-cmd"
    chmod +x "$shim_dir/firewall-cmd"
    run_host_installer "$shim_dir" "$shim_log" 1 update --path "$install_dir" --skip-health-check \
        >"$run_log" 2>&1 || {
        cat "$run_log" >&2
        fail "update of a bare installation failed"
    }
    grep -q -- '--add-port={80,443,3443}/tcp' "$run_log" || fail "no hint about firewalld"
    grep -q 'leaves 3000, 3001, 8000 (API) and 8089 (MCP gateway) closed' "$run_log" \
        || fail "the firewall hint does not name the ports it leaves closed"
    assert_log_order "$shim_log" "$host check$" 'exec postgres -- sh -c pg_dump' "$host pull " "$host up$"
    [ "$(gzip -dc "$(find "$install_dir" -name postgres.sql.gz)")" = 'the dump' ] \
        || fail "bare update did not back up the database"

    # A stopped database cannot be dumped, and must not block the update. A dump
    # that fails must.
    : >"$shim_log"
    rm -rf "$install_dir/backups"
    HOST_SHIM_POSTGRES=STOPPED HOST_SHIM_FAIL=status run_host_installer "$shim_dir" "$shim_log" 1 \
        update --path "$install_dir" --skip-health-check >"$run_log" 2>&1 || {
        cat "$run_log" >&2
        fail "bare update failed because PostgreSQL is stopped"
    }
    grep -q 'Warning: the postgres service is not running; skipping database dump' "$run_log" \
        || fail "bare update did not warn about the missing database dump"
    if grep -q ' exec postgres ' "$shim_log" || [ -n "$(find "$install_dir/backups" -name postgres.sql.gz)" ]; then
        fail "bare update tried to dump a stopped database"
    fi
    if HOST_SHIM_FAIL="exec" run_host_installer "$shim_dir" "$shim_log" 1 \
        update --path "$install_dir" --skip-health-check >"$run_log" 2>&1; then
        fail "bare update went on after a failed database dump"
    fi

    # What fails before the switch leaves the running release alone.
    release=$(cd "$install_dir/current" && pwd -P)
    for step in check pull; do
        : >"$shim_log"
        if HOST_SHIM_FAIL="$step" run_host_installer "$shim_dir" "$shim_log" 1 \
            update --path "$install_dir" --skip-backup --skip-health-check >"$run_log" 2>&1; then
            fail "bare update went on after a failed $step"
        fi
        [ "$(cd "$install_dir/current" && pwd -P)" = "$release" ] || fail "failed $step changed the current release"
        if grep -q " up$" "$shim_log"; then
            fail "bare update restarted services after a failed $step"
        fi
    done

    : >"$shim_log"
    run_host_installer "$shim_dir" "$shim_log" 1 status --path "$install_dir" >"$run_log" 2>&1 \
        || fail "status of a bare installation failed"
    grep -q ' status$' "$shim_log" || fail "status did not ask corex-host"

    if HOST_SHIM_FAIL=down run_host_installer "$shim_dir" "$shim_log" 1 uninstall --path "$install_dir" --yes \
        >"$run_log" 2>&1; then
        fail "bare uninstall went on although services were not removed"
    fi
    [ -f "$install_dir/.env" ] || fail "failed bare uninstall removed the installation"
    run_host_installer "$shim_dir" "$shim_log" 1 uninstall --path "$install_dir" --yes >"$run_log" 2>&1 || {
        cat "$run_log" >&2
        fail "uninstall of a bare installation failed"
    }
    [ ! -e "$install_dir" ] || fail "bare uninstall left the installation root"
}

test_podman_and_bare_check_the_host() {
    local install_dir="$TMP_ROOT/install-host-bad" shim_dir="$TMP_ROOT/shim-host-bad" target

    make_host_shim "$shim_dir"
    for target in podman bare; do
        HOST_SHIM_UID=1000 assert_host_rejected "--target $target needs root" "$shim_dir" \
            install --path "$install_dir" --target "$target"
    done
    HOST_SHIM_PODMAN=3.4.4 assert_host_rejected 'needs Podman 4 or newer' "$shim_dir" \
        install --path "$install_dir" --target podman
    HOST_SHIM_SYSTEMD=/nonexistent assert_host_rejected 'needs a host with systemd' "$shim_dir" \
        install --path "$install_dir" --target podman
    assert_host_rejected '--build-local cannot be used with --target bare' "$shim_dir" \
        install --path "$install_dir" --target bare --build-local
    assert_host_rejected '--path may only contain' "$shim_dir" install --path "$install_dir x" --target bare
    HOST_SHIM_FAIL=check assert_host_rejected 'nothing was changed' "$shim_dir" \
        install --path "$install_dir" --target bare
    make_xdp_host "$shim_dir" 27.3.0 "$BPFFS_MOUNT" Darwin
    for target in podman bare; do
        assert_host_rejected "--target $target needs a Linux host" "$shim_dir" \
            install --path "$install_dir" --target "$target"
    done
    [ ! -e "$install_dir" ] || fail "a rejected install left files at the installation root"
}

# The installer says so if it is not the one that belongs to the source it installs.
test_outdated_installer_is_reported() {
    local install_dir="$TMP_ROOT/install-outdated" run_log="$TMP_ROOT/outdated.log" old="$TMP_ROOT/old-install.sh"
    local warning='^Warning: this installer may be out of date: it differs from the one in main\.'
    local next="^  Installer:    use $install_dir/corex-install.sh from now on"

    { cat "$REPO_ROOT/install.sh"; printf '# an older version\n'; } >"$old"
    chmod +x "$old"
    run_old() {
        COREX_COMMIT="$TEST_COMMIT" COREX_ARCHIVE_URL="file://$ARCHIVE" \
            "$@" --path "$install_dir" --no-deploy >"$run_log" 2>&1 || {
            cat "$run_log" >&2
            fail "an outdated installer did not finish: $*"
        }
    }

    # A downloaded copy stays as it is, so point to the one that is kept up to date.
    run_old "$old" install
    grep -q "$warning The install continues\." "$run_log" || fail "no warning about an outdated installer"
    grep -Fxq "  curl -fsSL https://raw.githubusercontent.com/ne4u/corex-plat/$TEST_COMMIT/install.sh -o corex-install.sh" \
        "$run_log" || fail "no command to download the current installer"
    grep -q "$next" "$run_log" || fail "no hint to use the installed copy"
    cmp -s "$install_dir/corex-install.sh" "$REPO_ROOT/install.sh" || fail "the installed copy is not the current one"

    # The installed copy replaces itself.
    cp "$old" "$install_dir/corex-install.sh"
    run_old "$install_dir/corex-install.sh" update
    grep -q "$warning The update continues\." "$run_log" || fail "no warning about an outdated installed copy"
    ! grep -q "$next" "$run_log" || fail "the hint names the copy that was running"

    run_old "$install_dir/corex-install.sh" update
    ! grep -q 'out of date' "$run_log" || fail "a warning about the current installer"
    # Without a file there is nothing to compare.
    # shellcheck disable=SC2016
    run_old bash -c 'bash -s -- "$@" <"$0"' "$old" update
    ! grep -q 'out of date' "$run_log" || fail "a warning about an installer without a file"
}

# An update replaces the copy at the installation root, also while that copy runs.
test_update_from_the_installed_copy() {
    local install_dir="$TMP_ROOT/install-own-copy" run_log="$TMP_ROOT/own-copy.log" copy

    copy="$install_dir/corex-install.sh"
    run_installer install --path "$install_dir" --no-deploy >"$run_log" 2>&1 || fail "install failed"
    # An older version is shorter than the new one.
    grep -v '^ *#[^!]' "$REPO_ROOT/install.sh" >"$copy"
    COREX_COMMIT="$TEST_COMMIT" COREX_ARCHIVE_URL="file://$ARCHIVE" \
        "$copy" update --path "$install_dir" --no-deploy >"$run_log" 2>&1 || {
        cat "$run_log" >&2
        fail "update from the installed copy failed"
    }
    if grep -q 'syntax error\|unexpected' "$run_log"; then
        cat "$run_log" >&2
        fail "the running installer read on in its new version"
    fi
    cmp -s "$copy" "$REPO_ROOT/install.sh" || fail "update did not replace the installed copy"
    [ -x "$copy" ] || fail "the installed copy cannot be run"
    [ ! -e "$copy.tmp" ] || fail "update left a temporary copy"
}

test_target_changes_are_refused() {
    local install_dir="$TMP_ROOT/install-target-change" shim_dir="$TMP_ROOT/shim-target-change" pair from to

    make_host_shim "$shim_dir"
    for pair in 'compose podman' 'compose bare' 'podman compose' 'podman bare' 'bare podman' 'bare swarm'; do
        from=${pair% *}
        to=${pair#* }
        rm -rf "$install_dir"
        run_installer install --path "$install_dir" --target "$from" --no-deploy >"$TMP_ROOT/target-change.log" 2>&1 \
            || fail "install with --target $from --no-deploy failed"
        assert_host_rejected "cannot change that to $to" "$shim_dir" update --path "$install_dir" --target "$to"
    done

    for to in podman bare; do
        rm -rf "$install_dir"
        run_installer install --path "$install_dir" --target "$to" --no-deploy >"$TMP_ROOT/target-change.log" 2>&1 \
            || fail "install with --target $to --no-deploy failed"
        printf 'HA_ENABLED=true\n' >>"$install_dir/.env"
        assert_host_rejected 'HA_ENABLED=true needs --target compose or swarm' "$shim_dir" update --path "$install_dir"
    done
}

make_archive
test_postgres_image_matches_compose_files
test_fresh_install
test_resolves_the_commit_of_a_ref
test_data_dir_fresh_install
test_data_dir_must_work_for_containers
test_summary_shows_host_address
test_data_dir_ignores_exported_data_dir
test_data_dir_rejected_on_existing_install
test_data_dir_rejects_unusable_paths
test_update_preserves_env
test_auto_detects_existing_install_as_update
test_upgrade_alias
test_current_follows_updates
test_env_values_are_data
test_update_generates_missing_logins
test_file_modes
test_missing_requirement_reports_os_package_command
test_legacy_env_migration
test_prebuilt_pulls_instead_of_building
test_slow_steps_show_a_spinner
test_health_check_uses_versioned_api_endpoint
test_enable_xdp_install
test_staged_xdp_warns_on_unsupported_docker
test_enable_xdp_update_keeps_settings
test_enable_xdp_rejects_unsupported_hosts
test_outdated_installer_is_reported
test_update_from_the_installed_copy
test_podman_lifecycle
test_bare_lifecycle
test_podman_and_bare_check_the_host
test_target_changes_are_refused
test_missing_prebuilt_falls_back_to_build
test_build_local_forces_build
test_swarm_prebuilt_deploys_ghcr_refs
test_swarm_replicas_come_from_env
test_swarm_rollback_is_reported
test_skip_build_pins_previous_commit_tag
test_update_removes_unused_corex_images
test_podman_update_removes_unused_corex_images
test_swarm_update_removes_unused_corex_images
test_compose_uninstall_removes_installation
test_uninstall_confirmation_prompt
test_swarm_uninstall_removes_stack_and_volumes
test_uninstall_removes_external_data_dir
test_uninstall_finishes_when_data_dir_is_a_mount_point
test_uninstall_rejects_unsafe_data_dir
test_uninstall_rejects_symlinked_data_dir
test_uninstall_rejects_symlinked_data_parent
test_uninstall_rejects_no_deploy
test_uninstall_missing_installation_is_noop

printf 'install.sh structural tests passed\n'
