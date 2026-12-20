#!/usr/bin/env bash
# coreX Manager on-host installer/updater.
#
# This script is intentionally distributed as a file to inspect and run:
#   curl -fsSL https://raw.githubusercontent.com/ne4u/corex-plat/main/install.sh -o corex-install.sh
#   chmod +x corex-install.sh
#   sudo ./corex-install.sh install --target compose
#
# It is not designed to be piped directly into a shell.

set -euo pipefail
IFS=$'\n\t'

REPO="ne4u/corex-plat"
DEFAULT_INSTALL_DIR="/opt/corex_manager"
STATE_FILENAME=".corex-install-state"

COMMAND=""
TARGET=""
INSTALL_DIR="${COREX_INSTALL_DIR:-$DEFAULT_INSTALL_DIR}"
REF="${COREX_REF:-main}"
STACK_NAME="corex"
STACK_NAME_SET=0
REGISTRY=""
IMAGE_TAG=""
IMAGE_REGISTRY="${COREX_IMAGE_REGISTRY:-ghcr.io/ne4u}"
# Normalize: a trailing slash would produce double slashes in image refs.
IMAGE_REGISTRY="${IMAGE_REGISTRY%/}"
PREBUILT_IMAGE_NAMES=(corex-plat-api corex-plat-angie corex-plat-policy-agent corex-plat-frontend corex-plat-mcp-gateway-rs corex-plat-mcp-server)
KEEP_RELEASES=5
# Must match the postgres image in docker-compose.yml and docker-swarm.yml.
POSTGRES_IMAGE="postgres:19-alpine"
POSTGRES_MAJOR="${POSTGRES_IMAGE#postgres:}"
POSTGRES_MAJOR="${POSTGRES_MAJOR%%-*}"
# Written to $DATA_DIR/postgresql once a restore has finished; initdb writes
# PG_VERSION long before that, so PG_VERSION alone does not mean migrated.
POSTGRES_MIGRATION_MARKER=".corex-pg${POSTGRES_MAJOR}-migrated"
PG_MIGRATION_CONTAINER=""
PG_MIGRATION_NEW_MOUNT=""
BACKUP_DIR=""
SKIP_BUILD=0
BUILD_LOCAL=0
NO_CACHE=0
SKIP_BACKUP=0
SKIP_HEALTH_CHECK=0
NO_DEPLOY=0
ALLOW_LOCAL_MULTI_NODE=0
ASSUME_YES=0

log() {
    printf '%s\n' "$*"
}

warn() {
    printf 'Warning: %s\n' "$*" >&2
}

die() {
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

usage() {
    cat <<'EOF'
coreX Manager installer/updater

Usage:
  ./corex-install.sh [install|update|upgrade|status|uninstall] [options]

Commands:
  install   Install a new environment (default when none exists)
  update    Update an existing environment (default when one exists)
  upgrade   Alias for update
  status    Show installer state and deployment status
  uninstall Remove the deployment, persistent data, and installation root

Options:
  --target compose|swarm   Deployment target (default: compose; updates reuse state)
  --path DIR               Installation root (default: /opt/corex_manager)
  --ref REF                Git branch, tag, or commit (default: main)
  --stack-name NAME        Docker Swarm stack name (default: corex)
  --registry REGISTRY      Push Swarm images to your own registry (forces local build)
  --image-tag TAG          Override the image tag (default: 12-char short commit SHA)
  --keep-releases N        Number of prior release trees to retain (default: 5)
  --build-local            Always build images locally, even when prebuilt images exist
  --skip-build             Do not rebuild local images; only redeploy staged source
  --no-cache               Disable Docker build cache (slower; refreshes OS packages)
  --skip-backup            Skip pre-update configuration/database backup
  --skip-health-check      Do not wait for the API health endpoint
  --no-deploy              Stage files and environment only; do not run Docker commands
  --allow-local-multi-node Allow local images in a multi-node Swarm (not recommended)
  --yes                    Skip the uninstall confirmation prompt (destructive)
  -h, --help               Show this help

Environment overrides:
  COREX_INSTALL_DIR        Same as --path
  COREX_REF                Same as --ref
  COREX_COMMIT             Use an explicit commit SHA (advanced/testing)
  COREX_ARCHIVE_URL        Use an explicit source archive URL (advanced/testing)
  COREX_IMAGE_REGISTRY     Registry namespace for prebuilt images (default: ghcr.io/ne4u)

Image builds:
  CI publishes multi-arch (amd64+arm64) images for every commit on main. The
  installer pins the resolved commit's short SHA and pulls those prebuilt
  images instead of building locally. When no prebuilt image exists for the
  target commit (e.g. a pull request ref), it falls back to a local build.

Examples:
  sudo ./corex-install.sh install --target compose
  sudo ./corex-install.sh install --target swarm --registry registry.example.com
  sudo ./corex-install.sh update
  sudo ./corex-install.sh upgrade --no-cache
  sudo ./corex-install.sh uninstall
  sudo ./corex-install.sh uninstall --yes
EOF
}

need_arg() {
    [ "$#" -ge 2 ] || die "missing value for $1"
}

is_true() {
    case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in
        1|true|yes|on) return 0 ;;
        *) return 1 ;;
    esac
}

require_cmd() {
    command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}


detect_os() {
    OS_KERNEL=$(uname -s 2>/dev/null || printf 'unknown')
    OS_ID=unknown
    OS_ID_LIKE=""
    OS_PRETTY_NAME="$OS_KERNEL"

    if [ -r /etc/os-release ]; then
        while IFS='=' read -r key value; do
            value=${value%\"}
            value=${value#\"}
            case "$key" in
                ID) OS_ID=$value ;;
                ID_LIKE) OS_ID_LIKE=$value ;;
                PRETTY_NAME) OS_PRETTY_NAME=$value ;;
            esac
        done </etc/os-release
    elif [ "$OS_KERNEL" = "Darwin" ]; then
        OS_ID=macos
        OS_PRETTY_NAME="macOS"
    fi
}

detect_package_manager() {
    if command -v apt-get >/dev/null 2>&1; then printf 'apt'; return; fi
    if command -v dnf >/dev/null 2>&1; then printf 'dnf'; return; fi
    if command -v yum >/dev/null 2>&1; then printf 'yum'; return; fi
    if command -v apk >/dev/null 2>&1; then printf 'apk'; return; fi
    if command -v pacman >/dev/null 2>&1; then printf 'pacman'; return; fi
    if command -v zypper >/dev/null 2>&1; then printf 'zypper'; return; fi
    if command -v brew >/dev/null 2>&1; then printf 'brew'; return; fi

    case " $OS_ID $OS_ID_LIKE " in
        *" debian "*|*" ubuntu "*) printf 'apt' ;;
        *" fedora "*|*" rhel "*|*" centos "*) printf 'dnf' ;;
        *" alpine "*) printf 'apk' ;;
        *" arch "*) printf 'pacman' ;;
        *" suse "*|*" opensuse "*) printf 'zypper' ;;
        *" macos "*) printf 'brew' ;;
        *) printf 'unknown' ;;
    esac
}

append_package() {
    case " $PACKAGES " in
        *" $1 "*) ;;
        *) PACKAGES="${PACKAGES:+$PACKAGES }$1" ;;
    esac
}

packages_for_missing() {
    local pm="$1" cmd
    shift
    PACKAGES=""
    for cmd in "$@"; do
        case "$pm:$cmd" in
            apt:awk) append_package gawk ;;
            apt:docker) append_package docker.io ;;
            apt:docker-compose-plugin)
                if [ "$OS_ID" = "debian" ]; then
                    append_package docker-compose
                else
                    append_package docker-compose-v2
                fi
                ;;
            dnf:awk|yum:awk) append_package gawk ;;
            dnf:docker-compose-plugin|yum:docker-compose-plugin) append_package docker-compose ;;
            apk:awk) append_package gawk ;;
            apk:docker-compose-plugin) append_package docker-cli-compose ;;
            pacman:awk) append_package gawk ;;
            pacman:docker-compose-plugin) append_package docker-compose ;;
            zypper:awk) append_package gawk ;;
            zypper:docker-compose-plugin) append_package docker-compose ;;
            brew:awk) append_package gawk ;;
            brew:docker-compose-plugin) append_package docker-compose ;;
            *) append_package "$cmd" ;;
        esac
    done
    printf '%s' "$PACKAGES"
}

print_missing_requirements() {
    local pm packages missing_text="" item
    for item in "$@"; do
        missing_text="${missing_text:+$missing_text }$item"
    done
    detect_os
    pm=$(detect_package_manager)
    packages=$(packages_for_missing "$pm" "$@")

    printf 'Error: missing required prerequisite(s): %s\n' "$missing_text" >&2
    printf 'Detected OS: %s' "$OS_PRETTY_NAME" >&2
    [ "$OS_ID" = "unknown" ] || printf ' (%s)' "$OS_ID" >&2
    printf '\n' >&2

    case "$pm" in
        apt)
            printf 'Install missing OS packages with:\n' >&2
            printf '  sudo apt-get update\n' >&2
            printf '  sudo apt-get install -y %s\n' "$packages" >&2
            ;;
        dnf)
            printf 'Install missing OS packages with:\n  sudo dnf install -y %s\n' "$packages" >&2 ;;
        yum)
            printf 'Install missing OS packages with:\n  sudo yum install -y %s\n' "$packages" >&2 ;;
        apk)
            printf 'Install missing OS packages with:\n  sudo apk add %s\n' "$packages" >&2 ;;
        pacman)
            printf 'Install missing OS packages with:\n  sudo pacman -Sy --needed %s\n' "$packages" >&2 ;;
        zypper)
            printf 'Install missing OS packages with:\n  sudo zypper refresh\n' >&2
            printf '  sudo zypper install -y %s\n' "$packages" >&2
            ;;
        brew)
            printf 'Install missing packages with:\n  brew install %s\n' "$packages" >&2
            ;;
        *)
            printf 'No supported package manager was detected. Install these commands with your OS package manager: %s\n' "$missing_text" >&2
            ;;
    esac

    case " $missing_text " in
        *" docker "*|*" docker-compose-plugin "*)
            if [ "$OS_ID" = "macos" ]; then
                printf 'Note: Docker Desktop or another Docker daemon must also be installed and running.\n' >&2
            else
                printf 'Note: distro Docker packages vary by release. For production Linux hosts, Docker CE and the Compose plugin from the official Docker repository are recommended.\n' >&2
            fi
            ;;
    esac
    exit 1
}

check_required_commands() {
    local missing=() cmd
    for cmd in curl tar sed awk; do
        command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
    done

    if [ "$NO_DEPLOY" -eq 0 ]; then
        command -v docker >/dev/null 2>&1 || missing+=(docker)
        if [ "$COMMAND" = "update" ] && [ "$SKIP_BACKUP" -eq 0 ]; then
            command -v gzip >/dev/null 2>&1 || missing+=(gzip)
        fi
        if [ "$TARGET" = "compose" ]; then
            if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
                missing+=(docker-compose-plugin)
            fi
        fi
    fi

    [ "${#missing[@]}" -eq 0 ] || print_missing_requirements "${missing[@]}"
}

installer_installation_present() {
    [ -f "$INSTALL_DIR/$STATE_FILENAME" ] && return 0
    [ -f "$INSTALL_DIR/.env" ] && return 0
    [ -L "$INSTALL_DIR/current" ] && return 0
    local release
    for release in "$INSTALL_DIR"/releases/*; do
        [ -d "$release" ] && return 0
    done
    return 1
}

random_hex() {
    local bytes="${1:-32}"
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex "$bytes"
    else
        od -An -N"$bytes" -tx1 /dev/urandom | tr -d ' \n'
    fi
}

# Render a value for dotenv syntax. Simple values stay unquoted; values with
# spaces or shell/dotenv metacharacters are double-quoted and escaped.
env_quote() {
    case "$1" in
        ""|*[!A-Za-z0-9_./:@%+=,-]*)
            printf '"'
            printf '%s' "$1" | sed 's/["\\$`]/\\&/g'
            printf '"'
            ;;
        *)
            printf '%s' "$1"
            ;;
    esac
}

env_get() {
    local key="$1" file="$2" value
    [ -f "$file" ] || return 0
    # Use awk rather than shell sourcing so untrusted env contents are never executed.
    value=$(awk -v key="$key" '
        $0 ~ ("^[[:space:]]*" key "=") {
            line=$0
            sub("^[[:space:]]*" key "=", "", line)
            sub(/[[:space:]]+#.*/, "", line)
            value=line
        }
        END {
            if ((substr(value, 1, 1) == "\"" && substr(value, length(value), 1) == "\"") ||
                (substr(value, 1, 1) == "'\''" && substr(value, length(value), 1) == "'\''")) {
                value=substr(value, 2, length(value)-2)
            }
            print value
        }
    ' "$file" 2>/dev/null)
    printf '%s' "$value"
}

env_has_key() {
    local key="$1" file="$2"
    [ -f "$file" ] || return 1
    awk -v key="$key" '$0 ~ ("^[[:space:]]*" key "=") { found=1 } END { exit(found ? 0 : 1) }' "$file"
}

set_env() {
    local key="$1" value="$2" file="$3" formatted tmp
    formatted=$(env_quote "$value")
    tmp=$(mktemp "${file}.XXXXXX")
    awk -v key="$key" -v formatted="$formatted" '
        $0 ~ ("^[[:space:]]*" key "=") {
            if (!done) {
                match($0, /^[[:space:]]*/)
                indent=substr($0, RSTART, RLENGTH)
                print indent key "=" formatted
                done=1
            }
            next
        }
        { print }
        END { if (!done) print key "=" formatted }
    ' "$file" >"$tmp"
    cat "$tmp" >"$file"
    rm -f "$tmp"
}

append_missing_env_keys() {
    local example="$1" env_file="$2" tmp_missing key line added=0
    tmp_missing=$(mktemp "${env_file}.missing.XXXXXX")
    : >"$tmp_missing"

    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in
            ''|\#*) continue ;;
        esac
        key=$(printf '%s\n' "$line" | sed -n -E 's/^[[:space:]]*([A-Za-z_][A-Za-z0-9_]*)=.*/\1/p')
        [ -n "$key" ] || continue
        if ! env_has_key "$key" "$env_file"; then
            printf '%s\n' "$line" >>"$tmp_missing"
            added=1
        fi
    done <"$example"

    if [ "$added" -eq 1 ]; then
        {
            printf '\n# Added by corex installer update (%s)\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
            cat "$tmp_missing"
        } >>"$env_file"
    fi
    rm -f "$tmp_missing"
}

# Carry values forward across .env.example key renames so upgraded
# installations keep customized settings. Runs before append_missing_env_keys
# so a migrated key is not re-added with the example default.
migrate_renamed_env_keys() {
    local env_file="$1" pair old new value
    for pair in \
        CORAZA_HA_REPLICAS:AGENT_HA_REPLICAS \
        SWARM_HAPROXY_IMAGE:SWARM_ANGIE_IMAGE \
        SWARM_HAPROXY_REPLICAS:SWARM_ANGIE_REPLICAS \
        SWARM_CORAZA_REPLICAS:SWARM_AGENT_REPLICAS
    do
        old="${pair%%:*}"
        new="${pair##*:}"
        value=$(env_get "$old" "$env_file")
        if [ -n "$value" ] && ! env_has_key "$new" "$env_file"; then
            set_env "$new" "$value" "$env_file"
            log "Migrated $old -> $new in $env_file"
        fi
    done
}

state_get() {
    env_get "$1" "$2"
}

write_state() {
    local state_file="$1" tmp
    tmp=$(mktemp "${state_file}.XXXXXX")
    cat >"$tmp" <<EOF
TARGET=$(env_quote "$TARGET")
REF=$(env_quote "$REF")
COMMIT=$(env_quote "$COMMIT")
STACK_NAME=$(env_quote "$STACK_NAME")
RELEASE=$(env_quote "$RELEASE_DIR")
UPDATED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
EOF
    chmod 600 "$tmp" 2>/dev/null || true
    mv "$tmp" "$state_file"
}

url_encode() {
    local input="$1" i c
    for ((i = 0; i < ${#input}; i++)); do
        c="${input:i:1}"
        case "$c" in
            [A-Za-z0-9._~-]) printf '%s' "$c" ;;
            *) printf '%%%02X' "'$c" ;;
        esac
    done
}

resolve_commit() {
    local encoded api response sha
    if [ -n "${COREX_COMMIT:-}" ]; then
        sha="$COREX_COMMIT"
    elif [[ "$REF" =~ ^[0-9a-fA-F]{40}$ ]]; then
        sha="$REF"
    else
        encoded=$(url_encode "$REF")
        api="https://api.github.com/repos/${REPO}/commits/${encoded}"
        response=$(curl -fsSL --retry 3 --retry-delay 2 -H 'Accept: application/vnd.github+json' "$api") \
            || die "unable to resolve ref '$REF' from $REPO"
        sha=$(printf '%s\n' "$response" | awk -F'"' '/"sha"/ { print $4; exit }')
    fi

    [[ "$sha" =~ ^[0-9a-fA-F]{40}$ ]] || die "resolved commit is invalid: '$sha'"
    printf '%s' "$(printf '%s' "$sha" | tr '[:upper:]' '[:lower:]')"
}

prepare_install_root() {
    mkdir -p "$INSTALL_DIR" "$INSTALL_DIR/data" "$INSTALL_DIR/backups" "$INSTALL_DIR/releases" \
        || die "unable to create installation directories under $INSTALL_DIR"
}

extract_source_archive() {
    local archive_url="$1" tmp_dir archive first_dir

    tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/corex-install.XXXXXX")
    EXTRACT_TMP_DIR="$tmp_dir"
    archive="$tmp_dir/source.tar.gz"
    mkdir -p "$tmp_dir/extract"

    log "Downloading source archive..."
    curl -fsSL --retry 3 --retry-delay 2 -o "$archive" "$archive_url" \
        || die "failed to download source archive: $archive_url"
    tar -xzf "$archive" -C "$tmp_dir/extract" \
        || die "downloaded source archive is not a valid tar.gz"

    if [ -f "$tmp_dir/extract/docker-compose.yml" ]; then
        SOURCE_ROOT="$tmp_dir/extract"
    else
        first_dir=$(find "$tmp_dir/extract" -mindepth 1 -maxdepth 1 -type d | head -n 1)
        [ -n "$first_dir" ] || die "source archive did not contain a source directory"
        SOURCE_ROOT="$first_dir"
    fi

    [ -f "$SOURCE_ROOT/docker-compose.yml" ] || die "source archive is missing docker-compose.yml"
    [ -f "$SOURCE_ROOT/.env.example" ] || die "source archive is missing .env.example"
    [ -f "$SOURCE_ROOT/install.sh" ] || die "source archive is missing install.sh"
}

stage_release() {
    local timestamp short_sha release_name attempt
    timestamp=$(date -u +%Y%m%d%H%M%S)
    short_sha=$(printf '%s' "$COMMIT" | cut -c1-12)
    release_name="${timestamp}-${short_sha}"
    RELEASE_DIR="$INSTALL_DIR/releases/$release_name"

    # Multiple rapid updates to the same commit can occur within one second.
    # Keep releases immutable and unique by adding a numeric suffix on collision.
    attempt=2
    while [ -e "$RELEASE_DIR" ]; do
        release_name="${timestamp}-${short_sha}-${attempt}"
        RELEASE_DIR="$INSTALL_DIR/releases/$release_name"
        attempt=$((attempt + 1))
    done
    mkdir -p "$RELEASE_DIR" || die "unable to create $RELEASE_DIR"

    log "Staging release $release_name..."
    (cd "$SOURCE_ROOT" && tar -cf - .) | (cd "$RELEASE_DIR" && tar -xf -) \
        || die "failed to stage release source tree"

    rm -f "$RELEASE_DIR/.env"
    ln -s "$INSTALL_DIR/.env" "$RELEASE_DIR/.env" \
        || die "unable to link release .env to $INSTALL_DIR/.env"
}

provided_env_value() {
    printenv "$1" 2>/dev/null || true
}

create_or_update_env() {
    local example="$RELEASE_DIR/.env.example" env_file="$INSTALL_DIR/.env" key value provided
    local admin_generated=0

    if [ ! -f "$env_file" ]; then
        log "Creating initial .env file..."
        cp "$example" "$env_file" || die "unable to create initial .env at $env_file"
        chmod 600 "$env_file" 2>/dev/null || true

        for key in \
            SECRET_KEY POSTGRES_PASSWORD VALKEY_PASSWORD DATAPLANE_API_PASSWORD \
            CAP_ADMIN_KEY MCP_SECRETS_KEY MCP_ADMIN_TOKEN COREX_MCP_TOKEN MCP_SERVICE_TOKEN VECTOR_SECRETS_KEY
        do
            provided=$(provided_env_value "$key")
            if [ -n "$provided" ]; then
                value="$provided"
            else
                value=$(random_hex 32)
            fi
            set_env "$key" "$value" "$env_file"
        done

        # PostgreSQL has explicit operational defaults; make them visible in the
        # generated env rather than relying on compose-file fallbacks.
        if [ -z "$(env_get POSTGRES_DB "$env_file")" ]; then
            set_env POSTGRES_DB "${POSTGRES_DB:-haproxy_manager}" "$env_file"
        fi
        if [ -z "$(env_get POSTGRES_USER "$env_file")" ]; then
            set_env POSTGRES_USER "${POSTGRES_USER:-haproxy}" "$env_file"
        fi

        provided=$(provided_env_value ADMIN_PASSWORD)
        if [ -n "$provided" ]; then
            set_env ADMIN_PASSWORD "$provided" "$env_file"
        elif [ -z "$(env_get ADMIN_PASSWORD "$env_file")" ]; then
            value=$(random_hex 24)
            set_env ADMIN_PASSWORD "$value" "$env_file"
            local old_umask
            old_umask=$(umask)
            umask 077
            printf '%s\n' "$value" >"$INSTALL_DIR/initial-admin-password"
            chmod 600 "$INSTALL_DIR/initial-admin-password" 2>/dev/null || true
            umask "$old_umask"
            admin_generated=1
        fi

        if [ "$admin_generated" -eq 1 ]; then
            log "Generated initial admin password in $INSTALL_DIR/initial-admin-password"
        fi
    else
        log "Using existing .env file; existing secrets and values will be preserved."
        migrate_renamed_env_keys "$env_file"
        append_missing_env_keys "$example" "$env_file"

        # Shared secrets introduced by upgrades should not remain empty. In
        # particular, MCP_SECRETS_KEY gates bundle authentication and the MCP
        # server's self-registration, while blank compose-required tokens make
        # docker fail before the stack can start.
        for key in MCP_SECRETS_KEY MCP_ADMIN_TOKEN COREX_MCP_TOKEN MCP_SERVICE_TOKEN; do
            if [ -z "$(env_get "$key" "$env_file")" ]; then
                provided=$(provided_env_value "$key")
                if [ -n "$provided" ]; then
                    value="$provided"
                else
                    value=$(random_hex 32)
                fi
                set_env "$key" "$value" "$env_file"
                log "Generated missing $key in $env_file"
            fi
        done
    fi

    normalize_data_dir
    warn_insecure_defaults
}

resolve_data_dir_path() {
    local current="$1" target

    if [ -z "$current" ]; then
        target="$INSTALL_DIR/data"
    else
        case "$current" in
            /*) target="$current" ;;
            ./*) target="$INSTALL_DIR/${current#./}" ;;
            *) target="$INSTALL_DIR/$current" ;;
        esac
    fi

    # Remove duplicate slashes and any trailing slash except for root.
    target=$(printf '%s' "$target" | sed 's#//*#/#g; s#/$##')
    [ -n "$target" ] || target="/"
    printf '%s' "$target"
}

normalize_data_dir() {
    local env_file="$INSTALL_DIR/.env" current target
    current=$(env_get DATA_DIR "$env_file")
    target=$(resolve_data_dir_path "$current")

    if [ "$current" != "$target" ]; then
        set_env DATA_DIR "$target" "$env_file"
    fi
    mkdir -p "$target" "$target/angie" "$target/certs" "$target/postgresql" "$target/valkey" \
        || die "unable to create persistent data directories under $target"
}

warn_insecure_defaults() {
    local env_file="$INSTALL_DIR/.env" value key
    for key in SECRET_KEY VALKEY_PASSWORD REMOTE_NODE_API_PASSWORD CAP_ADMIN_KEY; do
        value=$(env_get "$key" "$env_file")
        if [ -z "$value" ]; then
            warn "$key is empty in $env_file; review SECURITY.md before exposing this deployment"
        fi
    done

    value=$(env_get POSTGRES_PASSWORD "$env_file")
    if [ -z "$value" ] || [ "$value" = "haproxy" ]; then
        warn "POSTGRES_PASSWORD is empty or the compose default; existing databases are not changed automatically"
    fi
}

set_compose_files() {
    local ha_enabled
    COMPOSE_FILES=(-f docker-compose.yml)
    ha_enabled=$(env_get HA_ENABLED "$INSTALL_DIR/.env")
    if is_true "$ha_enabled"; then
        COMPOSE_FILES+=( -f docker-compose.ha.yml )
    fi
}

current_project_dir() {
    if [ -f "$INSTALL_DIR/current/docker-compose.yml" ]; then
        printf '%s' "$INSTALL_DIR/current"
    elif [ -f "$INSTALL_DIR/docker-compose.yml" ]; then
        printf '%s' "$INSTALL_DIR"
    fi
}

perform_backup() {
    local backup_dir project_dir cid postgres_cid dump_file
    [ "$COMMAND" = "update" ] || return 0
    [ "$SKIP_BACKUP" -eq 0 ] || {
        warn "skipping pre-update backup because --skip-backup was supplied"
        return 0
    }

    backup_dir="$INSTALL_DIR/backups/$(date -u +%Y%m%d%H%M%S)"
    mkdir -p "$backup_dir" || die "unable to create backup directory $backup_dir"
    BACKUP_DIR="$backup_dir"
    cp "$INSTALL_DIR/.env" "$backup_dir/.env" 2>/dev/null || true
    [ ! -f "$INSTALL_DIR/$STATE_FILENAME" ] || cp "$INSTALL_DIR/$STATE_FILENAME" "$backup_dir/$STATE_FILENAME"

    if [ "$TARGET" = "compose" ]; then
        project_dir=$(current_project_dir)
        if [ -n "$project_dir" ]; then
            postgres_cid=$(compose_env "$project_dir" ps -q postgres 2>/dev/null | head -n 1 || true)
            if [ -n "$postgres_cid" ]; then
                require_cmd gzip
                dump_file="$backup_dir/postgres.sql.gz"
                log "Creating PostgreSQL backup at $dump_file..."
                # shellcheck disable=SC2016
                if ! compose_env "$project_dir" exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB"' | gzip >"$dump_file"; then
                    die "PostgreSQL backup failed; rerun with --skip-backup to update anyway"
                fi
            else
                warn "postgres container is not running locally; skipping database dump"
            fi
        else
            warn "no existing compose project found; skipping database dump"
        fi
    elif [ "$TARGET" = "swarm" ]; then
        cid=$(docker ps --filter "name=${STACK_NAME}_postgres" --format '{{.ID}}' 2>/dev/null | head -n 1)
        if [ -n "$cid" ]; then
            require_cmd gzip
            dump_file="$backup_dir/postgres.sql.gz"
            log "Creating PostgreSQL backup at $dump_file..."
            if ! docker exec "$cid" sh -c 'pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB"' | gzip >"$dump_file"; then
                die "PostgreSQL backup failed; rerun with --skip-backup to update anyway"
            fi
        else
            warn "no local postgres Swarm task found; skipping database dump"
        fi
    fi
}

# Print the PG_VERSION of the cluster in DIR, or nothing when DIR holds none.
# Cluster directories are mode 700 and owned by the image's postgres user, so
# a non-root installer falls back to reading the file through a container.
postgres_data_version() {
    local dir="$1" parent base
    if [ -r "$dir/PG_VERSION" ]; then
        tr -d '[:space:]' <"$dir/PG_VERSION"
        return 0
    fi
    parent=$(dirname "$dir")
    base=$(basename "$dir")
    [ -d "$parent" ] || return 0
    if [ -d "$dir" ] && [ -x "$dir" ] && [ ! -e "$dir/PG_VERSION" ]; then
        return 0
    fi
    docker run --rm --entrypoint cat -v "$parent:/pgparent:ro" "$POSTGRES_IMAGE" "/pgparent/$base/PG_VERSION" 2>/dev/null \
        | tr -d '[:space:]' || true
}

# A container must not keep the legacy cluster open while a temporary server
# reads it: separate PID/IPC namespaces defeat PostgreSQL's postmaster.pid lock.
postgres_dir_in_use() {
    local dir="$1" ids sources
    ids=$(docker ps -q 2>/dev/null || true)
    [ -n "$ids" ] || return 1
    # shellcheck disable=SC2086
    sources=$(docker inspect --format '{{range .Mounts}}{{println .Source}}{{end}}' $ids 2>/dev/null || true)
    grep -Fxq -- "$dir" <<<"$sources"
}

pg_migration_wait_ready() {
    local name="$1" attempt=0
    while [ "$attempt" -lt 90 ]; do
        # TCP, not the socket: during first init the entrypoint runs a
        # socket-only temporary server that would look ready too early.
        if docker exec "$name" pg_isready -q -h 127.0.0.1 >/dev/null 2>&1; then
            return 0
        fi
        if [ "$(docker inspect --format '{{.State.Running}}' "$name" 2>/dev/null)" = "false" ]; then
            docker logs --tail 50 "$name" >&2 2>&1 || true
            return 1
        fi
        attempt=$((attempt + 1))
        sleep 2
    done
    return 1
}

pg_migration_stop_container() {
    [ -n "$PG_MIGRATION_CONTAINER" ] || return 0
    docker stop -t 120 "$PG_MIGRATION_CONTAINER" >/dev/null && docker rm "$PG_MIGRATION_CONTAINER" >/dev/null \
        || return 1
    PG_MIGRATION_CONTAINER=""
}

# Runs from the EXIT trap so a failed migration never leaves a temporary
# server running or a half-restored cluster that the next start would trust.
pg_migration_cleanup() {
    if [ -n "$PG_MIGRATION_CONTAINER" ]; then
        docker rm -f "$PG_MIGRATION_CONTAINER" >/dev/null 2>&1 || true
        PG_MIGRATION_CONTAINER=""
    fi
    if [ -n "$PG_MIGRATION_NEW_MOUNT" ]; then
        pg_migration_remove_new_cluster "$PG_MIGRATION_NEW_MOUNT" \
            || warn "unable to remove incomplete PostgreSQL $POSTGRES_MAJOR cluster at $PG_MIGRATION_NEW_MOUNT/$POSTGRES_MAJOR; delete it before retrying"
        PG_MIGRATION_NEW_MOUNT=""
    fi
}

# The cluster files are owned by the image's postgres user, so remove them
# from inside a container.
pg_migration_remove_new_cluster() {
    docker run --rm --entrypoint rm -v "$1:/var/lib/postgresql" "$POSTGRES_IMAGE" \
        -rf "/var/lib/postgresql/$POSTGRES_MAJOR" >/dev/null 2>&1
}

pg_migration_fail() {
    local previous_commit
    previous_commit=$(state_get COMMIT "$INSTALL_DIR/$STATE_FILENAME")
    printf 'Error: %s\n' "$1" >&2
    printf 'The previous PostgreSQL data directory was not modified and coreX services are stopped.\n' >&2
    printf 'Fix the cause and rerun the update, or restore the previous release with:\n' >&2
    printf '  %s update --ref %s\n' "$INSTALL_DIR/corex-install.sh" "${previous_commit:-<previous commit>}" >&2
    exit 1
}

pg_migration_stop_stack() {
    local project_dir stacks
    if [ "$TARGET" = "compose" ]; then
        project_dir=$(current_project_dir)
        [ -n "$project_dir" ] || return 0
        log "Stopping Docker Compose services..."
        compose_env "$project_dir" stop || pg_migration_fail "docker compose stop failed"
    else
        stacks=$(docker stack ls --format '{{.Name}}' 2>/dev/null || true)
        grep -Fxq -- "$STACK_NAME" <<<"$stacks" || return 0
        log "Removing Swarm stack '$STACK_NAME' for the database migration..."
        docker stack rm "$STACK_NAME" >/dev/null || pg_migration_fail "docker stack rm failed"
        swarm_wait_removed || pg_migration_fail "timed out waiting for Swarm stack '$STACK_NAME' to stop"
    fi
}

# Without local legacy data, a Swarm postgres service still on an older image
# means its data lives on another node; deploying would start an empty cluster.
swarm_assert_postgres_data_local() {
    local data_dir="$1" image
    [ "$TARGET" = "swarm" ] || return 0
    image=$(docker service inspect --format '{{.Spec.TaskTemplate.ContainerSpec.Image}}' "${STACK_NAME}_postgres" 2>/dev/null || true)
    [ -n "$image" ] || return 0
    case "$image" in
        "$POSTGRES_IMAGE"|"$POSTGRES_IMAGE"@*) return 0 ;;
    esac
    die "Swarm service ${STACK_NAME}_postgres runs $image, but no PostgreSQL data was found in $data_dir/postgres on this node; migrate it manually as described in deploy.md before updating"
}

# PostgreSQL cannot open a data directory from an older major version. Move
# the legacy cluster in $DATA_DIR/postgres into a fresh $POSTGRES_MAJOR cluster
# in $DATA_DIR/postgresql with a logical dump and restore, leaving the legacy
# directory untouched for rollback.
migrate_postgres_major() {
    local data_dir legacy_dir new_mount marker legacy_version new_version dump_file db user password
    data_dir=$(resolve_data_dir_path "$(env_get DATA_DIR "$INSTALL_DIR/.env")")
    legacy_dir="$data_dir/postgres"
    new_mount="$data_dir/postgresql"
    marker="$new_mount/$POSTGRES_MIGRATION_MARKER"

    new_version=$(postgres_data_version "$new_mount/$POSTGRES_MAJOR/docker")
    legacy_version=$(postgres_data_version "$legacy_dir")
    if [ -z "$legacy_version" ]; then
        [ -n "$new_version" ] || swarm_assert_postgres_data_local "$data_dir"
        return 0
    fi
    [ ! -e "$marker" ] || return 0

    [ "$SKIP_BACKUP" -eq 0 ] \
        || die "PostgreSQL $legacy_version data in $legacy_dir must be migrated to PostgreSQL $POSTGRES_MAJOR with a database dump; rerun without --skip-backup"
    require_cmd gzip

    db=$(env_get POSTGRES_DB "$INSTALL_DIR/.env")
    user=$(env_get POSTGRES_USER "$INSTALL_DIR/.env")
    password=$(env_get POSTGRES_PASSWORD "$INSTALL_DIR/.env")
    db=${db:-haproxy_manager}
    user=${user:-haproxy}
    password=${password:-haproxy}

    if [ -z "$BACKUP_DIR" ]; then
        BACKUP_DIR="$INSTALL_DIR/backups/$(date -u +%Y%m%d%H%M%S)"
        mkdir -p "$BACKUP_DIR" || die "unable to create backup directory $BACKUP_DIR"
    fi
    dump_file="$BACKUP_DIR/postgres-${legacy_version}-to-${POSTGRES_MAJOR}.sql.gz"

    log "Migrating PostgreSQL $legacy_version data to PostgreSQL $POSTGRES_MAJOR; coreX will be offline until the update finishes."
    pg_migration_stop_stack
    if postgres_dir_in_use "$legacy_dir"; then
        pg_migration_fail "a running container still mounts $legacy_dir; stop it and rerun the update"
    fi
    if [ -n "$new_version" ]; then
        if postgres_dir_in_use "$new_mount"; then
            pg_migration_fail "a running container still mounts $new_mount; stop it and rerun the update"
        fi
        warn "discarding the incomplete PostgreSQL $POSTGRES_MAJOR cluster an interrupted migration left in $new_mount/$POSTGRES_MAJOR"
        pg_migration_remove_new_cluster "$new_mount" \
            || pg_migration_fail "unable to remove the incomplete PostgreSQL $POSTGRES_MAJOR cluster in $new_mount/$POSTGRES_MAJOR"
    fi

    PG_MIGRATION_CONTAINER="corex-pg-migrate-$$"
    docker rm -f "$PG_MIGRATION_CONTAINER" >/dev/null 2>&1 || true
    log "Starting temporary PostgreSQL $legacy_version server on $legacy_dir..."
    docker run -d --name "$PG_MIGRATION_CONTAINER" --network none \
        -v "$legacy_dir:/var/lib/postgresql/data" "postgres:${legacy_version}-alpine" >/dev/null \
        || pg_migration_fail "unable to start a temporary postgres:${legacy_version}-alpine container"
    pg_migration_wait_ready "$PG_MIGRATION_CONTAINER" \
        || pg_migration_fail "temporary PostgreSQL $legacy_version server did not become ready"

    log "Dumping database $db to $dump_file..."
    (umask 077 && : >"$dump_file") || pg_migration_fail "unable to create $dump_file"
    docker exec "$PG_MIGRATION_CONTAINER" pg_dump -U "$user" -d "$db" | gzip >"$dump_file" \
        || pg_migration_fail "pg_dump of $db failed"
    pg_migration_stop_container \
        || pg_migration_fail "unable to stop the temporary PostgreSQL $legacy_version server"

    mkdir -p "$new_mount" || pg_migration_fail "unable to create $new_mount"
    PG_MIGRATION_NEW_MOUNT="$new_mount"
    PG_MIGRATION_CONTAINER="corex-pg-migrate-$$"
    log "Initializing PostgreSQL $POSTGRES_MAJOR cluster in $new_mount/$POSTGRES_MAJOR/docker..."
    env POSTGRES_DB="$db" POSTGRES_USER="$user" POSTGRES_PASSWORD="$password" \
        docker run -d --name "$PG_MIGRATION_CONTAINER" --network none \
        -e POSTGRES_DB -e POSTGRES_USER -e POSTGRES_PASSWORD \
        -v "$new_mount:/var/lib/postgresql" "$POSTGRES_IMAGE" >/dev/null \
        || pg_migration_fail "unable to start a temporary $POSTGRES_IMAGE container"
    pg_migration_wait_ready "$PG_MIGRATION_CONTAINER" \
        || pg_migration_fail "temporary PostgreSQL $POSTGRES_MAJOR server did not become ready"

    log "Restoring database $db into PostgreSQL $POSTGRES_MAJOR..."
    gzip -dc "$dump_file" | docker exec -i "$PG_MIGRATION_CONTAINER" psql -X -q -v ON_ERROR_STOP=1 -U "$user" -d "$db" >/dev/null \
        || pg_migration_fail "restoring $dump_file into PostgreSQL $POSTGRES_MAJOR failed"
    pg_migration_stop_container \
        || pg_migration_fail "unable to stop the temporary PostgreSQL $POSTGRES_MAJOR server"
    printf 'from=%s at=%s\n' "$legacy_version" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$marker" \
        || pg_migration_fail "unable to write $marker"
    PG_MIGRATION_NEW_MOUNT=""

    log "PostgreSQL $POSTGRES_MAJOR migration complete. The PostgreSQL $legacy_version cluster remains in $legacy_dir;"
    log "delete it once the upgraded deployment is verified (it is needed to roll back to an earlier release)."
}

# Run docker compose in the given project directory with the image registry
# and tag pinned in the environment (shell env takes precedence over .env in
# compose interpolation), so every compose invocation resolves identical
# image references.
compose_env() {
    local project_dir="$1"
    shift
    set_compose_files
    (cd "$project_dir" && env COREX_IMAGE_REGISTRY="$IMAGE_REGISTRY" COREX_IMAGE_TAG="$IMAGE_TAG" \
        docker compose "${COMPOSE_FILES[@]}" "$@")
}

# Check whether CI published prebuilt images for the target commit. Public
# GHCR packages allow anonymous manifest inspection without docker login.
prebuilt_images_available() {
    local name
    for name in "${PREBUILT_IMAGE_NAMES[@]}"; do
        docker manifest inspect "$IMAGE_REGISTRY/$name:$IMAGE_TAG" >/dev/null 2>&1 || return 1
    done
    return 0
}

compose_validate() {
    compose_env "$RELEASE_DIR" config --quiet \
        || die "docker compose configuration validation failed"
}

compose_pull_and_build() {
    if [ "$SKIP_BUILD" -eq 1 ]; then
        log "Skipping local image build because --skip-build was supplied."
        return 0
    fi

    if [ "$USE_PREBUILT" -eq 1 ]; then
        log "Pulling prebuilt container images..."
        compose_env "$RELEASE_DIR" pull \
            || die "failed to pull prebuilt container images"
        return 0
    fi

    log "Pulling external container images..."
    compose_env "$RELEASE_DIR" pull --ignore-buildable \
        || die "failed to pull external container images"

    local build_args=(--pull)
    if [ "$NO_CACHE" -eq 1 ]; then
        build_args+=(--no-cache)
    fi

    log "Building local container images..."
    compose_env "$RELEASE_DIR" build "${build_args[@]}" \
        || die "docker compose build failed"
}

compose_up() {
    log "Starting Docker Compose services..."
    compose_env "$RELEASE_DIR" up -d --remove-orphans \
        || die "docker compose up failed"
}

compose_check_exited() {
    local exited line service code bad=0
    exited=$(compose_env "$RELEASE_DIR" ps --all --status exited --format '{{.Service}} {{.ExitCode}}' 2>/dev/null || true)
    [ -n "$exited" ] && while IFS= read -r line; do
        [ -z "$line" ] && continue
        service=${line% *}
        code=${line##* }
        # One-shot migration job: exiting 0 is how it reports success.
        [ "$service" = "postgres-migrate" ] && [ "$code" = "0" ] && continue
        warn "compose service is exited: $service (exit code $code)"
        bad=1
    done <<EOF
$exited
EOF
    [ "$bad" -eq 0 ] || die "one or more compose services exited unexpectedly"
}

swarm_check_prerequisites() {
    local state
    state=$(docker info --format '{{.Swarm.LocalNodeState}}' 2>/dev/null || printf 'unavailable')
    [ "$state" = "active" ] || die "Docker Swarm is not active; run 'docker swarm init' on the manager or join workers first"
}

# Local images only exist on the node that built them. Multi-node Swarms are
# fine without --registry when prebuilt registry-hosted images are in use,
# because every node can pull them; the guard only applies to local builds.
swarm_validate_image_distribution() {
    [ "$TARGET" = "swarm" ] || return 0
    [ -z "$REGISTRY" ] || return 0
    [ "$USE_PREBUILT" -eq 0 ] || return 0
    [ "$ALLOW_LOCAL_MULTI_NODE" -eq 0 ] || return 0

    local node_count
    node_count=$(docker node ls --format '{{.ID}}' 2>/dev/null | sed '/^$/d' | wc -l | tr -d ' ')
    if [ "${node_count:-0}" -gt 1 ]; then
        die "multi-node Swarm with locally built images requires --registry so workers can pull them (or --allow-local-multi-node; prebuilt images are only published for main-branch commits)"
    fi
}

swarm_image_ref() {
    local name="$1"
    if [ -n "$REGISTRY" ]; then
        printf '%s/%s:%s' "${REGISTRY%/}" "$name" "$IMAGE_TAG"
    elif [ "${USE_PREBUILT:-0}" -eq 1 ]; then
        printf '%s/%s:%s' "${IMAGE_REGISTRY%/}" "$name" "$IMAGE_TAG"
    else
        printf '%s:%s' "$name" "$IMAGE_TAG"
    fi
}

build_one_swarm_image() {
    local image_name="$1" dockerfile="$2" context="$3" ref build_args
    ref=$(swarm_image_ref "$image_name")
    build_args=(--pull)
    if [ "$NO_CACHE" -eq 1 ]; then
        build_args+=(--no-cache)
    fi

    log "Building $ref..."
    (cd "$RELEASE_DIR" && docker build "${build_args[@]}" -t "$ref" -f "$dockerfile" "$context") \
        || die "failed to build $ref"

    if [ -n "$REGISTRY" ]; then
        log "Pushing $ref..."
        docker push "$ref" || die "failed to push $ref"
    fi
}

swarm_build_images() {
    [ "$SKIP_BUILD" -eq 0 ] || {
        log "Skipping local image build because --skip-build was supplied."
        return 0
    }

    if [ "$USE_PREBUILT" -eq 1 ] && [ -z "$REGISTRY" ]; then
        log "Using prebuilt images from $IMAGE_REGISTRY; no local build needed."
        return 0
    fi

    build_one_swarm_image corex-plat-api backend/Dockerfile .
    build_one_swarm_image corex-plat-angie angie/Dockerfile .
    build_one_swarm_image corex-plat-policy-agent policy-agent/Dockerfile .
    build_one_swarm_image corex-plat-frontend frontend/Dockerfile frontend
    build_one_swarm_image corex-plat-mcp-gateway-rs mcp-gateway-rs/Dockerfile .
    build_one_swarm_image corex-plat-mcp-server mcp-server/Dockerfile .
}

swarm_deploy() {
    local ha_enabled stack_env deploy_args
    ha_enabled=$(env_get HA_ENABLED "$INSTALL_DIR/.env")

    if is_true "$ha_enabled"; then
        stack_env=(
            "HA_ENABLED=true"
            "SWARM_MODE=true"
            "SWARM_ANGIE_REPLICAS=${SWARM_ANGIE_REPLICAS:-2}"
            "SWARM_AGENT_REPLICAS=${SWARM_AGENT_REPLICAS:-1}"
            "SWARM_VALKEY_REPLICA_REPLICAS=${SWARM_VALKEY_REPLICA_REPLICAS:-1}"
            "SWARM_SENTINEL_REPLICAS=${SWARM_SENTINEL_REPLICAS:-3}"
        )
    else
        stack_env=(
            "HA_ENABLED=false"
            "SWARM_MODE=true"
            "SWARM_ANGIE_REPLICAS=${SWARM_ANGIE_REPLICAS:-1}"
            "SWARM_AGENT_REPLICAS=${SWARM_AGENT_REPLICAS:-1}"
            "SWARM_VALKEY_REPLICA_REPLICAS=${SWARM_VALKEY_REPLICA_REPLICAS:-0}"
            "SWARM_SENTINEL_REPLICAS=${SWARM_SENTINEL_REPLICAS:-0}"
        )
    fi

    stack_env+=(
        "SWARM_API_IMAGE=$(swarm_image_ref corex-plat-api)"
        "SWARM_ANGIE_IMAGE=$(swarm_image_ref corex-plat-angie)"
        "SWARM_POLICY_AGENT_IMAGE=$(swarm_image_ref corex-plat-policy-agent)"
        "SWARM_FRONTEND_IMAGE=$(swarm_image_ref corex-plat-frontend)"
        "SWARM_MCP_GATEWAY_RS_IMAGE=$(swarm_image_ref corex-plat-mcp-gateway-rs)"
        "SWARM_MCP_SERVER_IMAGE=$(swarm_image_ref corex-plat-mcp-server)"
    )

    deploy_args=(docker stack deploy -c docker-swarm.yml)
    if [ -n "$REGISTRY" ]; then
        deploy_args+=(--with-registry-auth)
    fi
    deploy_args+=("$STACK_NAME")

    log "Deploying Swarm stack '$STACK_NAME'..."
    (
        cd "$RELEASE_DIR"
        set -a
        # shellcheck disable=SC1091
        . ./.env
        set +a
        env "${stack_env[@]}" "${deploy_args[@]}"
    ) || die "docker stack deploy failed"
}

swarm_wait_converged() {
    local attempt output line service replicas current desired all_ready
    log "Waiting for Swarm services to converge..."
    attempt=0
    while [ "$attempt" -lt 30 ]; do
        output=$(docker stack services "$STACK_NAME" --format '{{.Name}} {{.Replicas}}' 2>/dev/null || true)
        all_ready=1
        if [ -n "$output" ]; then
            while IFS= read -r line; do
                service=${line% *}
                replicas=${line##* }
                case "$replicas" in
                    */*)
                        current=${replicas%/*}
                        desired=${replicas#*/}
                        [ "$current" = "$desired" ] || all_ready=0
                        ;;
                esac
            done <<EOF
$output
EOF
            if [ "$all_ready" -eq 1 ]; then
                log "Swarm services converged."
                return 0
            fi
        fi
        attempt=$((attempt + 1))
        sleep 2
    done
    warn "not all Swarm services converged within 60s; inspect 'docker stack services $STACK_NAME'"
}

canonicalize_absolute_path() {
    local path="$1" rest part result=""
    local -a parts=()

    case "$path" in
        /*) ;;
        *) die "internal error: path is not absolute: $path" ;;
    esac

    rest="${path#/}"
    while [ -n "$rest" ]; do
        part="${rest%%/*}"
        if [ "$part" = "$rest" ]; then
            rest=""
        else
            rest="${rest#*/}"
        fi

        case "$part" in
            ""|.) ;;
            ..)
                if [ "${#parts[@]}" -gt 0 ]; then
                    unset "parts[$((${#parts[@]} - 1))]"
                fi
                ;;
            *) parts+=("$part") ;;
        esac
    done

    if [ "${#parts[@]}" -gt 0 ]; then
        for part in "${parts[@]}"; do
            result="$result/$part"
        done
    fi
    printf '%s' "${result:-/}"
}

path_is_within() {
    local child="$1" parent="$2"
    [ "$child" = "$parent" ] && return 0
    case "$child" in
        "$parent"/*) return 0 ;;
    esac
    return 1
}

assert_safe_removal_path() {
    local path="$1" label="$2"
    case "$path" in
        ""|"/") die "refusing to remove unsafe $label path: '$path'" ;;
        *$'\n'*) die "refusing to remove $label path containing a newline" ;;
    esac
    case "$path" in
        /bin|/boot|/dev|/etc|/home|/lib|/lib64|/media|/mnt|/opt|/proc|/root|/run|/sbin|/srv|/sys|/tmp|/usr|/var|/Applications|/Library|/System|/Users|/private)
            die "refusing to remove unsafe $label path: $path"
            ;;
    esac
}

find_uninstall_compose_project_dir() {
    local project_dir candidate
    project_dir=$(current_project_dir)
    if [ -z "$project_dir" ]; then
        for candidate in "$INSTALL_DIR"/releases/*; do
            if [ -f "$candidate/docker-compose.yml" ]; then
                project_dir="$candidate"
            fi
        done
    fi
    printf '%s' "$project_dir"
}

confirm_uninstall() {
    local data_dir="$1" install_root="$2" confirmation

    log "WARNING: uninstalling coreX Manager is irreversible."
    log "It will permanently remove:"
    if [ "$TARGET" = "compose" ]; then
        log "  - Docker Compose containers, networks, and named volumes"
    else
        log "  - Docker Swarm stack '$STACK_NAME', its services/networks, and local stack volumes"
    fi
    log "  - installation root: $install_root"
    if ! path_is_within "$data_dir" "$install_root"; then
        log "  - external data directory: $data_dir"
    fi
    log "Docker images and operating-system packages are not removed."

    if [ "$ASSUME_YES" -eq 1 ]; then
        log "Uninstall confirmation supplied with --yes."
        return 0
    fi

    printf 'Type "uninstall" to continue: '
    IFS= read -r confirmation || confirmation=""
    [ "$confirmation" = "uninstall" ] || die "uninstall aborted"
}

check_uninstall_prerequisites() {
    require_cmd awk
    require_cmd sed
    require_cmd docker
    docker info >/dev/null 2>&1 || die "Docker is not running or this user cannot access the Docker socket"
    if [ "$TARGET" = "compose" ]; then
        docker compose version >/dev/null 2>&1 || die "Docker Compose plugin is not available"
    else
        swarm_check_prerequisites
    fi
}

uninstall_compose() {
    local project_dir
    project_dir=$(find_uninstall_compose_project_dir)
    [ -n "$project_dir" ] || die "no compose project file found in current or retained releases; installation files were not removed"
    [ -n "$IMAGE_TAG" ] || IMAGE_TAG=main

    log "Removing Docker Compose deployment..."
    compose_env "$project_dir" down -v --remove-orphans \
        || die "docker compose down failed; installation files were not removed"
}

swarm_wait_removed() {
    local attempt=0 resources
    while [ "$attempt" -lt 30 ]; do
        resources=""
        resources="${resources}$(docker service ls -q --filter "label=com.docker.stack.namespace=$STACK_NAME" 2>/dev/null || true)"
        resources="${resources}$(docker ps -aq --filter "label=com.docker.stack.namespace=$STACK_NAME" 2>/dev/null || true)"
        resources="${resources}$(docker network ls -q --filter "label=com.docker.stack.namespace=$STACK_NAME" 2>/dev/null || true)"
        if [ -z "$resources" ]; then
            log "Swarm resources removed."
            return 0
        fi
        attempt=$((attempt + 1))
        sleep 2
    done
    return 1
}

swarm_remove_volumes() {
    local volumes volume failed=0
    if ! volumes=$(docker volume ls -q --filter "label=com.docker.stack.namespace=$STACK_NAME" 2>/dev/null); then
        die "unable to list Docker volumes for stack '$STACK_NAME'; installation files were not removed"
    fi
    [ -n "$volumes" ] || return 0

    while IFS= read -r volume; do
        [ -n "$volume" ] || continue
        log "Removing Docker volume $volume..."
        if ! docker volume rm "$volume" >/dev/null; then
            warn "unable to remove Docker volume $volume"
            failed=1
        fi
    done <<EOF
$volumes
EOF
    [ "$failed" -eq 0 ] || die "failed to remove one or more Swarm volumes; installation files were not removed"
}

uninstall_swarm() {
    log "Removing Docker Swarm stack '$STACK_NAME'..."
    docker stack rm "$STACK_NAME" \
        || die "docker stack rm failed; installation files were not removed"
    swarm_wait_removed \
        || die "timed out waiting for Swarm resources to be removed; installation files were not removed"
    swarm_remove_volumes
}

remove_uninstall_files() {
    local data_dir="$1" install_root="$2"
    assert_safe_removal_path "$install_root" "installation root"
    assert_safe_removal_path "$data_dir" "data directory"

    if ! path_is_within "$data_dir" "$install_root"; then
        if [ -e "$data_dir" ] || [ -L "$data_dir" ]; then
            log "Removing data directory $data_dir..."
            rm -rf -- "$data_dir" \
                || die "unable to remove data directory $data_dir; installation root was not removed"
        fi
    fi

    log "Removing installation root $install_root..."
    rm -rf -- "$install_root" \
        || die "unable to remove installation root $install_root"
}

uninstall_installation() {
    [ "$NO_DEPLOY" -eq 0 ] || die "--no-deploy cannot be used with uninstall"
    if ! installer_installation_present; then
        log "No coreX installation detected at $INSTALL_DIR; nothing to uninstall."
        return 0
    fi
    [ -z "$TARGET" ] && TARGET=compose
    validate_inputs

    local install_root data_dir
    install_root=$(canonicalize_absolute_path "$INSTALL_DIR")
    data_dir=$(resolve_data_dir_path "$(env_get DATA_DIR "$INSTALL_DIR/.env")")
    data_dir=$(canonicalize_absolute_path "$data_dir")
    [ ! -L "$install_root" ] \
        || die "refusing to uninstall through symlinked installation root $install_root; use its real path"
    [ ! -L "$data_dir" ] \
        || die "refusing to remove symlinked data directory $data_dir; use its real path or remove it manually"
    assert_safe_removal_path "$install_root" "installation root"
    assert_safe_removal_path "$data_dir" "data directory"

    check_uninstall_prerequisites
    confirm_uninstall "$data_dir" "$install_root"

    if [ "$TARGET" = "compose" ]; then
        uninstall_compose
    else
        uninstall_swarm
    fi
    remove_uninstall_files "$data_dir" "$install_root"

    log "coreX Manager uninstall completed."
}

wait_for_api_health() {
    [ "$SKIP_HEALTH_CHECK" -eq 0 ] || {
        warn "skipping API health check because --skip-health-check was supplied"
        return 0
    }

    local url="https://127.0.0.1:8000/api/v1/health" attempt=0
    log "Waiting for API health endpoint..."
    while [ "$attempt" -lt 45 ]; do
        if curl -kfsS --max-time 3 "$url" >/dev/null 2>&1; then
            log "API is healthy."
            return 0
        fi
        attempt=$((attempt + 1))
        sleep 2
    done
    die "API health endpoint did not become ready at $url"
}

switch_current() {
    local tmp_link
    tmp_link="$INSTALL_DIR/.current.tmp.$$"
    ln -sfn "$RELEASE_DIR" "$tmp_link"
    mv -f "$tmp_link" "$INSTALL_DIR/current"
}

copy_canonical_installer() {
    if [ -f "$RELEASE_DIR/install.sh" ]; then
        cp "$RELEASE_DIR/install.sh" "$INSTALL_DIR/corex-install.sh" || warn "unable to copy canonical installer"
        chmod +x "$INSTALL_DIR/corex-install.sh" 2>/dev/null || true
    fi
}

prune_releases() {
    local releases_dir="$INSTALL_DIR/releases" entries count remove_count dir current_target
    [ -d "$releases_dir" ] || return 0
    entries=$(find "$releases_dir" -mindepth 1 -maxdepth 1 -type d | sort)
    count=$(printf '%s\n' "$entries" | sed '/^$/d' | wc -l | tr -d ' ')
    remove_count=$((count - KEEP_RELEASES - 1))
    [ "$remove_count" -gt 0 ] || return 0

    current_target=""
    if [ -L "$INSTALL_DIR/current" ]; then
        current_target=$(readlink "$INSTALL_DIR/current" 2>/dev/null || true)
    fi

    printf '%s\n' "$entries" | head -n "$remove_count" | while IFS= read -r dir; do
        [ -n "$dir" ] || continue
        [ "$dir" != "$RELEASE_DIR" ] || continue
        [ "$dir" != "$current_target" ] || continue
        case "$dir" in
            "$releases_dir"/*) rm -rf "$dir" ;;
            *) warn "refusing to remove unexpected release path: $dir" ;;
        esac
    done
}

show_status() {
    local state_file="$INSTALL_DIR/$STATE_FILENAME"
    log "Install root: $INSTALL_DIR"
    if [ ! -f "$state_file" ]; then
        log "Status: no installer state found"
        exit 0
    fi

    log "Status: installed"
    log "Target:  $(state_get TARGET "$state_file")"
    log "Ref:     $(state_get REF "$state_file")"
    log "Commit:  $(state_get COMMIT "$state_file")"
    log "Release: $(state_get RELEASE "$state_file")"
    log "Updated: $(state_get UPDATED_AT "$state_file")"
    if [ -L "$INSTALL_DIR/current" ]; then
        log "Current: $(readlink "$INSTALL_DIR/current")"
    fi

    if command -v docker >/dev/null 2>&1; then
        case "$(state_get TARGET "$state_file")" in
            compose)
                if [ -f "$INSTALL_DIR/current/docker-compose.yml" ]; then
                    (cd "$INSTALL_DIR/current" && docker compose ps 2>/dev/null) || true
                fi
                ;;
            swarm)
                docker stack services "$(state_get STACK_NAME "$state_file")" 2>/dev/null || true
                ;;
        esac
    fi
}

cleanup() {
    if [ -n "${EXTRACT_TMP_DIR:-}" ] && [ -d "${EXTRACT_TMP_DIR:-}" ]; then
        rm -rf "$EXTRACT_TMP_DIR"
    fi
    pg_migration_cleanup
}
trap cleanup EXIT

parse_args() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            install|update|upgrade|status|uninstall)
                [ -z "$COMMAND" ] || die "only one command may be supplied"
                if [ "$1" = "upgrade" ]; then
                    COMMAND=update
                else
                    COMMAND="$1"
                fi
                ;;
            --target)
                need_arg "$@"
                TARGET="$2"
                shift
                ;;
            --path)
                need_arg "$@"
                INSTALL_DIR="$2"
                shift
                ;;
            --ref)
                need_arg "$@"
                REF="$2"
                shift
                ;;
            --stack-name)
                need_arg "$@"
                STACK_NAME="$2"
                STACK_NAME_SET=1
                shift
                ;;
            --registry)
                need_arg "$@"
                REGISTRY="$2"
                shift
                ;;
            --image-tag)
                need_arg "$@"
                IMAGE_TAG="$2"
                shift
                ;;
            --keep-releases)
                need_arg "$@"
                KEEP_RELEASES="$2"
                shift
                ;;
            --skip-build) SKIP_BUILD=1 ;;
            --build-local) BUILD_LOCAL=1 ;;
            --no-cache) NO_CACHE=1 ;;
            --skip-backup) SKIP_BACKUP=1 ;;
            --skip-health-check) SKIP_HEALTH_CHECK=1 ;;
            --no-deploy) NO_DEPLOY=1 ;;
            --allow-local-multi-node) ALLOW_LOCAL_MULTI_NODE=1 ;;
            --yes) ASSUME_YES=1 ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                die "unknown argument: $1 (use --help)"
                ;;
        esac
        shift
    done
}

normalize_install_dir() {
    case "$INSTALL_DIR" in
        /*) ;;
        *) INSTALL_DIR="$PWD/$INSTALL_DIR" ;;
    esac
    while [ "$INSTALL_DIR" != "/" ] && [ "${INSTALL_DIR%/}" != "$INSTALL_DIR" ]; do
        INSTALL_DIR="${INSTALL_DIR%/}"
    done
    case "$INSTALL_DIR" in
        *$'\n'*) die "install path may not contain newlines" ;;
    esac
}

load_existing_state() {
    local state_file="$INSTALL_DIR/$STATE_FILENAME"
    [ -f "$state_file" ] || return 0

    if [ -z "$TARGET" ]; then
        TARGET=$(state_get TARGET "$state_file")
    fi
    if [ "$STACK_NAME_SET" -eq 0 ] && [ -n "$(state_get STACK_NAME "$state_file")" ]; then
        STACK_NAME=$(state_get STACK_NAME "$state_file")
    fi
}

validate_inputs() {
    case "$TARGET" in
        compose|swarm) ;;
        *) die "--target must be compose or swarm" ;;
    esac
    [[ "$KEEP_RELEASES" =~ ^[0-9]+$ ]] || die "--keep-releases must be a non-negative integer"
}

main() {
    parse_args "$@"
    normalize_install_dir
    load_existing_state

    if [ -z "$COMMAND" ]; then
        if installer_installation_present; then
            COMMAND=update
            log "Existing coreX installation detected at $INSTALL_DIR; running update."
        else
            COMMAND=install
            log "No existing coreX installation detected at $INSTALL_DIR; running install."
        fi
    fi

    if [ "$COMMAND" = "status" ]; then
        show_status
        exit 0
    fi

    if [ "$COMMAND" = "uninstall" ]; then
        uninstall_installation
        exit 0
    fi

    [ -z "$TARGET" ] && TARGET=compose
    validate_inputs

    check_required_commands

    if [ "$NO_DEPLOY" -eq 0 ]; then
        require_cmd docker
        docker info >/dev/null 2>&1 || die "Docker is not running or this user cannot access the Docker socket"
        if [ "$TARGET" = "compose" ]; then
            docker compose version >/dev/null 2>&1 || die "Docker Compose plugin is not available"
        else
            swarm_check_prerequisites
        fi
    fi

    COMMIT=$(resolve_commit)
    log "Resolved $REF to commit $COMMIT"

    # All locally built and prebuilt images share the 12-char short SHA tag,
    # tying deployed image content to the exact resolved commit. With
    # --skip-build no images are built or pulled, so pin the tag of the
    # previously deployed commit instead — those are the only images
    # guaranteed to exist locally.
    if [ "$SKIP_BUILD" -eq 1 ] && [ -z "$IMAGE_TAG" ]; then
        previous_commit=$(state_get COMMIT "$INSTALL_DIR/$STATE_FILENAME")
        if [ -n "$previous_commit" ]; then
            IMAGE_TAG=$(printf '%s' "$previous_commit" | cut -c1-12)
        fi
    fi
    [ -n "$IMAGE_TAG" ] || IMAGE_TAG=$(printf '%s' "$COMMIT" | cut -c1-12)

    USE_PREBUILT=0
    if [ "$NO_DEPLOY" -eq 0 ] && [ "$SKIP_BUILD" -eq 0 ] && [ "$BUILD_LOCAL" -eq 0 ]; then
        # Swarm with --registry means "build and push to my own registry", so
        # prebuilt detection only applies to compose and registry-less swarm.
        if [ "$TARGET" = "compose" ] || [ -z "$REGISTRY" ]; then
            log "Checking for prebuilt images at $IMAGE_REGISTRY (tag $IMAGE_TAG)..."
            if prebuilt_images_available; then
                USE_PREBUILT=1
                log "Prebuilt images found for this commit; skipping local build."
            else
                log "No prebuilt images found for this commit; falling back to local build."
            fi
        fi
    fi

    prepare_install_root

    local archive_url="${COREX_ARCHIVE_URL:-https://github.com/${REPO}/archive/${COMMIT}.tar.gz}"
    EXTRACT_TMP_DIR=""
    extract_source_archive "$archive_url"
    stage_release

    create_or_update_env

    if [ "$COMMAND" = "install" ] && [ -f "$INSTALL_DIR/$STATE_FILENAME" ]; then
        warn "installer state already exists; continuing will replace the active deployment source"
    fi

    if [ "$NO_DEPLOY" -eq 0 ]; then
        perform_backup

        if [ "$TARGET" = "compose" ]; then
            compose_validate
            compose_pull_and_build
        else
            swarm_validate_image_distribution
            swarm_build_images
        fi
        migrate_postgres_major
    fi

    switch_current

    if [ "$NO_DEPLOY" -eq 0 ]; then
        if [ "$TARGET" = "compose" ]; then
            compose_up
            compose_check_exited
        else
            swarm_deploy
            swarm_wait_converged
        fi
        wait_for_api_health
    else
        log "Skipping deployment because --no-deploy was supplied."
    fi

    copy_canonical_installer
    write_state "$INSTALL_DIR/$STATE_FILENAME"
    prune_releases

    log ""
    log "coreX Manager $COMMAND completed."
    log "  Install root: $INSTALL_DIR"
    log "  Commit:       $COMMIT"
    log "  Release:      $RELEASE_DIR"
    log "  Target:       $TARGET"
    if [ "$NO_DEPLOY" -eq 0 ]; then
        log "  Web UI:       https://localhost:3443 (self-signed certificate)"
        log "  API:          https://localhost:8000 (self-signed certificate)"
    fi
    if [ -f "$INSTALL_DIR/initial-admin-password" ]; then
        log "  Admin pass:   $INSTALL_DIR/initial-admin-password"
    fi
}

main "$@"
