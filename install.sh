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
# Containers read the release tree as other users, so it must stay readable; no
# one else may write to it. Files with secrets are created with a stricter mode.
umask 022

REPO="ne4u/corex-plat"
DEFAULT_INSTALL_DIR="/opt/corex_manager"
STATE_FILENAME=".corex-install-state"

COMMAND=""
TARGET=""
INSTALL_DIR="${COREX_INSTALL_DIR:-$DEFAULT_INSTALL_DIR}"
DATA_DIR_OPTION=""
DATA_DIR_OPTION_SET=0
ENABLE_XDP=0
PROXY_ENGINE=""
PROXY_ENGINE_SET=0
# Overridden by scripts/test-install.sh only.
PROC_MOUNTS="${COREX_PROC_MOUNTS:-/proc/mounts}"
SYSTEMD_RUN_DIR="${COREX_SYSTEMD_RUN_DIR:-/run/systemd/system}"
PODMAN_SOCKET="${COREX_PODMAN_SOCKET:-/run/podman/podman.sock}"
PODMAN_UNIT="${COREX_PODMAN_UNIT:-/etc/systemd/system/corex-podman.service}"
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
SKIP_BUILD=0
BUILD_LOCAL=0
NO_CACHE=0
SKIP_BACKUP=0
SKIP_HEALTH_CHECK=0
NO_DEPLOY=0
ALLOW_LOCAL_MULTI_NODE=0
ASSUME_YES=0
COMPOSE_PROGRAM=""
SPINNER_PID=""
INSTALLER_OUTDATED=0

log() {
    spinner_stop
    printf '%s\n' "$*"
}

warn() {
    spinner_stop
    printf 'Warning: %s\n' "$*" >&2
}

die() {
    spinner_stop
    printf 'Error: %s\n' "$*" >&2
    exit 1
}

utf8_locale() {
    case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in
        *[Uu][Tt][Ff]-8*|*[Uu][Tt][Ff]8*) return 0 ;;
    esac
    return 1
}

# Like log, for a slow step that prints nothing itself: at a terminal, a spinner
# turns behind the message until the next message. Logs and pipes stay plain.
log_busy() {
    if [ ! -t 1 ] || [ ! -t 2 ] || [ "${TERM:-dumb}" = dumb ]; then
        log "$*"
        return 0
    fi

    local -a frames=('|' '/' '-' "\\")
    ! utf8_locale || frames=(⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏)
    spinner_stop
    # Only the last character is ever redrawn, so a message that wraps is fine.
    printf '%s  ' "$*" >&2
    (
        trap - EXIT
        trap 'exit 0' TERM
        # Ends with the installer, even if that is killed.
        while kill -0 "$$" 2>/dev/null; do
            for frame in "${frames[@]}"; do
                printf '\b%s' "$frame" >&2
                sleep 0.1 2>/dev/null || sleep 1
            done
        done
    ) &
    SPINNER_PID=$!
}

spinner_stop() {
    [ -n "$SPINNER_PID" ] || return 0
    kill "$SPINNER_PID" 2>/dev/null || true
    wait "$SPINNER_PID" 2>/dev/null || true
    SPINNER_PID=""
    printf '\b \n' >&2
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
  --target TARGET          Deployment target (default: compose; updates reuse state):
                             compose  Docker Compose
                             swarm    Docker Swarm
                             podman   Podman as root, with the Compose files
                             bare     no container engine: systemd or OpenRC services
  --path DIR               Installation root (default: /opt/corex_manager)
  --data-dir DIR           Persistent data directory, absolute path; fresh installs
                           only (default: <installation root>/data)
  --proxy ENGINE           Data-plane proxy for a new install: angie (default) or haproxy
  --enable-xdp             Turn on the XDP host defense sidecar (not for Swarm; Linux
                           5.10+ with bpffs); saved in .env for later updates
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
  COREX_REGISTRY_USER      Login for that registry with the bare target, together with
                           COREX_REGISTRY_PASSWORD (default: none)
  COREX_DOCKERHUB_MIRROR   Registry host to use instead of Docker Hub with the bare target

Image builds:
  CI publishes multi-arch (amd64+arm64) images for every commit on main. The
  installer pins the resolved commit's short SHA and pulls those prebuilt
  images instead of building locally. When no prebuilt image exists for the
  target commit (e.g. a pull request ref), it falls back to a local build. The
  bare target cannot build images, so it needs a commit that has them.

Examples:
  sudo ./corex-install.sh install --target compose
  sudo ./corex-install.sh install --data-dir /srv/corex-data
  sudo ./corex-install.sh install --target swarm --registry registry.example.com
  sudo ./corex-install.sh install --target podman
  sudo ./corex-install.sh install --target bare
  sudo ./corex-install.sh update
  sudo ./corex-install.sh upgrade --no-cache
  sudo ./corex-install.sh uninstall
  sudo ./corex-install.sh uninstall --yes
EOF
}

# "core" keeps the terminal's own text color, so that it is readable on light and
# dark backgrounds. The X is #126ceb or the closest color there is.
logo_row() {
    printf '%s%s%s%s\n' "$1" "$LOGO_BLUE" "$2" "$LOGO_RESET"
}

logo_wide() {
    logo_row '                                                                                   ' '⠶  ⠶  ⠶                       ⠶  ⠶  ⠶'
    logo_row '                                                                                   ' ' ⠰⠆ ⠰⠆ ⠰⠆                   ⠰⠆ ⠰⠆ ⠰⠆'
    logo_row '                                                                                   ' '   ⠶  ⠶  ⠶                 ⠶  ⠶  ⠶'
    logo_row '                                                                                   ' '    ⠰⠆ ⠰⠆ ⠰⠆             ⠰⠆ ⠰⠆ ⠰⠆'
    logo_row '                                                                                   ' '      ⠶  ⠶  ⠶           ⠶  ⠶  ⠶'
    logo_row '                                                                                   ' '       ⠰⠆ ⠰⠆ ⠰⠆       ⠰⠆ ⠰⠆ ⠰⠆'
    logo_row ' ▗▄████████████▄▖     ▗▄████████████▄▖     ██▄████████████▄▖    ▗▄████████████▄▖   ' '      ⡜  ⠶  ⠶  ⠶     ⠶  ⠶  ⠶  ⢣'
    logo_row '▗█▛▘          ▝▜█▖   ▗█▛▘          ▝▜█▖    ██▛▘          ▝▜█▖  ▗█▛▘          ▝▜█▖  ' '     ⣸⠁   ⠰⠆ ⠰⠆ ⠰⠆ ⠰⠆ ⠰⠆ ⠰⠆   ⠈⣇'
    logo_row '██              ██   ██              ██    ██              ██  ██              ██  ' '     ⣿⠒⠒⠤   ⠶  ⠶  ⠶  ⠶  ⠶   ⠤⠒⠒⣿'
    logo_row '██                   ██              ██    ██                  ██              ██  ' '   ⢀⡼⠃⠐⠒⠂    ⠰⠆ ⠰⠆ ⠰⠆ ⠰⠆    ⠐⠒⠂⠘⢧⡀'
    logo_row '██                   ██              ██    ██                  ██████████████████  ' '   ⢾⡁          ⠶  ⠶  ⠶          ⢈⡷'
    logo_row '██                   ██              ██    ██                  ██                  ' '   ⠠⣏⡀       ⠰⠆ ⠰⠆ ⠰⠆ ⠰⠆       ⢀⣹⠄'
    logo_row '██              ██   ██              ██    ██                  ██              ██  ' '    ⢿       ⠶  ⠶  ⠶  ⠶  ⠶       ⡿'
    logo_row '▝█▙▖          ▗▟█▘   ▝█▙▖          ▗▟█▘    ██                  ▝█▙▖          ▗▟█▘  ' '    ⠹⣤⣄⣀⣀ ⠰⠆ ⠰⠆ ⠰⠆ ⠰⠆ ⠰⠆ ⠰⠆ ⣀⣀⣠⣤⠏'
    logo_row ' ▝▀████████████▀▘     ▝▀████████████▀▘     ██                   ▝▀████████████▀▘   ' '        ⠨⣷⠄ ⠶  ⠶     ⠶  ⠶ ⠠⣾⠅'
    logo_row '                                                                                   ' '       ⠰⠆ ⠰⠆ ⠰⠆       ⠰⠆ ⠰⠆ ⠰⠆'
    logo_row '' '    S E E   E V E R Y T H I N G .   C O R R E C T   W H A T   M A T T E R S .            ⠶  ⠶  ⠶           ⠶  ⠶  ⠶'
    logo_row '                                                                                   ' '    ⠰⠆ ⠰⠆ ⠰⠆             ⠰⠆ ⠰⠆ ⠰⠆'
    logo_row '                                                                                   ' '   ⠶  ⠶  ⠶                 ⠶  ⠶  ⠶'
    logo_row '                                                                                   ' ' ⠰⠆ ⠰⠆ ⠰⠆                   ⠰⠆ ⠰⠆ ⠰⠆'
    logo_row '                                                                                   ' '⠶  ⠶  ⠶                       ⠶  ⠶  ⠶'
}

logo_full() {
    logo_row '                                         ' '⠶  ⠶  ⠶                       ⠶  ⠶  ⠶'
    logo_row '                                         ' ' ⠰⠆ ⠰⠆ ⠰⠆                   ⠰⠆ ⠰⠆ ⠰⠆'
    logo_row '                                         ' '   ⠶  ⠶  ⠶                 ⠶  ⠶  ⠶'
    logo_row '                                         ' '    ⠰⠆ ⠰⠆ ⠰⠆             ⠰⠆ ⠰⠆ ⠰⠆'
    logo_row '                                         ' '      ⠶  ⠶  ⠶           ⠶  ⠶  ⠶'
    logo_row '                                         ' '       ⠰⠆ ⠰⠆ ⠰⠆       ⠰⠆ ⠰⠆ ⠰⠆'
    logo_row '                                         ' '      ⡜  ⠶  ⠶  ⠶     ⠶  ⠶  ⠶  ⢣'
    logo_row '                                         ' '     ⣸⠁   ⠰⠆ ⠰⠆ ⠰⠆ ⠰⠆ ⠰⠆ ⠰⠆   ⠈⣇'
    logo_row '▟███████▙ ▟███████▙  ████████▙ ▟███████▙ ' '     ⣿⠒⠒⠤   ⠶  ⠶  ⠶  ⠶  ⠶   ⠤⠒⠒⣿'
    logo_row '██     ▀▀ ██     ██  ██     ▀▀ ██     ██ ' '   ⢀⡼⠃⠐⠒⠂    ⠰⠆ ⠰⠆ ⠰⠆ ⠰⠆    ⠐⠒⠂⠘⢧⡀'
    logo_row '██        ██     ██  ██        █████████ ' '   ⢾⡁          ⠶  ⠶  ⠶          ⢈⡷'
    logo_row '██     ▄▄ ██     ██  ██        ██     ▄▄ ' '   ⠠⣏⡀       ⠰⠆ ⠰⠆ ⠰⠆ ⠰⠆       ⢀⣹⠄'
    logo_row '▜███████▛ ▜███████▛  ██        ▜███████▛ ' '    ⢿       ⠶  ⠶  ⠶  ⠶  ⠶       ⡿'
    logo_row '                                         ' '    ⠹⣤⣄⣀⣀ ⠰⠆ ⠰⠆ ⠰⠆ ⠰⠆ ⠰⠆ ⠰⠆ ⣀⣀⣠⣤⠏'
    logo_row '' ' SEE EVERYTHING. CORRECT WHAT MATTERS.           ⠨⣷⠄ ⠶  ⠶     ⠶  ⠶ ⠠⣾⠅'
    logo_row '                                         ' '       ⠰⠆ ⠰⠆ ⠰⠆       ⠰⠆ ⠰⠆ ⠰⠆'
    logo_row '                                         ' '      ⠶  ⠶  ⠶           ⠶  ⠶  ⠶'
    logo_row '                                         ' '    ⠰⠆ ⠰⠆ ⠰⠆             ⠰⠆ ⠰⠆ ⠰⠆'
    logo_row '                                         ' '   ⠶  ⠶  ⠶                 ⠶  ⠶  ⠶'
    logo_row '                                         ' ' ⠰⠆ ⠰⠆ ⠰⠆                   ⠰⠆ ⠰⠆ ⠰⠆'
    logo_row '                                         ' '⠶  ⠶  ⠶                       ⠶  ⠶  ⠶'
}

logo_compact() {
    logo_row '                                          ' '⠶  ⠶  ⠶     ⠶  ⠶  ⠶'
    logo_row '                                          ' ' ⠰⠆ ⠰⠆ ⠰⠆ ⠰⠆ ⠰⠆ ⠰⠆'
    logo_row '▟███████▙ ▟███████▙  ████████▙ ▟███████▙  ' '   ⠶  ⠶  ⠶  ⠶  ⠶'
    logo_row '██     ▀▀ ██     ██  ██     ▀▀ ██     ██  ' '    ⠰⠆ ⠰⠆ ⠰⠆ ⠰⠆'
    logo_row '██        ██     ██  ██        █████████  ' '      ⠶  ⠶  ⠶'
    logo_row '██     ▄▄ ██     ██  ██        ██     ▄▄  ' '    ⠰⠆ ⠰⠆ ⠰⠆ ⠰⠆'
    logo_row '▜███████▛ ▜███████▛  ██        ▜███████▛  ' '   ⠶  ⠶  ⠶  ⠶  ⠶'
    logo_row '                                          ' ' ⠰⠆ ⠰⠆ ⠰⠆ ⠰⠆ ⠰⠆ ⠰⠆'
    logo_row '' ' SEE EVERYTHING. CORRECT WHAT MATTERS.    ⠶  ⠶  ⠶     ⠶  ⠶  ⠶'
}

# shellcheck disable=SC1003
logo_ascii() {
    logo_row '                            ' 'o   o   o                               o   o   o'
    logo_row '                            ' '  o   o   o                           o   o   o'
    logo_row '                            ' '    o   o   o                       o   o   o'
    logo_row '                            ' '      o   o   o                   o   o   o'
    logo_row '                            ' '        o   o   o               o   o   o'
    logo_row '                            ' '          o   o   o           o   o   o'
    logo_row '                            ' '        /   o   o   o       o   o   o   \'
    logo_row '                            ' '       /      o   o   o   o   o   o      \'
    logo_row ' #####  ####  ######  ####  ' '       |---.    o   o   o   o   o    .---|'
    logo_row '##     ##  ## ##   # ##  ## ' '      / --        o   o   o   o        -- \'
    logo_row '##     ##  ## ##     ###### ' '    (_              o   o   o              _)'
    logo_row '##     ##  ## ##     ##     ' '      >           o   o   o   o           <'
    logo_row ' #####  ####  ##      ##### ' '      }-        o   o   o   o   o        -{'
    logo_row '                            ' '       \___.  o   o   o   o   o   o  .___/'
    logo_row '' 'SEE EVERYTHING. CORRECT WHAT MATTERS.   o   o   o       o   o   o'
    logo_row '                            ' '          o   o   o           o   o   o'
    logo_row '                            ' '        o   o   o               o   o   o'
    logo_row '                            ' '      o   o   o                   o   o   o'
    logo_row '                            ' '    o   o   o                       o   o   o'
    logo_row '                            ' '  o   o   o                           o   o   o'
    logo_row '                            ' 'o   o   o                               o   o   o'
}

logo_text() {
    logo_row core X
    logo_row '' 'SEE EVERYTHING. CORRECT WHAT MATTERS.'
}

# Print the largest logo that fits. Only for a person at a terminal: logs and
# pipes stay plain. NO_COLOR=1 turns the blue off.
print_logo() {
    [ -t 1 ] || return 0

    local size rows cols
    size=$( (stty size </dev/tty) 2>/dev/null) || size=""
    rows=${size%% *}
    cols=${size##* }
    case "$rows" in ''|0|*[!0-9]*) rows=24 ;; esac
    case "$cols" in ''|0|*[!0-9]*) cols=80 ;; esac

    LOGO_BLUE="" LOGO_RESET=""
    if [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != dumb ]; then
        LOGO_RESET=$'\033[0m'
        case "${COLORTERM:-}:$TERM" in
            truecolor:*|24bit:*) LOGO_BLUE=$'\033[38;2;18;108;235m' ;;
            *256color*) LOGO_BLUE=$'\033[38;5;27m' ;;
            *) LOGO_BLUE=$'\033[0;34m' ;;
        esac
    fi

    if utf8_locale; then
        if [ "$rows" -ge 24 ] && [ "$cols" -ge 121 ]; then logo_wide
        elif [ "$rows" -ge 24 ] && [ "$cols" -ge 80 ]; then logo_full
        elif [ "$cols" -ge 62 ]; then logo_compact
        else logo_text
        fi
    elif [ "$cols" -ge 80 ]; then logo_ascii
    else logo_text
    fi
    printf '\n'
}

need_arg() {
    [ "$#" -ge 2 ] || die "missing value for $1"
}

# Podman runs the same Compose files as Docker.
uses_compose() {
    [ "$TARGET" = "compose" ] || [ "$TARGET" = "podman" ]
}

# Docker or Podman, whichever this target stores images in.
container_engine() {
    if [ "$TARGET" = "podman" ]; then
        printf 'podman'
    else
        printf 'docker'
    fi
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
            apt:docker-compose-plugin|apt:docker-compose)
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
        *" docker-compose "*)
            printf 'Note: Podman needs Docker Compose 2 or newer to read the Compose files, but not Docker itself. Where the OS has no such package, install docker-compose-plugin from the official Docker repository.\n' >&2
            ;;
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
        case "$TARGET" in
            bare) command -v python3 >/dev/null 2>&1 || missing+=(python3) ;;
            podman)
                command -v podman >/dev/null 2>&1 || missing+=(podman)
                find_compose_program || missing+=(docker-compose)
                ;;
            *) command -v docker >/dev/null 2>&1 || missing+=(docker) ;;
        esac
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

# Docker Compose 2 also works as a program of its own, without the docker
# command. Version 1 and podman-compose do not support all of our files.
find_compose_program() {
    local candidate version
    COMPOSE_PROGRAM=""
    for candidate in \
        "$(command -v docker-compose 2>/dev/null || true)" \
        /usr/local/lib/docker/cli-plugins/docker-compose \
        /usr/local/libexec/docker/cli-plugins/docker-compose \
        /usr/lib/docker/cli-plugins/docker-compose \
        /usr/libexec/docker/cli-plugins/docker-compose
    do
        if [ -z "$candidate" ] || [ ! -x "$candidate" ]; then continue; fi
        version=$("$candidate" version --short 2>/dev/null) || continue
        version=${version#v}
        version=${version%%.*}
        if [[ "$version" =~ ^[0-9]+$ ]] && [ "$version" -ge 2 ]; then
            COMPOSE_PROGRAM="$candidate"
            return 0
        fi
    done
    return 1
}

# What the podman and bare targets need from the host, checked before the
# installer writes anything.
check_podman_host() {
    local version
    [ "$(uname -s)" = "Linux" ] || die "--target podman needs a Linux host"
    [ "$(id -u)" -eq 0 ] \
        || die "--target podman needs root: coreX uses ports below 1024 and network capabilities that rootless Podman does not have"
    # Podman uses systemd timers for health checks, and Compose waits for those.
    [ -d "$SYSTEMD_RUN_DIR" ] \
        || die "--target podman needs a host with systemd; use --target compose or --target bare on this one"
    version=$(podman version --format '{{.Client.Version}}' 2>/dev/null) || version=""
    version=${version%%.*}
    if ! [[ "$version" =~ ^[0-9]+$ ]] || [ "$version" -lt 4 ]; then
        die "--target podman needs Podman 4 or newer"
    fi
    podman info >/dev/null 2>&1 || die "Podman does not work on this host; see 'podman info'"
}

check_bare_host() {
    [ "$(uname -s)" = "Linux" ] || die "--target bare needs a Linux host"
    [ "$(id -u)" -eq 0 ] || die "--target bare needs root to install and start services"
    [ "$BUILD_LOCAL" -eq 0 ] \
        || die "--build-local cannot be used with --target bare, which has nothing to build images with"
    # The path is written into service files.
    case "$INSTALL_DIR" in
        *[!A-Za-z0-9_./-]*) die "with --target bare, --path may only contain letters, digits, and _ . / -" ;;
    esac
    python3 -c 'import sys; sys.exit(sys.version_info < (3, 6))' || die "--target bare needs Python 3.6 or newer"
    detect_os
    case "$OS_ID" in
        ubuntu|debian|fedora|ol|opensuse*|sles|alpine) ;;
        *) warn "$OS_PRETTY_NAME is not one of the tested systems for --target bare: Ubuntu, Debian, Fedora, Oracle Linux, SUSE and Alpine" ;;
    esac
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

# Print the value of the part after KEY= in a .env line. It is data: nothing in
# it is expanded or run. Reads back what env_quote writes.
parse_env_value() {
    local raw="$1" trimmed rest value="" char
    trimmed="${raw#"${raw%%[![:space:]]*}"}"
    case "$trimmed" in
        \"*)
            rest="${trimmed#?}"
            while [ -n "$rest" ]; do
                char="${rest:0:1}"
                rest="${rest:1}"
                case "$char" in
                    \") printf '%s' "$value"; return 0 ;;
                    \\)
                        case "${rest:0:1}" in
                            [\"\\\$\`]) char="${rest:0:1}"; rest="${rest:1}" ;;
                        esac
                        ;;
                esac
                value="$value$char"
            done
            ;;
        \'*\'*)
            rest="${trimmed#?}"
            printf '%s' "${rest%%\'*}"
            return 0
            ;;
    esac
    # Unquoted: a comment starts at the first # after whitespace.
    value="${raw%%[[:space:]]#*}"
    value="${value#"${value%%[![:space:]]*}"}"
    printf '%s' "${value%"${value##*[![:space:]]}"}"
}

env_get() {
    local key="$1" file="$2" raw
    [ -f "$file" ] || return 0
    raw=$(awk -v key="$key" '
        $0 ~ ("^[[:space:]]*" key "=") { sub("^[[:space:]]*" key "=", ""); value=$0 }
        END { print value }
    ' "$file" 2>/dev/null)
    parse_env_value "$raw"
}

# Export every setting in a .env file without running it as a script.
export_env_file() {
    local line key pattern='^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$'
    while IFS= read -r line || [ -n "$line" ]; do
        [[ "$line" =~ $pattern ]] || continue
        key="${BASH_REMATCH[2]}"
        case "$key" in
            # Not settings: these belong to the shell that runs the installer.
            PATH|IFS|UID|EUID|PPID|SHELLOPTS|BASH*|LD_*) continue ;;
        esac
        export "$key=$(parse_env_value "${BASH_REMATCH[3]}")"
    done <"$1"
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
    # Keep the owner and mode, and replace the file in one step at the end.
    cp -p "$file" "$tmp"
    # ENVIRON, because awk -v would interpret backslashes in the value.
    FORMATTED="$formatted" awk -v key="$key" '
        BEGIN { formatted=ENVIRON["FORMATTED"] }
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
    ' "$file" >"$tmp" || die "unable to update $key in $file"
    if [ -L "$file" ]; then
        cat "$tmp" >"$file"
        rm -f "$tmp"
    else
        mv -f "$tmp" "$file"
    fi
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

# Sets COMMIT.
resolve_commit() {
    local encoded api sha
    if [ -n "${COREX_COMMIT:-}" ]; then
        sha="$COREX_COMMIT"
    elif [[ "$REF" =~ ^[0-9a-fA-F]{40}$ ]]; then
        sha="$REF"
    else
        log_busy "Resolving $REF..."
        encoded=$(url_encode "$REF")
        api="https://api.github.com/repos/${REPO}/commits/${encoded}"
        # Only the commit ID. The JSON answer has the whole diff in it, however large.
        sha=$(curl -fsSL --retry 3 --retry-delay 2 -H 'Accept: application/vnd.github.sha' "$api") \
            || die "unable to resolve ref '$REF' from $REPO"
    fi

    [[ "$sha" =~ ^[0-9a-fA-F]{40}$ ]] || die "resolved commit is invalid: '${sha:0:80}'"
    COMMIT=$(printf '%s' "$sha" | tr '[:upper:]' '[:lower:]')
}

prepare_install_root() {
    mkdir -p "$INSTALL_DIR" "$INSTALL_DIR/backups" "$INSTALL_DIR/releases" \
        || die "unable to create installation directories under $INSTALL_DIR"
}

extract_source_archive() {
    local archive_url="$1" tmp_dir archive first_dir

    tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/corex-install.XXXXXX")
    EXTRACT_TMP_DIR="$tmp_dir"
    archive="$tmp_dir/source.tar.gz"
    mkdir -p "$tmp_dir/extract"

    case "$archive_url" in
        http://*) warn "the source archive is downloaded over plain http; anyone on the network path can change it" ;;
    esac
    log_busy "Downloading source archive..."
    curl -fsSL --retry 3 --retry-delay 2 -o "$archive" --url "$archive_url" \
        || die "failed to download source archive: $archive_url"
    tar -xzf "$archive" -C "$tmp_dir/extract" \
        || die "downloaded source archive is not a valid tar.gz"
    spinner_stop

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

# The source to install contains the installer that belongs to it. Another one can
# miss a step that this version needs. It still goes on: the copy at the
# installation root is always the one from the previous update.
check_installer_version() {
    local self="${BASH_SOURCE[0]:-}"
    # Not every host has cmp.
    if [ ! -f "$self" ] || [ "$(<"$self")" = "$(<"$SOURCE_ROOT/install.sh")" ]; then
        return 0
    fi
    INSTALLER_OUTDATED=1
    warn "this installer may be out of date: it differs from the one in $REF. The $COMMAND continues. If it fails, download the current installer and try again:
  curl -fsSL https://raw.githubusercontent.com/${REPO}/${COMMIT}/install.sh -o corex-install.sh"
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

    log_busy "Staging release $release_name..."
    (cd "$SOURCE_ROOT" && tar -cf - .) | (cd "$RELEASE_DIR" && tar -xf -) \
        || die "failed to stage release source tree"
    spinner_stop

    rm -f "$RELEASE_DIR/.env"
    ln -s "$INSTALL_DIR/.env" "$RELEASE_DIR/.env" \
        || die "unable to link release .env to $INSTALL_DIR/.env"
}

provided_env_value() {
    printenv "$1" 2>/dev/null || true
}

record_proxy_engine() {
    local env_file="$1" fresh="${2:-0}" current wanted
    current=$(env_get COREX_PROXY_ENGINE "$env_file")
    [ -n "$current" ] || current=angie
    case "$current" in
        angie|haproxy) ;;
        *) die "COREX_PROXY_ENGINE must be angie or haproxy" ;;
    esac
    if [ "$PROXY_ENGINE_SET" -eq 1 ]; then
        wanted="$PROXY_ENGINE"
        case "$wanted" in
            angie|haproxy) ;;
            *) die "--proxy must be angie or haproxy" ;;
        esac
        # A new .env is copied from .env.example, which already says angie.
        # That default is not an existing install, so --proxy may still choose.
        if [ "$fresh" -eq 0 ] && [ -n "$(env_get COREX_PROXY_ENGINE "$env_file")" ] && [ "$wanted" != "$current" ]; then
            die "this install already runs $current; changing the proxy is a new install"
        fi
        current="$wanted"
    fi
    set_env COREX_PROXY_ENGINE "$current" "$env_file"
}

create_or_update_env() {
    local example="$RELEASE_DIR/.env.example" env_file="$INSTALL_DIR/.env" key value provided
    local admin_generated=0

    if [ ! -f "$env_file" ]; then
        log "Creating initial .env file..."
        (umask 077 && cp "$example" "$env_file") || die "unable to create initial .env at $env_file"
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

        if [ "$DATA_DIR_OPTION_SET" -eq 1 ]; then
            # Again, because the download since the first check takes a while.
            refuse_symlinked_data_dir_option
            set_env DATA_DIR "$DATA_DIR_OPTION" "$env_file"
        fi

        generate_node_api_login "$env_file"
        record_proxy_engine "$env_file" 1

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
        record_proxy_engine "$env_file"

        # Shared secrets introduced by upgrades should not remain empty. The API
        # does not start without SECRET_KEY, MCP_SECRETS_KEY gates bundle authentication and the MCP
        # server's self-registration, while blank compose-required tokens make
        # docker fail before the stack can start.
        for key in SECRET_KEY MCP_SECRETS_KEY MCP_ADMIN_TOKEN COREX_MCP_TOKEN MCP_SERVICE_TOKEN; do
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

        # Swarm publishes the node receiver. Compose does not, and peers on other
        # hosts need the same password, so there it stays the operator's choice.
        if [ "$TARGET" = "swarm" ] && [ -z "$(env_get REMOTE_NODE_API_PASSWORD "$env_file")" ]; then
            generate_node_api_login "$env_file"
            log "Generated missing REMOTE_NODE_API_PASSWORD in $env_file"
        fi
    fi

    [ "$ENABLE_XDP" -eq 0 ] || enable_xdp_env "$env_file"
    normalize_data_dir
    warn_insecure_defaults
}

# True when a COMPOSE_PROFILES value turns on the xdp profile.
profiles_include_xdp() {
    case ",$(printf '%s' "$1" | tr -d '[:space:]')," in
        *,xdp,*|*,\*,*) return 0 ;;
    esac
    return 1
}

# True when XDP is turned on by the flag now, or by .env from before.
xdp_requested() {
    [ "$ENABLE_XDP" -eq 1 ] || profiles_include_xdp "$(env_get COMPOSE_PROFILES "$INSTALL_DIR/.env")"
}

# The three settings only work together: see xdp-guard/README.md.
enable_xdp_env() {
    local env_file="$1" profiles
    profiles=$(env_get COMPOSE_PROFILES "$env_file")
    if ! profiles_include_xdp "$profiles"; then
        set_env COMPOSE_PROFILES "${profiles:+$profiles,}xdp" "$env_file"
    fi
    # Keep a working directory from an older setup.
    case "$(env_get XDP_BPFFS_HOST_DIR "$env_file")" in
        /sys/fs/bpf|/sys/fs/bpf/*) ;;
        *) set_env XDP_BPFFS_HOST_DIR /sys/fs/bpf/corex-xdp "$env_file" ;;
    esac
    set_env POLICY_AGENT_XDP_CAP BPF "$env_file"
}

# Whoever can log in to the node receiver can replace the Angie configuration.
generate_node_api_login() {
    local env_file="$1" value
    value=$(provided_env_value REMOTE_NODE_API_PASSWORD)
    set_env REMOTE_NODE_API_PASSWORD "${value:-$(random_hex 32)}" "$env_file"
    if [ -z "$(env_get REMOTE_NODE_API_USER "$env_file")" ]; then
        value=$(provided_env_value REMOTE_NODE_API_USER)
        set_env REMOTE_NODE_API_USER "${value:-admin}" "$env_file"
    fi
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
    # Unlike Compose, Swarm does not create the source of a bind mount.
    if [ "$TARGET" = "swarm" ]; then
        mkdir -p "$target/valkey-replica" \
            || die "unable to create persistent data directories under $target"
    fi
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
    if [ "$TARGET" = "podman" ]; then
        COMPOSE_FILES+=( -f docker-compose.podman.yml )
    fi
    local engine
    engine=$(env_get COREX_PROXY_ENGINE "$INSTALL_DIR/.env")
    if [ "$engine" = "haproxy" ]; then
        COMPOSE_FILES+=( -f docker-compose.haproxy.yml )
        if is_true "$ha_enabled"; then
            COMPOSE_FILES+=( -f docker-compose.ha.haproxy.yml )
        fi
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
    local backup_dir project_dir cid postgres_cid postgres_state dump_file
    [ "$COMMAND" = "update" ] || return 0
    [ "$SKIP_BACKUP" -eq 0 ] || {
        warn "skipping pre-update backup because --skip-backup was supplied"
        return 0
    }

    backup_dir="$INSTALL_DIR/backups/$(date -u +%Y%m%d%H%M%S)"
    # The database dump and .env in here hold secrets.
    (umask 077 && mkdir -p "$backup_dir") || die "unable to create backup directory $backup_dir"
    chmod 700 "$INSTALL_DIR/backups" || die "unable to restrict access to $INSTALL_DIR/backups"
    cp "$INSTALL_DIR/.env" "$backup_dir/.env" 2>/dev/null || true
    [ ! -f "$INSTALL_DIR/$STATE_FILENAME" ] || cp "$INSTALL_DIR/$STATE_FILENAME" "$backup_dir/$STATE_FILENAME"

    if uses_compose; then
        project_dir=$(current_project_dir)
        if [ -n "$project_dir" ]; then
            postgres_cid=$(compose_env "$project_dir" ps -q postgres 2>/dev/null | head -n 1 || true)
            if [ -n "$postgres_cid" ]; then
                require_cmd gzip
                dump_file="$backup_dir/postgres.sql.gz"
                log_busy "Creating PostgreSQL backup at $dump_file..."
                (umask 077 && : >"$dump_file") || die "unable to create $dump_file"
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
            log_busy "Creating PostgreSQL backup at $dump_file..."
            (umask 077 && : >"$dump_file") || die "unable to create $dump_file"
            if ! docker exec "$cid" sh -c 'pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB"' | gzip >"$dump_file"; then
                die "PostgreSQL backup failed; rerun with --skip-backup to update anyway"
            fi
        else
            warn "no local postgres Swarm task found; skipping database dump"
        fi
    elif [ -f "$INSTALL_DIR/current/bare-host/corex-host.py" ]; then
        # The status is an error as soon as any service is stopped.
        postgres_state=$(bare_host "$INSTALL_DIR/current" status 2>/dev/null \
            | awk '$1 == "postgres" { print $2 }') || true
        if [ "$postgres_state" != STOPPED ]; then
            require_cmd gzip
            dump_file="$backup_dir/postgres.sql.gz"
            log_busy "Creating PostgreSQL backup at $dump_file..."
            (umask 077 && : >"$dump_file") || die "unable to create $dump_file"
            # shellcheck disable=SC2016
            if ! bare_host "$INSTALL_DIR/current" exec postgres -- \
                sh -c 'pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB"' | gzip >"$dump_file"; then
                die "PostgreSQL backup failed; rerun with --skip-backup to update anyway"
            fi
        else
            warn "the postgres service is not running; skipping database dump"
        fi
    else
        warn "no earlier bare-host release found; skipping database dump"
    fi
    spinner_stop
}

# Run docker compose in the given project directory with the image registry
# and tag pinned in the environment (shell env takes precedence over .env in
# compose interpolation), so every compose invocation resolves identical
# image references.
compose_env() {
    local project_dir="$1"
    local -a program=(docker compose)
    shift
    if [ "$TARGET" = "podman" ]; then
        program=(env "DOCKER_HOST=unix://$PODMAN_SOCKET" "$COMPOSE_PROGRAM")
    fi
    set_compose_files
    (cd "$project_dir" && env COREX_IMAGE_REGISTRY="$IMAGE_REGISTRY" COREX_IMAGE_TAG="$IMAGE_TAG" \
        "${program[@]}" "${COMPOSE_FILES[@]}" "$@")
}

# Compose and the API talk to Podman through this socket.
podman_start_socket() {
    systemctl enable --now podman.socket >/dev/null 2>&1 || die "unable to start podman.socket"
    [ -S "$PODMAN_SOCKET" ] || die "podman.socket is running, but there is no $PODMAN_SOCKET"
}

# Podman has no daemon that starts containers after a reboot, or that stops them
# before one: systemd would wait 90 seconds for those that ignore its signal.
podman_install_boot_service() {
    local podman unit
    podman=$(command -v podman)
    unit=$(basename "$PODMAN_UNIT")
    cat >"$PODMAN_UNIT.tmp" <<EOF || die "unable to write $PODMAN_UNIT"
# Written by the coreX installer. Changes are lost with the next update.
[Unit]
Description=coreX Manager containers
Wants=network-online.target podman.socket
After=network-online.target podman.socket

[Service]
Type=oneshot
RemainAfterExit=yes
TimeoutStartSec=infinity
ExecStart=$podman start --all --filter label=com.docker.compose.project=corex
ExecStop=$podman stop --all --filter label=com.docker.compose.project=corex

[Install]
WantedBy=multi-user.target
EOF
    mv -f "$PODMAN_UNIT.tmp" "$PODMAN_UNIT" || die "unable to write $PODMAN_UNIT"
    systemctl daemon-reload || die "systemctl daemon-reload failed"
    systemctl enable --now "$unit" >/dev/null 2>&1 || die "unable to start $unit; see: journalctl -u $unit"
}

podman_remove_boot_service() {
    [ -f "$PODMAN_UNIT" ] || return 0
    systemctl disable --now "$(basename "$PODMAN_UNIT")" >/dev/null 2>&1 || true
    rm -f "$PODMAN_UNIT"
    systemctl daemon-reload || true
}

# Compose would need BuildKit for this, which Podman does not have.
podman_build_images() {
    local entry name dockerfile context key value proxy_image proxy_docker
    proxy_image=$(proxy_image_name)
    proxy_docker=angie/Dockerfile
    [ "$proxy_image" = "corex-plat-haproxy" ] && proxy_docker=haproxy/Dockerfile
    local -a args entries=(
        "corex-plat-api backend/Dockerfile ."
        "$proxy_image $proxy_docker ."
        "corex-plat-policy-agent policy-agent/Dockerfile ."
        "corex-plat-frontend frontend/Dockerfile frontend"
        "corex-plat-mcp-gateway-rs mcp-gateway-rs/Dockerfile ."
        "corex-plat-mcp-server mcp-server/Dockerfile ."
    )
    if xdp_requested; then
        entries+=("corex-plat-xdp-guard xdp-guard/Dockerfile .")
    fi
    for entry in "${entries[@]}"; do
        IFS=' ' read -r name dockerfile context <<<"$entry"
        args=(--pull=newer)
        [ "$NO_CACHE" -eq 0 ] || args+=(--no-cache)
        for key in ANGIE_VERSION AWSLC_TAG XNGIN_REF; do
            value=$(env_get "$key" "$INSTALL_DIR/.env")
            if [ -n "$value" ] && grep -q "^ARG $key" "$RELEASE_DIR/$dockerfile"; then
                args+=(--build-arg "$key=$value")
            fi
        done
        log "Building $name..."
        (cd "$RELEASE_DIR" \
            && podman build "${args[@]}" -t "$IMAGE_REGISTRY/$name:$IMAGE_TAG" -f "$dockerfile" "$context") \
            || die "failed to build $name"
    done
}

# Run the service manager of the bare target from a release tree.
bare_host() {
    local tree="$1"
    shift
    env COREX_IMAGE_REGISTRY="$IMAGE_REGISTRY" COREX_IMAGE_TAG="$IMAGE_TAG" \
        python3 -I "$tree/bare-host/corex-host.py" --root "$INSTALL_DIR" "$@"
}

bare_check() {
    [ -f "$SOURCE_ROOT/bare-host/corex-host.py" ] \
        || die "$REF does not support --target bare yet; use a newer --ref"
    bare_host "$SOURCE_ROOT" check || die "this host is not ready for --target bare; nothing was changed"
}

bare_pull() {
    log "Downloading and unpacking images..."
    bare_host "$RELEASE_DIR" pull --release "$RELEASE_DIR" \
        || die "unable to install the images with tag $IMAGE_TAG; CI publishes them for commits on main, and the bare target cannot build its own"
}

bare_up() {
    log "Starting services..."
    cat >"$INSTALL_DIR/corex-host" <<EOF || die "unable to write $INSTALL_DIR/corex-host"
#!/bin/sh
exec python3 -I "$INSTALL_DIR/current/bare-host/corex-host.py" --root "$INSTALL_DIR" "\$@"
EOF
    chmod 755 "$INSTALL_DIR/corex-host"
    bare_host "$INSTALL_DIR/current" up || die "not all coreX services started"
}

# The firewall of the distro blocks these ports until somebody opens them.
# Published container ports bypass it, so this is only needed here.
bare_firewall_hint() {
    if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
        log "  Firewall:     firewalld is on. To let other machines in:"
        log "                firewall-cmd --permanent --add-port={80,443,3443}/tcp --add-port=443/udp"
        log "                firewall-cmd --reload"
    elif command -v ufw >/dev/null 2>&1 && [[ "$(LC_ALL=C ufw status 2>/dev/null)" == *"Status: active"* ]]; then
        log "  Firewall:     ufw is on. To let other machines in:"
        log "                ufw allow 80,443,3443/tcp"
        log "                ufw allow 443/udp"
    else
        return 0
    fi
    log "                This leaves 3000, 3001, 8000 (API) and 8089 (MCP gateway) closed."
    log "                Open those you need, and only to networks you trust."
}

# Check whether CI published prebuilt images for the target commit. Public
# GHCR packages allow anonymous manifest inspection without docker login.
proxy_image_name() {
    local engine=""
    if [ "$PROXY_ENGINE_SET" -eq 1 ]; then
        engine="$PROXY_ENGINE"
    elif [ -f "$INSTALL_DIR/.env" ]; then
        engine=$(env_get COREX_PROXY_ENGINE "$INSTALL_DIR/.env")
    fi
    if [ "$engine" = "haproxy" ]; then
        printf '%s' corex-plat-haproxy
    else
        printf '%s' corex-plat-angie
    fi
}

prebuilt_images_available() {
    local name
    local -a names=()
    local engine=docker
    [ "$TARGET" != "podman" ] || engine=podman
    for name in "${PREBUILT_IMAGE_NAMES[@]}"; do
        if [ "$name" = "corex-plat-angie" ]; then
            names+=("$(proxy_image_name)")
        else
            names+=("$name")
        fi
    done
    if uses_compose; then
        if xdp_requested; then
            names+=(corex-plat-xdp-guard)
        fi
    fi
    for name in "${names[@]}"; do
        "$engine" manifest inspect "$IMAGE_REGISTRY/$name:$IMAGE_TAG" >/dev/null 2>&1 || return 1
    done
    return 0
}

compose_validate() {
    compose_env "$RELEASE_DIR" config --quiet \
        || die "Compose configuration validation failed"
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

    if [ "$TARGET" = "podman" ]; then
        podman_build_images
        return 0
    fi

    local build_args=(--pull)
    if [ "$NO_CACHE" -eq 1 ]; then
        build_args+=(--no-cache)
    fi

    log "Building local container images..."
    compose_env "$RELEASE_DIR" build "${build_args[@]}" \
        || die "docker compose build failed"
}

compose_up() {
    local -a options=(-d --remove-orphans)
    [ "$TARGET" != "podman" ] || options+=(--no-build)
    log "Starting Compose services..."
    compose_env "$RELEASE_DIR" up "${options[@]}" \
        || die "Compose could not start all services"
    [ "$TARGET" != "podman" ] || podman_install_boot_service
}

compose_check_exited() {
    local exited line service code bad=0
    exited=$(compose_env "$RELEASE_DIR" ps --all --status exited --format '{{.Service}} {{.ExitCode}}' 2>/dev/null || true)
    [ -n "$exited" ] && while IFS= read -r line; do
        [ -z "$line" ] && continue
        service=${line% *}
        code=${line##* }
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
    if [ "$(env_get COREX_PROXY_ENGINE "$INSTALL_DIR/.env")" = "haproxy" ]; then
        build_one_swarm_image corex-plat-haproxy haproxy/Dockerfile .
    else
        build_one_swarm_image corex-plat-angie angie/Dockerfile .
    fi
    build_one_swarm_image corex-plat-policy-agent policy-agent/Dockerfile .
    build_one_swarm_image corex-plat-frontend frontend/Dockerfile frontend
    build_one_swarm_image corex-plat-mcp-gateway-rs mcp-gateway-rs/Dockerfile .
    build_one_swarm_image corex-plat-mcp-server mcp-server/Dockerfile .
}

swarm_deploy() {
    local ha_enabled sentinel_hosts stack_env deploy_args setting key value
    ha_enabled=$(env_get HA_ENABLED "$INSTALL_DIR/.env")

    if is_true "$ha_enabled"; then
        stack_env=(
            "HA_ENABLED=true"
            "SWARM_MODE=true"
            # Without this nothing follows a failover: every client stays on
            # the first primary.
            "VALKEY_SENTINEL_ENABLED=true"
        )
        for setting in SWARM_ANGIE_REPLICAS=2 SWARM_AGENT_REPLICAS=2 \
            SWARM_VALKEY_REPLICA_REPLICAS=1 SWARM_SENTINEL_REPLICAS=3; do
            key=${setting%%=*}
            value=$(provided_env_value "$key")
            [ -n "$value" ] || value=$(env_get "$key" "$INSTALL_DIR/.env")
            value=${value:-${setting#*=}}
            [[ "$value" =~ ^[0-9]+$ ]] || die "$key must be a number, not '$value'"
            stack_env+=("$key=$value")
        done
        # An operator can turn this off with an empty CAP_VALKEY_SENTINELS.
        if ! grep -Eq '^[[:space:]]*CAP_VALKEY_SENTINELS=' "$INSTALL_DIR/.env"; then
            sentinel_hosts=$(env_get VALKEY_SENTINEL_HOSTS "$INSTALL_DIR/.env")
            stack_env+=("CAP_VALKEY_SENTINELS=${sentinel_hosts:-valkey-sentinel:26379}")
        fi
    else
        # Not from .env: .env.example has the counts for HA there.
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
        "SWARM_ANGIE_IMAGE=$(swarm_image_ref "$(proxy_image_name)")"
    )
    if [ "$(env_get COREX_PROXY_ENGINE "$INSTALL_DIR/.env")" = "haproxy" ]; then
        # docker-swarm.haproxy.yml says why the proxy service gets it like this.
        stack_env+=("SWARM_PROXY_DATA=haproxy")
    fi
    stack_env+=(
        "SWARM_POLICY_AGENT_IMAGE=$(swarm_image_ref corex-plat-policy-agent)"
        "SWARM_FRONTEND_IMAGE=$(swarm_image_ref corex-plat-frontend)"
        "SWARM_MCP_GATEWAY_RS_IMAGE=$(swarm_image_ref corex-plat-mcp-gateway-rs)"
        "SWARM_MCP_SERVER_IMAGE=$(swarm_image_ref corex-plat-mcp-server)"
    )

    deploy_args=(docker stack deploy -c docker-swarm.yml)
    if [ "$(env_get COREX_PROXY_ENGINE "$INSTALL_DIR/.env")" = "haproxy" ]; then
        deploy_args+=(-c docker-swarm.haproxy.yml)
    fi
    if [ -n "$REGISTRY" ]; then
        deploy_args+=(--with-registry-auth)
    fi
    deploy_args+=("$STACK_NAME")

    # From before the proxy service was renamed to `dataplane`. `stack deploy`
    # keeps it, and with it ports 80 and 443. Not `--prune`: that also removes
    # what was added with another file, such as docker-swarm.xdp.yml.
    if docker service inspect "${STACK_NAME}_angie" >/dev/null 2>&1; then
        log "Removing the old proxy service '${STACK_NAME}_angie'..."
        docker service rm "${STACK_NAME}_angie" >/dev/null \
            || die "could not remove the old proxy service '${STACK_NAME}_angie'"
    fi

    log "Deploying Swarm stack '$STACK_NAME'..."
    (
        cd "$RELEASE_DIR"
        export_env_file .env
        env "${stack_env[@]}" "${deploy_args[@]}"
    ) || die "docker stack deploy failed"
}

swarm_wait_converged() {
    local attempt output line service replicas current desired all_ready states rolled_back
    log_busy "Waiting for Swarm services to converge..."
    attempt=0
    # The nodes may still have to pull the images.
    while [ "$attempt" -lt 150 ]; do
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
            # shellcheck disable=SC2046 # one argument per service
            states=$(docker service inspect --format '{{.Spec.Name}} {{with .UpdateStatus}}{{.State}}{{end}}' \
                $(docker stack services "$STACK_NAME" --quiet) 2>/dev/null || true)
            if grep -Eq ' (updating|rollback_started)$' <<<"$states"; then
                all_ready=0
            fi
            if [ "$all_ready" -eq 1 ]; then
                # All replicas run then as well, but with the settings from before.
                rolled_back=$(sed -nE 's/ (paused|rollback_[a-z]+)$//p' <<<"$states" | tr '\n' ' ')
                if [ -n "$rolled_back" ]; then
                    warn "Swarm could not update: ${rolled_back% }. The version from before still runs. 'docker service ps --no-trunc <service>' shows why; run the update again after you fixed it"
                    return 0
                fi
                log "Swarm services converged."
                return 0
            fi
        fi
        attempt=$((attempt + 1))
        sleep 2
    done
    warn "not all Swarm services converged within 5 minutes; inspect 'docker stack services $STACK_NAME'"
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

# Print the first symlink in an absolute, normalized path, if there is one. A
# symlink in a parent directory redirects the path just as the last part does.
first_symlink_in_path() {
    local rest="${1#/}" prefix=""
    while [ -n "$rest" ]; do
        prefix="$prefix/${rest%%/*}"
        if [ -L "$prefix" ]; then
            printf '%s' "$prefix"
            return 0
        fi
        case "$rest" in
            */*) rest="${rest#*/}" ;;
            *) rest="" ;;
        esac
    done
}

is_system_path() {
    case "$1" in
        ""|/|/bin|/boot|/dev|/etc|/home|/lib|/lib64|/media|/mnt|/opt|/proc|/root|/run|/sbin|/srv|/sys|/tmp|/usr|/var|/Applications|/Library|/System|/Users|/private)
            return 0
            ;;
        /etc/*|/usr/bin|/usr/lib|/usr/local|/usr/sbin|/usr/share|/var/lib|/var/log)
            return 0
            ;;
        /home/*/*|/Users/*/*) ;;
        # Somebody's home directory.
        /home/*|/Users/*) return 0 ;;
    esac
    return 1
}

assert_safe_removal_path() {
    local path="$1" label="$2"
    case "$path" in
        *$'\n'*) die "refusing to remove $label path containing a newline" ;;
    esac
    ! is_system_path "$path" || die "refusing to remove unsafe $label path: '$path'"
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
    case "$TARGET" in
        compose) log "  - Docker Compose containers, networks, and named volumes" ;;
        podman) log "  - Podman containers, networks, and named volumes of coreX, and its boot service" ;;
        bare) log "  - coreX services, their unpacked images, and their logs in /var/log/corex" ;;
        *) log "  - Docker Swarm stack '$STACK_NAME', its services/networks, and local stack volumes" ;;
    esac
    log "  - installation root: $install_root"
    if ! path_is_within "$data_dir" "$install_root"; then
        log "  - external data directory: $data_dir"
    fi
    if [ "$TARGET" = "bare" ]; then
        log "Operating-system packages are not removed."
    else
        log "Container images and operating-system packages are not removed."
    fi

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
    case "$TARGET" in
        bare)
            require_cmd python3
            [ "$(id -u)" -eq 0 ] || die "--target bare needs root to remove services"
            return 0
            ;;
        podman)
            require_cmd podman
            find_compose_program || die "Docker Compose 2 or newer is not available, which the podman target needs"
            check_podman_host
            podman_start_socket
            return 0
            ;;
    esac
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

    log "Removing Compose deployment..."
    compose_env "$project_dir" down -v --remove-orphans \
        || die "Compose could not remove the deployment; installation files were not removed"
    [ "$TARGET" != "podman" ] || podman_remove_boot_service
}

uninstall_bare() {
    local tree="" candidate
    for candidate in "$INSTALL_DIR"/releases/* "$INSTALL_DIR/current"; do
        [ ! -f "$candidate/bare-host/corex-host.py" ] || tree="$candidate"
    done
    [ -n "$tree" ] || die "no release with bare-host/corex-host.py found; installation files were not removed"
    log "Removing coreX services..."
    bare_host "$tree" down || die "unable to remove the coreX services; installation files were not removed"
}

swarm_wait_removed() {
    local attempt=0 resources
    log_busy "Waiting for Swarm resources to be removed..."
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
    local data_dir="$1" install_root="$2" entries
    assert_safe_removal_path "$install_root" "installation root"
    assert_safe_removal_path "$data_dir" "data directory"

    if ! path_is_within "$data_dir" "$install_root"; then
        if [ -e "$data_dir" ] || [ -L "$data_dir" ]; then
            log_busy "Removing data directory $data_dir..."
            if ! rm -rf -- "$data_dir"; then
                # A mount point is emptied but cannot be removed itself.
                [ -d "$data_dir" ] && entries=$(find "$data_dir" -mindepth 1 -maxdepth 1) && [ -z "$entries" ] \
                    || die "unable to remove data directory $data_dir; installation root was not removed"
                warn "data directory $data_dir is empty now but could not be removed; it is probably a mount point"
            fi
        fi
    fi

    log_busy "Removing installation root $install_root..."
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

    local install_root data_dir link
    install_root=$(canonicalize_absolute_path "$INSTALL_DIR")
    data_dir=$(resolve_data_dir_path "$(env_get DATA_DIR "$INSTALL_DIR/.env")")
    data_dir=$(canonicalize_absolute_path "$data_dir")
    [ ! -L "$install_root" ] \
        || die "refusing to uninstall through symlinked installation root $install_root; use its real path"
    [ ! -L "$data_dir" ] \
        || die "refusing to remove symlinked data directory $data_dir; use its real path or remove it manually"
    if ! path_is_within "$data_dir" "$install_root"; then
        link=$(first_symlink_in_path "$data_dir")
        [ -z "$link" ] \
            || die "refusing to remove data directory $data_dir through symlink $link; set DATA_DIR in $INSTALL_DIR/.env to its real path or remove it manually"
    fi
    assert_safe_removal_path "$install_root" "installation root"
    assert_safe_removal_path "$data_dir" "data directory"

    check_uninstall_prerequisites
    confirm_uninstall "$data_dir" "$install_root"

    case "$TARGET" in
        compose|podman) uninstall_compose ;;
        bare) uninstall_bare ;;
        *) uninstall_swarm ;;
    esac
    remove_uninstall_files "$data_dir" "$install_root"

    log "coreX Manager uninstall completed."
}

wait_for_api_health() {
    [ "$SKIP_HEALTH_CHECK" -eq 0 ] || {
        warn "skipping API health check because --skip-health-check was supplied"
        return 0
    }

    local url="https://127.0.0.1:8000/api/v1/health" attempt=0
    log_busy "Waiting for API health endpoint..."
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
    # A plain mv follows the existing link and moves the new one into the old
    # release. -T (GNU, BusyBox) and -h (BSD, macOS) replace the link itself.
    mv -fT "$tmp_link" "$INSTALL_DIR/current" 2>/dev/null \
        || mv -fh "$tmp_link" "$INSTALL_DIR/current" 2>/dev/null \
        || { rm -f "$INSTALL_DIR/current" && mv -f "$tmp_link" "$INSTALL_DIR/current"; } \
        || die "unable to update $INSTALL_DIR/current"
    [ "$(readlink "$INSTALL_DIR/current")" = "$RELEASE_DIR" ] \
        || die "$INSTALL_DIR/current does not point at $RELEASE_DIR"
}

copy_canonical_installer() {
    local target="$INSTALL_DIR/corex-install.sh"
    if [ -f "$RELEASE_DIR/install.sh" ]; then
        # A new file, because this may be the one that is running.
        if ! { cp "$RELEASE_DIR/install.sh" "$target.tmp" && chmod +x "$target.tmp" && mv -f "$target.tmp" "$target"; }; then
            rm -f "$target.tmp"
            warn "unable to copy canonical installer"
        fi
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

# True when this repository is a coreX service image, with or without a registry.
corex_image_repository() {
    local repo="${1#localhost/}"
    case "$repo" in
        corex-plat-?*|*/corex-plat-?*) return 0 ;;
    esac
    return 1
}

# After a successful update, drop coreX service images that this host no longer
# runs. The current tag stays, and so does any image a container still uses.
# Third-party images such as postgres and valkey are left alone: they may belong
# to something else on the host. Swarm workers are not reached from here.
prune_old_corex_images() {
    local engine images repo tag ref removed=0

    [ "$COMMAND" = "update" ] || return 0
    [ "$NO_DEPLOY" -eq 0 ] || return 0
    case "$TARGET" in
        compose|swarm|podman) ;;
        *) return 0 ;;
    esac

    engine=$(container_engine)
    if ! images=$("$engine" images --format '{{.Repository}} {{.Tag}}' 2>/dev/null); then
        warn "unable to list $engine images; unused coreX images were not removed"
        return 0
    fi
    [ -n "$images" ] || return 0

    log "Removing unused coreX images from earlier versions..."
    while IFS=' ' read -r repo tag; do
        [ -n "$repo" ] || continue
        [ "$repo" != "<none>" ] || continue
        if [ -z "$tag" ] || [ "$tag" = "<none>" ]; then
            continue
        fi
        corex_image_repository "$repo" || continue
        [ "$tag" != "$IMAGE_TAG" ] || continue

        ref="$repo:$tag"
        if "$engine" rmi "$ref" >/dev/null 2>&1; then
            removed=$((removed + 1))
        fi
        # A tag that is still present is in use, or the engine refused it.
        # Either way the upgrade already succeeded, so leave it.
    done <<EOF
$images
EOF

    if [ "$removed" -gt 0 ]; then
        log "Removed $removed unused coreX image tag(s)."
    fi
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

    case "$(state_get TARGET "$state_file")" in
        podman)
            podman ps --all --filter label=com.docker.compose.project=corex \
                --format 'table {{.Names}}\t{{.Status}}' 2>/dev/null || true
            return 0
            ;;
        bare)
            bare_host "$INSTALL_DIR/current" status || true
            return 0
            ;;
    esac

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

# shellcheck disable=SC2317,SC2329 # called by the EXIT trap
cleanup() {
    spinner_stop
    if [ -n "${EXTRACT_TMP_DIR:-}" ] && [ -d "${EXTRACT_TMP_DIR:-}" ]; then
        rm -rf "$EXTRACT_TMP_DIR"
    fi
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
            --data-dir)
                need_arg "$@"
                DATA_DIR_OPTION="$2"
                DATA_DIR_OPTION_SET=1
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
            --proxy)
                need_arg "$@"
                PROXY_ENGINE="$2"
                PROXY_ENGINE_SET=1
                shift
                ;;
            --enable-xdp) ENABLE_XDP=1 ;;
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

refuse_symlinked_data_dir_option() {
    local link
    link=$(first_symlink_in_path "$DATA_DIR_OPTION")
    [ -z "$link" ] \
        || die "--data-dir may not go through a symlink: $link; use the real path"
}

# --data-dir only chooses where a new installation keeps its data. Everything is
# checked here, before the installer writes anything.
validate_data_dir_option() {
    [ "$DATA_DIR_OPTION_SET" -eq 1 ] || return 0

    local install_root reserved entries configured
    if installer_installation_present; then
        configured=$(env_get DATA_DIR "$INSTALL_DIR/.env")
        die "--data-dir can only be used for a fresh install, but coreX is already installed at $INSTALL_DIR${configured:+ (DATA_DIR=$configured)}; rerun without --data-dir"
    fi
    [ "$COMMAND" = "install" ] || die "--data-dir can only be used for a fresh install, not with $COMMAND"

    case "$DATA_DIR_OPTION" in
        /*) ;;
        *) die "--data-dir must be an absolute path: '$DATA_DIR_OPTION'" ;;
    esac
    # A colon would split the Compose volume entries; the other characters
    # do not survive the round trip through .env.
    case "$DATA_DIR_OPTION" in
        *[!A-Za-z0-9_./@%+=,\ -]*)
            die "--data-dir may only contain letters, digits, spaces, and _ . / @ % + = , -"
            ;;
    esac

    DATA_DIR_OPTION=$(canonicalize_absolute_path "$DATA_DIR_OPTION")
    install_root=$(canonicalize_absolute_path "$INSTALL_DIR")

    # uninstall deletes the data directory, so refuse here what it would refuse.
    ! is_system_path "$DATA_DIR_OPTION" \
        || die "--data-dir may not be a system directory: $DATA_DIR_OPTION; use a dedicated subdirectory"
    refuse_symlinked_data_dir_option
    ! path_is_within "$install_root" "$DATA_DIR_OPTION" \
        || die "--data-dir may not contain the installation root $install_root"
    for reserved in releases current backups; do
        ! path_is_within "$DATA_DIR_OPTION" "$install_root/$reserved" \
            || die "--data-dir may not be inside $install_root/$reserved, which the installer manages"
    done

    if [ -e "$DATA_DIR_OPTION" ]; then
        [ -d "$DATA_DIR_OPTION" ] || die "--data-dir is not a directory: $DATA_DIR_OPTION"
        # A newly formatted disk has lost+found at its mount point.
        entries=$(find "$DATA_DIR_OPTION" -mindepth 1 -maxdepth 1 ! -name lost+found) \
            || die "unable to read --data-dir $DATA_DIR_OPTION"
        [ -z "$entries" ] \
            || die "--data-dir must be empty: $DATA_DIR_OPTION; a fresh install cannot adopt existing data, and uninstall would delete it"
    fi

    # Compose prefers an exported DATA_DIR over the one in .env.
    unset DATA_DIR
}

bpffs_mounted() {
    local mount_point fs_type _
    [ -r "$PROC_MOUNTS" ] || return 1
    while IFS=' ' read -r _ mount_point fs_type _; do
        [ "$mount_point" = /sys/fs/bpf ] && [ "$fs_type" = bpf ] && return 0
    done <"$PROC_MOUNTS"
    return 1
}

# Checked before the installer writes anything: with the XDP settings in .env,
# policy-agent cannot start on a host without bpffs.
validate_xdp_option() {
    [ "$ENABLE_XDP" -eq 1 ] || return 0

    case "$COMMAND" in
        install|update) ;;
        *) die "--enable-xdp cannot be used with $COMMAND" ;;
    esac
    [ "${TARGET:-compose}" != "swarm" ] \
        || die "--enable-xdp does not support Swarm; see docker-swarm.xdp.yml"
    [ "$(uname -s)" = "Linux" ] || die "--enable-xdp needs a Linux host"

    local release major minor
    release=$(uname -r)
    major=${release%%.*}
    minor=${release#*.}
    minor=${minor%%[!0-9]*}
    [[ "$major" =~ ^[0-9]+$ && "$minor" =~ ^[0-9]+$ ]] \
        || die "--enable-xdp could not read the kernel version: $release"
    if [ "$major" -lt 5 ] || { [ "$major" -eq 5 ] && [ "$minor" -lt 10 ]; }; then
        die "--enable-xdp needs Linux kernel 5.10 or newer; this host runs $release"
    fi
    bpffs_mounted \
        || die "--enable-xdp needs bpffs at /sys/fs/bpf; mount it with: mount -t bpf bpf /sys/fs/bpf"

    # Compose prefers exported values over the ones in .env.
    unset COMPOSE_PROFILES XDP_BPFFS_HOST_DIR POLICY_AGENT_XDP_CAP
}

# Containers must run on this host's kernel, with real root. Settings that are
# already in .env (set by hand, or staged with --no-deploy) only get a warning,
# so that they cannot block an update.
validate_xdp_docker() {
    [ "$TARGET" = "compose" ] && xdp_requested || return 0
    local engine unsupported=""
    engine=$(docker info --format '{{.OperatingSystem}} {{.SecurityOptions}}') \
        || die "unable to read the Docker engine details"
    case "$engine" in
        *"Docker Desktop"*) unsupported="Docker Desktop" ;;
        *name=rootless*) unsupported="rootless Docker" ;;
    esac
    [ -n "$unsupported" ] || return 0
    [ "$ENABLE_XDP" -eq 0 ] || die "--enable-xdp does not work with $unsupported"
    warn "XDP is turned on in $INSTALL_DIR/.env but does not work with $unsupported; remove xdp from COMPOSE_PROFILES to turn it off"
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
    local installed
    case "$TARGET" in
        compose|swarm|podman|bare) ;;
        *) die "--target must be compose, swarm, podman or bare" ;;
    esac
    # The old deployment would keep running, with the same data and ports.
    installed=$(state_get TARGET "$INSTALL_DIR/$STATE_FILENAME")
    if [ -n "$installed" ] && [ "$installed" != "$TARGET" ]; then
        case "$installed $TARGET" in
            *podman*|*bare*)
                die "coreX is installed at $INSTALL_DIR with --target $installed; the installer cannot change that to $TARGET"
                ;;
        esac
    fi
    case "$TARGET" in
        podman|bare)
            ! is_true "$(env_get HA_ENABLED "$INSTALL_DIR/.env")" || [ "$COMMAND" = "uninstall" ] \
                || die "HA_ENABLED=true needs --target compose or swarm"
            ;;
    esac
    [[ "$KEEP_RELEASES" =~ ^[0-9]+$ ]] || die "--keep-releases must be a non-negative integer"
    KEEP_RELEASES=$((10#$KEEP_RELEASES))
}

# The address other machines most likely reach this host at: the source address
# of its default route. Looking up a route sends nothing.
host_address() {
    local address=""
    if command -v ip >/dev/null 2>&1; then
        address=$(ip -4 route get 1.1.1.1 2>/dev/null \
            | awk '{ for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit } }') || address=""
    fi
    printf '%s' "${address:-localhost}"
}

# Containers create folders as root and then use them as other users, and
# PostgreSQL has to own its files. Shares with inherited ACLs or root squash
# break that, and it only shows as containers that never become healthy. Try it
# next to where the data goes; the probe is removed again.
check_data_dir_usable() {
    # Only root can change owners, here as in the containers.
    [ "$(id -u)" -eq 0 ] || return 0

    local data_dir base probe mode="" owner="" chowned=0 problem="" _
    if [ "$DATA_DIR_OPTION_SET" -eq 1 ]; then
        data_dir="$DATA_DIR_OPTION"
    else
        data_dir=$(resolve_data_dir_path "$(env_get DATA_DIR "$INSTALL_DIR/.env")")
    fi
    base="$data_dir"
    while [ ! -d "$base" ]; do
        base=$(dirname "$base")
    done

    probe="$base/.corex-install-check.$$"
    if ! mkdir "$probe" 2>/dev/null; then
        problem="root cannot create folders there. On NFS, export it to this host with no_root_squash (\"Squash no users\")"
    else
        IFS=' ' read -r mode _ <<<"$(ls -ldn "$probe")"
        # To another owner first: on a share that maps root to 70, the folder
        # belongs to 70 already, and "changing" it to that proves nothing.
        chown 1:1 "$probe" 2>/dev/null && chown 70:70 "$probe" 2>/dev/null && chowned=1
        IFS=' ' read -r _ _ owner _ <<<"$(ls -ldn "$probe")"
        rmdir "$probe" || warn "unable to remove $probe"
        case "${mode:7:3}" in
            r-[xt]|rw[xt]) ;;
            *) problem="new folders are closed to other users ($mode). On a NAS, remove the inherited (default) ACL from the folder" ;;
        esac
        if [ -z "$problem" ] && { [ "$chowned" -eq 0 ] || [ "$owner" != 70 ]; }; then
            problem="file owners cannot be changed. On NFS, export it to this host with no_root_squash (\"Squash no users\")"
        fi
    fi
    [ -n "$problem" ] || return 0

    problem="containers cannot use $base for data: $problem"
    # An installation that already runs there may have been adapted by hand.
    [ "$COMMAND" = "install" ] || { warn "$problem"; return 0; }
    die "$problem. Nothing was installed"
}

main() {
    local address
    parse_args "$@"
    case "$COMMAND" in
        status|uninstall) ;;
        *) print_logo ;;
    esac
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

    validate_data_dir_option
    validate_xdp_option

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
    check_data_dir_usable

    if [ "$NO_DEPLOY" -eq 0 ] && [ "$TARGET" = "podman" ]; then
        check_podman_host
        podman_start_socket
    elif [ "$NO_DEPLOY" -eq 0 ] && [ "$TARGET" = "bare" ]; then
        check_bare_host
    elif [ "$NO_DEPLOY" -eq 0 ]; then
        require_cmd docker
        docker info >/dev/null 2>&1 || die "Docker is not running or this user cannot access the Docker socket"
        if [ "$TARGET" = "compose" ]; then
            docker compose version >/dev/null 2>&1 || die "Docker Compose plugin is not available"
        else
            swarm_check_prerequisites
        fi
        validate_xdp_docker
    fi

    resolve_commit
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
    if [ "$NO_DEPLOY" -eq 0 ] && [ "$SKIP_BUILD" -eq 0 ] && [ "$BUILD_LOCAL" -eq 0 ] && [ "$TARGET" != "bare" ]; then
        # Swarm with --registry means "build and push to my own registry", so
        # prebuilt detection only applies to compose and registry-less swarm.
        if uses_compose || [ -z "$REGISTRY" ]; then
            log_busy "Checking for prebuilt images at $IMAGE_REGISTRY (tag $IMAGE_TAG)..."
            if prebuilt_images_available; then
                USE_PREBUILT=1
                log "Prebuilt images found for this commit; skipping local build."
            else
                log "No prebuilt images found for this commit; falling back to local build."
            fi
        fi
    fi

    local archive_url="${COREX_ARCHIVE_URL:-https://github.com/${REPO}/archive/${COMMIT}.tar.gz}"
    EXTRACT_TMP_DIR=""
    extract_source_archive "$archive_url"
    check_installer_version
    if [ "$NO_DEPLOY" -eq 0 ] && [ "$TARGET" = "bare" ]; then
        bare_check
    fi
    prepare_install_root
    stage_release

    create_or_update_env

    if [ "$COMMAND" = "install" ] && [ -f "$INSTALL_DIR/$STATE_FILENAME" ]; then
        warn "installer state already exists; continuing will replace the active deployment source"
    fi

    if [ "$NO_DEPLOY" -eq 0 ]; then
        perform_backup

        if uses_compose; then
            compose_validate
            compose_pull_and_build
        elif [ "$TARGET" = "bare" ]; then
            bare_pull
        else
            swarm_validate_image_distribution
            swarm_build_images
        fi
    fi

    switch_current

    if [ "$NO_DEPLOY" -eq 0 ]; then
        if uses_compose; then
            compose_up
            compose_check_exited
        elif [ "$TARGET" = "bare" ]; then
            bare_up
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
    if [ "$NO_DEPLOY" -eq 0 ] && [ "$TARGET" = "bare" ]; then
        bare_host "$RELEASE_DIR" prune --keep "$RELEASE_DIR" || warn "unable to delete unused images"
    else
        prune_old_corex_images
    fi

    log ""
    log "coreX Manager $COMMAND completed."
    log "  Install root: $INSTALL_DIR"
    log "  Data:         $(env_get DATA_DIR "$INSTALL_DIR/.env")"
    log "  Commit:       $COMMIT"
    log "  Release:      $RELEASE_DIR"
    log "  Target:       $TARGET"
    if [ "$INSTALLER_OUTDATED" -eq 1 ] && ! [ "${BASH_SOURCE[0]}" -ef "$INSTALL_DIR/corex-install.sh" ]; then
        log "  Installer:    use $INSTALL_DIR/corex-install.sh from now on; the one you ran may be out of date"
    fi
    if [ "$NO_DEPLOY" -eq 0 ]; then
        address=$(host_address)
        log "  Web UI:       https://$address:3443 (self-signed certificate)"
        log "  API:          https://$address:8000 (self-signed certificate)"
    fi
    if [ -f "$INSTALL_DIR/initial-admin-password" ]; then
        log "  Admin login:  user admin, password in $INSTALL_DIR/initial-admin-password"
    fi
    if [ "$ENABLE_XDP" -eq 1 ]; then
        log "  XDP:          sidecar enabled; finish the setup in System > Host Defense"
    fi
    if [ "$NO_DEPLOY" -eq 0 ] && [ "$TARGET" = "bare" ]; then
        log "  Services:     $INSTALL_DIR/corex-host status (also: logs, restart, exec)"
        bare_firewall_hint
    fi
}

# On one line: bash reads a script while it runs it, and must not go on reading
# here if an update has replaced this file.
main "$@"; exit
