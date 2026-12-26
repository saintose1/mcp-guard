#!/bin/sh
# MCP-Guard One-Line Installer for macOS and Linux (POSIX sh)
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/saintose1/mcp-guard/main/install.sh | sh
#
# Optional environment variables:
#   MCP_GUARD_VERSION     (default: latest, or e.g. v0.4.0)
#   MCP_GUARD_INSTALL_DIR (default: $HOME/.local/bin)

set -eu

REPO="saintose1/mcp-guard"
TMP_DIR=""

cleanup() {
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
}

trap cleanup EXIT INT TERM

die() {
    printf 'mcp-guard installer error: %s\n' "$1" >&2
    exit 1
}

download_file() {
    url="$1"
    dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -H "User-Agent: mcp-guard-installer" "$url" -o "$dest"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -U "mcp-guard-installer" "$url" -O "$dest"
    else
        die "neither curl nor wget is installed"
    fi
}

fetch_stdout() {
    url="$1"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -H "User-Agent: mcp-guard-installer" "$url"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -U "mcp-guard-installer" "$url" -O -
    else
        die "neither curl nor wget is installed"
    fi
}

compute_sha256() {
    file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" | awk '{print $1}' | tr '[:upper:]' '[:lower:]'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file" | awk '{print $1}' | tr '[:upper:]' '[:lower:]'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$file" | awk '{print $NF}' | tr '[:upper:]' '[:lower:]'
    else
        die "no SHA-256 tool found (expected sha256sum, shasum, or openssl)"
    fi
}

main() {
    raw_os="$(uname -s)"
    case "$raw_os" in
        Darwin) OS="darwin" ;;
        Linux)  OS="linux" ;;
        *) die "unsupported operating system: $raw_os (use install.ps1 on Windows)" ;;
    esac

    raw_arch="$(uname -m)"
    case "$raw_arch" in
        x86_64|amd64)   ARCH="amd64" ;;
        arm64|aarch64)  ARCH="arm64" ;;
        *) die "unsupported CPU architecture: $raw_arch" ;;
    esac

    requested_version="${MCP_GUARD_VERSION:-latest}"
    install_dir="${MCP_GUARD_INSTALL_DIR:-$HOME/.local/bin}"

    if [ "$requested_version" = "latest" ]; then
        printf 'Resolving latest MCP-Guard release from GitHub...\n'
        api_json="$(fetch_stdout "https://api.github.com/repos/${REPO}/releases/latest")"
        TAG="$(printf '%s\n' "$api_json" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
        if [ -z "$TAG" ]; then
            die "failed to resolve latest release tag from GitHub API"
        fi
    else
        case "$requested_version" in
            v*) TAG="$requested_version" ;;
            *)  TAG="v${requested_version}" ;;
        esac
    fi

    case "$TAG" in
        *[!A-Za-z0-9._-]*|"")
            die "invalid release tag: $TAG"
            ;;
    esac

    ASSET="mcp-guard-${OS}-${ARCH}"
    BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

    TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/mcp-guard-install.XXXXXX")"

    printf 'Downloading SHA256SUMS.txt (%s)...\n' "$TAG"
    download_file "${BASE_URL}/SHA256SUMS.txt" "${TMP_DIR}/SHA256SUMS.txt"

    EXPECTED_HASH="$(awk -v name="$ASSET" '
        {
            f = $2
            sub(/^\*/, "", f)
            if (f == name) {
                print tolower($1)
                exit
            }
        }
    ' "${TMP_DIR}/SHA256SUMS.txt")"

    if [ -z "$EXPECTED_HASH" ]; then
        die "SHA256SUMS.txt does not contain an entry for ${ASSET}"
    fi

    printf 'Downloading %s (%s)...\n' "$ASSET" "$TAG"
    download_file "${BASE_URL}/${ASSET}" "${TMP_DIR}/${ASSET}"

    ACTUAL_HASH="$(compute_sha256 "${TMP_DIR}/${ASSET}")"
    if [ "$ACTUAL_HASH" != "$EXPECTED_HASH" ]; then
        die "SHA-256 verification failed for ${ASSET}! Expected ${EXPECTED_HASH}, got ${ACTUAL_HASH}. Aborting."
    fi
    printf '  Verified SHA-256: %s\n' "$ACTUAL_HASH"

    mkdir -p "$install_dir"
    chmod 755 "${TMP_DIR}/${ASSET}"
    mv -f "${TMP_DIR}/${ASSET}" "${install_dir}/mcp-guard"

    INSTALLED_VER="$("${install_dir}/mcp-guard" --version)"
    printf '\nInstalled %s to %s/mcp-guard\n' "$INSTALLED_VER" "$install_dir"

    case ":${PATH}:" in
        *":${install_dir}:"*) ;;
        *)
            printf '\nNote: %s is not currently in your PATH. Add this to your shell profile:\n' "$install_dir"
            printf '  export PATH="%s:$PATH"\n' "$install_dir"
            ;;
    esac

    printf '\nNext steps:\n'
    printf '  mcp-guard demo --dashboard   # Run the 5-attack Red-Team demo + Live Console\n'
    printf '  mcp-guard status             # Inspect protection coverage across 6 AI harnesses\n'
    printf '  mcp-guard bench              # Run the reproducible 50-case security & latency benchmark\n\n'
}

main "$@"
