#!/bin/sh
set -eu

# Installer for rig and rig-proxy (macOS & Linux).
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/getzig/rig/main/install.sh | sh
#
# Environment variables:
#   RIG_VERSION            Version to install (default: latest; e.g. 0.1.0 or v0.1.0)
#   RIG_INSTALL_DIR        Destination directory (default: $HOME/.local/bin)
#   RIG_REPO               GitHub repository (default: getzig/rig)
#   RIG_DOWNLOAD_BASE_URL  Override download base URL (requires explicit RIG_VERSION)

REPO="${RIG_REPO:-getzig/rig}"
INSTALL_DIR="${RIG_INSTALL_DIR:-${HOME}/.local/bin}"
REQUESTED_VERSION="${RIG_VERSION:-latest}"
DOWNLOAD_BASE_URL="${RIG_DOWNLOAD_BASE_URL:-}"

say() {
  printf '%s\n' "$*"
}

err() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || err "required command not found: $1"
}

detect_target() {
  os="$(uname -s)"
  arch="$(uname -m)"

  case "$os" in
    Darwin)
      if [ "$arch" = "x86_64" ]; then
        if [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || printf '0')" = "1" ]; then
          arch="arm64"
        fi
      fi
      case "$arch" in
        arm64|aarch64) printf '%s' "aarch64-macos" ;;
        x86_64)        printf '%s' "x86_64-macos" ;;
        *) err "unsupported macOS architecture: ${arch} (build from source with 'zig build')" ;;
      esac
      ;;
    Linux)
      case "$arch" in
        x86_64|amd64)  printf '%s' "x86_64-linux-musl" ;;
        aarch64|arm64) printf '%s' "aarch64-linux-musl" ;;
        *) err "unsupported Linux architecture: ${arch} (build from source with 'zig build')" ;;
      esac
      ;;
    *)
      err "unsupported operating system: ${os} (use install.ps1 on Windows, or build from source with 'zig build')"
      ;;
  esac
}

download() {
  url="$1"
  dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$dest"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" "$url"
  else
    err "either 'curl' or 'wget' is required to download rig"
  fi
}

resolve_latest_tag() {
  latest_url="https://github.com/${REPO}/releases/latest"
  final_url=""

  if command -v curl >/dev/null 2>&1; then
    final_url="$(curl -fsSL -o /dev/null -w '%{url_effective}' "$latest_url")" || final_url=""
  elif command -v wget >/dev/null 2>&1; then
    final_url="$(wget --spider -S --max-redirect=10 "$latest_url" 2>&1 | awk '/^[[:space:]]*Location:/ { loc=$2 } END { print loc }' | tr -d '\r')" || final_url=""
  else
    err "either 'curl' or 'wget' is required to resolve the latest release"
  fi

  tag="${final_url##*/}"
  case "$tag" in
    v*)
      printf '%s' "$tag"
      ;;
    *)
      err "failed to resolve latest release tag from ${latest_url} (set RIG_VERSION=vX.Y.Z explicitly)"
      ;;
  esac
}

sha256_file() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{ print $1 }'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{ print $1 }'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$file" | awk '{ print $NF }'
  else
    err "no SHA-256 tool found (expected sha256sum, shasum, or openssl)"
  fi
}

install_binary() {
  src="$1"
  name="$2"
  tmp_dest="${INSTALL_DIR}/.${name}.tmp.$$"
  cp "$src" "$tmp_dest"
  chmod 0755 "$tmp_dest"
  mv -f "$tmp_dest" "${INSTALL_DIR}/${name}"
}

main() {
  need_cmd tar
  need_cmd awk
  need_cmd mktemp

  target="$(detect_target)"

  if [ "$REQUESTED_VERSION" = "latest" ]; then
    if [ -n "$DOWNLOAD_BASE_URL" ]; then
      err "RIG_VERSION must be explicitly set when RIG_DOWNLOAD_BASE_URL is used"
    fi
    tag="$(resolve_latest_tag)"
  else
    case "$REQUESTED_VERSION" in
      v*) tag="$REQUESTED_VERSION" ;;
      *)  tag="v${REQUESTED_VERSION}" ;;
    esac
  fi

  version="${tag#v}"
  pkg_name="rig-${version}-${target}"
  archive="${pkg_name}.tar.gz"

  if [ -n "$DOWNLOAD_BASE_URL" ]; then
    base_url="${DOWNLOAD_BASE_URL%/}"
  else
    base_url="https://github.com/${REPO}/releases/download/${tag}"
  fi

  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "$tmp_dir"' EXIT INT TERM

  say "Installing rig ${tag} (${target})..."
  download "${base_url}/${archive}" "${tmp_dir}/${archive}"
  download "${base_url}/SHA256SUMS.txt" "${tmp_dir}/SHA256SUMS.txt"

  expected_sha="$(awk -v f="$archive" '$2 == f || $2 == ("*" f) { print tolower($1); exit }' "${tmp_dir}/SHA256SUMS.txt")"
  [ -n "$expected_sha" ] || err "checksum entry for ${archive} not found in SHA256SUMS.txt"

  actual_sha="$(sha256_file "${tmp_dir}/${archive}" | tr '[:upper:]' '[:lower:]')"
  if [ "$actual_sha" != "$expected_sha" ]; then
    err "SHA-256 mismatch for ${archive}: expected ${expected_sha}, got ${actual_sha}"
  fi

  tar -xzf "${tmp_dir}/${archive}" -C "$tmp_dir"

  src_dir="${tmp_dir}/${pkg_name}"
  [ -f "${src_dir}/rig" ] || err "archive missing rig binary"
  [ -f "${src_dir}/rig-proxy" ] || err "archive missing rig-proxy binary"

  mkdir -p "$INSTALL_DIR"
  install_binary "${src_dir}/rig" "rig"
  install_binary "${src_dir}/rig-proxy" "rig-proxy"

  say "Installed rig and rig-proxy to ${INSTALL_DIR}"
  if installed_ver="$("${INSTALL_DIR}/rig" --version 2>/dev/null)"; then
    say "Verified: ${installed_ver}"
  fi

  case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
      say ""
      say "Note: ${INSTALL_DIR} is not in your PATH. Add it to your shell profile:"
      say "  export PATH=\"${INSTALL_DIR}:\$PATH\""
      ;;
  esac
}

main "$@"
