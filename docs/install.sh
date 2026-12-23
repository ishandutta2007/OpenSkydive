#!/bin/sh
# OpenSkydive verified installer for macOS 14+ and Linux x86_64.
# Usage: curl -fsSL https://ishandutta2007.github.io/OpenSkydive/install.sh | sh
#
# Environment overrides:
#   OPENSKYDIVE_INSTALL_DIR   Target directory for OpenSkydive.app or openskydive binary
#   OPENSKYDIVE_NO_OPEN=1     Skip launching OpenSkydive.app after macOS install
#   OPENSKYDIVE_RELEASE_URL   Custom base URL or file:// mirror for release artifacts
#   OPENSKYDIVE_OS            Override uname -s
#   OPENSKYDIVE_ARCH          Override uname -m
set -eu

GITHUB_REPO='ishandutta2007/OpenSkydive'
ARTIFACT_MAC='OpenSkydive-macOS.dmg'
ARTIFACT_LINUX='OpenSkydive-linux-x86_64.AppImage'
ARTIFACT_WIN='OpenSkydive-windows-x64.msi'
MANIFEST_FILE='SHA256SUMS'

WORK_DIR=""
DMG_MOUNT=""
STAGING_APP=""

log_info() {
  printf '%s\n' "$*"
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

on_exit() {
  if [ -n "$DMG_MOUNT" ]; then
    hdiutil detach -quiet "$DMG_MOUNT" >/dev/null 2>&1 || hdiutil detach -force -quiet "$DMG_MOUNT" >/dev/null 2>&1 || true
  fi
  if [ -n "$STAGING_APP" ]; then
    rm -rf "$STAGING_APP"
  fi
  if [ -n "$WORK_DIR" ]; then
    rm -rf "$WORK_DIR"
  fi
}

resolve_base_url() {
  if [ -n "${OPENSKYDIVE_RELEASE_URL:-}" ]; then
    RELEASE_BASE=${OPENSKYDIVE_RELEASE_URL%/}
    return
  fi
  case "$GITHUB_REPO" in
    *'{{'*) die "unrendered template repository slug" ;;
  esac
  RELEASE_BASE="https://github.com/$GITHUB_REPO/releases/latest/download"
}

download_file() {
  src_url=$1
  out_path=$2
  curl -fsSL --proto '=https,file' --proto-redir '=https' --retry 2 -o "$out_path" "$src_url" \
    || die "could not download $src_url"
}

compute_sha256() {
  target_path=$1
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$target_path" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$target_path" | awk '{print $1}'
  else
    printf 'missing\n'
  fi
}

verify_digest() {
  artifact_path=$1
  artifact_name=$2
  manifest_path="$WORK_DIR/$MANIFEST_FILE"

  expected_hash=$(awk -v target="$artifact_name" '
    {
      fname = $2
      sub(/^\*/, "", fname)
      if (fname == target) {
        print tolower($1)
        exit
      }
    }
  ' "$manifest_path")

  [ -n "$expected_hash" ] || die "$artifact_name missing from $MANIFEST_FILE; nothing was installed"
  case "$expected_hash" in
    *[!0-9a-f]*) die "invalid hash format in $MANIFEST_FILE for $artifact_name; nothing was installed" ;;
  esac
  [ "${#expected_hash}" -eq 64 ] || die "invalid hash length in $MANIFEST_FILE for $artifact_name; nothing was installed"

  actual_hash=$(compute_sha256 "$artifact_path")
  [ "$actual_hash" != "missing" ] || die "sha256sum or shasum is required; nothing was installed"
  [ "$actual_hash" = "$expected_hash" ] || die "checksum mismatch for $artifact_name ($actual_hash != $expected_hash); nothing was installed"
  log_info "Checksum OK ($artifact_name)"
}

fetch_and_verify() {
  artifact=$1
  WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/openskydive.XXXXXX")
  log_info "Fetching $artifact..."
  download_file "$RELEASE_BASE/$MANIFEST_FILE" "$WORK_DIR/$MANIFEST_FILE"
  download_file "$RELEASE_BASE/$artifact" "$WORK_DIR/$artifact"
  verify_digest "$WORK_DIR/$artifact" "$artifact"
}

setup_macos() {
  os_ver=$(sw_vers -productVersion 2>/dev/null || echo 0)
  os_major=${os_ver%%.*}
  [ "$os_major" -ge 14 ] 2>/dev/null || die "macOS 14 or newer is required (detected $os_ver)"
  command -v hdiutil >/dev/null 2>&1 || die "hdiutil is unavailable"

  if [ -n "${OPENSKYDIVE_INSTALL_DIR:-}" ]; then
    target_dir=$OPENSKYDIVE_INSTALL_DIR
  elif [ -w /Applications ]; then
    target_dir=/Applications
  else
    target_dir="$HOME/Applications"
    log_info "Using user Applications directory: $target_dir"
  fi

  fetch_and_verify "$ARTIFACT_MAC"

  DMG_MOUNT="$WORK_DIR/mnt"
  mkdir "$DMG_MOUNT"
  hdiutil attach -nobrowse -readonly -noautoopen -quiet -mountpoint "$DMG_MOUNT" "$WORK_DIR/$ARTIFACT_MAC" \
    || die "failed to mount $ARTIFACT_MAC"
  [ -d "$DMG_MOUNT/OpenSkydive.app" ] || die "OpenSkydive.app not found inside $ARTIFACT_MAC"

  mkdir -p "$target_dir" || die "unable to create $target_dir"
  [ -w "$target_dir" ] || die "directory $target_dir is not writable"

  STAGING_APP="$target_dir/.OpenSkydive.app.installing"
  rm -rf "$STAGING_APP"
  ditto "$DMG_MOUNT/OpenSkydive.app" "$STAGING_APP" || die "failed to copy OpenSkydive.app"
  hdiutil detach -quiet "$DMG_MOUNT" >/dev/null 2>&1 || hdiutil detach -force -quiet "$DMG_MOUNT" >/dev/null 2>&1 || true
  DMG_MOUNT=""

  if [ -e "$target_dir/OpenSkydive.app" ]; then
    rm -rf "$target_dir/OpenSkydive.app" || die "failed to replace existing $target_dir/OpenSkydive.app"
  fi
  mv "$STAGING_APP" "$target_dir/OpenSkydive.app" || die "failed to finalize OpenSkydive.app"
  STAGING_APP=""

  xattr -dr com.apple.quarantine "$target_dir/OpenSkydive.app" 2>/dev/null || true
  log_info "Installed $target_dir/OpenSkydive.app"

  if pgrep -x OpenSkydive >/dev/null 2>&1; then
    log_info "Note: OpenSkydive is already running; restart it to load the updated bundle."
  fi
  if [ "${OPENSKYDIVE_NO_OPEN:-0}" != 1 ]; then
    open "$target_dir/OpenSkydive.app" || log_info "Launch OpenSkydive from $target_dir."
  fi
}

setup_linux() {
  cpu_arch=${OPENSKYDIVE_ARCH:-$(uname -m)}
  case "$cpu_arch" in
    x86_64 | amd64) ;;
    *) die "Linux AppImage targets x86_64 only (detected $cpu_arch)" ;;
  esac

  target_dir=${OPENSKYDIVE_INSTALL_DIR:-"$HOME/.local/bin"}
  fetch_and_verify "$ARTIFACT_LINUX"

  mkdir -p "$target_dir" || die "unable to create $target_dir"
  chmod 755 "$WORK_DIR/$ARTIFACT_LINUX"
  mv "$WORK_DIR/$ARTIFACT_LINUX" "$target_dir/openskydive" || die "failed to install $target_dir/openskydive"
  log_info "Installed $target_dir/openskydive"

  case ":$PATH:" in
    *":$target_dir:"*) log_info "Run: openskydive" ;;
    *) log_info "Run: $target_dir/openskydive" ;;
  esac
}

main() {
  trap on_exit EXIT
  trap 'exit 130' INT TERM
  command -v curl >/dev/null 2>&1 || die "curl is required"

  resolve_base_url
  host_os=${OPENSKYDIVE_OS:-$(uname -s)}
  case "$host_os" in
    Darwin | darwin) setup_macos ;;
    Linux | linux) setup_linux ;;
    MINGW* | MSYS* | CYGWIN* | Windows* | windows)
      log_info "Windows MSI installer: $RELEASE_BASE/$ARTIFACT_WIN"
      log_info "Verify SHA-256 against: $RELEASE_BASE/$MANIFEST_FILE"
      ;;
    *) die "unsupported platform: $host_os" ;;
  esac
}

main "$@"
