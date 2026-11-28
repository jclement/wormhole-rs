#!/bin/sh
# Install wormhole-rs from its GitHub release:
#
#   curl -fsSL https://raw.githubusercontent.com/jclement/wormhole-rs/main/install.sh | sh
#   curl -fsSL …/install.sh | sh -s -- --version 0.2.0 --dir /usr/local/bin
#
# Picks the archive for this OS and CPU, refuses it unless its SHA-256 matches checksums.txt
# (and, when cosign is installed, unless checksums.txt carries the release workflow's
# signature), then puts the binary in ~/.local/bin (/usr/local/bin as root). A copy installed
# this way upgrades itself with `wormhole-rs update`. On a Mac, `brew install --cask
# jclement/tap/wormhole-rs` is the better route if you have Homebrew.
#
# Options (or the environment variable after each):
#   --version X.Y.Z   a release instead of the latest      WORMHOLE_RS_VERSION
#   --dir PATH        where the binary goes                 WORMHOLE_RS_INSTALL_DIR
#   --no-sudo         never use sudo for a root-owned dir   WORMHOLE_RS_NO_SUDO=1
#
# POSIX sh (dash, busybox ash, bash, zsh); needs curl or wget, tar, and sha256sum, shasum or
# openssl. The whole script is one function called on the last line, so a download cut short
# by the network runs nothing.

set -eu

REPO="jclement/wormhole-rs"
# Overridable so tests can serve a fake release from a local directory.
BASE_URL="${WORMHOLE_RS_BASE_URL:-https://github.com/$REPO/releases/download}"
LATEST_URL="${WORMHOLE_RS_LATEST_URL:-https://github.com/$REPO/releases/latest}"
API_URL="${WORMHOLE_RS_API_URL:-https://api.github.com/repos/$REPO/releases/latest}"

say() { printf '%s\n' "$*" >&2; }
die() {
	say "error: $*"
	exit 1
}
have() { command -v "$1" >/dev/null 2>&1; }

usage() {
	sed -n '2,20p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//' >&2 ||
		say "usage: install.sh [--version X.Y.Z] [--dir PATH] [--no-sudo]"
}

# fetch URL FILE: download URL to FILE (FILE "-" writes stdout). WORMHOLE_RS_DOWNLOADER
# forces one tool, for tests.
pick_downloader() {
	if [ -n "${WORMHOLE_RS_DOWNLOADER:-}" ]; then
		printf '%s\n' "$WORMHOLE_RS_DOWNLOADER"
	elif have curl; then
		echo curl
	elif have wget; then
		echo wget
	else
		die "need curl or wget to download"
	fi
}

fetch() {
	downloader=$(pick_downloader)
	case "$downloader" in
	curl) curl -fsSL --proto '=https,http' --retry 3 -o "$2" "$1" ;;
	wget) wget -q -O "$2" "$1" ;;
	*) die "unknown downloader '$downloader'" ;;
	esac
}

# final_url URL: where URL redirects to (printed), without downloading the page.
final_url() {
	if [ "$(pick_downloader)" = curl ]; then
		curl -fsSIL --proto '=https,http' -o /dev/null -w '%{url_effective}' "$1"
	else
		# GNU and busybox wget both print each hop's headers with -S; the last Location wins.
		wget -S --spider "$1" 2>&1 | sed -n 's/^ *[Ll]ocation: *\([^ ]*\).*/\1/p' | tail -n 1
	fi
}

sha256_of() {
	if have sha256sum; then
		sha256sum "$1" | cut -d' ' -f1
	elif have shasum; then
		shasum -a 256 "$1" | cut -d' ' -f1
	elif have openssl; then
		openssl dgst -sha256 "$1" | sed 's/.*= *//'
	else
		die "need sha256sum, shasum or openssl to check the download"
	fi
}

# Prints the GoReleaser platform suffix: darwin_arm64, linux_armv7, …
detect_platform() {
	os=$(uname -s)
	arch=$(uname -m)
	case "$os" in
	Darwin) os=darwin ;;
	Linux) os=linux ;;
	MINGW* | MSYS* | CYGWIN* | Windows_NT)
		die "on Windows, download wormhole-rs_<version>_windows_amd64.zip from https://github.com/$REPO/releases"
		;;
	*) die "no wormhole-rs build for $os; see https://github.com/$REPO/releases" ;;
	esac
	case "$arch" in
	x86_64 | amd64) arch=amd64 ;;
	aarch64 | arm64) arch=arm64 ;;
	armv7* | armv8l) arch=armv7 ;;
	*) die "no wormhole-rs build for $os on $arch; see https://github.com/$REPO/releases" ;;
	esac
	# An x86_64 shell under Rosetta on Apple silicon: take the native build.
	if [ "$os" = darwin ] && [ "$arch" = amd64 ] &&
		[ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = 1 ]; then
		arch=arm64
	fi
	if [ "$os" = darwin ] && [ "$arch" = armv7 ]; then
		die "no wormhole-rs build for darwin on $arch"
	fi
	printf '%s_%s\n' "$os" "$arch"
}

# The latest release's version, without the leading v. github.com/…/releases/latest redirects
# to …/releases/tag/vX.Y.Z and is not rate-limited; the API is (60 an hour per IP, which a
# shared NAT or CI runner exhausts), so it is only the fallback.
latest_version() {
	url=$(final_url "$LATEST_URL" 2>/dev/null || true)
	case "$url" in
	*/releases/tag/?*)
		tag=${url##*/releases/tag/}
		printf '%s\n' "${tag#v}"
		return 0
		;;
	esac
	json=$(fetch "$API_URL" -) || die "could not find the latest release (via $LATEST_URL or $API_URL)"
	tag=$(printf '%s\n' "$json" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1)
	[ -n "$tag" ] || die "could not find the latest release's tag in GitHub's answer"
	printf '%s\n' "${tag#v}"
}

# verify_signature DIR VERSION: checks checksums.txt against its cosign bundle when cosign is
# installed. The identity is exact: the release workflow on this very tag.
verify_signature() {
	if ! have cosign; then
		say "  signature: not checked (cosign is not installed; the SHA-256 check still applies)"
		return 0
	fi
	# A version manager's shim can be on PATH with no version selected; that is "no cosign",
	# not "bad signature".
	if ! cosign version >/dev/null 2>&1; then
		say "  signature: not checked ('cosign' is on PATH but does not run; the SHA-256 check still applies)"
		return 0
	fi
	fetch "$BASE_URL/v$2/checksums.txt.sigstore.json" "$1/checksums.txt.sigstore.json" ||
		die "could not download checksums.txt.sigstore.json"
	cosign verify-blob \
		--bundle "$1/checksums.txt.sigstore.json" \
		--certificate-identity "https://github.com/$REPO/.github/workflows/ci.yml@refs/tags/v$2" \
		--certificate-oidc-issuer https://token.actions.githubusercontent.com \
		"$1/checksums.txt" >/dev/null 2>&1 ||
		die "checksums.txt does not carry a valid signature from the v$2 release workflow; not installing"
	say "  signature: ok (cosign, release workflow for v$2)"
}

# Warn when another wormhole-rs comes first on PATH, or the install dir is not on it.
check_path() {
	dir=$1
	case ":$PATH:" in
	*":$dir:"*) ;;
	*)
		say ""
		say "$dir is not on your PATH. Add it, for example:"
		say "  echo 'export PATH=\"$dir:\$PATH\"' >> ~/.profile"
		return 0
		;;
	esac
	found=$(command -v wormhole-rs 2>/dev/null || true)
	if [ -n "$found" ] && [ "$found" != "$dir/wormhole-rs" ]; then
		say ""
		say "note: $found comes first on your PATH, so 'wormhole-rs' still runs that copy."
		say "      Remove it (brew uninstall --cask wormhole-rs, mise uninstall …) or reorder PATH."
	fi
}

main() {
	version="${WORMHOLE_RS_VERSION:-}"
	dir="${WORMHOLE_RS_INSTALL_DIR:-}"
	no_sudo="${WORMHOLE_RS_NO_SUDO:-}"
	while [ $# -gt 0 ]; do
		case "$1" in
		--version)
			[ $# -ge 2 ] || die "--version needs a value"
			version=$2
			shift 2
			;;
		--version=*)
			version=${1#*=}
			shift
			;;
		--dir)
			[ $# -ge 2 ] || die "--dir needs a value"
			dir=$2
			shift 2
			;;
		--dir=*)
			dir=${1#*=}
			shift
			;;
		--no-sudo)
			no_sudo=1
			shift
			;;
		-h | --help)
			usage
			exit 0
			;;
		*) die "unknown option '$1' (try --help)" ;;
		esac
	done

	platform=$(detect_platform)
	if [ -z "$version" ]; then
		version=$(latest_version)
	fi
	version=${version#v}
	case "$version" in
	*[!0-9A-Za-z.+-]* | "") die "'$version' does not look like a version" ;;
	esac
	if [ -z "$dir" ]; then
		if [ "$(id -u)" = 0 ]; then dir=/usr/local/bin; else dir="$HOME/.local/bin"; fi
	fi

	asset="wormhole-rs_${version}_${platform}.tar.gz"
	say "Installing wormhole-rs $version ($platform) into $dir"

	tmp=$(mktemp -d 2>/dev/null || mktemp -d -t wormhole-rs)
	trap 'rm -rf "$tmp"' EXIT
	trap 'exit 130' INT TERM HUP

	fetch "$BASE_URL/v$version/checksums.txt" "$tmp/checksums.txt" ||
		die "could not download checksums.txt for v$version (is that a release?)"
	verify_signature "$tmp" "$version"

	fetch "$BASE_URL/v$version/$asset" "$tmp/$asset" || die "could not download $asset"
	want=$(awk -v a="$asset" '$2 == a || $2 == "*" a { print $1; exit }' "$tmp/checksums.txt")
	[ -n "$want" ] || die "$asset is not listed in checksums.txt; not installing"
	got=$(sha256_of "$tmp/$asset")
	[ "$got" = "$want" ] || die "SHA-256 mismatch for $asset (expected $want, got $got); not installing"
	say "  sha256:    ok"

	mkdir "$tmp/x"
	tar -xzf "$tmp/$asset" -C "$tmp/x" wormhole-rs || die "$asset has no wormhole-rs binary"
	chmod 755 "$tmp/x/wormhole-rs"

	# Write beside the target, then rename: a failure never leaves half a binary in place.
	sudo=""
	mkdir -p "$dir" 2>/dev/null || true
	if [ ! -w "$dir" ]; then
		if [ -z "$no_sudo" ] && have sudo; then
			say "  $dir is not writable; using sudo"
			sudo=sudo
			$sudo mkdir -p "$dir"
		else
			die "$dir is not writable (choose another with --dir)"
		fi
	fi
	$sudo cp "$tmp/x/wormhole-rs" "$dir/.wormhole-rs.new.$$"
	$sudo mv -f "$dir/.wormhole-rs.new.$$" "$dir/wormhole-rs"

	installed=$("$dir/wormhole-rs" --version 2>/dev/null | head -n 1) ||
		die "installed $dir/wormhole-rs, but it does not run"
	say ""
	say "$installed"
	say "installed at $dir/wormhole-rs; upgrade later with 'wormhole-rs update'"
	check_path "$dir"
}

main "$@"
