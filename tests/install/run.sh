#!/bin/sh
# Offline tests for install.sh: serves a fake release (stub binaries, checksums.txt, a fake
# latest-release API answer) from a temp dir over python3's http.server, and runs install.sh
# against it with `sh` (dash on Debian/Ubuntu, bash-as-sh on macOS, ash on Alpine).
#
#   tests/install/run.sh                 # mise run test:install
#   INSTALL_SH_DOWNLOADERS="wget" …      # only one downloader (default: every one present)
#
# A fake `cosign` first on PATH stands in for the real one, so the signature branch is
# exercised both ways without network access.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
script="$here/../../install.sh"
work=$(mktemp -d 2>/dev/null || mktemp -d -t install-sh-test)
server_pid=""
cleanup() {
	[ -n "$server_pid" ] && kill "$server_pid" 2>/dev/null || true
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

fail=0
pass=0
ok() {
	pass=$((pass + 1))
	printf 'ok   %s\n' "$1"
}
bad() {
	fail=$((fail + 1))
	printf 'FAIL %s\n' "$1"
	[ -f "$work/out" ] && sed 's/^/     | /' "$work/out"
}

# --- fake release v9.9.9 -----------------------------------------------------------------
ver=9.9.9
rel="$work/srv/download/v$ver"
mkdir -p "$rel" "$work/stage"
for p in darwin_amd64 darwin_arm64 linux_amd64 linux_arm64 linux_armv7; do
	printf '#!/bin/sh\necho "wormhole-rs %s (%s stub)"\n' "$ver" "$p" >"$work/stage/wormhole-rs"
	chmod 755 "$work/stage/wormhole-rs"
	cp "$here/../../LICENSE" "$work/stage/LICENSE"
	(cd "$work/stage" && tar -czf "$rel/wormhole-rs_${ver}_$p.tar.gz" wormhole-rs LICENSE)
done
(cd "$rel" && for f in *.tar.gz; do
	if command -v sha256sum >/dev/null; then sha256sum "$f"; else shasum -a 256 "$f"; fi
done >checksums.txt)
echo '{}' >"$rel/checksums.txt.sigstore.json"
printf '{\n  "url": "x",\n  "tag_name": "v%s",\n  "name": "v%s"\n}\n' "$ver" "$ver" >"$work/srv/latest.json"

# A second release whose archive does not match its checksum line, and one missing a line.
cp -R "$rel" "$work/srv/download/v9.9.8"
(cd "$work/srv/download/v9.9.8" && for f in *.tar.gz; do
	mv "$f" "$(echo "$f" | sed 's/9\.9\.9/9.9.8/')"
done && sed 's/9\.9\.9/9.9.8/' checksums.txt >c && mv c checksums.txt &&
	for f in *.tar.gz; do printf 'tamper' >>"$f"; done)
cp -R "$work/srv/download/v9.9.8" "$work/srv/download/v9.9.7"
(cd "$work/srv/download/v9.9.7" && for f in *.tar.gz; do
	mv "$f" "$(echo "$f" | sed 's/9\.9\.8/9.9.7/')"
done && : >checksums.txt)

# --- server ------------------------------------------------------------------------------
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
# http.server plus one redirect, /releases/latest -> /releases/tag/v$ver, as github.com does.
cat >"$work/server.py" <<PY
import functools, http.server, sys
class H(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a): pass
    def _redir(self):
        if self.path == "/releases/latest":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:$port/releases/tag/v$ver")
            self.end_headers()
            return True
        if self.path.startswith("/releases/tag/"):
            self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers()
            if self.command == "GET": self.wfile.write(b"ok")
            return True
        return False
    def do_GET(self):
        if not self._redir(): super().do_GET()
    def do_HEAD(self):
        if not self._redir(): super().do_HEAD()
http.server.ThreadingHTTPServer(("127.0.0.1", $port), functools.partial(H, directory=sys.argv[1])).serve_forever()
PY
python3 "$work/server.py" "$work/srv" >/dev/null 2>&1 &
server_pid=$!
i=0
until python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:$port/latest.json')" 2>/dev/null; do
	i=$((i + 1))
	[ $i -lt 50 ] || {
		echo "test server did not start"
		exit 1
	}
	sleep 0.1
done
base="http://127.0.0.1:$port"

# --- fake cosign -------------------------------------------------------------------------
mkdir -p "$work/cosign-good" "$work/cosign-bad" "$work/cosign-broken"
printf '#!/bin/sh\necho "$@" >"%s/cosign-args"\nexit 0\n' "$work" >"$work/cosign-good/cosign"
# shellcheck disable=SC2016 # $1 belongs to the fake cosign, not to this script
printf '#!/bin/sh\n[ "$1" = version ] && exit 0\nexit 1\n' >"$work/cosign-bad/cosign"
printf '#!/bin/sh\necho "No version is set for shim: cosign" >&2\nexit 1\n' >"$work/cosign-broken/cosign"
chmod 755 "$work/cosign-good/cosign" "$work/cosign-bad/cosign" "$work/cosign-broken/cosign"

# run NAME [env…] -- [args…]: runs install.sh with a fresh install dir $work/bin-NAME.
run() {
	name=$1
	shift
	dest="$work/bin-$name"
	rm -rf "$dest"
	env WORMHOLE_RS_BASE_URL="$base/download" WORMHOLE_RS_API_URL="$base/latest.json" \
		WORMHOLE_RS_LATEST_URL="$base/releases/latest" \
		WORMHOLE_RS_INSTALL_DIR="$dest" WORMHOLE_RS_NO_SUDO=1 "$@" >"$work/out" 2>&1
}

downloaders=${INSTALL_SH_DOWNLOADERS:-}
if [ -z "$downloaders" ]; then
	for d in curl wget; do command -v "$d" >/dev/null && downloaders="$downloaders $d"; done
fi
[ -n "$downloaders" ] || {
	echo "neither curl nor wget is installed"
	exit 1
}

# Hide any real cosign: tests choose the fake one explicitly.
nocosign_path=$(printf '%s\n' "$PATH" | tr ':' '\n' | while read -r d; do
	[ -x "$d/cosign" ] || printf '%s:' "$d"
done)
nocosign_path=${nocosign_path%:}

for dl in $downloaders; do
	t="[$dl]"
	if run "latest-$dl" PATH="$nocosign_path" WORMHOLE_RS_DOWNLOADER="$dl" sh "$script" &&
		"$work/bin-latest-$dl/wormhole-rs" | grep -q "wormhole-rs $ver" &&
		grep -q "signature: not checked" "$work/out" && grep -q "sha256:    ok" "$work/out"; then
		ok "$t latest release installs, sha256 checked, cosign absent noted"
	else bad "$t latest release installs"; fi

	if run "redirect-$dl" PATH="$nocosign_path" WORMHOLE_RS_DOWNLOADER="$dl" \
		WORMHOLE_RS_API_URL="$base/no-api" sh "$script" &&
		[ -x "$work/bin-redirect-$dl/wormhole-rs" ]; then
		ok "$t latest found from the /releases/latest redirect (API unreachable)"
	else bad "$t latest from redirect"; fi

	if run "apifallback-$dl" PATH="$nocosign_path" WORMHOLE_RS_DOWNLOADER="$dl" \
		WORMHOLE_RS_LATEST_URL="$base/no-redirect" sh "$script" &&
		[ -x "$work/bin-apifallback-$dl/wormhole-rs" ]; then
		ok "$t latest falls back to the API when the redirect fails"
	else bad "$t latest falls back to the API"; fi

	if ! run "nolatest-$dl" PATH="$nocosign_path" WORMHOLE_RS_DOWNLOADER="$dl" \
		WORMHOLE_RS_LATEST_URL="$base/no-redirect" WORMHOLE_RS_API_URL="$base/no-api" sh "$script" &&
		grep -q "could not find the latest release" "$work/out"; then
		ok "$t neither redirect nor API: clear error"
	else bad "$t neither redirect nor API"; fi

	if run "pinned-$dl" PATH="$nocosign_path" WORMHOLE_RS_DOWNLOADER="$dl" sh "$script" --version "v$ver" &&
		[ -x "$work/bin-pinned-$dl/wormhole-rs" ]; then
		ok "$t --version v$ver (leading v accepted)"
	else bad "$t --version v$ver"; fi

	if ! run "tamper-$dl" PATH="$nocosign_path" WORMHOLE_RS_DOWNLOADER="$dl" sh "$script" --version 9.9.8 &&
		grep -q "SHA-256 mismatch" "$work/out" && [ ! -e "$work/bin-tamper-$dl/wormhole-rs" ]; then
		ok "$t tampered archive refused, nothing installed"
	else bad "$t tampered archive refused"; fi
done

if ! run unlisted PATH="$nocosign_path" sh "$script" --version 9.9.7 &&
	grep -q "not listed in checksums.txt" "$work/out" && [ ! -e "$work/bin-unlisted/wormhole-rs" ]; then
	ok "archive missing from checksums.txt refused"
else bad "archive missing from checksums.txt refused"; fi

if ! run missing PATH="$nocosign_path" sh "$script" --version 1.2.3 && grep -q "could not download checksums.txt" "$work/out"; then
	ok "nonexistent release fails cleanly"
else bad "nonexistent release fails cleanly"; fi

if ! run badver PATH="$nocosign_path" sh "$script" --version '1.0;rm' && grep -q "does not look like a version" "$work/out"; then
	ok "malformed version rejected"
else bad "malformed version rejected"; fi

if ! run badopt PATH="$nocosign_path" sh "$script" --frobnicate && grep -q "unknown option" "$work/out"; then
	ok "unknown option rejected"
else bad "unknown option rejected"; fi

if run cosign-ok PATH="$work/cosign-good:$nocosign_path" sh "$script" &&
	grep -q "signature: ok" "$work/out" &&
	grep -q -- "--certificate-identity https://github.com/jclement/wormhole-rs/.github/workflows/ci.yml@refs/tags/v$ver " "$work/cosign-args" &&
	grep -q -- "--certificate-oidc-issuer https://token.actions.githubusercontent.com" "$work/cosign-args"; then
	ok "cosign present: verify-blob called with the exact tag identity"
else bad "cosign present: verify-blob called with the exact tag identity"; fi

if ! run cosign-bad PATH="$work/cosign-bad:$nocosign_path" sh "$script" &&
	grep -q "valid signature" "$work/out" && [ ! -e "$work/bin-cosign-bad/wormhole-rs" ]; then
	ok "cosign rejects: nothing installed"
else bad "cosign rejects: nothing installed"; fi

if run cosign-broken PATH="$work/cosign-broken:$nocosign_path" sh "$script" &&
	grep -q "on PATH but does not run" "$work/out" && [ -x "$work/bin-cosign-broken/wormhole-rs" ]; then
	ok "a cosign that does not run (unset mise shim) is skipped, not taken as a bad signature"
else bad "a cosign that does not run is skipped"; fi

# Replacing an existing binary, and the PATH hints.
mkdir -p "$work/bin-replace"
printf '#!/bin/sh\necho old\n' >"$work/bin-replace/wormhole-rs"
chmod 755 "$work/bin-replace/wormhole-rs"
if env WORMHOLE_RS_BASE_URL="$base/download" WORMHOLE_RS_API_URL="$base/latest.json" \
	WORMHOLE_RS_LATEST_URL="$base/releases/latest" WORMHOLE_RS_INSTALL_DIR="$work/bin-replace" PATH="$nocosign_path" sh "$script" >"$work/out" 2>&1 &&
	"$work/bin-replace/wormhole-rs" | grep -q "$ver" &&
	grep -q "is not on your PATH" "$work/out" &&
	[ -z "$(find "$work/bin-replace" -name '.wormhole-rs.new.*')" ]; then
	ok "existing binary replaced, no temp left, PATH hint shown"
else bad "existing binary replaced"; fi

mkdir -p "$work/shadow"
printf '#!/bin/sh\necho shadow\n' >"$work/shadow/wormhole-rs"
chmod 755 "$work/shadow/wormhole-rs"
if run shadow PATH="$work/shadow:$work/bin-shadow:$nocosign_path" sh "$script" &&
	grep -q "comes first on your PATH" "$work/out"; then
	ok "another wormhole-rs earlier on PATH is pointed out"
else bad "another wormhole-rs earlier on PATH is pointed out"; fi

if [ "$(id -u)" != 0 ]; then
	mkdir -p "$work/ro"
	chmod 555 "$work/ro"
	if ! env WORMHOLE_RS_BASE_URL="$base/download" WORMHOLE_RS_API_URL="$base/latest.json" \
		WORMHOLE_RS_LATEST_URL="$base/releases/latest" WORMHOLE_RS_INSTALL_DIR="$work/ro/bin" PATH="$nocosign_path" sh "$script" --no-sudo >"$work/out" 2>&1 &&
		grep -q "not writable" "$work/out"; then
		ok "unwritable dir with --no-sudo fails clearly"
	else bad "unwritable dir with --no-sudo fails clearly"; fi
	chmod 755 "$work/ro"
fi

if (sh -n "$script"); then ok "parses under $(readlink /bin/sh 2>/dev/null || echo sh)"; else bad "sh -n"; fi

echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
