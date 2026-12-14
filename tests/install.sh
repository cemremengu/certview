#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
case $(uname -s) in Linux) system=linux;; Darwin) system=macos;; esac
case $(uname -m) in x86_64|amd64) arch=x86_64;; arm64|aarch64) arch=arm64;; esac
name="certview-$system-$arch"
mkdir "$tmp/dist"
cp certview-installer.sh "$tmp/"
cp "dist/$name" "dist/$name.sha256" "$tmp/dist/"
export CERTVIEW_INSTALL_DIR="$tmp/my bin"
sh "$tmp/certview-installer.sh"
sh "$tmp/certview-installer.sh"
"$CERTVIEW_INSTALL_DIR/certview" --help >/dev/null
printf 'corrupt' >> "$tmp/dist/$name"
if sh "$tmp/certview-installer.sh"; then
    echo 'Installer accepted a bad checksum' >&2
    exit 1
fi
cmp "dist/$name" "$CERTVIEW_INSTALL_DIR/certview"
echo 'Install, update and checksum rejection passed.'

# Exercise the published script using a local stand-in for the HTTPS release.
mkdir "$tmp/tools"
cat > "$tmp/tools/curl" <<'CURL'
#!/bin/sh
set -eu
while [ "$1" != "-o" ]; do url=$1; shift; done
case "$url" in
  https://releases.invalid/v1/*) cp "$ASSETS/${url##*/}" "$2" ;;
  *) exit 2 ;;
esac
CURL
chmod +x "$tmp/tools/curl"
sed 's|@RELEASE_URL@|https://releases.invalid/v1|g' certview-installer.sh |
  env ASSETS="$PWD/dist" PATH="$tmp/tools:$PATH" CERTVIEW_INSTALL_DIR="$tmp/piped" sh
cmp "dist/$name" "$tmp/piped/certview"
echo 'Piped shell installer passed using local release files.'
