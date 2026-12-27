# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

set -eu

case "$(uname -s)-$(uname -m)" in
	Darwin-arm64) host=darwin-arm64 ;;
	Linux-x86_64) host=linux-x86_64 ;;
	Linux-aarch64) host=linux-arm64 ;;
	*) echo "Unsupported xllc nightly host" >&2; exit 1 ;;
esac

base=https://github.com/jacogr/xllc/releases/download
download() {
	curl -fsSL --retry 4 --retry-all-errors "$1" -o "$2"
}

mkdir -p build
cd build
download "$base/nightly/version.txt" version.txt
version=$(cat version.txt)
case "$version" in
	''|*[!0-9a-zA-Z.-]*) echo "Invalid nightly version" >&2; exit 1 ;;
esac

package=xllc-$version-$host
archive=$package.tar.gz
if [ ! -x "$package/bin/xllc" ]; then
	for file in "$archive" "$archive.sha256"; do
		download "$base/nightly-$version/$file" "$file"
	done
	if command -v sha256sum >/dev/null; then
		sha256sum -c "$archive.sha256"
	else
		shasum -a 256 -c "$archive.sha256"
	fi
	tar -xzf "$archive" "$package/bin/xllc"
fi
ln -sf "$package/bin/xllc" xllc
