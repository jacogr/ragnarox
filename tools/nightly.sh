# Copyright (c) 2026 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

set -eu

# Map uname output to the platform names used by xllc release assets.
case "$(uname -s)-$(uname -m)" in
	Darwin-arm64) host=darwin-arm64 ;;
	Linux-x86_64) host=linux-x86_64 ;;
	Linux-aarch64) host=linux-arm64 ;;
	*) echo "Unsupported xllc nightly host" >&2; exit 1 ;;
esac

base=https://github.com/jacogr/xllc/releases/download

# Retry transient failures while the nightly pointer is being replaced.
download() {
	curl -fsSL --retry 4 --retry-all-errors "$1" -o "$2"
}

mkdir -p build
cd build

# Resolve once so a new publication cannot mix an archive with another checksum.
download "$base/nightly/version.txt" version.txt
version=$(cat version.txt)
# The version becomes part of both a URL and a local path.
case "$version" in
	''|*[!0-9a-zA-Z.-]*) echo "Invalid nightly version" >&2; exit 1 ;;
esac

package=xllc-$version-$host
archive=$package.tar.gz
# Reuse a verified installation only for this exact host and version.
if [ ! -x "$package/bin/xllc" ]; then
	for file in "$archive" "$archive.sha256"; do
		download "$base/nightly-$version/$file" "$file"
	done
	# macOS ships shasum while Linux typically provides sha256sum.
	if command -v sha256sum >/dev/null; then
		sha256sum -c "$archive.sha256"
	else
		shasum -a 256 -c "$archive.sha256"
	fi
	tar -xzf "$archive" "$package/bin/xllc"
fi
ln -sf "$package/bin/xllc" xllc
