#!/usr/bin/env bash
#
# Installs cargo-dist, which builds the releases, from its GitHub release, if it has the checksum given here. (Its own
# installer downloads it from another server, which can refuse, and checks nothing.) To change the version, change it in
# Cargo.toml too, and the checksums to those of the .sha256 files in https://github.com/axodotdev/cargo-dist/releases.

set -euo pipefail

version=0.11.1

case "$(uname -s) $(uname -m)" in
    'Darwin arm64') target=aarch64-apple-darwin.tar.xz
        checksum=e8813ce050a07c9ddb19eeefa9e26b8bfb56fe62f66c32de743a00c9bba77326 ;;
    'Darwin x86_64') target=x86_64-apple-darwin.tar.xz
        checksum=5d124f4b8b2dcdba1844bec0c2f2ab74601ce26d85ed47590c31993d26163c67 ;;
    'Linux aarch64') target=aarch64-unknown-linux-gnu.tar.xz
        checksum=e6d39732af06c4fcb3d9bee88f651e2ce9085263533d5b34d639b61c7d73bfac ;;
    'Linux x86_64') target=x86_64-unknown-linux-gnu.tar.xz
        checksum=9446ddb4852a2b2c46354278dddff16c11306e628cc32351dfc311bb4be85bc6 ;;
    MINGW*' x86_64' | MSYS*' x86_64') target=x86_64-pc-windows-msvc.zip
        checksum=d30eb08059d3cb60ca60df2476ee96392a2eb077933dd03176f9e8289d5e7971 ;;
    *) echo "no cargo-dist for $(uname -s) $(uname -m)" >&2; exit 1 ;;
esac

dir="$(mktemp -d)"
file="${dir}/cargo-dist-${target}"
curl --proto '=https' --tlsv1.2 --retry 5 -LsSf -o "${file}" \
    "https://github.com/axodotdev/cargo-dist/releases/download/v${version}/cargo-dist-${target}"

if command -v sha256sum > /dev/null; then
    actual="$(sha256sum < "${file}")"
else
    actual="$(shasum -a 256 < "${file}")"
fi
[[ ${actual%% *} == "${checksum}" ]] || { echo "wrong checksum for ${file}: ${actual%% *}" >&2; exit 1; }

if [[ ${target} == *.zip ]]; then # Git's bash, which has no unzip
    powershell -NoProfile -Command "\$ErrorActionPreference = 'Stop'; \$ProgressPreference = 'SilentlyContinue';
        Expand-Archive -LiteralPath '$(cygpath -w "${file}")' -DestinationPath '$(cygpath -w "${dir}")'"
else
    tar -xf "${file}" -C "${dir}"
fi

bin="${CARGO_HOME:-${HOME}/.cargo}/bin"
mkdir -p "${bin}"
find "${dir}" -type f \( -name cargo-dist -o -name cargo-dist.exe \) -exec cp {} "${bin}/" \;
"${bin}/cargo-dist" --version
