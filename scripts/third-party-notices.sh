#!/usr/bin/env bash
# Writes THIRD-PARTY-NOTICES.html: every crate the binaries link, grouped
# by licence with its full text (cargo-about, about.toml, about.hbs), then
# the components that are not crates and ship inside them (Skia, the
# fonts the app embeds), with their licence files from assets/.
#
#   scripts/third-party-notices.sh <output.html> [cargo-about options]
#
# Extra options go to `cargo about generate` (`--features`, `--target`);
# without them every crate of the workspace with every feature counts (a
# superset of what any one package ships). Runs offline: cargo must already have
# the crates (fetched, vendored or in the Nix build's vendor directory).
set -euo pipefail

out=${1:?usage: third-party-notices.sh <output.html> [cargo-about options]}
shift
root=$(cd "$(dirname "$0")/.." && pwd)
if [ $# -eq 0 ]; then set -- --workspace --all-features; fi

body=$(mktemp)
trap 'rm -f "$body"' EXIT
# The template comes before the options, which may end in `--target`.
cargo about generate "$root/about.hbs" -o "$body" --offline --locked \
    --manifest-path "$root/Cargo.toml" --config "$root/about.toml" "$@"

escape() { sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' "$1"; }

mkdir -p "$(dirname "$out")"
{
    sed '/<\/body>/,$d' "$body"
    echo '<h2 id="other">Other components</h2>'
    for file in "$root"/assets/licenses/LICENSE-*.txt "$root"/assets/fonts/LICENSE-*.txt; do
        name=$(basename "$file" .txt)
        echo "<h3>${name#LICENSE-}</h3>"
        echo "<pre>"
        escape "$file"
        echo "</pre>"
    done
    echo '</body>'
    echo '</html>'
} > "$out"
