#!/bin/sh
# Build the page's GPU Worker (hosts/metal: WebMetal's executor on browser
# WebGPU) and install its glue and wasm into runtime/files/out/gex/metal/.
#
# Needs the device inputs WebMetal's host and AirWgsl take:
#   WEBMETAL_PROFILE, WEBMETAL_AGX_TEXTURE_FORMATS, AIRWGSL_INTRINSICS
# and wasm-bindgen matching hosts/metal/Cargo.toml (=0.2.105).
set -e
cd "$(dirname "$0")/../.."
ROOT=$(pwd)

for v in WEBMETAL_PROFILE WEBMETAL_AGX_TEXTURE_FORMATS AIRWGSL_INTRINSICS; do
    eval "val=\${$v:-}"
    [ -n "$val" ] || { echo "hosts/metal/build.sh: set $v" >&2; exit 1; }
done

CARGO=${CARGO:-cargo}
WASM_BINDGEN=${WASM_BINDGEN:-wasm-bindgen}
command -v "$WASM_BINDGEN" >/dev/null 2>&1 || {
    echo "hosts/metal/build.sh: $WASM_BINDGEN not found (install wasm-bindgen-cli 0.2.105)" >&2
    exit 1
}

SYSROOT=$(rustc --print sysroot)
REMAP="--remap-path-prefix=$ROOT=/gex --remap-path-prefix=$SYSROOT=/rust --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
TARGET_DIR=${CARGO_TARGET_DIR:-$ROOT/hosts/metal/target}

RUSTFLAGS="$REMAP" "$CARGO" build \
    --manifest-path hosts/metal/Cargo.toml \
    -p gex-metal-page \
    --target wasm32-unknown-unknown \
    --release \
    --target-dir "$TARGET_DIR"

WASM="$TARGET_DIR/wasm32-unknown-unknown/release/gex_metal_page.wasm"
STAGE=$(mktemp -d "${TMPDIR:-/tmp}/gex-metal-pkg.XXXXXX")
trap 'rm -rf "$STAGE"' EXIT

"$WASM_BINDGEN" --target web --no-typescript --out-dir "$STAGE" "$WASM"

# Inline the single glue.js snippet into gex_metal_page.js so the runtime
# package (runtime/build.sh) can ship gex_metal_page.js and
# gex_metal_page_bg.wasm as flat files with no relative snippet imports.
node - "$STAGE" <<'JS'
const fs = require('fs'), path = require('path');
const stage = process.argv[2];
const jsPath = path.join(stage, 'gex_metal_page.js');
let src = fs.readFileSync(jsPath, 'utf8');
const star = /^import \* as (\w+) from '(\.\/snippets\/[^']+)';\n/m.exec(src);
if (star) {
  const [, starName, rel] = star;
  const glueSrc = fs.readFileSync(path.join(stage, rel), 'utf8');
  const exported = [...glueSrc.matchAll(/^export\s+(?:async\s+)?function\s+(\w+)/gm)].map((m) => m[1]);
  if (!exported.length) throw new Error(`hosts/metal/build.sh: no exported functions in ${rel}`);
  const body = glueSrc.replace(/^export\s+/gm, '');
  const named = new RegExp(`^import\\s*\\{([^}]+)\\}\\s*from\\s*'${rel.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}';\\n`, 'm');
  const m = named.exec(src);
  const inline = `const ${starName} = (() => {\n${body}\nreturn { ${exported.join(', ')} };\n})();\n` +
    (m ? `const {${m[1]}} = ${starName};\n` : '');
  src = src.replace(star[0], '');
  if (m) src = src.replace(m[0], '');
  src = inline + src;
  if (/from\s+['"]\.\/snippets\//.test(src)) {
    throw new Error('hosts/metal/build.sh: uninlined snippet import remains in gex_metal_page.js');
  }
  fs.writeFileSync(jsPath, src);
}
JS

node --check "$STAGE/gex_metal_page.js"

PUB=runtime/files/out/gex/metal
mkdir -p "$PUB"
cp "$STAGE/gex_metal_page.js" "$PUB/gex_metal_page.js"
cp "$STAGE/gex_metal_page_bg.wasm" "$PUB/gex_metal_page_bg.wasm"
echo "hosts/metal: $(wc -c < "$PUB/gex_metal_page_bg.wasm" | tr -d ' ') bytes -> $PUB"
