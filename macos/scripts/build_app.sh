#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_ROOT="$(cd "${ROOT_DIR}/.." && pwd)"
APP_NAME="DeployZap"
BUILD_DIR="${ROOT_DIR}/build"
APP_BUNDLE="${BUILD_DIR}/${APP_NAME}.app"
ICON_SRC="${1:-${REPO_ROOT}/assets/AppIcon.png}"

echo "==> Building ${APP_NAME} (Release, arm64, macOS 26+)..."
cd "${ROOT_DIR}"
export CLANG_MODULE_CACHE_PATH="${CLANG_MODULE_CACHE_PATH:-/tmp/dz-modcache}"
export TMPDIR="${TMPDIR:-/tmp}"
mkdir -p "${CLANG_MODULE_CACHE_PATH}" /tmp/dz-spm-cache /tmp/dz-spm-cfg /tmp/dz-spm-sec

SWIFT_FLAGS=(
  -c release
  --arch arm64
  --disable-sandbox
  --cache-path /tmp/dz-spm-cache
  --config-path /tmp/dz-spm-cfg
  --security-path /tmp/dz-spm-sec
)
swift build "${SWIFT_FLAGS[@]}"

BIN_PATH="$(swift build "${SWIFT_FLAGS[@]}" --show-bin-path)/${APP_NAME}"
if [[ ! -x "${BIN_PATH}" ]]; then
  echo "ERROR: Built binary not found at ${BIN_PATH}" >&2
  exit 1
fi

echo "==> Assembling ${APP_BUNDLE} via atomic staging..."
STAGING_BUNDLE="${BUILD_DIR}/.${APP_NAME}.app.staging"
rm -rf "${STAGING_BUNDLE}"
mkdir -p "${STAGING_BUNDLE}/Contents/MacOS" "${STAGING_BUNDLE}/Contents/Resources"
cp "${BIN_PATH}" "${STAGING_BUNDLE}/Contents/MacOS/${APP_NAME}"
chmod +x "${STAGING_BUNDLE}/Contents/MacOS/${APP_NAME}"

# Convert PNG icon to macOS .icns (with Apple TOC chunk for Finder/IconServices compatibility)
ICON_KEY=""
if [[ -f "${ICON_SRC}" ]]; then
  echo "==> Generating AppIcon.icns from ${ICON_SRC}..."
  ICONSET_BASE="$(mktemp -d /tmp/dz-iconset.XXXXXX)"
  ICONSET_DIR="${ICONSET_BASE}/AppIcon.iconset"
  mkdir -p "${ICONSET_DIR}"
  for sz in 16 32 64 128 256 512 1024; do
    sips -s format png -z "${sz}" "${sz}" "${ICON_SRC}" --out "${ICONSET_DIR}/icon_${sz}.png" >/dev/null
  done
  python3 - "${ICONSET_DIR}" "${STAGING_BUNDLE}/Contents/Resources/AppIcon.icns" <<'PYEOF'
import os, struct, sys, zlib

icon_dir, out_path = sys.argv[1], sys.argv[2]

def decode_png_rgba(path):
    with open(path, "rb") as f:
        data = f.read()
    assert data[:8] == b"\x89PNG\r\n\x1a\n", f"Not a PNG: {path}"
    pos = 8
    idat = bytearray()
    w = h = bd = ct = 0
    while pos < len(data):
        length, ctype = struct.unpack(">I4s", data[pos:pos+8])
        chunk = data[pos+8:pos+8+length]
        pos += 12 + length
        if ctype == b"IHDR":
            w, h, bd, ct = struct.unpack(">IIBB", chunk[:10])
            assert bd == 8 and ct in (2, 6), f"Unsupported PNG format ({bd}, {ct})"
        elif ctype == b"IDAT":
            idat.extend(chunk)
        elif ctype == b"IEND":
            break
    bpp = 4 if ct == 6 else 3
    raw = zlib.decompress(bytes(idat))
    stride = w * bpp
    recon = bytearray(h * stride)

    def paeth(a, b, c):
        p = a + b - c
        pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
        if pa <= pb and pa <= pc:
            return a
        return b if pb <= pc else c

    i = 0
    for y in range(h):
        flt = raw[i]
        i += 1
        row_start = y * stride
        for x in range(stride):
            val = raw[i]
            i += 1
            a = recon[row_start + x - bpp] if x >= bpp else 0
            b = recon[row_start - stride + x] if y > 0 else 0
            c = recon[row_start - stride + x - bpp] if (x >= bpp and y > 0) else 0
            if flt == 0:
                r = val
            elif flt == 1:
                r = (val + a) & 0xFF
            elif flt == 2:
                r = (val + b) & 0xFF
            elif flt == 3:
                r = (val + ((a + b) >> 1)) & 0xFF
            elif flt == 4:
                r = (val + paeth(a, b, c)) & 0xFF
            else:
                raise ValueError(f"Unknown PNG filter {flt}")
            recon[row_start + x] = r

    if ct == 6:
        return bytes(recon)
    rgba = bytearray(w * h * 4)
    for idx in range(w * h):
        rgba[idx*4:idx*4+3] = recon[idx*3:idx*3+3]
        rgba[idx*4+3] = 255
    return bytes(rgba)

def packbits_icns(channel_bytes):
    # ICNS PackBits RLE (literal runs of up to 128 bytes: flag = count - 1)
    out = bytearray()
    pos = 0
    n = len(channel_bytes)
    while pos < n:
        chunk = channel_bytes[pos:pos+128]
        out.append(len(chunk) - 1)
        out.extend(chunk)
        pos += len(chunk)
    return bytes(out)

def encode_legacy_rgb_alpha(filename):
    rgba = decode_png_rgba(os.path.join(icon_dir, filename))
    rgb_packed = packbits_icns(rgba[0::4]) + packbits_icns(rgba[1::4]) + packbits_icns(rgba[2::4])
    alpha_mask = rgba[3::4]
    return rgb_packed, alpha_mask

def read_png(filename):
    with open(os.path.join(icon_dir, filename), "rb") as f:
        return f.read()

# Apple IconServices decodes 16x16 and 32x32 non-Retina slots reliably from is32/s8mk + il32/l8mk
# (whereas raw PNG inside icp4/icp5 gets misinterpreted as PackBits RGB garbage in Finder list view).
is32, s8mk = encode_legacy_rgb_alpha("icon_16.png")
il32, l8mk = encode_legacy_rgb_alpha("icon_32.png")

entries = [
    (b"is32", is32),
    (b"s8mk", s8mk),
    (b"il32", il32),
    (b"l8mk", l8mk),
    (b"ic11", read_png("icon_32.png")),    # 16x16@2x
    (b"ic12", read_png("icon_64.png")),    # 32x32@2x
    (b"ic07", read_png("icon_128.png")),   # 128x128
    (b"ic13", read_png("icon_256.png")),   # 128x128@2x
    (b"ic08", read_png("icon_256.png")),   # 256x256
    (b"ic14", read_png("icon_512.png")),   # 256x256@2x
    (b"ic09", read_png("icon_512.png")),   # 512x512
    (b"ic10", read_png("icon_1024.png")),  # 512x512@2x
]
toc_body = bytearray()
chunks = bytearray()
for ostype, data in entries:
    chunk_len = 8 + len(data)
    toc_body += struct.pack(">4sI", ostype, chunk_len)
    chunks += struct.pack(">4sI", ostype, chunk_len) + data

toc_chunk = struct.pack(">4sI", b"TOC ", 8 + len(toc_body)) + toc_body
payload = toc_chunk + chunks
with open(out_path, "wb") as out:
    out.write(struct.pack(">4sI", b"icns", 8 + len(payload)) + payload)
PYEOF
  rm -rf "${ICONSET_BASE}"
  ICON_KEY=$'    <key>CFBundleIconFile</key>\n    <string>AppIcon.icns</string>\n    <key>CFBundleIconName</key>\n    <string>AppIcon</string>'
fi

BUILD_NUM="$(date +%Y%m%d%H%M%S)"
cat > "${STAGING_BUNDLE}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>${APP_NAME}</string>
    <key>CFBundleIdentifier</key>
    <string>io.deployzap.mac</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>${APP_NAME}</string>
    <key>CFBundleDisplayName</key>
    <string>${APP_NAME}</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0.1</string>
    <key>CFBundleVersion</key>
    <string>${BUILD_NUM}</string>
    <key>LSMinimumSystemVersion</key>
    <string>26.0</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.developer-tools</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSSupportsAutomaticGraphicsSwitching</key>
    <true/>
${ICON_KEY}
</dict>
</plist>
EOF

# Ad-hoc sign in staging before atomic swap so Finder/LaunchServices never sees an unsigned/empty bundle
codesign --force --deep --sign - "${STAGING_BUNDLE}"

rm -rf "${APP_BUNDLE}"
mv "${STAGING_BUNDLE}" "${APP_BUNDLE}"
touch "${APP_BUNDLE}" "${APP_BUNDLE}/Contents/Info.plist" "${APP_BUNDLE}/Contents/Resources/AppIcon.icns" 2>/dev/null || true

# Refresh LaunchServices registration so Finder & Dock immediately pick up the icon
LSREGISTER="/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
if [[ -x "${LSREGISTER}" ]]; then
  "${LSREGISTER}" -f "${APP_BUNDLE}" >/dev/null 2>&1 || true
fi

echo "==> Done! App bundle ready at: ${APP_BUNDLE}"
file "${APP_BUNDLE}/Contents/MacOS/${APP_NAME}"
