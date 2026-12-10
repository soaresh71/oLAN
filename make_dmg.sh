#!/bin/bash
# oLAN — compila em Release e gera o instalador oLAN-<versão>.dmg
# Uso:  ./make_dmg.sh        (correr na pasta do projeto)
set -euo pipefail
cd "$(dirname "$0")"

APP="oLAN"
IDENTITY="oKanban Local"
OUT="dist"
DD="build/DerivedData"

echo "▸ A compilar $APP (Release)…"
rm -rf "$DD" "$OUT"
mkdir -p "$OUT"
xcodebuild -project "$APP.xcodeproj" -scheme "$APP" -configuration Release \
  -derivedDataPath "$DD" -destination 'generic/platform=macOS' \
  build -quiet

APP_PATH="$DD/Build/Products/Release/$APP.app"
[ -d "$APP_PATH" ] || { echo "✗ Não encontrei $APP_PATH"; exit 1; }

VERSION=$(/usr/libexec/PlistBuddy -c "Print CFBundleShortVersionString" "$APP_PATH/Contents/Info.plist")
cp -R "$APP_PATH" "$OUT/"

# Garante a assinatura com o mesmo certificado do oKanban
if security find-identity -v -p codesigning | grep -q "$IDENTITY"; then
  echo "▸ A assinar com \"$IDENTITY\"…"
  codesign --force --deep --sign "$IDENTITY" "$OUT/$APP.app"
else
  echo "⚠︎ Certificado \"$IDENTITY\" não encontrado — assinatura ad-hoc."
  codesign --force --deep --sign - "$OUT/$APP.app"
fi
codesign --verify --verbose=1 "$OUT/$APP.app"

echo "▸ A criar o DMG…"
STAGE="build/dmg"
rm -rf "$STAGE"; mkdir -p "$STAGE"
cp -R "$OUT/$APP.app" "$STAGE/"
ln -s /Applications "$STAGE/Applications"
DMG="$OUT/$APP-$VERSION.dmg"
hdiutil create -volname "$APP $VERSION" -srcfolder "$STAGE" -ov -format UDZO "$DMG" >/dev/null
security find-identity -v -p codesigning | grep -q "$IDENTITY" && codesign --sign "$IDENTITY" "$DMG" || true
rm -rf "$STAGE"

# Também um .zip da app (prático para copiar ou enviar)
ditto -c -k --keepParent "$OUT/$APP.app" "$OUT/$APP-$VERSION.zip"

echo ""
echo "✓ Pronto:"
echo "   $OUT/$APP.app"
echo "   $DMG"
echo "   $OUT/$APP-$VERSION.zip"
open "$OUT"
