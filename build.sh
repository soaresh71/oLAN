#!/bin/bash
# Compila o oLAN sem abrir o Xcode e cria oLAN.app nesta pasta.
# Assina com o mesmo certificado do oKanban ("oKanban Local"), se existir no Porta-chaves.
set -e
cd "$(dirname "$0")"
echo "▶︎ A compilar (pode demorar 1–3 minutos na primeira vez)…"
swift build -c release || { echo "✖︎ Falhou a compilação"; exit 1; }
BIN=".build/release/oLAN"
[ -f "$BIN" ] || { echo "✖︎ Binário não encontrado"; exit 1; }
APP="oLAN.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/oLAN"
cp Resources/Info.plist "$APP/Contents/Info.plist"
for L in en pt-PT; do
  mkdir -p "$APP/Contents/Resources/$L.lproj"
  cp Xcode/$L.lproj/*.strings "$APP/Contents/Resources/$L.lproj/"
done
if [ -d Resources/AppIcon.iconset ]; then
  iconutil -c icns Resources/AppIcon.iconset -o "$APP/Contents/Resources/AppIcon.icns" || true
fi
IDENTITY="oKanban Local"
if security find-identity -v -p codesigning 2>/dev/null | grep -q "\"$IDENTITY\""; then
  codesign --force --deep --sign "$IDENTITY" "$APP"
  echo "✔︎ Assinado com \"$IDENTITY\""
else
  codesign --force --deep --sign - "$APP" >/dev/null 2>&1 || true
  echo "⚠︎ Certificado \"$IDENTITY\" não encontrado: assinado localmente (ad hoc)"
fi
echo "✔︎ Criado: $(pwd)/$APP"
echo "  Para instalar: arraste oLAN.app para a pasta Aplicações."
