#!/usr/bin/env bash
set -euo pipefail

APP_URL="${1:-${TEAMS_APP_URL:-}}"
if [[ -z "$APP_URL" ]]; then
  echo "Usage: ./android-apk/build-apk-local.sh https://your-omn1-teams.vercel.app"
  exit 1
fi

echo "==> Installing Capacitor Android packages..."
npm install
npm install --no-save @capacitor/core@^8.0.0 @capacitor/cli@^8.0.0 @capacitor/android@^8.0.0 @capacitor/app@^8.0.0

echo "==> Configuring Capacitor for $APP_URL..."
node android-apk/patch-android-webrtc.mjs "$APP_URL"

if [[ ! -d "android" ]]; then
  npx cap add android
fi
npx cap sync android
node android-apk/patch-android-webrtc.mjs "$APP_URL"

echo "==> Building Android APK with Gradle..."
cd android
chmod +x gradlew
./gradlew assembleDebug
cd ..

cp android/app/build/outputs/apk/debug/app-debug.apk OMN1-Teams-Android-v6.6.1.apk
echo "==> Done! Transfer OMN1-Teams-Android-v6.6.1.apk to your Android phone and install it."
