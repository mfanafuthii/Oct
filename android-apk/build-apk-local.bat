@echo off
setlocal
set APP_URL=%~1
if "%APP_URL%"=="" (
  echo Usage: android-apk\build-apk-local.bat https://your-omn1-teams.vercel.app
  exit /b 1
)

echo ==^> Installing Capacitor Android packages...
call npm install
call npm install --no-save @capacitor/core@^9.0.0 @capacitor/cli@^9.0.0 @capacitor/android@^9.0.0 @capacitor/app@^9.0.0

echo ==^> Configuring Capacitor for %APP_URL%...
node android-apk\patch-android-webrtc.mjs "%APP_URL%"

if not exist "android" (
  call npx cap add android
)
call npx cap sync android
node android-apk\patch-android-webrtc.mjs "%APP_URL%"

echo ==^> Building Android APK with Gradle...
cd android
call gradlew.bat assembleDebug
cd ..

copy /Y android\app\build\outputs\apk\debug\app-debug.apk OMN1-Teams-Android-v6.6.1.apk
echo ==^> Done! Transfer OMN1-Teams-Android-v6.6.1.apk to your Android phone and install it.
