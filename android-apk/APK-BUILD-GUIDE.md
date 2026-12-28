# Building the OMN1 Teams Android Phone APK (v6.6.1)

This project includes everything needed to package **OMN1 Teams** into an installable Android `.apk` with full **WebRTC Camera & Microphone support**, **Phone Back-Gesture / Hardware Back Button navigation**, **Global Message & Incoming Call Pop-outs**, and **Royal Sapphire adaptive icons**.

---

## Option 1: 60-Second Cloud APK via PWABuilder (No Coding or Installs Needed)

Because `public/manifest.json`, `public/sw.js`, and `public/icon-192.png` / `public/icon-512.png` / `public/icon-maskable-512.png` are pre-configured:

1. Deploy this folder to **Vercel** over HTTPS (e.g. `https://your-omn1-teams.vercel.app`).
2. Open **https://www.pwabuilder.com** and paste your live Vercel URL.
3. Click **Package for stores** -> **Android** -> **Download Package**.
4. Unzip the download to get your signed **`.apk`** (for direct phone installation) and **`.aab`** + signing fingerprint (for Google Play).
   - Optional: Paste the SHA-256 fingerprint from PWABuilder's `assetlinks.json` into `public/.well-known/assetlinks.json` and redeploy so Android hides the browser bar automatically.

---

## Option 2: Automated Native Capacitor APK via GitHub Actions (Free Cloud Build)

This repo includes `.github/workflows/build-android-apk.yml`, which compiles a native Android WebView `.apk` with custom Camera/Microphone WebRTC grants and native Android Back-button integration in the cloud:

1. Push this project to a **GitHub** repository.
2. Open your repo on GitHub -> click the **Actions** tab -> select **Build OMN1 Teams Android APK** on the left.
3. Click **Run workflow**, paste your live Vercel URL (e.g. `https://your-omn1-teams.vercel.app`), and click **Run workflow**.
4. When the build finishes (~3 minutes), scroll down to **Artifacts** and download **`OMN1-Teams-Android-APK`** (`OMN1-Teams-Android-v6.6.1.apk`).

---

## Option 3: 1-Command Local Build (Windows / macOS / Linux)

If you have **Node.js 20+**, **JDK 21**, and **Android Studio / Android SDK** installed locally:

- **Windows:**
  ```bat
  android-apk\build-apk-local.bat https://your-omn1-teams.vercel.app
  ```
- **macOS / Linux:**
  ```bash
  chmod +x android-apk/build-apk-local.sh
  ./android-apk/build-apk-local.sh https://your-omn1-teams.vercel.app
  ```

This outputs **`OMN1-Teams-Android-v6.6.1.apk`** in the project root folder, ready to copy onto your phone.
