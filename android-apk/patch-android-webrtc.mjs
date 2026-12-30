import fs from 'node:fs';
import path from 'node:path';

const rootDir = process.cwd();
const appUrl = (process.env.TEAMS_APP_URL || process.argv[2] || '').trim().replace(/\/+$/, '');

// 1. Point capacitor.config.json at live HTTPS Vercel deployment if provided
const capConfigPath = path.join(rootDir, 'capacitor.config.json');
if (fs.existsSync(capConfigPath) && appUrl) {
  if (!/^https:\/\//i.test(appUrl)) {
    console.error('ERROR: TEAMS_APP_URL must start with https:// (required for WebRTC camera & mic).');
    process.exit(1);
  }
  const cfg = JSON.parse(fs.readFileSync(capConfigPath, 'utf8'));
  cfg.server = {
    url: appUrl,
    cleartext: false,
    androidScheme: 'https',
  };
  fs.writeFileSync(capConfigPath, JSON.stringify(cfg, null, 2) + '\n', 'utf8');
  console.log('Configured Capacitor server.url ->', appUrl);
}

// 2. Patch AndroidManifest.xml with WebRTC Camera, Mic, Audio, Bluetooth & Notification permissions
const manifestPath = path.join(rootDir, 'android', 'app', 'src', 'main', 'AndroidManifest.xml');
if (fs.existsSync(manifestPath)) {
  let xml = fs.readFileSync(manifestPath, 'utf8');

  const permissionsBlock = `
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.CAMERA" />
    <uses-permission android:name="android.permission.RECORD_AUDIO" />
    <uses-permission android:name="android.permission.MODIFY_AUDIO_SETTINGS" />
    <uses-permission android:name="android.permission.BLUETOOTH" />
    <uses-permission android:name="android.permission.BLUETOOTH_CONNECT" />
    <uses-permission android:name="android.permission.POST_NOTIFICATIONS" />
    <uses-permission android:name="android.permission.WAKE_LOCK" />
    <uses-feature android:name="android.hardware.camera" android:required="false" />
    <uses-feature android:name="android.hardware.camera.autofocus" android:required="false" />
    <uses-feature android:name="android.hardware.microphone" android:required="false" />`;

  if (!xml.includes('android.permission.RECORD_AUDIO')) {
    xml = xml.replace(/<uses-permission[^>]*INTERNET[^>]*\/>/i, '');
    xml = xml.replace('</manifest>', `${permissionsBlock}
</manifest>`);
  }

  if (!xml.includes('enableOnBackInvokedCallback')) {
    xml = xml.replace('<application', '<application android:enableOnBackInvokedCallback="true"');
  }
  if (!xml.includes('keepScreenOn')) {
    xml = xml.replace('<activity', '<activity android:keepScreenOn="true"');
  }

  fs.writeFileSync(manifestPath, xml, 'utf8');
  console.log('Patched AndroidManifest.xml with WebRTC & Back gesture attributes.');
}

// 3. Write WebRTC + Mobile Back Gesture aware MainActivity.java
const mainActDir = path.join(rootDir, 'android', 'app', 'src', 'main', 'java', 'com', 'omn1', 'teams');
const mainActJavaPath = path.join(mainActDir, 'MainActivity.java');
const mainActKtPath = path.join(mainActDir, 'MainActivity.kt');
if (fs.existsSync(mainActDir)) {
  if (fs.existsSync(mainActKtPath)) {
    fs.unlinkSync(mainActKtPath);
  }
  const javaSrc = `package com.omn1.teams;

import android.Manifest;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.net.Uri;
import android.webkit.PermissionRequest;
import android.webkit.WebView;
import androidx.activity.OnBackPressedCallback;
import androidx.core.app.ActivityCompat;
import androidx.core.content.ContextCompat;
import com.getcapacitor.BridgeActivity;
import com.getcapacitor.BridgeWebChromeClient;
import java.util.ArrayList;
import java.util.List;

public class MainActivity extends BridgeActivity {
    private static final int PERMISSION_REQ_CODE = 4102;
    private static final String ALLOWED_ORIGIN_HOST = "${(() => {
    try { return appUrl ? new URL(appUrl).hostname.toLowerCase().replace(/[^a-z0-9.-]/g, '') : ''; } catch { return ''; }
  })()}";

    @Override
    public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        requestMediaPermissionsIfNeeded();

        if (this.bridge != null && this.bridge.getWebView() != null) {
            final WebView webView = this.bridge.getWebView();
            webView.getSettings().setMediaPlaybackRequiresUserGesture(false);
            webView.getSettings().setAllowFileAccess(false);
            webView.getSettings().setAllowContentAccess(false);
            webView.getSettings().setAllowFileAccessFromFileURLs(false);
            webView.getSettings().setAllowUniversalAccessFromFileURLs(false);
            webView.setWebChromeClient(new BridgeWebChromeClient(this.bridge) {
                @Override
                public void onPermissionRequest(final PermissionRequest request) {
                    runOnUiThread(() -> {
                        try {
                            Uri origin = request.getOrigin();
                            String scheme = origin != null && origin.getScheme() != null ? origin.getScheme().toLowerCase() : "";
                            String host = origin != null && origin.getHost() != null ? origin.getHost().toLowerCase() : "";
                            boolean trustedLocal = ("https".equals(scheme) || "capacitor".equals(scheme)) && "localhost".equals(host);
                            boolean trustedApp = !ALLOWED_ORIGIN_HOST.isEmpty() && "https".equals(scheme) && ALLOWED_ORIGIN_HOST.equals(host);
                            if (trustedLocal || trustedApp) {
                                List<String> allowed = new ArrayList<>();
                                for (String res : request.getResources()) {
                                    if (PermissionRequest.RESOURCE_VIDEO_CAPTURE.equals(res) || PermissionRequest.RESOURCE_AUDIO_CAPTURE.equals(res)) {
                                        allowed.add(res);
                                    }
                                }
                                if (!allowed.isEmpty()) {
                                    request.grant(allowed.toArray(new String[0]));
                                } else {
                                    request.deny();
                                }
                            } else {
                                request.deny();
                            }
                        } catch (Exception ignored) {
                            try { request.deny(); } catch (Exception ignored2) {}
                        }
                    });
                }
            });
        }

        getOnBackPressedDispatcher().addCallback(this, new OnBackPressedCallback(true) {
            @Override
            public void handleOnBackPressed() {
                if (bridge != null && bridge.getWebView() != null) {
                    bridge.getWebView().evaluateJavascript(
                        "(function(){ try { return !!(window.handleAndroidBack && window.handleAndroidBack()); } catch(e){ return false; } })()",
                        result -> {
                            if (!"true".equals(result)) {
                                if (bridge.getWebView().canGoBack()) {
                                    bridge.getWebView().goBack();
                                } else {
                                    moveTaskToBack(true);
                                }
                            }
                        }
                    );
                } else {
                    moveTaskToBack(true);
                }
            }
        });
    }

    private void requestMediaPermissionsIfNeeded() {
        List<String> needed = new ArrayList<>();
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            needed.add(Manifest.permission.CAMERA);
        }
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
            needed.add(Manifest.permission.RECORD_AUDIO);
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.BLUETOOTH_CONNECT) != PackageManager.PERMISSION_GRANTED) {
                needed.add(Manifest.permission.BLUETOOTH_CONNECT);
            }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                needed.add(Manifest.permission.POST_NOTIFICATIONS);
            }
        }
        if (!needed.isEmpty()) {
            ActivityCompat.requestPermissions(this, needed.toArray(new String[0]), PERMISSION_REQ_CODE);
        }
    }
}
`;
  fs.writeFileSync(mainActJavaPath, javaSrc, 'utf8');
  console.log('Generated WebRTC + Back-navigation MainActivity.java');
}

// 4. Copy OMN1 Emerald app icon into Android mipmap folders
const srcIcon512 = path.join(rootDir, 'public', 'icon-512.png');
const srcMaskable = path.join(rootDir, 'public', 'icon-maskable-512.png');
const resDir = path.join(rootDir, 'android', 'app', 'src', 'main', 'res');
if (fs.existsSync(srcIcon512) && fs.existsSync(resDir)) {
  const mipmaps = ['mipmap-mdpi', 'mipmap-hdpi', 'mipmap-xhdpi', 'mipmap-xxhdpi', 'mipmap-xxxhdpi'];
  for (const folder of mipmaps) {
    const targetDir = path.join(resDir, folder);
    if (!fs.existsSync(targetDir)) continue;
    for (const file of ['ic_launcher.png', 'ic_launcher_round.png']) {
      const p = path.join(targetDir, file);
      if (fs.existsSync(p)) fs.copyFileSync(srcIcon512, p);
    }
    const fg = path.join(targetDir, 'ic_launcher_foreground.png');
    if (fs.existsSync(fg) && fs.existsSync(srcMaskable)) {
      fs.copyFileSync(srcMaskable, fg);
    }
  }
  console.log('Copied custom OMN1 Teams app icons into Android mipmap resources.');
}
