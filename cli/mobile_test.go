package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testManifest = `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.shop">
  <uses-permission android:name="android.permission.INTERNET"/>
  <application android:debuggable="true" android:allowBackup="false" android:usesCleartextTraffic="true">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.DEFAULT"/>
        <data android:scheme="https" android:host="shop.example.test" android:pathPrefix="/product"/>
      </intent-filter>
    </activity>
    <activity android:name=".InternalActivity" android:exported="false"/>
    <activity android:name=".FilteredActivity">
      <intent-filter><action android:name="android.intent.action.VIEW"/></intent-filter>
    </activity>
    <service android:name=".SyncService" android:exported="true"/>
    <receiver android:name=".BootReceiver" android:exported="false"/>
    <provider android:name=".Files" android:authorities="com.example.shop.files" android:exported="true"/>
  </application>
</manifest>`

func TestAnalyzeManifest(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "AndroidManifest.xml"), []byte(testManifest), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := analyzeManifest(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if res.Package != "com.example.shop" {
		t.Fatalf("package = %q", res.Package)
	}
	if res.Flags["debuggable"] != "true" || res.Flags["uses_cleartext_traffic"] != "true" {
		t.Fatalf("flags = %+v", res.Flags)
	}
	if len(res.DeepLinks) != 1 || res.DeepLinks[0] != "https://shop.example.test/product" {
		t.Fatalf("deeplinks = %+v", res.DeepLinks)
	}
	exported := map[string]bool{}
	for _, c := range res.Components {
		exported[c.Name] = c.Exported
	}
	if !exported["com.example.shop.MainActivity"] || !exported["com.example.shop.SyncService"] || !exported["com.example.shop.Files"] {
		t.Fatalf("explicit exported components lost: %+v", exported)
	}
	if exported["com.example.shop.InternalActivity"] || exported["com.example.shop.BootReceiver"] {
		t.Fatalf("non-exported components marked exported: %+v", exported)
	}
	if !exported["com.example.shop.FilteredActivity"] {
		t.Fatalf("implicit exported activity with intent filter should be exported: %+v", exported)
	}
}

func TestMobileManifestToolAndPinningScript(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "manifest")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "AndroidManifest.xml"), []byte(testManifest), 0o600); err != nil {
		t.Fatal(err)
	}
	tl := newMobileTool(dir, nil, false)
	raw, _ := json.Marshal(map[string]any{"action": "manifest", "path": target})
	res, err := tl.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("manifest tool: %s", res.Flatten())
	}
	var summary struct {
		Exported int    `json:"exported"`
		Saved    string `json:"saved"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &summary); err != nil {
		t.Fatalf("non-json manifest summary: %v\n%s", err, res.Flatten())
	}
	if summary.Exported < 3 || summary.Saved == "" {
		t.Fatalf("manifest summary: %+v", summary)
	}
	if _, err := os.Stat(summary.Saved); err != nil {
		t.Fatalf("manifest map not saved: %v", err)
	}
	script, err := writePinningScript(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "X509TrustManager") || !strings.Contains(string(b), "CertificatePinner") {
		t.Fatalf("pinning script incomplete")
	}
}
