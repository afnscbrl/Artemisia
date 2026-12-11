---
name: mobile-audit
description: "Invoke this skill when testing an Android APK/AAB or an iOS IPA/app bundle under an authorized engagement, whitebox (source + binary) or greybox (installed app + partial access). Covers static triage, exported components, deep links, storage, crypto, network/TLS, WebViews, and dynamic validation with frida/objection."
---

# Mobile Application Security Audit (Android + iOS)

Authorized engagements only. Prefer a copy of the app the operator supplied. Do not
distribute modified builds, and do not pull real user data off a device beyond the
minimum needed to prove a finding.

## 0. Identify and unpack
- Android: `file app.apk`, `aapt2 dump badging app.apk`, `apktool d app.apk -o out`,
  and decompile with `jadx -d jadx-out app.apk` (use `--deobf` for obfuscated apps).
  Native code lives under `lib/<abi>/`; inspect with `rea`/Ghidra/`strings`.
- iOS: `unzip -l app.ipa`, then inspect the Mach-O with `rea`/`otool`/`nm`; look at
  `Info.plist`, embedded frameworks, `Frameworks/*.dylib`, and entitlements.
- Record the version, package/bundle id, and build hash before testing.

## 1. Android static checks
- Manifest: `android:debuggable`, `android:allowBackup`, `android:usesCleartextTraffic`,
  `networkSecurityConfig`, exported `activity`/`service`/`receiver`/`provider`
  (`android:exported="true"`) and their intent filters / permissions.
- Deep links: `scheme`, `host`, `pathPrefix`, App Links (`autoVerify`), and any
  parameter that reaches a WebView or a privileged action.
- Storage: `SharedPreferences`, `getExternalFilesDir`, SQLite, realm, cache; look for
  tokens, PII, encryption keys, and world-readable files.
- Crypto: hardcoded keys/IVs, ECB, static salts, `SecureRandom` misuse, weak KDFs.
- WebView: `setJavaScriptEnabled`, `addJavascriptInterface`, `setAllowFileAccess`,
  `loadUrl` with attacker-controlled input, `shouldOverrideUrlLoading`.
- Secrets: `strings`/grep for API keys, Firebase URLs, AWS keys, private keys, and
  endpoints. Verify each hit is live before reporting it.
- Supply chain: check `META-INF`, embedded SDKs, and third-party libraries.

## 2. iOS static checks
- `Info.plist`: `UIFileSharingEnabled`, `LSApplicationQueriesSchemes`,
  `NSAppTransportSecurity` (`NSAllowsArbitraryLoads`), URL schemes, associated domains.
- Entitlements: `get-task-allow` (debuggable), keychain access groups, app groups.
- Storage: plists, `Library/Caches`, `Documents`, keychain items, Core Data/SQLite.
- Crypto and secrets: hardcoded keys, weak hashing, `NSUserDefaults` secrets.
- WebViews: `WKWebView` script message handlers, `loadHTMLString`, URL allowlists.

## 3. Dynamic validation (greybox)
- Android: `frida -U -f <pkg> -l hook.js`, objection (`android sslpinning disable`,
  `android root detect`, `android hooking list activities`). Intercept with the harness
  proxy or Burp/mitmproxy and replay with `HttpRequest`.
- Built-in lab helper: `Mobile action=manifest path=app.apk` maps exported
  components and deep links; `Mobile action=devices|connect` handles network ADB;
  `Mobile action=proxy` routes device traffic through the guard proxy;
  `Mobile action=pinning-script` writes a Frida pinning bypass; `pinning-apply`
  runs it. Device-mutating actions require `--mobile-lab` and a lab device.
- iOS: frida/objection on a jailbroken or developer-signed build; otherwise use a
  network proxy and validate server-side behavior.
- Prove findings with the smallest reproducible sequence and capture the exact
  request/response or the component invocation (`adb shell am start ...`,
  `adb shell am broadcast ...`, `xcrun simctl openurl ...`).

## 4. What to report
Record each verified issue with `RecordFinding`: title, severity, asset (app +
version), component/endpoint, evidence (command, hook, request/response, file:line),
impact, and remediation. Do not report a crash or a string match as a vulnerability
unless you can show the security consequence.
