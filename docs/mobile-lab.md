# Mobile lab

`Mobile` adds an Android-focused laboratory workflow on top of the
`mobile-audit`/`rea` skills. Analysis actions work without extra flags; actions
that mutate a device require `--mobile-lab` (or `ARTEMISIA_MOBILE_LAB=true`).

## Manifest surface

```
Mobile action=manifest path=app.apk
Mobile action=manifest path=./decoded-app
```

For an APK/AAB the tool runs `apktool d -s` (requires `apktool`); for a directory
it reads `AndroidManifest.xml`. It extracts:

- package, debuggable/allowBackup/usesCleartextTraffic/networkSecurityConfig;
- activities, activity-alias, services, receivers and providers;
- explicit and implicit `exported`, component permission and provider authorities;
- intent actions and deep links (`scheme://host[:port]/path`).

The JSON map is saved under the session `mobile/` directory. Components and
deep links are candidates: confirm reachability and impact in the lab before
recording a finding.

## Device and emulator

```
Mobile action=devices
Mobile action=avds
Mobile action=start-avd avd=Pixel_7_API_35
Mobile action=stop-avd address=emulator-5554
Mobile action=connect address=127.0.0.1:5555
Mobile action=disconnect address=127.0.0.1:5555
```

USB devices are not reachable from the hardened container; use `adb connect` to
a network-ADB lab device/emulator, or run the harness on the host. `start-avd`
requires the Android SDK `emulator` binary on `PATH`, starts it detached with a
log under `mobile/` and returns the PID; stop it with `stop-avd` (serial) or kill
the PID. Emulator logs/state are engagement artifacts.

## Route app traffic through the guard

```
Mobile action=proxy
Mobile action=proxy mode=clear
```

The tool runs `adb reverse tcp:<port> tcp:<port>` and sets the device global
HTTP proxy to `127.0.0.1:<port>`. This enforces the `--scope` egress gate; it is
not TLS interception. For TLS inspection, run the harness with `--proxy
http://127.0.0.1:8080` (Burp/mitmproxy) and install the proxy CA on the device.

```
Mobile action=ca-install cert_path=./burp-ca.pem
```

The CA is pushed to `/data/local/tmp/artemisia-ca.pem`; installing it is a
device UI step. Android 7+ apps do not trust user CAs unless their network
security config allows it. Use an authorized development build or the Frida
script for pinning.

## TLS pinning

```
Mobile action=pinning-script
Mobile action=pinning-apply package=com.example.shop
```

`pinning-script` writes a universal Java/Frida bypass (TrustManager, OkHttp
CertificatePinner, HostnameVerifier, WebView, common Flutter hook) under
`mobile/ssl-pinning-bypass.js`. `pinning-apply` starts `frida -U -f <package> -l
<script> --no-pause`, redirects output to `mobile/frida-<ts>.log` and returns
the PID; stop it with `kill <pid>`.

Only use this on a laboratory device and an authorized build. Bypassing pinning
does not expand the engagement scope.

## Egress and sandbox caveat

The Mobile tool runs `adb`/`frida` from the harness process, outside the Bash
bubblewrap namespace. `--strict-egress` still confines Bash, but it does not
confine Mobile device traffic. Keep the lab device on an isolated network and
use the `proxy` action for target HTTP(S). `--mobile-lab` is a deliberate trust
decision, not a sandbox.
