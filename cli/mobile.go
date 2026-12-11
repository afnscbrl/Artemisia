package cli

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/afnscbrl/Artemisia/guardrails"
	"github.com/afnscbrl/Norma/tool"
)

// newMobileTool exposes the mobile-lab workflow: manifest surface mapping,
// device/emulator discovery, guard-proxy routing, CA push and a Frida
// pinning-bypass script. Device-mutating actions require --mobile-lab.
func newMobileTool(sessionDir string, policy *guardrails.Policy, labEnabled bool) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "Mobile",
		Description: "Android/mobile lab helper: parses a decoded AndroidManifest (or APK via apktool) into exported components, intent filters and deep links; lists/connects devices; routes device traffic through the guard proxy; pushes a CA; generates/applies a Frida SSL-pinning bypass script. Device actions require --mobile-lab.",
		Prompt:      "Actions: manifest (path=APK/dir), devices, avds, start-avd/stop-avd (avd/address), connect/disconnect (address), proxy (set|clear), ca-install (cert_path), pinning-script, pinning-apply (package). Run only against an authorized lab device. Static manifest analysis works without --mobile-lab.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"action":    map[string]any{"type": "string", "enum": []any{"manifest", "devices", "avds", "start-avd", "stop-avd", "connect", "disconnect", "proxy", "ca-install", "pinning-script", "pinning-apply"}},
				"avd":       map[string]any{"type": "string"},
				"path":      map[string]any{"type": "string"},
				"address":   map[string]any{"type": "string"},
				"mode":      map[string]any{"type": "string", "enum": []any{"set", "clear"}},
				"cert_path": map[string]any{"type": "string"},
				"package":   map[string]any{"type": "string"},
				"script":    map[string]any{"type": "string"},
			},
			"required": []any{"action"},
		},
		ReadOnly: func(raw json.RawMessage) bool {
			var in struct {
				Action string `json:"action"`
			}
			_ = json.Unmarshal(raw, &in)
			switch strings.ToLower(strings.TrimSpace(in.Action)) {
			case "manifest", "devices", "avds", "pinning-script":
				return true
			}
			return false
		},
		Concurrent: func(json.RawMessage) bool { return false },
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var in struct {
				Action   string `json:"action"`
				Path     string `json:"path"`
				Address  string `json:"address"`
				Mode     string `json:"mode"`
				CertPath string `json:"cert_path"`
				Package  string `json:"package"`
				Script   string `json:"script"`
				AVD      string `json:"avd"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return tool.Errorf("invalid input: " + err.Error()), nil
			}
			action := strings.ToLower(strings.TrimSpace(in.Action))
			needLab := func() error {
				if !labEnabled {
					return fmt.Errorf("action %q mutates a device; re-run with --mobile-lab (laboratory device only)", action)
				}
				return nil
			}
			switch action {
			case "manifest":
				if strings.TrimSpace(in.Path) == "" {
					return tool.Errorf("path is required (APK/AAB or a directory containing AndroidManifest.xml)"), nil
				}
				if policy != nil {
					if d := policy.CheckPath("Mobile", in.Path, false); d.Action != guardrails.ActionAllow {
						return tool.Errorf("guardrail denied: " + d.Reason), nil
					}
				}
				res, err := analyzeManifest(ctx, in.Path)
				if err != nil {
					return tool.Errorf("manifest: " + err.Error()), nil
				}
				outDir := filepath.Join(sessionDir, "mobile")
				_ = os.MkdirAll(outDir, 0o700)
				name := "manifest-" + sanitizeName(res.Package) + ".json"
				saved := filepath.Join(outDir, name)
				b, _ := json.MarshalIndent(res, "", "  ")
				_ = os.WriteFile(saved, b, 0o600)
				summary, _ := json.MarshalIndent(map[string]any{
					"package": res.Package, "components": len(res.Components),
					"exported": countExported(res.Components), "deep_links": len(res.DeepLinks),
					"flags": res.Flags, "saved": saved,
					"hint": "Deeplink and exported-component entries are attack surface candidates. Confirm with adb/frida in the lab and the app's actual authorization boundary.",
				}, "", "  ")
				return tool.Text(string(summary)), nil
			case "devices":
				out, err := runLabCommand(ctx, "adb", "devices", "-l")
				if err != nil {
					return tool.Errorf("adb: " + err.Error()), nil
				}
				return tool.Text(out), nil
			case "avds":
				out, err := runLabCommand(ctx, "emulator", "-list-avds")
				if err != nil {
					return tool.Errorf("emulator: " + err.Error()), nil
				}
				return tool.Text(out), nil
			case "start-avd":
				if err := needLab(); err != nil {
					return tool.Errorf(err.Error()), nil
				}
				avd := strings.TrimSpace(in.AVD)
				if !regexp.MustCompile(`^[A-Za-z0-9._-]+$`).MatchString(avd) {
					return tool.Errorf("avd must be a valid AVD name (the value printed by action=avds)"), nil
				}
				logPath := filepath.Join(sessionDir, "mobile", fmt.Sprintf("emulator-%d.log", time.Now().UnixNano()))
				_ = os.MkdirAll(filepath.Dir(logPath), 0o700)
				f, err := os.Create(logPath)
				if err != nil {
					return tool.Errorf("emulator log: " + err.Error()), nil
				}
				cmd := exec.Command("emulator", "-avd", avd, "-no-snapshot", "-no-audio", "-no-boot-anim")
				cmd.Stdout = f
				cmd.Stderr = f
				if err := cmd.Start(); err != nil {
					_ = f.Close()
					return tool.Errorf("emulator start: " + err.Error()), nil
				}
				pid := cmd.Process.Pid
				go func() { _ = cmd.Wait(); _ = f.Close() }()
				return tool.Text(fmt.Sprintf("emulator avd=%s started pid=%d\nlog=%s\nwait for boot with: adb wait-for-device", avd, pid, logPath)), nil
			case "stop-avd":
				if err := needLab(); err != nil {
					return tool.Errorf(err.Error()), nil
				}
				addr := strings.TrimSpace(in.Address)
				if !validHostPort(addr) && !regexp.MustCompile(`^emulator-\d+$`).MatchString(addr) {
					return tool.Errorf("address must be the emulator serial (for example 127.0.0.1:5555 or emulator-5554)"), nil
				}
				out, err := runLabCommand(ctx, "adb", "-s", addr, "emu", "kill")
				if err != nil {
					return tool.Errorf("stop emulator: " + err.Error()), nil
				}
				return tool.Text(out), nil
			case "connect":
				if err := needLab(); err != nil {
					return tool.Errorf(err.Error()), nil
				}
				addr := strings.TrimSpace(in.Address)
				if !validHostPort(addr) {
					return tool.Errorf("address must be host:port (for example 127.0.0.1:5555)"), nil
				}
				out, err := runLabCommand(ctx, "adb", "connect", addr)
				if err != nil {
					return tool.Errorf("adb connect: " + err.Error()), nil
				}
				return tool.Text(out), nil
			case "disconnect":
				if err := needLab(); err != nil {
					return tool.Errorf(err.Error()), nil
				}
				addr := strings.TrimSpace(in.Address)
				if !validHostPort(addr) {
					return tool.Errorf("address must be host:port"), nil
				}
				out, err := runLabCommand(ctx, "adb", "disconnect", addr)
				if err != nil {
					return tool.Errorf("adb disconnect: " + err.Error()), nil
				}
				return tool.Text(out), nil
			case "proxy":
				if err := needLab(); err != nil {
					return tool.Errorf(err.Error()), nil
				}
				if policy == nil || policy.ProxyURL == "" {
					return tool.Errorf("guard proxy is not available"), nil
				}
				pu := strings.TrimPrefix(policy.ProxyURL, "http://")
				_, port, err := splitHostPortSafe(pu)
				if err != nil {
					return tool.Errorf("guard proxy address: " + err.Error()), nil
				}
				if strings.EqualFold(strings.TrimSpace(in.Mode), "clear") {
					out, err := runLabCommand(ctx, "adb", "shell", "settings", "put", "global", "http_proxy", ":0")
					if err != nil {
						return tool.Errorf("clear proxy: " + err.Error()), nil
					}
					return tool.Text("device HTTP proxy cleared\n" + out), nil
				}
				// adb reverse makes the harness loopback proxy reachable from the device
				// without exposing it on the network.
				rev, err := runLabCommand(ctx, "adb", "reverse", "tcp:"+port, "tcp:"+port)
				if err != nil {
					return tool.Errorf("adb reverse: " + err.Error()), nil
				}
				out, err := runLabCommand(ctx, "adb", "shell", "settings", "put", "global", "http_proxy", "127.0.0.1:"+port)
				if err != nil {
					return tool.Errorf("set proxy: " + err.Error()), nil
				}
				return tool.Text(fmt.Sprintf("device HTTP proxy set to 127.0.0.1:%s via adb reverse\n%s%s\nnote: this is scope enforcement, not TLS interception; configure --proxy (Burp/mitmproxy) upstream for TLS inspection", port, rev, out)), nil
			case "ca-install":
				if err := needLab(); err != nil {
					return tool.Errorf(err.Error()), nil
				}
				if strings.TrimSpace(in.CertPath) == "" {
					return tool.Errorf("cert_path is required"), nil
				}
				if policy != nil {
					if d := policy.CheckPath("Mobile", in.CertPath, false); d.Action != guardrails.ActionAllow {
						return tool.Errorf("guardrail denied: " + d.Reason), nil
					}
				}
				out, err := runLabCommand(ctx, "adb", "push", in.CertPath, "/data/local/tmp/artemisia-ca.pem")
				if err != nil {
					return tool.Errorf("adb push: " + err.Error()), nil
				}
				return tool.Text(out + "\nnext: install it as a user CA in Settings > Security > Encryption & credentials > Install a certificate > CA certificate. Android 7+ apps do not trust user CAs unless their network security config allows it; use Frida (pinning-script) for pinning and an authorized development build for system trust."), nil
			case "pinning-script":
				scriptPath, err := writePinningScript(sessionDir)
				if err != nil {
					return tool.Errorf("write pinning script: " + err.Error()), nil
				}
				return tool.Text(fmt.Sprintf("pinning bypass script: %s\nusage: frida -U -f <package> -l %s --no-pause", scriptPath, scriptPath)), nil
			case "pinning-apply":
				if err := needLab(); err != nil {
					return tool.Errorf(err.Error()), nil
				}
				if !regexp.MustCompile(`^[A-Za-z0-9_.]+$`).MatchString(in.Package) {
					return tool.Errorf("package must be a valid Android package id"), nil
				}
				scriptPath := strings.TrimSpace(in.Script)
				if scriptPath == "" {
					var err error
					scriptPath, err = writePinningScript(sessionDir)
					if err != nil {
						return tool.Errorf("write pinning script: " + err.Error()), nil
					}
				}
				if policy != nil {
					if d := policy.CheckPath("Mobile", scriptPath, false); d.Action != guardrails.ActionAllow {
						return tool.Errorf("guardrail denied: " + d.Reason), nil
					}
				}
				logPath := filepath.Join(sessionDir, "mobile", fmt.Sprintf("frida-%d.log", time.Now().UnixNano()))
				_ = os.MkdirAll(filepath.Dir(logPath), 0o700)
				f, err := os.Create(logPath)
				if err != nil {
					return tool.Errorf("frida log: " + err.Error()), nil
				}
				cmd := exec.Command("frida", "-U", "-f", in.Package, "-l", scriptPath, "--no-pause")
				cmd.Stdout = f
				cmd.Stderr = f
				if err := cmd.Start(); err != nil {
					_ = f.Close()
					return tool.Errorf("frida start: " + err.Error()), nil
				}
				pid := cmd.Process.Pid
				go func() { _ = cmd.Wait(); _ = f.Close() }()
				return tool.Text(fmt.Sprintf("frida started pid=%d package=%s\nscript=%s\nlog=%s\nstop it with: kill %d", pid, in.Package, scriptPath, logPath, pid)), nil
			default:
				return tool.Errorf("unknown action; use manifest|devices|avds|connect|disconnect|proxy|ca-install|pinning-script|pinning-apply"), nil
			}
		},
	})
}

func runLabCommand(ctx context.Context, name string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	out, err := cmd.CombinedOutput()
	text := truncate(string(out), 8000)
	if err != nil {
		if len(strings.TrimSpace(text)) > 0 {
			return text, fmt.Errorf("%v: %s", err, text)
		}
		return text, err
	}
	return text, nil
}

func validHostPort(addr string) bool {
	if !strings.Contains(addr, ":") {
		return false
	}
	return regexp.MustCompile(`^[A-Za-z0-9_.:\[\]-]+$`).MatchString(addr)
}

func splitHostPortSafe(hostport string) (string, string, error) {
	i := strings.LastIndex(hostport, ":")
	if i <= 0 || i == len(hostport)-1 {
		return "", "", fmt.Errorf("invalid host:port %q", hostport)
	}
	return hostport[:i], hostport[i+1:], nil
}

func sanitizeName(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "app"
	}
	return regexp.MustCompile(`[^A-Za-z0-9._-]+`).ReplaceAllString(s, "-")
}

// Manifest surface model.
type mobileManifest struct {
	Package     string            `json:"package"`
	Flags       map[string]string `json:"flags,omitempty"`
	Permissions []string          `json:"permissions,omitempty"`
	Components  []mobileComponent `json:"components"`
	DeepLinks   []string          `json:"deep_links,omitempty"`
}

type mobileComponent struct {
	Type             string   `json:"type"`
	Name             string   `json:"name"`
	Exported         bool     `json:"exported"`
	ExportedExplicit bool     `json:"exported_explicit"`
	Permission       string   `json:"permission,omitempty"`
	Authorities      string   `json:"authorities,omitempty"`
	DeepLinks        []string `json:"deep_links,omitempty"`
	IntentActions    []string `json:"intent_actions,omitempty"`
}

type xmlAndroidManifest struct {
	Package     string `xml:"package,attr"`
	Permissions []struct {
		Name string `xml:"name,attr"`
	} `xml:"uses-permission"`
	Application struct {
		Debuggable            string         `xml:"debuggable,attr"`
		AllowBackup           string         `xml:"allowBackup,attr"`
		UsesCleartextTraffic  string         `xml:"usesCleartextTraffic,attr"`
		NetworkSecurityConfig string         `xml:"networkSecurityConfig,attr"`
		Activities            []xmlComponent `xml:"activity"`
		ActivityAliases       []xmlComponent `xml:"activity-alias"`
		Services              []xmlComponent `xml:"service"`
		Receivers             []xmlComponent `xml:"receiver"`
		Providers             []xmlComponent `xml:"provider"`
	} `xml:"application"`
}

type xmlComponent struct {
	Name        string `xml:"name,attr"`
	Exported    string `xml:"exported,attr"`
	Permission  string `xml:"permission,attr"`
	Authorities string `xml:"authorities,attr"`
	Filters     []struct {
		Actions []struct {
			Name string `xml:"name,attr"`
		} `xml:"action"`
		Data []struct {
			Scheme      string `xml:"scheme,attr"`
			Host        string `xml:"host,attr"`
			Port        string `xml:"port,attr"`
			Path        string `xml:"path,attr"`
			PathPrefix  string `xml:"pathPrefix,attr"`
			PathPattern string `xml:"pathPattern,attr"`
		} `xml:"data"`
	} `xml:"intent-filter"`
}

func analyzeManifest(ctx context.Context, path string) (mobileManifest, error) {
	var res mobileManifest
	res.Flags = map[string]string{}
	info, err := os.Stat(path)
	if err != nil {
		return res, err
	}
	manifestPath := ""
	cleanup := func() {}
	if info.IsDir() {
		manifestPath = filepath.Join(path, "AndroidManifest.xml")
	} else {
		low := strings.ToLower(path)
		if strings.HasSuffix(low, ".apk") || strings.HasSuffix(low, ".aab") {
			if _, err := exec.LookPath("apktool"); err != nil {
				return res, fmt.Errorf("apktool is required to decode %s", filepath.Base(path))
			}
			tmp, err := os.MkdirTemp("", "artemisia-apktool-*")
			if err != nil {
				return res, err
			}
			cleanup = func() { _ = os.RemoveAll(tmp) }
			cctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
			defer cancel()
			cmd := exec.CommandContext(cctx, "apktool", "d", "-s", "-f", "-o", tmp, path)
			if out, err := cmd.CombinedOutput(); err != nil {
				return res, fmt.Errorf("apktool decode: %v: %s", err, truncate(string(out), 2000))
			}
			manifestPath = filepath.Join(tmp, "AndroidManifest.xml")
		} else if strings.HasSuffix(low, "androidmanifest.xml") {
			manifestPath = path
		} else {
			return res, fmt.Errorf("path must be an APK/AAB, a decoded AndroidManifest.xml, or a directory containing it")
		}
	}
	defer cleanup()
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return res, err
	}
	if len(raw) >= 2 && raw[0] == 0x03 && raw[1] == 0x00 {
		return res, fmt.Errorf("binary AndroidManifest.xml: pass the APK/AAB or decode it with apktool first")
	}
	var doc xmlAndroidManifest
	if err := xml.Unmarshal(raw, &doc); err != nil {
		return res, fmt.Errorf("parse AndroidManifest.xml: %w", err)
	}
	res.Package = doc.Package
	for _, p := range doc.Permissions {
		res.Permissions = append(res.Permissions, p.Name)
	}
	if v := strings.TrimSpace(doc.Application.Debuggable); v != "" {
		res.Flags["debuggable"] = v
	}
	if v := strings.TrimSpace(doc.Application.AllowBackup); v != "" {
		res.Flags["allow_backup"] = v
	}
	if v := strings.TrimSpace(doc.Application.UsesCleartextTraffic); v != "" {
		res.Flags["uses_cleartext_traffic"] = v
	}
	if v := strings.TrimSpace(doc.Application.NetworkSecurityConfig); v != "" {
		res.Flags["network_security_config"] = v
	}
	add := func(kind string, items []xmlComponent) {
		for _, c := range items {
			name := c.Name
			if strings.HasPrefix(name, ".") && doc.Package != "" {
				name = doc.Package + name
			}
			comp := mobileComponent{Type: kind, Name: name, Permission: c.Permission, Authorities: c.Authorities}
			for _, f := range c.Filters {
				for _, a := range f.Actions {
					comp.IntentActions = append(comp.IntentActions, a.Name)
				}
				for _, d := range f.Data {
					link := dataLink(d.Scheme, d.Host, d.Port, d.Path, d.PathPrefix, d.PathPattern)
					if link != "" {
						comp.DeepLinks = append(comp.DeepLinks, link)
						res.DeepLinks = append(res.DeepLinks, link)
					}
				}
			}
			if v := strings.TrimSpace(c.Exported); v != "" {
				comp.ExportedExplicit = true
				comp.Exported = strings.EqualFold(v, "true")
			} else {
				// Android defaults: activities/services/receivers with an intent
				// filter are exported; providers are not exported by default.
				comp.Exported = kind != "provider" && len(c.Filters) > 0
			}
			res.Components = append(res.Components, comp)
		}
	}
	add("activity", doc.Application.Activities)
	add("activity-alias", doc.Application.ActivityAliases)
	add("service", doc.Application.Services)
	add("receiver", doc.Application.Receivers)
	add("provider", doc.Application.Providers)
	return res, nil
}

func dataLink(scheme, host, port, path, prefix, pattern string) string {
	if scheme == "" && host == "" {
		return ""
	}
	if scheme == "" {
		scheme = "?"
	}
	out := scheme + "://" + host
	if port != "" {
		out += ":" + port
	}
	p := path
	if p == "" {
		p = prefix
	}
	if p == "" {
		p = pattern
	}
	if p != "" {
		out += "/" + strings.TrimPrefix(p, "/")
	}
	return out
}

func countExported(items []mobileComponent) int {
	n := 0
	for _, c := range items {
		if c.Exported {
			n++
		}
	}
	return n
}

func writePinningScript(sessionDir string) (string, error) {
	dir := filepath.Join(sessionDir, "mobile")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, "ssl-pinning-bypass.js")
	if _, err := os.Stat(path); err == nil {
		return path, nil
	}
	if err := os.WriteFile(path, []byte(pinningBypassJS), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

const pinningBypassJS = `// Artemisia mobile-lab SSL pinning bypass (authorized engagements only).
// Usage: frida -U -f <package> -l ssl-pinning-bypass.js --no-pause
Java.perform(function () {
  try {
    var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
    var TrustManager = Java.registerClass({
      name: 'com.artemisia.TrustAll',
      implements: [X509TrustManager],
      methods: {
        checkClientTrusted: function () {},
        checkServerTrusted: function () {},
        getAcceptedIssuers: function () { return []; }
      }
    });
    var SSLContext = Java.use('javax.net.ssl.SSLContext');
    var init = SSLContext.init.overload('[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom');
    init.implementation = function (km, tm, sr) {
      init.call(this, km, [TrustManager.$new()], sr);
    };
  } catch (e) {}
  try {
    var Pinner = Java.use('okhttp3.CertificatePinner');
    Pinner.check.overload('java.lang.String', 'java.util.List').implementation = function () {};
  } catch (e) {}
  try {
    var Pinner = Java.use('okhttp3.CertificatePinner');
    Pinner.check.overload('java.lang.String', '[Ljava.security.cert.Certificate;').implementation = function () {};
  } catch (e) {}
  try {
    var HV = Java.use('javax.net.ssl.HostnameVerifier');
    var TrustAllHostname = Java.registerClass({
      name: 'com.artemisia.TrustAllHostname',
      implements: [HV],
      methods: { verify: function () { return true; } }
    });
    var HttpsURLConnection = Java.use('javax.net.ssl.HttpsURLConnection');
    HttpsURLConnection.setDefaultHostnameVerifier(TrustAllHostname.$new());
  } catch (e) {}
  try {
    var WebViewClient = Java.use('android.webkit.WebViewClient');
    WebViewClient.onReceivedSslError.implementation = function (view, handler, error) {
      handler.proceed();
    };
  } catch (e) {}
  try {
    var FlutterLoader = Java.use('io.flutter.embedding.engine.loader.FlutterLoader');
    FlutterLoader.ensureInitializationComplete.overload('android.content.Context', 'java.util.ArrayList').implementation = function (ctx, args) {
      return this.ensureInitializationComplete(ctx, args);
    };
  } catch (e) {}
});
`
