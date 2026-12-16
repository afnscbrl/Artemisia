package guardrails

import (
	"os"
	"regexp"
	"sort"
	"strings"
)

var sensitiveEnv = regexp.MustCompile(`(?i)(API[_-]?KEY|TOKEN|SECRET|PASSW|PASSWORD|CREDENTIAL|PRIVATE[_-]?KEY|COOKIE|SESSION|AUTH|AWS_|AZURE_|GCP_|GOOGLE_|OPENAI|ANTHROPIC|OPENCODE|FIREWORKS|GITHUB|GH_|NPM_|DOCKER_|KUBE|SSH_|PGPASS|DATABASE_URL|ARTEMISIA_)`)

var safeEnv = map[string]bool{
	"PATH": true, "SHELL": true, "TERM": true, "COLORTERM": true,
	"TZ": true, "USER": true, "LOGNAME": true, "HOSTNAME": true,
	"LANG": true, "TERM_PROGRAM": true, "TERM_PROGRAM_VERSION": true,
}

// ScrubEnv builds the environment handed to Bash/tool subprocesses. Secrets are
// blanked, HOME/TMPDIR move into the session sandbox, pager prompts are
// disabled, and target HTTP traffic is routed through the local guard proxy.
func ScrubEnv(home, tmp, proxyURL, ca string) []string {
	env := map[string]string{}
	for _, kv := range os.Environ() {
		name, value, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if safeEnv[name] || strings.HasPrefix(name, "LC_") {
			env[name] = value
			continue
		}
		if sensitiveEnv.MatchString(name) {
			env[name] = ""
			continue
		}
		env[name] = value
	}

	set := func(k, v string) { env[k] = v }
	set("HOME", home)
	set("TMPDIR", tmp)
	set("TMP", tmp)
	set("TEMP", tmp)
	set("XDG_CACHE_HOME", home+"/.cache")
	set("XDG_CONFIG_HOME", home+"/.config")
	set("XDG_DATA_HOME", home+"/.local/share")
	set("PAGER", "cat")
	set("GIT_PAGER", "cat")
	set("SYSTEMD_PAGER", "cat")
	set("DEBIAN_FRONTEND", "noninteractive")
	set("GIT_TERMINAL_PROMPT", "0")
	set("GIT_ASKPASS", "/bin/true")
	set("SSH_ASKPASS", "/bin/true")
	set("SSH_ASKPASS_REQUIRE", "never")
	set("PIP_NO_INPUT", "1")
	set("NO_PROXY", "localhost,127.0.0.1,::1")
	set("no_proxy", "localhost,127.0.0.1,::1")
	if proxyURL != "" {
		for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
			set(k, proxyURL)
		}
	} else {
		for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
			delete(env, k)
		}
	}
	if ca != "" {
		set("SSL_CERT_FILE", ca)
		set("CURL_CA_BUNDLE", ca)
		set("REQUESTS_CA_BUNDLE", ca)
		set("NODE_EXTRA_CA_CERTS", ca)
	}

	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+env[k])
	}
	return out
}
