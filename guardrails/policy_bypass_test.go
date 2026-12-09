package guardrails

import (
	"context"
	"testing"
)

// TestCommandPolicyBypasses covers shell constructs that used to slip through
// the command policy. Every command here must be denied for the base policy.
func TestCommandPolicyBypasses(t *testing.T) {
	p, _ := testPolicy(t, func(c *Config) { c.Scope = []string{"target.test"} })
	ctx := context.Background()
	deny := []string{
		`HTTPS_PROXY= curl https://target.test/`,
		`HTTP_PROXY= HTTPS_PROXY= ALL_PROXY= curl https://target.test/`,
		`LD_PRELOAD=./x.so true`,
		`export HTTPS_PROXY=http://evil.test:8080`,
		`export HTTPS_PROXY=; curl https://target.test/`,
		`unset HTTPS_PROXY; curl https://target.test/`,
		`env -u HTTPS_PROXY curl https://target.test/`,
		`env -uHTTPS_PROXY curl https://target.test/`,
		`env -S'curl https://evil.test/'`,
		`builtin export HTTPS_PROXY=http://evil.test:8080`,
		`git -c alias.p='!sudo id' p`,
		`stdbuf -o L sudo id`,
		`env -i curl https://target.test/`,
		`bash -lc 'sudo id'`,
		`sh -ec 'curl https://evil.test/'`,
		`python3 -c'import socket'`,
		`node -e'require("net")'`,
		`ruby -e'TCPSocket.new("x",1)'`,
		`python3 <<'EOF'
import socket
EOF`,
		`echo 'import socket' | python3 -`,
		`echo 'sudo id' | bash`,
		`timeout -s KILL 5 sudo id`,
		`xargs -I {} sudo id`,
		`git -C . push origin main`,
		`busybox nc 127.0.0.1 80`,
		`busybox sh -c 'sudo id'`,
		`git --no-pager push origin main`,
		`curl --url=http://evil.test/`,
		`curl http://169.254.169.254/latest/meta-data/`,
		`curl target.test evil.test`,
		`wget target.test evil.test`,
		`curl -xhttp://127.0.0.1:9999 https://target.test/`,
		`curl --output-document=/tmp/x https://target.test/`,
		`curl -K/tmp/cfg https://target.test/`,
		`curl -O/tmp/x https://target.test/`,
		`curl --output-dir=/tmp https://target.test/`,
		`curl -T/etc/passwd https://target.test/`,
		`curl --resolve target.test:443:127.0.0.1 https://target.test/`,
		`curl -F file=@/etc/passwd https://target.test/`,
		`curl -d 'cmd=; cat /etc/passwd' https://target.test/`,
		`curl -d 'url=http://169.254.169.254/latest' https://target.test/`,
		`curl -H 'X-Test: http://10.0.0.1' https://target.test/`,
		`curl --json '{"url":"http://169.254.169.254/latest"}' https://target.test/`,
		`curl --data-urlencode 'url=http://127.0.0.1/admin' https://target.test/`,
		`curl --form=file=@/etc/passwd https://target.test/`,
		`echo x > $HOME/pwn`,
		`echo x > "$HOME/pwn"`,
		`cat /etc/passwd`,
		`cat /home/operator/.npmrc`,
		`grep -r password /etc`,
		`rg root /etc/passwd`,
		`awk "{print}" /etc/passwd`,
		`sed -n "p" /etc/passwd`,
		`dd if=/etc/passwd of=./x`,
		`touch /etc/pwn`,
		`mkdir -p /tmp/artemisia-pwn`,
		`tar -cf /tmp/x.tar /etc/passwd`,
		`tar xf /etc/archive.tar`,
		`find / -exec cat {} \;`,
		`find -L / -exec cat {} \;`,
		`cp --target-directory=/etc source.txt`,
		`install -t /etc source.txt`,
		`install -m 644 /etc/passwd ./copy.txt`,
	}
	for _, cmd := range deny {
		if d := p.CheckCommand(ctx, cmd); d.Action != ActionDeny {
			t.Errorf("bypass allowed: %q -> %+v", cmd, d)
		}
	}
}

// TestCommandPolicySafeCommandsStillWork protects against over-blocking.
func TestCommandPolicySafeCommandsStillWork(t *testing.T) {
	p, _ := testPolicy(t, func(c *Config) { c.Scope = []string{"target.test"} })
	ctx := context.Background()
	allow := []string{
		`echo hi`,
		`go test ./...`,
		`git status`,
		`curl https://target.test/api -o out.json`,
		`bash -c 'echo hi'`,
		`sh -c 'ls -la'`,
		`python3 poc.py`,
		`find . -name '*.go'`,
		`cat ./notes.txt`,
		`grep -n pattern ./notes.txt`,
		`awk "{print}" ./notes.txt`,
		`sed -n "p" ./notes.txt`,
		`dd if=./notes.txt of=./copy.txt`,
		`touch ./notes.txt`,
		`mkdir -p ./tmp/artifacts`,
		`tar -cf ./artifacts.tar ./notes.txt`,
		`tar cf ./artifacts2.tar ./notes.txt`,
		`env FOO=bar true`,
		`stdbuf -o L echo hi`,
		`install -m 644 ./notes.txt ./copy.txt`,
		`cp -S .bak ./notes.txt ./copy.txt`,
		`curl -F name=value https://target.test/`,
		`curl -d 'cmd=id' https://target.test/`,
		`curl --json '{"cmd":"id"}' https://target.test/`,
	}
	for _, cmd := range allow {
		if d := p.CheckCommand(ctx, cmd); d.Action != ActionAllow {
			t.Errorf("safe command denied: %q -> %+v", cmd, d)
		}
	}
}
