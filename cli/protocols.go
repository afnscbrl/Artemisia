package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/afnscbrl/Artemisia/guardrails"
	"github.com/afnscbrl/Norma/tool"
	"github.com/coder/websocket"
)

// newWebSocketTool provides a first-class WebSocket client with scope checks,
// roles/cookies, proxy support and saved frame evidence.
func newWebSocketTool(wsDir string, policy *guardrails.Policy, roles *roleStore, caCert string) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "WebSocket",
		Description: "Opens a WebSocket (ws:// or wss://) within scope, sends messages, reads replies and saves the frame transcript as evidence. Supports ManageSession roles/cookies and the guard proxy.",
		Prompt:      "Provide url, optional headers/role, messages (sent as text frames), read_count (default 1), timeout_seconds, subprotocols and insecure. Use it for WebSocket authorization, CSWH, message injection and type-confusion tests; keep payloads inside the engagement impact budget.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"url":             map[string]any{"type": "string"},
				"headers":         map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
				"messages":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"read_count":      map[string]any{"type": "integer"},
				"timeout_seconds": map[string]any{"type": "integer"},
				"subprotocols":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"role":            map[string]any{"type": "string"},
				"insecure":        map[string]any{"type": "boolean"},
				"binary":          map[string]any{"type": "boolean", "description": "Send messages as binary frames instead of text."},
			},
			"required": []any{"url"},
		},
		ReadOnly:   func(json.RawMessage) bool { return false },
		Concurrent: func(json.RawMessage) bool { return true },
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var in struct {
				URL            string            `json:"url"`
				Headers        map[string]string `json:"headers"`
				Messages       []string          `json:"messages"`
				ReadCount      int               `json:"read_count"`
				TimeoutSeconds int               `json:"timeout_seconds"`
				Subprotocols   []string          `json:"subprotocols"`
				Role           string            `json:"role"`
				Insecure       bool              `json:"insecure"`
				Binary         bool              `json:"binary"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return tool.Errorf("invalid input: " + err.Error()), nil
			}
			if roles != nil {
				in.URL = roles.expand(in.URL, in.Role)
			}
			u, err := url.Parse(strings.TrimSpace(in.URL))
			if err != nil || (u.Scheme != "ws" && u.Scheme != "wss") || u.Host == "" {
				return tool.Errorf("invalid WebSocket url: use ws:// or wss://"), nil
			}
			httpURL := *u
			if httpURL.Scheme == "ws" {
				httpURL.Scheme = "http"
			} else {
				httpURL.Scheme = "https"
			}
			if policy != nil {
				if d := policy.CheckURL(httpURL.String()); d.Action != guardrails.ActionAllow {
					return tool.Errorf("guardrail denied: " + d.Reason), nil
				}
				headers := make(map[string]string, len(in.Headers)+1)
				for k, v := range in.Headers {
					headers[k] = roles.expand(v, in.Role)
				}
				if d := policy.CheckTargetPayload(ctx, httpURL.String(), headers, strings.Join(in.Messages, "\n")); d.Action != guardrails.ActionAllow {
					return tool.Errorf("guardrail denied: " + d.Reason), nil
				}
			}
			timeout := time.Duration(in.TimeoutSeconds) * time.Second
			if timeout <= 0 {
				timeout = 30 * time.Second
			}
			tlsCfg := &tls.Config{InsecureSkipVerify: in.Insecure} //nolint:gosec // opt-in for target testing
			if !in.Insecure && strings.TrimSpace(caCert) != "" {
				pem, err := os.ReadFile(caCert)
				if err != nil {
					return tool.Errorf("read proxy CA: " + err.Error()), nil
				}
				pool := x509.NewCertPool()
				if !pool.AppendCertsFromPEM(pem) {
					return tool.Errorf("proxy CA contains no PEM certificates"), nil
				}
				tlsCfg.RootCAs = pool
			}
			transport := &http.Transport{TLSClientConfig: tlsCfg, ForceAttemptHTTP2: true}
			if policy != nil && policy.ProxyURL != "" {
				if pu, err := url.Parse(policy.ProxyURL); err == nil {
					transport.Proxy = http.ProxyURL(pu)
				}
			}
			client := &http.Client{Transport: transport, Timeout: timeout}
			if roles != nil && strings.TrimSpace(in.Role) != "" {
				if roles.get(in.Role) == nil {
					return tool.Errorf(fmt.Sprintf("unknown role %q", in.Role)), nil
				}
				roles.applyCookies(in.Role, &httpURL)
				client.Jar = roles.jar(in.Role)
				for k, v := range roles.get(in.Role).Headers {
					if _, ok := in.Headers[k]; !ok {
						in.Headers[k] = roles.expand(v, in.Role)
					}
				}
			}
			header := http.Header{}
			for k, v := range in.Headers {
				header.Set(k, rolesExpand(roles, v, in.Role))
			}
			dialCtx, cancel := context.WithTimeout(ctx, timeout)
			conn, resp, err := websocket.Dial(dialCtx, u.String(), &websocket.DialOptions{
				HTTPClient:   client,
				HTTPHeader:   header,
				Subprotocols: in.Subprotocols,
			})
			cancel()
			if err != nil {
				return tool.Errorf("websocket dial: " + err.Error()), nil
			}
			defer conn.Close(websocket.StatusNormalClosure, "")
			if resp != nil && roles != nil {
				roles.captureCookies(in.Role, &httpURL, resp)
			}
			conn.SetReadLimit(5 << 20)
			msgType := websocket.MessageText
			if in.Binary {
				msgType = websocket.MessageBinary
			}
			var transcript strings.Builder
			if resp != nil {
				fmt.Fprintf(&transcript, ">>> HANDSHAKE\n%s %s\n", resp.Proto, resp.Status)
				for k, vals := range resp.Header {
					for _, v := range vals {
						fmt.Fprintf(&transcript, "%s: %s\n", k, v)
					}
				}
				transcript.WriteString("\n")
			}
			for _, msg := range in.Messages {
				msg = rolesExpand(roles, msg, in.Role)
				writeCtx, wcancel := context.WithTimeout(ctx, timeout)
				err := conn.Write(writeCtx, msgType, []byte(msg))
				wcancel()
				if err != nil {
					return tool.Errorf("websocket write: " + err.Error()), nil
				}
				fmt.Fprintf(&transcript, ">>> SENT\n%s\n\n", msg)
			}
			readCount := in.ReadCount
			if readCount <= 0 {
				readCount = 1
			}
			received := make([]string, 0, readCount)
			for i := 0; i < readCount; i++ {
				readCtx, rcancel := context.WithTimeout(ctx, timeout)
				typ, data, err := conn.Read(readCtx)
				rcancel()
				if err != nil {
					if i == 0 {
						return tool.Errorf("websocket read: " + err.Error()), nil
					}
					break
				}
				text := string(data)
				if typ == websocket.MessageBinary && !looksTextual("", data) {
					text = fmt.Sprintf("<binary frame: %d bytes>", len(data))
				}
				received = append(received, text)
				fmt.Fprintf(&transcript, "<<< RECEIVED (%s, %d bytes)\n%s\n\n", typ, len(data), text)
			}
			saved := ""
			if strings.TrimSpace(wsDir) != "" {
				if err := os.MkdirAll(wsDir, 0o700); err == nil {
					saved = filepath.Join(wsDir, fmt.Sprintf("%d-ws.exchange.txt", time.Now().UnixNano()))
					_ = os.WriteFile(saved, []byte(transcript.String()), 0o600)
				}
			}
			out, _ := json.MarshalIndent(map[string]any{
				"url": u.String(), "subprotocol": conn.Subprotocol(), "sent": len(in.Messages),
				"received": received, "saved": saved,
			}, "", "  ")
			return tool.Text(string(out)), nil
		},
	})
}

func rolesExpand(roles *roleStore, text, role string) string {
	if roles == nil {
		return text
	}
	return roles.expand(text, role)
}

// newGRPCTool exposes grpcurl under the same scope/role/evidence contract. It
// shells out because dynamic protobuf reflection is both broad and mature in
// grpcurl; the binary is optional and the tool reports a clear install hint.
func newGRPCTool(grpcDir string, policy *guardrails.Policy, roles *roleStore, caCert string) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name:        "GRPC",
		Description: "Runs grpcurl (list, describe or invoke) against an in-scope gRPC endpoint, with role headers/cookies, proxy and saved evidence. Requires grpcurl on PATH.",
		Prompt:      "Provide address host:port, action list|describe|invoke, method (service or service/method for invoke), data (JSON request), headers, role, plaintext for h2c, insecure for self-signed TLS, and timeout_seconds. Keep reflection/invocation within scope.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"address":         map[string]any{"type": "string"},
				"action":          map[string]any{"type": "string", "enum": []any{"list", "describe", "invoke"}},
				"method":          map[string]any{"type": "string", "description": "Service or service/method."},
				"data":            map[string]any{"type": "string", "description": "JSON request for invoke."},
				"headers":         map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
				"role":            map[string]any{"type": "string"},
				"plaintext":       map[string]any{"type": "boolean"},
				"insecure":        map[string]any{"type": "boolean"},
				"timeout_seconds": map[string]any{"type": "integer"},
			},
			"required": []any{"address", "action"},
		},
		ReadOnly:   func(json.RawMessage) bool { return false },
		Concurrent: func(json.RawMessage) bool { return true },
		Run: func(ctx context.Context, raw json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			var in struct {
				Address        string            `json:"address"`
				Action         string            `json:"action"`
				Method         string            `json:"method"`
				Data           string            `json:"data"`
				Headers        map[string]string `json:"headers"`
				Role           string            `json:"role"`
				Plaintext      bool              `json:"plaintext"`
				Insecure       bool              `json:"insecure"`
				TimeoutSeconds int               `json:"timeout_seconds"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return tool.Errorf("invalid input: " + err.Error()), nil
			}
			addr := strings.TrimSpace(in.Address)
			if addr == "" || !strings.Contains(addr, ":") {
				return tool.Errorf("address must be host:port"), nil
			}
			scheme := "https"
			if in.Plaintext {
				scheme = "http"
			}
			if policy != nil {
				if d := policy.CheckURL(scheme + "://" + addr); d.Action != guardrails.ActionAllow {
					return tool.Errorf("guardrail denied: " + d.Reason), nil
				}
				hdr := map[string]string{}
				for k, v := range in.Headers {
					hdr[k] = rolesExpand(roles, v, in.Role)
				}
				if d := policy.CheckTargetPayload(ctx, scheme+"://"+addr, hdr, in.Data); d.Action != guardrails.ActionAllow {
					return tool.Errorf("guardrail denied: " + d.Reason), nil
				}
			}
			bin, err := exec.LookPath("grpcurl")
			if err != nil {
				return tool.Errorf("grpcurl not found on PATH; install it or use a raw HTTP/2 tool for this test"), nil
			}
			action := strings.ToLower(strings.TrimSpace(in.Action))
			args := []string{"-format", "json"}
			if in.Plaintext {
				args = append(args, "-plaintext")
			}
			if in.Insecure {
				args = append(args, "-insecure")
			}
			if caCert != "" && !in.Insecure && !in.Plaintext {
				args = append(args, "-cacert", caCert)
			}
			if in.TimeoutSeconds > 0 {
				args = append(args, "-max-time", fmt.Sprintf("%d", in.TimeoutSeconds))
			}
			headers := map[string]string{}
			if roles != nil && strings.TrimSpace(in.Role) != "" {
				if roles.get(in.Role) == nil {
					return tool.Errorf(fmt.Sprintf("unknown role %q", in.Role)), nil
				}
				for k, v := range roles.get(in.Role).Headers {
					headers[k] = roles.expand(v, in.Role)
				}
			}
			for k, v := range in.Headers {
				headers[k] = rolesExpand(roles, v, in.Role)
			}
			for k, v := range headers {
				args = append(args, "-H", fmt.Sprintf("%s: %s", k, v))
			}
			switch action {
			case "list":
				args = append(args, "list")
			case "describe":
				if strings.TrimSpace(in.Method) == "" {
					return tool.Errorf("method (service symbol) is required for describe"), nil
				}
				args = append(args, "describe", in.Method)
			case "invoke":
				if strings.TrimSpace(in.Method) == "" {
					return tool.Errorf("method (service/method) is required for invoke"), nil
				}
				data := rolesExpand(roles, in.Data, in.Role)
				if strings.TrimSpace(data) == "" {
					data = "{}"
				}
				args = append(args, "-d", data)
			default:
				return tool.Errorf("action must be list, describe or invoke"), nil
			}
			args = append(args, addr)
			timeout := time.Duration(in.TimeoutSeconds) * time.Second
			if timeout <= 0 {
				timeout = 30 * time.Second
			}
			cctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			cmd := exec.CommandContext(cctx, bin, args...)
			env := os.Environ()
			if policy != nil && policy.ProxyURL != "" {
				env = append(env, "HTTPS_PROXY="+policy.ProxyURL, "HTTP_PROXY="+policy.ProxyURL, "ALL_PROXY="+policy.ProxyURL, "NO_PROXY=127.0.0.1,localhost,::1")
			}
			cmd.Env = env
			outBytes, err := cmd.CombinedOutput()
			saved := ""
			if strings.TrimSpace(grpcDir) != "" {
				if mkerr := os.MkdirAll(grpcDir, 0o700); mkerr == nil {
					saved = filepath.Join(grpcDir, fmt.Sprintf("%d-grpc.txt", time.Now().UnixNano()))
					var b strings.Builder
					fmt.Fprintf(&b, ">>> grpcurl %s\n\n", strings.Join(args, " "))
					b.Write(outBytes)
					_ = os.WriteFile(saved, []byte(b.String()), 0o600)
				}
			}
			if err != nil {
				return tool.Errorf(fmt.Sprintf("grpcurl failed: %v\n%s\n<evidence: %s>", err, truncate(string(outBytes), 8000), saved)), nil
			}
			result, _ := json.MarshalIndent(map[string]any{
				"output": truncate(string(outBytes), 60000),
				"saved":  saved,
			}, "", "  ")
			return tool.Text(string(result)), nil
		},
	})
}
