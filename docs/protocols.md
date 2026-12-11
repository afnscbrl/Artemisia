# HTTP/2, WebSocket and gRPC

## HTTP/2

`HttpRequest` now sets `ForceAttemptHTTP2`, so HTTPS targets negotiate HTTP/2
when the server and the egress proxy support it. The rest of the contract is
unchanged: scope checks, payload guard, roles/cookies, exact exchange capture.

## WebSocket

`WebSocket` opens `ws://` or `wss://` inside scope, sends text or binary frames,
reads replies and saves a frame transcript:

```json
{
  "url": "wss://app.example.test/ws",
  "role": "userA",
  "messages": ["{\"action\":\"subscribe\",\"channel\":\"admin\"}"],
  "read_count": 3,
  "timeout_seconds": 20
}
```

It supports headers, subprotocols, `insecure` for a known-bad TLS certificate,
the guard egress proxy and the proxy CA. Frames are checked by the target
payload guard and the URL is blocked outside scope. Use it for CSWH, message
authorization, type confusion and frame-size tests; keep load inside the
engagement impact budget.

## gRPC

`GRPC` wraps `grpcurl` for reflection and invocation:

```json
{
  "address": "127.0.0.1:50051",
  "action": "list",
  "plaintext": true
}
```

- `action=list` / `describe` (`method` = symbol) / `invoke` (`method` =
  `service/method`, `data` = JSON request).
- `plaintext=true` for h2c; otherwise TLS. `insecure=true` skips certificate
  verification.
- Role headers and `{{vars}}` are expanded (useful for bearer tokens).
- The guard proxy is exported as `HTTPS_PROXY`/`HTTP_PROXY` for grpcurl, and
  the proxy CA is passed with `-cacert` when configured.
- The Docker image installs a pinned `grpcurl`; on the host, install it and put
  it on `PATH`. The tool reports a clear error when it is missing.

Evidence is saved under the session `grpc/` directory. `grpcurl` output may
contain secrets; treat it as engagement data.
