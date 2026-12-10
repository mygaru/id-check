# mtls/server

mTLS HTTP server for myGaru partners. It accepts only clients whose certificate
is issued by the myGaru CA, is allowed by the partner ACL, and is not revoked.
It also keeps its own server certificate renewed.

## Quick start

```go
import mtls "github.com/mygaru/id-check/pkg/mtls/server"

func main() {
	iniflags.Parse()
	mtls.RunServer(handler) // blocks
}

func handler(ctx *fasthttp.RequestCtx) {
	cert := ctx.TLSConnectionState().PeerCertificates[0]
	partnerID := cert.Subject.CommonName
	// ...
}
```

## Main functions

### `RunServer(handler fasthttp.RequestHandler)`

Starts the HTTPS server on `-mtlsServerListenAddr` and blocks. It exits the
process (`log.Fatal`) if startup fails. On startup it:

1. Builds the client CA pool from `-mtlsCaCertPath` or `-mtlsCaCertURL`. Only
   the myGaru CA is trusted, never the system roots, so client certs from
   public CAs are rejected.
2. Loads the server cert (`ReloadServerCert`).
3. Builds a `ClientVerifier` (`NewClientVerifier`).
4. Starts the server cert renewal (if `-mtlsServerCertAutoUpdate`) and
   periodic reload from disk.
5. Serves with `ClientAuth: tls.RequireAndVerifyClientCert` and
   `VerifyConnection: verifier.VerifyConnection`.

### `ClientVerifier`

Runs the per-client checks on a cert that already passed chain verification:

1. Partner ACL: the cert's CN must be in `-mtlsAccessControlList`, if set.
2. Reputation: the CA's reputation service must say the cert is `good`.
   Results are cached by serial number (see `CheckCertReputation`).

| Function | Use |
|---|---|
| `NewClientVerifier() (*ClientVerifier, error)` | Builds a verifier from `-mtlsAccessControlList` (comma separated partner IDs; empty disables the ACL) and the reverse proxy key in `PROXY_PASS`. Errors if the ACL list has no IDs in it (e.g. `,`). |
| `(*ClientVerifier).VerifyConnection(cs tls.ConnectionState) error` | For `tls.Config.VerifyConnection`. Runs on every handshake, **including resumed sessions**. This is the one `RunServer` uses. |
| `(*ClientVerifier).VerifyPeerCertificate(rawCerts, verifiedChains) error` | For `tls.Config.VerifyPeerCertificate`. Not called on resumed sessions, so a revoked client can keep reconnecting with a session ticket; prefer `VerifyConnection`. Needs `ClientAuth` set to `VerifyClientCertIfGiven` or `RequireAndVerifyClientCert`. |
| `(*ClientVerifier).VerifyCertViaProxy(ctx *fasthttp.RequestCtx) (cn string, err error)` | For requests forwarded by a trusted reverse proxy; see below. |

### `VerifyCertViaProxy`

For use in a request handler when a reverse proxy terminates TLS in front of
the server. The proxy validates the client cert and forwards it in headers:

- `X-Trust`: the key shared with the proxy. It is compared to `PROXY_PASS` in
  constant time (SHA-256 of both, then `subtle.ConstantTimeCompare`).
- `X-Forwarded-Tls-Client-Cert-Info`: the URL-encoded cert info, leaf first:

  ```
  Subject="C=UA,O=myGaru,CN=<partner id>";Issuer="...";SerialNumber="...";NB="<unix>";NA="<unix>";SAN="...",Subject="<issuer cert>";...
  ```

It returns:

| Result | Meaning |
|---|---|
| `"", ErrNotProxied` | Not from the trusted proxy: `PROXY_PASS` is unset, or `X-Trust` is missing or wrong. Fall back to the TLS connection's client cert. |
| `"", err` | Trusted proxy, but the cert header is missing or malformed. Reject. |
| `cn, err` | The leaf cert's CN and the result of the same checks as a direct client (partner ACL, reputation). Reject if `err != nil`. |

Notes:

- `RunServer` requires a client cert at handshake. A proxy that terminates TLS
  has none, so to accept proxied requests `ClientAuth` must be relaxed to
  `tls.VerifyClientCertIfGiven`, and the handler must call `VerifyCertViaProxy`
  and reject requests that have neither a trusted proxy nor a verified client
  cert (see `HasClientCert`).
- Remove `X-Trust` from the request before forwarding it anywhere, or the
  shared key leaks upstream.
- Expiry is not checked on this path; the proxy is trusted to have done it.
- Proxied requests are counted in `mtlsServerHandshakesTotal`, like handshakes.

### `CheckCertReputation(cert *x509.Certificate) (status, reason string, err error)`

Asks `-mtlsReputationUrl/<serial>` for a cert's status: `good`, `revoked` or
`unknown` (constants `CertStatusGood`, `CertStatusRevoked`,
`CertStatusUnknown`). The verifier calls it through a cache:

- `good` and `revoked` are cached for `-mtlsReputationCacheTTL` (0 disables
  caching). A revoked cert can keep working for up to the TTL.
- Errors and `unknown` are never cached.
- Concurrent lookups for the same serial share one HTTP request.

### `ReloadServerCert() error`

Re-reads `-mtlsServerCertPath` / `-mtlsServerPrivateKeyPath` and serves the
cert on new handshakes (via `tls.Config.GetCertificate`). If loading fails, the
current cert is kept. Called:

- every `-mtlsServerCertReloadInterval`, to pick up certs rotated externally;
- after each successful renewal by the cert updater.

### Server cert renewal

With `-mtlsServerCertAutoUpdate` (default on), the server cert is renewed
through `updater.CertUpdater` and myGaru's CA at startup and every
`-mtlsCertCheckInterval`, once it is within `-mtlsCertExpirationInterval` of
expiry. The new cert and key are written to the configured paths, then
`ReloadServerCert` is called. Failures are logged, not fatal.

The CA authenticates the renewal with the current server cert, so it must be
issued by the myGaru CA and allow client auth. Disable the flag otherwise.

### `HasClientCert(ctx *fasthttp.RequestCtx) bool`

Reports whether the request's TLS connection carries a client cert.

## Configuration

| Flag / env | Default | Description |
|---|---|---|
| `-mtlsServerListenAddr` | `:443` | Listen address. |
| `-mtlsServerCertPath` | | Server certificate file. |
| `-mtlsServerPrivateKeyPath` | | Server private key file. |
| `-mtlsServerMaxBodySize` | `536870912` | Max request body size. |
| `-mtlsCaCertPath` / `-mtlsCaCertURL` | | myGaru CA cert, from a file or URL (one is required). Shared with the client. |
| `-mtlsAccessControlList` | empty (off) | Comma separated partner IDs (client cert CNs) allowed to connect. |
| `-mtlsReputationUrl` | `https://ca.mygaru.com/reputation` | Reputation service. |
| `-mtlsReputationCacheTTL` | `2m` | Reputation cache TTL; 0 disables. |
| `-mtlsServerCertReloadInterval` | `1h` | Server cert reload from disk; 0 disables. |
| `-mtlsServerCertAutoUpdate` | `true` | Renew the server cert from myGaru's CA. |
| `-mtlsCertCheckInterval` | `24h` | How often certs are checked for renewal. Shared with the client. |
| `-mtlsCertExpirationInterval` | `168h` | Renew certs this close to expiry. Shared with the client. |
| `PROXY_PASS` (env) | unset | Key shared with the reverse proxy. Unset means proxy headers are never trusted. |

## Metrics

Reported through `pkg/mtls/metrics` (served by `cmd/id-check` on
`-metricsListenAddr`):

- `mtlsServerHandshakesTotal{result,resumed|reason}`: accepted and rejected
  clients, with the rejection reason (`no_cert`, `acl`, `reputation_error`,
  `revoked`, `unknown_status`).
- `mtlsReputationRequestsTotal{result}`, `mtlsReputationRequestDurationSeconds`:
  reputation service calls.
- `mtlsReputationCacheRequestsTotal{result}`, `mtlsReputationCacheEntries`:
  reputation cache.
- `mtlsCertUpdatesTotal{cert="server",result}`, `mtlsCertReloadsTotal{cert="server",result}`:
  renewals and reloads.
- `mtlsCertExpiryTimestampSeconds{cert="server"}`: expiry of the cert in use;
  alert on it to catch failing renewals.
