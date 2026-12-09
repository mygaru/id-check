package server

import "github.com/valyala/fasthttp"

// HasClientCert reports whether the request came over TLS with a client
// certificate. The server only verifies client certs if given, so the handler
// must check that one was actually sent.
func HasClientCert(ctx *fasthttp.RequestCtx) bool {
	state := ctx.TLSConnectionState()
	return state != nil && len(state.PeerCertificates) > 0
}
