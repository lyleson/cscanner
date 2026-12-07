package server

import (
	"crypto/subtle"
	"net/http"
	"strings"

	"cscanner/internal/protocol"
)

// Operator authentication.
//
// The fleet view is served to a browser, which cannot attach an Authorization
// header to a navigation, so an unauthenticated request is answered with a Basic
// challenge: the browser asks for the credential and replays it on every
// request. The same token is accepted as a bearer credential, which is what a
// script (curl, the JSON API) uses. Both are compared in constant time, and the
// token is never written to a response or a log line.
//
// This is one shared operator credential, not per-user accounts (SECURITY.md
// §3.4). Every request therefore carries it over the TLS connection the server
// already requires, which also means there is no session cookie to steal and no
// CSRF surface: the console and the device view are GET-only and change nothing.
// Role separation and a per-user audit trail are still open (ARCHITECTURE.md
// §4.4).
func (s *Server) withOperatorAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.authorizedOperator(r) {
			next.ServeHTTP(w, r)
			return
		}
		s.log.Warn("operator authentication refused",
			"path", r.URL.Path,
			"remote", r.RemoteAddr,
			"request_id", w.Header().Get("X-Request-Id"),
		)
		w.Header().Set("WWW-Authenticate", `Basic realm="CScanner operator", charset="UTF-8"`)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.URL.Path == "/" {
			// A browser is what asks for the console, so it gets a sentence
			// rather than a JSON error it cannot render.
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("operator authentication is required\n"))
			return
		}
		writeError(w, http.StatusUnauthorized, protocol.CodeUnauthorized,
			"an operator token is required in the Authorization header")
	})
}

// authorizedOperator reports whether a request carries the operator credential,
// as `Authorization: Bearer <token>` or as the password of Basic authentication
// (any user name; the token is the only credential). A server with no operator
// token is in its documented local mode and has no operator route to protect,
// so every check here fails closed.
func (s *Server) authorizedOperator(r *http.Request) bool {
	if s.operator == "" {
		return false
	}
	const prefix = "Bearer "
	if header := r.Header.Get("Authorization"); len(header) > len(prefix) &&
		strings.EqualFold(header[:len(prefix)], prefix) {
		token := strings.TrimSpace(header[len(prefix):])
		return subtle.ConstantTimeCompare([]byte(token), []byte(s.operator)) == 1
	}
	_, password, ok := r.BasicAuth()
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(password), []byte(s.operator)) == 1
}
