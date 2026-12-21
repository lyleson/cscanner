package server

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
)

// decodeJSON decodes a single bounded JSON object into dst. Unknown fields are
// tolerated so that newer agents can add fields without breaking older servers;
// the body is capped to protect the server from oversized submissions.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	_, err := decodeJSONBody(w, r, dst)
	return err
}

// decodeJSONBody is decodeJSON for endpoints that must also see the exact bytes
// that were signed, such as the sync envelope (AGENT_SPEC.md §5).
func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) ([]byte, error) {
	return decodeJSONBodyLimit(w, r, dst, v1.MaxBatchBytes)
}

// decodeJSONBodyLimit is decodeJSONBody with an explicit body ceiling, for
// larger-but-bounded agent uploads such as a redacted support bundle.
func decodeJSONBodyLimit(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(dst); err != nil {
		return body, err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return body, errors.New("request body must contain exactly one JSON object")
	}
	return body, nil
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	// Policy documents are transported as raw JSON, and escaping their bytes
	// would change what a signature covers. The canonical form is what is
	// signed, so this keeps the served document identical to it.
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(body)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, v1.ErrorResponse{
		Protocol: protocol.Current,
		Error:    code,
		Message:  message,
	})
}

// writeIncompatible answers an agent whose protocol version is outside the
// server's support window with the documented 409 body (AGENT_SPEC.md §6.3).
func writeIncompatible(w http.ResponseWriter, got int) {
	writeJSON(w, http.StatusConflict, v1.IncompatibleAgentError{
		Protocol:      protocol.Current,
		Error:         protocol.CodeIncompatibleAgent,
		Reason:        fmt.Sprintf("protocol %d is not supported by this server", got),
		AgentProtocol: got,
		Supported:     protocol.Supported(),
		Action:        "upgrade the agent to a release that speaks a supported protocol version",
	})
}

// statusRecorder captures the response status for logging.
type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += n
	return n, err
}

// withRequestID assigns a request id to every request and echoes it so that
// agents and operators can correlate logs (ARCHITECTURE.md §11).
func (s *Server) withRequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Request-Id")
		if id == "" {
			id = newRequestID()
		}
		w.Header().Set("X-Request-Id", id)
		next.ServeHTTP(w, r)
	})
}

// logRequests records one structured line per request.
func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		if rec.status == 0 {
			rec.status = http.StatusOK
		}
		s.log.Info("request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"bytes", rec.bytes,
			"duration_ms", time.Since(start).Milliseconds(),
			"remote", r.RemoteAddr,
			"request_id", w.Header().Get("X-Request-Id"),
		)
	})
}

func newRequestID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "unknown"
	}
	return hex.EncodeToString(b[:])
}
