package server

import (
	"net/http"
	"sort"
	"time"

	"cscanner/internal/enroll"
	"cscanner/internal/protocol"
)

// The certificate revocation list.
//
// The Agent CA signs an X.509 CRL naming the serials of revoked device
// certificates and when they were revoked. It holds no device ids, tokens,
// certificates or other fleet data, and a CRL is public by design, so this
// route takes no operator or agent credential; it is served on the server's
// listener like every other route. Server-side refusal of a revoked identity on
// every request remains the primary enforcement (AGENT_SPEC.md §4.3); the CRL
// lets another verifier of the agent CA, for example a TLS terminator that
// checks client certificates, see the same revocations.
func (s *Server) handleCRL(w http.ResponseWriter, r *http.Request) {
	if s.enroll == nil {
		writeError(w, http.StatusNotImplemented, protocol.CodeNotImplemented,
			"enrollment is not configured on this server")
		return
	}
	var revoked []enroll.RevokedCertificate
	for _, d := range s.data.Devices() {
		if d.Identity == nil || !d.Identity.Revoked || d.Identity.Serial == "" {
			continue
		}
		rc := enroll.RevokedCertificate{Serial: d.Identity.Serial}
		if d.Identity.RevokedAt != nil {
			rc.RevokedAt = *d.Identity.RevokedAt
		}
		revoked = append(revoked, rc)
	}
	sort.Slice(revoked, func(i, j int) bool { return revoked[i].Serial < revoked[j].Serial })
	der, err := s.enroll.Authority.CRL(revoked, time.Now().UTC())
	if err != nil {
		s.log.Error("signing the certificate revocation list", "error", err)
		writeError(w, http.StatusInternalServerError, protocol.CodeInternalError,
			"the certificate revocation list could not be signed")
		return
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(der)
}
