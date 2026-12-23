package server

import (
	"net/http"
	"strings"
	"time"

	"cscanner/internal/protocol"
	"cscanner/internal/protocol/v1"
	"cscanner/internal/store"
)

// handleUpdateChannel serves the approved release pointer for the calling
// agent's channel (AGENT_SPEC.md §6, §9). It is the read form of the pointer
// the sync response carries, so an agent can check for an approved update
// without sending a batch.
//
// With enrollment the caller must present its enrolled client certificate; a
// revoked or pending identity is refused like a sync, and the channel is the
// device's recorded one, never a query parameter. Without enrollment the
// documented local mode reads ?channel= (default stable). The answer cannot
// authorise a release: the agent still verifies the TUF target and requires
// exactly this release at this hash.
func (s *Server) handleUpdateChannel(w http.ResponseWriter, r *http.Request) {
	channel := store.DefaultChannel
	deviceID := ""
	if s.enroll == nil {
		if q := strings.TrimSpace(r.URL.Query().Get("channel")); q != "" {
			channel = q
		}
	} else {
		var code, message string
		deviceID, code, message = s.authenticateDevice(r)
		if code != "" {
			writeError(w, envelopeStatus(code), code, message)
			return
		}
		channel = s.deviceChannel(deviceID)
	}
	now := time.Now().UTC()
	resp := v1.UpdateChannelResponse{
		Protocol:   protocol.Current,
		ServerTime: now,
		Channel:    channel,
	}
	if rel, ok := s.data.ApprovedRelease(channel, deviceID, now); ok {
		resp.Update = &v1.UpdateDirective{
			Channel:   rel.Channel,
			Release:   rel.Version,
			SHA256:    rel.SHA256,
			NotBefore: rel.NotBefore,
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// deviceChannel returns the channel recorded for a device, defaulting to
// stable when the device has not reported one yet.
func (s *Server) deviceChannel(deviceID string) string {
	for _, d := range s.data.Devices() {
		if d.UUID == deviceID && strings.TrimSpace(d.Channel) != "" {
			return strings.TrimSpace(d.Channel)
		}
	}
	return store.DefaultChannel
}
