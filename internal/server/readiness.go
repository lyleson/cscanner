package server

import (
	"fmt"
	"net/http"
	"strings"

	"cscanner/internal/protocol"
)

// readinessMinFree is the free space the data directory needs before the server
// reports itself ready. The store writes the whole state document to a temporary
// file and renames it, so a write briefly needs space for two copies.
const readinessMinFree = 256 << 20

// readyCheck is one readiness condition. Reason is shown to an operator when the
// condition fails, because "not ready" alone does not say what to fix.
type readyCheck struct {
	OK     bool   `json:"ok"`
	Reason string `json:"reason,omitempty"`
}

// readySpace reports the free space the store has to write into.
type readySpace struct {
	OK           bool   `json:"ok"`
	FreeBytes    uint64 `json:"free_bytes"`
	MinFreeBytes uint64 `json:"min_free_bytes"`
	Reason       string `json:"reason,omitempty"`
}

type readyChecks struct {
	Store     readyCheck `json:"store"`
	Space     readySpace `json:"space"`
	Catalogue readyCheck `json:"catalogue"`
}

// readyView is the body of GET /readyz. Status is "ready" when every check
// passes, "degraded" when the only failure is a missing patch catalogue, and
// "unready" when the store or its free space would make the next write fail.
type readyView struct {
	Protocol int         `json:"protocol"`
	Status   string      `json:"status"`
	Checks   readyChecks `json:"checks"`
}

// handleReady answers whether this instance can serve: the data directory
// accepts a write, it has room for the next state document, and a patch
// catalogue is loaded. It is open like /healthz, because a load balancer or a
// monitoring host has no operator account, and it carries no device data.
//
// A store or space failure answers 503: ingestion and every decision would fail.
// A missing catalogue answers 200 with "degraded", because agents still sync and
// the console still works, but no device gets a patch verdict and that is worth
// alerting on without taking the server out of service.
func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	view := s.readyView()
	status := http.StatusOK
	if view.Status == "unready" {
		status = http.StatusServiceUnavailable
	}
	// The probe writes a temporary file, so its answer must never be cached.
	writeJSON(w, status, view)
}

func (s *Server) readyView() readyView {
	out := readyView{Protocol: protocol.Current, Status: "ready"}
	out.Checks.Store = s.checkStore()
	out.Checks.Space = s.checkSpace()
	out.Checks.Catalogue = s.checkCatalogue()
	switch {
	case !out.Checks.Store.OK || !out.Checks.Space.OK:
		out.Status = "unready"
	case !out.Checks.Catalogue.OK:
		out.Status = "degraded"
	}
	return out
}

// storeKind names the store in the readiness answer. A store without a local
// data directory reports its own name through StoreKind; the JSON and
// in-memory stores use the default.
func (s *Server) storeKind() string {
	if k, ok := s.data.(interface{ StoreKind() string }); ok {
		return k.StoreKind()
	}
	if s.data.Dir() == "" {
		return "in-memory store"
	}
	return "store"
}

// checkStore proves the next write can reach the backing store, rather than
// assuming it. A PostgreSQL store is probed through its connection; a local
// store through a real temporary file in the data directory.
func (s *Server) checkStore() readyCheck {
	if err := s.data.Writable(); err != nil {
		if s.data.Dir() == "" {
			return readyCheck{OK: false, Reason: s.storeKind() + " refused a write: " + err.Error()}
		}
		return readyCheck{OK: false, Reason: "the data directory refused a write: " + err.Error()}
	}
	if s.data.Dir() == "" {
		return readyCheck{OK: true, Reason: s.storeKind()}
	}
	return readyCheck{OK: true}
}

func (s *Server) checkSpace() readySpace {
	out := readySpace{MinFreeBytes: s.minFree}
	if s.data.Dir() == "" {
		out.OK = true
		if kind := s.storeKind(); kind == "in-memory store" {
			out.Reason = kind
		} else {
			out.Reason = kind + " does not use a local data directory"
		}
		return out
	}
	free, err := freeSpace(s.data.Dir())
	if err != nil {
		out.Reason = "free space could not be read: " + err.Error()
		return out
	}
	out.FreeBytes = free
	out.OK = free >= s.minFree
	if !out.OK {
		out.Reason = fmt.Sprintf("%d bytes free, below the %d byte floor", free, s.minFree)
	}
	return out
}

// checkCatalogue reports whether patch data was loaded. Without it every device
// is reported as a catalogue_gap rather than as patched.
func (s *Server) checkCatalogue() readyCheck {
	if s.catalogue == nil || strings.TrimSpace(s.catalogue.Version) == "" {
		return readyCheck{OK: false, Reason: "no patch catalogue is loaded, so devices report catalogue_gap"}
	}
	return readyCheck{OK: true}
}
