// Package protocol holds the version axes shared by the management server and
// the endpoint agents (COMPATIBILITY.md §1).
//
// Versioned wire types live in subpackages (internal/protocol/v1); this package
// holds only what spans versions: the server's support window and the error
// codes the code actually emits. It must not import server or agent code, so
// that both sides can depend on it without cycles.
package protocol

// Current is the protocol version spoken by this build. Bumping it requires a
// new /api/vN surface and a COMPATIBILITY.md entry; it must never change within
// a released minor line.
const Current = 1

// supported is the server's protocol support window. The server accepts every
// version listed here and answers anything else with a structured
// incompatible_agent error (AGENT_SPEC.md §6.3). Removing a version follows the
// deprecation policy in COMPATIBILITY.md §5.
var supported = []int{1}

// Supported returns a copy of the server's protocol support window.
func Supported() []int {
	out := make([]int, len(supported))
	copy(out, supported)
	return out
}

// Supports reports whether the server accepts the given protocol version.
func Supports(version int) bool {
	for _, v := range supported {
		if v == version {
			return true
		}
	}
	return false
}

// Error codes emitted by the code that exists today. AGENT_SPEC.md §12 defines
// the full vocabulary; codes are added here as the behaviour that emits them
// lands, and an existing code must never be renamed or repurposed.
const (
	CodeServerUnreachable = "server_unreachable"
	CodeTLSFailure        = "tls_failure"
	CodeIncompatibleAgent = "incompatible_agent"
	CodeSchemaInvalid     = "schema_invalid"
	CodeNotImplemented    = "not_implemented"
	CodeInternalError     = "internal_error"

	// Enrollment and device identity (AGENT_SPEC.md §4.2, §6.5).
	CodeEnrollTokenInvalid = "enroll_token_invalid"
	CodeCSRInvalid         = "enroll_csr_invalid"
	CodeDeviceNotEnrolled  = "device_not_enrolled"
	CodeDeviceRevoked      = "device_revoked"
	// CodeDevicePendingApproval answers an enrolled device whose token required
	// operator approval and no admin has approved it yet. The identity exists
	// but may not sync or renew; the agent retries with normal backoff.
	CodeDevicePendingApproval = "device_pending_approval"
	CodeUnauthorized          = "unauthorized"
	// CodeForbidden answers an authenticated operator whose role does not allow
	// the action (AGENT_SPEC.md §6.4). It is distinct from unauthorized so a
	// script can tell "wrong credential" from "not permitted".
	CodeForbidden = "forbidden"
	// CodeBusy answers an operator request that could not be authenticated
	// because the server's bounded password verification was already in use; it
	// carries 503 and Retry-After. No credential was checked for that request,
	// so it is neither an unauthorized nor a forbidden answer.
	CodeBusy = "busy"
	// CodeRateLimited answers an operator request refused because that account
	// or peer address has failed to sign in too often; it carries 429 and
	// Retry-After. No password was hashed for that request either, so it is not
	// a credential decision.
	CodeRateLimited   = "rate_limited"
	CodeUnknownDevice = "unknown_device"
	// CodeUnknownRollout answers a rollout decision for an id the server does
	// not hold, so a script can tell it from a malformed request.
	CodeUnknownRollout = "unknown_rollout"
	// CodeUnknownFinding answers triage for a CVE the device does not hold.
	CodeUnknownFinding = "unknown_finding"

	// Policy and jobs (AGENT_SPEC.md §8, §10). An agent rejects a policy it
	// cannot verify or that moves backwards, and the server rejects a job
	// result that does not match work it assigned to that device.
	CodePolicyNotFound      = "policy_not_found"
	CodePolicyUnverifiable  = "policy_unverifiable"
	CodeUnknownJob          = "unknown_job"
	CodeJobAlreadyCompleted = "job_already_completed"

	// Transport authentication (AGENT_SPEC.md §5). These are returned before a
	// batch is read: no certificate, a certificate for another device, a bad or
	// stale signature, or a replayed nonce.
	CodeClientCertificateRequired = "client_certificate_required"
	CodeDeviceMismatch            = "device_mismatch"
	CodeSignatureInvalid          = "signature_invalid"
	CodeReplayDetected            = "replay_detected"
)
