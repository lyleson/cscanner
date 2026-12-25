package agent

import (
	"context"
	"errors"
	"net/url"
	"time"

	"cscanner/internal/protocol/v1"
	"cscanner/internal/update"
)

// recoverUpdate finishes or undoes an install interrupted by a crash or a
// restart (AGENT_SPEC.md §9). It costs one failed file read when no install was
// in progress, which is the normal case.
func (a *Agent) recoverUpdate(ctx context.Context) {
	if a.installer == nil {
		return
	}
	if err := a.installer.Recover(ctx); err != nil {
		a.log.Error("update recovery failed", "code", update.CodeOf(err), "error", err)
		a.updateEvent("error", "update recovery failed ("+update.CodeOf(err)+"): "+err.Error())
	}
}

// resumeRestart is the other half of an install: the build the install put in
// place proves it starts, then has its window to complete a sync
// (AGENT_SPEC.md §9). It runs once per process, from the first sync attempt.
func (a *Agent) resumeRestart(ctx context.Context) {
	if a.installer == nil || a.restartResumed {
		return
	}
	a.restartResumed = true
	pending, err := a.installer.PendingRestart()
	if err != nil {
		a.log.Error("reading the pending update restart", "error", err)
		a.updateEvent("error", "reading the pending update restart: "+err.Error())
		return
	}
	if pending == nil {
		return
	}
	a.log.Info("the installed version is running; waiting for a sync to confirm it",
		"version", pending.Version, "window", pending.Window.String())
	if err := SelfTest(a.cfg.StateDir); err != nil {
		a.rollbackRestart(ctx, pending, err)
		return
	}
	if pending.Expired(time.Now()) {
		// The window started with an earlier process, so this build has already
		// used it up: restarting into it again would only repeat the failure.
		a.rollbackRestart(ctx, pending, errors.New("the restarted agent did not complete a sync within its window"))
		return
	}
	a.pendingRestart = pending
	a.updateEvent("info", "update started: "+pending.Version+"; waiting for the first successful sync")
}

// confirmRestart marks the restarted build active once it completed a sync. It is
// called after the server accepted a batch, so the evidence is a real exchange
// with the management server, not merely a running process.
func (a *Agent) confirmRestart() {
	if a.pendingRestart == nil {
		return
	}
	pending := a.pendingRestart
	a.pendingRestart = nil
	if err := a.installer.RestartVerified(); err != nil {
		a.log.Error("recording the verified update restart", "error", err)
		a.updateEvent("error", "the update started and synced, but its restart record could not be cleared: "+err.Error())
		return
	}
	a.log.Info("update active", "version", pending.Version)
	a.updateEvent("info", "update active: "+pending.Version)
}

// checkRestartHealth rolls back an install whose restarted build cannot prove
// itself. Only failures the new build can be blamed for count: a server that
// refuses it as incompatible, or a window that ran out while the server was
// answering. An unreachable server is not the new build's fault, and rolling a
// fleet back during a server outage would be worse than waiting.
func (a *Agent) checkRestartHealth(ctx context.Context, syncErr error) {
	pending := a.pendingRestart
	if pending == nil {
		return
	}
	var incompatible *IncompatibleError
	if errors.As(syncErr, &incompatible) {
		a.rollbackRestart(ctx, pending, syncErr)
		return
	}
	// A transport failure says nothing about the build, so the window is waited
	// out instead of being held against it (AGENT_SPEC.md §9.2).
	var transport *url.Error
	if errors.As(syncErr, &transport) {
		return
	}
	if pending.Expired(time.Now()) {
		a.rollbackRestart(ctx, pending, syncErr)
	}
}

// rollbackRestart restores the retained version and restarts into it. The report
// is queued before the restart, so the restored build delivers it on its next
// sync even though this process is replaced.
func (a *Agent) rollbackRestart(ctx context.Context, pending *update.PendingRestart, cause error) {
	a.pendingRestart = nil
	a.updateEvent("error", "update rolled back ("+update.CodeHealthCheck+"): version "+pending.Version+" failed its post-restart health check: "+cause.Error())
	failed, err := a.installer.RollbackRestart()
	if err != nil {
		a.log.Error("rolling back the restarted update", "code", update.CodeOf(err), "error", err)
		a.updateEvent("error", "update rollback failed ("+update.CodeOf(err)+"): "+err.Error())
		return
	}
	// The bytes that failed are refused from now on, so the endpoint cannot
	// install, roll back and install the same build forever.
	if a.updateClient != nil {
		if err := a.updateClient.RecordFailed(failed.Version, failed.SHA256); err != nil {
			a.log.Error("recording the failed update version", "error", err)
			a.updateEvent("error", "the failed update version could not be recorded; it may be offered again: "+err.Error())
		}
	}
	a.log.Warn("update rolled back; the retained version is restored", "version", failed.Version)
	if err := a.installer.Restart(ctx); err != nil {
		a.log.Warn("restarting the agent service after a rollback", "error", err)
		a.updateEvent("warn", "the retained version is restored and runs after the next agent start: "+err.Error())
	}
}

// checkForUpdate runs the TUF pipeline and, when installation is enabled,
// installs the verified target and restarts into it. An update failure never
// fails the sync: the endpoint keeps running its current version and the refusal
// is reported.
//
// directive is the release the management server approved for this agent's
// channel. It is applied as a restriction: the target has to be exactly that
// release, and TUF still verifies it, so the server can hold an update back but
// cannot ship one (AGENT_SPEC.md §9).
func (a *Agent) checkForUpdate(ctx context.Context, directive *v1.UpdateDirective) {
	check := a.checkApproved
	if check == nil {
		if a.updateClient == nil {
			return
		}
		check = a.updateClient.CheckApproved
	}
	// Disruptive work only happens inside the release's and the policy's windows.
	// The check is an additional defence: the server already withholds the
	// directive outside them, and a blocked update is reported once rather than
	// retried every sync.
	if reason, blocked := a.updateWindowBlock(time.Now().UTC(), directive); blocked {
		a.reportUpdateBlocked(reason)
		return
	}
	a.reportedUpdateBlock = ""
	var approved *update.Approval
	if directive != nil && directive.Release != "" {
		approved = &update.Approval{
			Version: directive.Release,
			SHA256:  directive.SHA256,
		}
	}
	staged, err := check(ctx, approved)
	if err != nil {
		a.log.Error("update check failed", "code", update.CodeOf(err), "error", err)
		a.updateEvent("error", "update check failed ("+update.CodeOf(err)+"): "+err.Error())
		return
	}
	if staged == nil {
		a.log.Debug("no agent update is available")
		return
	}
	if staged.Version != a.reportedUpdateVersion {
		a.log.Info("update verified and staged",
			"version", staged.Version, "sha256", staged.SHA256, "path", staged.Path)
		a.updateEvent("info", "update verified and staged: "+staged.Version)
		a.reportedUpdateVersion = staged.Version
	}
	if !a.cfg.UpdateInstall {
		return
	}
	if err := a.installer.Install(ctx, staged); err != nil {
		a.log.Error("update install failed", "code", update.CodeOf(err), "error", err)
		a.updateEvent("error", "update install failed ("+update.CodeOf(err)+"): "+err.Error())
		return
	}
	// The running build still reports the version it replaced, so the install
	// is recorded: otherwise the next check would install the same target again
	// and overwrite the retained previous binary.
	if err := a.updateClient.RecordInstalled(staged.Version); err != nil {
		a.log.Error("recording the installed version", "error", err)
		a.updateEvent("error", "update installed but the installed version could not be recorded; the next check may install it again: "+err.Error())
	}
	// Queued before the restart: the restarted build delivers this on its first
	// sync, which is also what confirms the restarted version.
	a.log.Info("update installed; restarting the agent service", "version", staged.Version)
	a.updateEvent("info", "update installed: "+staged.Version+"; restarting the agent service")
	if err := a.installer.Restart(ctx); err != nil {
		a.log.Warn("restarting the agent service", "error", err)
		a.updateEvent("warn", "update installed but the agent service was not restarted; it runs after the next start: "+err.Error())
	}
}

// updateEvent reports an update outcome through the durable queue, so it
// reaches the server even if the origin or the install fails offline
// (AGENT_SPEC.md §9: every attempt is recorded and reported on the next sync).
func (a *Agent) updateEvent(level, message string) {
	a.auditLocal("update", map[string]any{"level": level, "message": message})
	entry := v1.LogEntry{
		ItemID:  mustUUID(),
		Level:   level,
		Module:  "update",
		At:      time.Now().UTC(),
		Message: message,
	}
	if err := a.queue.enqueue(streamLog, entry.ItemID, entry.At, entry); err != nil {
		a.log.Error("queueing the update report", "error", err)
	}
}
