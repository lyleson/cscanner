package agent

import (
	"context"
	"fmt"
	"time"

	"cscanner/internal/protocol/v1"
)

// runJobs executes the work a sync response dispatched and queues one result per
// job. A job whose result is already queued is skipped, so a re-dispatch while
// the result is still unsent cannot run the same work twice
// (AGENT_SPEC.md §10). It returns how many jobs it executed.
func (a *Agent) runJobs(ctx context.Context, jobs []v1.Job) int {
	if !a.collect {
		return 0
	}
	now := time.Now().UTC()
	ran := 0
	for _, job := range jobs {
		if job.Kind != v1.JobKindCollect {
			// An unknown kind is never guessed at: the operator gets the job
			// back as pending rather than a fabricated success.
			a.log.Warn("ignoring a job kind this agent does not implement", "job_id", job.ID, "kind", job.Kind)
			continue
		}
		if a.queue.hasJobResult(job.ID) {
			continue
		}
		if now.Before(job.NotBefore) {
			continue
		}
		if !job.NotAfter.IsZero() && now.After(job.NotAfter) {
			continue
		}
		if !job.Deadline.IsZero() && now.After(job.Deadline) {
			continue
		}
		if !a.maintenanceWindowOpen(now) {
			continue
		}
		if ctx.Err() != nil {
			return ran
		}

		started := time.Now().UTC()
		queued, err := a.queueCollection(ctx)
		finished := time.Now().UTC()

		result := v1.JobResult{
			ItemID:     mustUUID(),
			JobID:      job.ID,
			StartedAt:  started,
			FinishedAt: finished,
		}
		switch {
		case err != nil:
			result.State = v1.JobFailed
			result.Code = "collection_failed"
			result.Message = err.Error()
		case queued == 0:
			result.State = v1.JobFailed
			result.Code = "collection_failed"
			result.Message = "no enabled module produced a result"
		default:
			result.State = v1.JobSucceeded
			result.Message = fmt.Sprintf("%d result items queued", queued)
		}
		if err := a.queue.enqueue(streamJobResult, result.ItemID, finished, result); err != nil {
			a.log.Error("queueing the job result", "job_id", job.ID, "error", err)
			continue
		}
		a.log.Info("job executed",
			"job_id", job.ID,
			"kind", job.Kind,
			"state", string(result.State),
			"queued", queued,
		)
		ran++
	}
	return ran
}
