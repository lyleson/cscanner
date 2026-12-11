package main

import (
	"flag"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"cscanner/internal/protocol/v1"
)

// command dispatches the subcommand that follows the global flags.
func command(c *apiClient, cfg config, args []string, out io.Writer) error {
	if len(args) == 0 {
		return usagef("no command given")
	}
	switch args[0] {
	case "release":
		return releaseCommand(c, cfg, args[1:], out)
	case "rollout":
		return rolloutCommand(c, cfg, args[1:], out)
	case "device":
		return deviceCommand(c, cfg, args[1:], out)
	case "job":
		return jobCommand(c, cfg, args[1:], out)
	}
	return usagef("unknown command %q", args[0])
}

// newFlagSet gives each subcommand its own flags. The output is discarded
// because a bad flag is reported as a usage error, with the command list.
func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

// positional returns the arguments after the flags, refusing the wrong count and
// a flag written after an argument: the flag package stops at the first
// argument, so such a flag would otherwise be taken as a value.
func positional(fs *flag.FlagSet, want int, synopsis string) ([]string, error) {
	args := fs.Args()
	if len(args) != want {
		return nil, usagef("%s takes %s", fs.Name(), synopsis)
	}
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			return nil, usagef("%q looks like a flag; put flags before the arguments", arg)
		}
	}
	return args, nil
}

// parseStamp reads an RFC3339 time, the format the API and the audit trail use.
func parseStamp(value string) (time.Time, error) {
	at, err := time.Parse(time.RFC3339, strings.TrimSpace(value))
	if err != nil {
		return time.Time{}, usagef("%q is not a time such as 2026-06-01T09:00:00Z", value)
	}
	return at.UTC(), nil
}

// --- release ---------------------------------------------------------------

func releaseCommand(c *apiClient, cfg config, args []string, out io.Writer) error {
	if len(args) == 0 {
		return usagef(`release needs "list", "approve" or "reject"`)
	}
	switch args[0] {
	case "list":
		return listReleases(c, cfg, args[1:], out)
	case "approve":
		return decideRelease(c, cfg, args[1:], out, "approved")
	case "reject":
		return decideRelease(c, cfg, args[1:], out, "rejected")
	}
	return usagef("unknown release command %q", args[0])
}

func listReleases(c *apiClient, cfg config, args []string, out io.Writer) error {
	fs := newFlagSet("release list")
	if err := fs.Parse(args); err != nil {
		return usagef("release list: %v", err)
	}
	if _, err := positional(fs, 0, "no arguments"); err != nil {
		return err
	}
	var resp v1.ReleaseListResponse
	raw, err := c.get(v1.PathReleases, &resp)
	if err != nil {
		return err
	}
	if cfg.asJSON {
		return printJSON(out, raw)
	}
	if len(resp.Releases) == 0 {
		fmt.Fprintln(out, "No release has been approved or rejected.")
		return nil
	}
	rows := make([][]string, 0, len(resp.Releases))
	for _, r := range resp.Releases {
		rows = append(rows, []string{
			r.Channel, r.Release, r.State, stampPtr(r.NotBefore), stamp(r.DecidedAt), r.DecidedBy, r.SHA256,
		})
	}
	writeTable(out, []string{"CHANNEL", "RELEASE", "STATE", "NOT BEFORE", "DECIDED", "BY", "SHA256"}, rows)
	return nil
}

// decideRelease records one approval or rejection. An approval names the package
// hash, because the agent accepts exactly that package and nothing else; a
// rejection needs no hash because it only withdraws the channel's pointer.
func decideRelease(c *apiClient, cfg config, args []string, out io.Writer, state string) error {
	fs := newFlagSet("release " + state)
	reason := fs.String("reason", "", "why the decision was made")
	notBefore := fs.String("not-before", "", "RFC3339 time before which the release is not offered")
	if state == "rejected" {
		notBefore = nil
	}
	if err := fs.Parse(args); err != nil {
		return usagef("release %s: %v", state, err)
	}
	argv := fs.Args()
	req := v1.ReleaseDecisionRequest{
		Channel: strings.TrimSpace(argv0(argv, 0)),
		Release: strings.TrimSpace(argv0(argv, 1)),
		State:   state,
		Reason:  strings.TrimSpace(*reason),
	}
	want := 2
	if state == "approved" {
		want = 3
	}
	if _, err := positional(fs, want, "a channel and a version, plus the package SHA-256 for an approval"); err != nil {
		return err
	}
	if state == "approved" {
		req.SHA256 = strings.ToLower(strings.TrimSpace(argv[2]))
	}
	if notBefore != nil && *notBefore != "" {
		at, err := parseStamp(*notBefore)
		if err != nil {
			return err
		}
		req.NotBefore = &at
	}

	var resp v1.ReleaseDecisionResponse
	raw, err := c.post(v1.PathReleases, req, &resp)
	if err != nil {
		return err
	}
	if cfg.asJSON {
		return printJSON(out, raw)
	}
	if resp.Release.State == "rejected" {
		fmt.Fprintf(out, "rejected release %s on channel %s\n", resp.Release.Release, resp.Release.Channel)
		return nil
	}
	fmt.Fprintf(out, "approved release %s on channel %s (sha256 %s)\n",
		resp.Release.Release, resp.Release.Channel, resp.Release.SHA256)
	if resp.Release.NotBefore != nil {
		fmt.Fprintf(out, "the channel offers it from %s\n", stamp(*resp.Release.NotBefore))
	}
	return nil
}

// argv0 returns args[i] or "" when the argument is missing, so a validated
// request is built from real values rather than from an index panic.
func argv0(args []string, i int) string {
	if i < len(args) {
		return args[i]
	}
	return ""
}

// --- rollout ---------------------------------------------------------------

func rolloutCommand(c *apiClient, cfg config, args []string, out io.Writer) error {
	if len(args) == 0 {
		return usagef(`rollout needs "list", "show", "plan", "halt", "resume" or "cancel"`)
	}
	switch args[0] {
	case "list":
		return listRollouts(c, cfg, args[1:], out)
	case "show":
		return showRollout(c, cfg, args[1:], out)
	case "plan":
		return planRollout(c, cfg, args[1:], out)
	case "halt":
		return setRolloutState(c, cfg, args[1:], out, "halted")
	case "resume":
		return setRolloutState(c, cfg, args[1:], out, "active")
	case "cancel":
		return setRolloutState(c, cfg, args[1:], out, "cancelled")
	}
	return usagef("unknown rollout command %q", args[0])
}

func listRollouts(c *apiClient, cfg config, args []string, out io.Writer) error {
	fs := newFlagSet("rollout list")
	if err := fs.Parse(args); err != nil {
		return usagef("rollout list: %v", err)
	}
	if _, err := positional(fs, 0, "no arguments"); err != nil {
		return err
	}
	var resp v1.RolloutListResponse
	raw, err := c.get(v1.PathRollouts, &resp)
	if err != nil {
		return err
	}
	if cfg.asJSON {
		return printJSON(out, raw)
	}
	if len(resp.Rollouts) == 0 {
		fmt.Fprintln(out, "No rollout has been planned.")
		return nil
	}
	rows := make([][]string, 0, len(resp.Rollouts))
	for _, r := range resp.Rollouts {
		state := r.State
		if r.Superseded {
			state += " (superseded)"
		}
		rows = append(rows, []string{
			r.ID, r.Channel, r.Release, state, fmt.Sprint(len(r.Waves)), stamp(r.CreatedAt), r.CreatedBy,
		})
	}
	writeTable(out, []string{"ID", "CHANNEL", "RELEASE", "STATE", "WAVES", "CREATED", "BY"}, rows)
	return nil
}

func showRollout(c *apiClient, cfg config, args []string, out io.Writer) error {
	fs := newFlagSet("rollout show")
	if err := fs.Parse(args); err != nil {
		return usagef("rollout show: %v", err)
	}
	pos, err := positional(fs, 1, "one rollout id")
	if err != nil {
		return err
	}
	var resp v1.RolloutResponse
	raw, err := c.get(v1.PathRolloutPrefix+url.PathEscape(pos[0]), &resp)
	if err != nil {
		return err
	}
	if cfg.asJSON {
		return printJSON(out, raw)
	}

	r := resp.Rollout
	fmt.Fprintf(out, "rollout %s: channel %s, release %s\n", r.ID, r.Channel, r.Release)
	fmt.Fprintf(out, "state %s, planned %s by %s, starts %s\n", r.State, stamp(r.CreatedAt), r.CreatedBy, stamp(r.StartsAt))
	if r.Superseded {
		fmt.Fprintln(out, "superseded: the channel no longer offers this release, so the plan gates nothing")
	}

	rows := make([][]string, 0, len(r.Waves))
	for i, w := range r.Waves {
		rows = append(rows, []string{
			fmt.Sprint(i + 1), w.State, waveTargets(w), stamp(w.StartsAt), stampPtr(w.WindowClosesAt),
			fmt.Sprint(w.Devices), fmt.Sprint(w.Completed),
		})
	}
	writeTable(out, []string{"WAVE", "STATE", "TARGETS", "OPENS", "CLOSES", "DEVICES", "DONE"}, rows)

	for i, w := range r.Waves {
		for _, f := range w.Failed {
			fmt.Fprintf(out, "wave %d: device %s reported a failed update at %s: %s\n",
				i+1, f.DeviceID, stamp(f.At), f.Message)
		}
	}
	return nil
}

// planRollout plans a staged rollout of the channel's approved release. Each
// -wave is one stage; the server takes the version and hash from the channel's
// approval, so the plan can only narrow what was approved.
func planRollout(c *apiClient, cfg config, args []string, out io.Writer) error {
	fs := newFlagSet("rollout plan")
	channel := fs.String("channel", "", "release channel the plan narrows")
	startsAt := fs.String("starts-at", "", "RFC3339 start; the server uses now when omitted")
	var specs waveSpecs
	fs.Var(&specs, "wave", "one wave spec; repeat for each wave")
	if err := fs.Parse(args); err != nil {
		return usagef("rollout plan: %v", err)
	}
	if _, err := positional(fs, 0, "no arguments: the plan comes from its flags"); err != nil {
		return err
	}
	if strings.TrimSpace(*channel) == "" {
		return usagef("rollout plan needs -channel")
	}
	if len(specs) == 0 {
		return usagef("rollout plan needs at least one -wave")
	}

	req := v1.RolloutRequest{Channel: strings.TrimSpace(*channel)}
	for i, spec := range specs {
		wave, err := parseWaveSpec(spec)
		if err != nil {
			return usagef("wave %d: %v", i+1, err)
		}
		req.Waves = append(req.Waves, wave)
	}
	if *startsAt != "" {
		at, err := parseStamp(*startsAt)
		if err != nil {
			return err
		}
		req.StartsAt = &at
	}

	var resp v1.RolloutResponse
	raw, err := c.post(v1.PathRollouts, req, &resp)
	if err != nil {
		return err
	}
	if cfg.asJSON {
		return printJSON(out, raw)
	}
	fmt.Fprintf(out, "planned rollout %s on channel %s: release %s in %d waves\n",
		resp.Rollout.ID, resp.Rollout.Channel, resp.Rollout.Release, len(resp.Rollout.Waves))
	return nil
}

func setRolloutState(c *apiClient, cfg config, args []string, out io.Writer, state string) error {
	fs := newFlagSet("rollout " + state)
	reason := fs.String("reason", "", "why the plan changed; recorded in the audit trail")
	if err := fs.Parse(args); err != nil {
		return usagef("rollout %s: %v", state, err)
	}
	pos, err := positional(fs, 1, "one rollout id")
	if err != nil {
		return err
	}
	req := v1.RolloutStateRequest{State: state, Reason: strings.TrimSpace(*reason)}
	var resp v1.RolloutResponse
	raw, err := c.post(v1.PathRolloutPrefix+url.PathEscape(pos[0]), req, &resp)
	if err != nil {
		return err
	}
	if cfg.asJSON {
		return printJSON(out, raw)
	}
	fmt.Fprintf(out, "rollout %s is now %s\n", resp.Rollout.ID, resp.Rollout.State)
	return nil
}

// --- device ----------------------------------------------------------------

func deviceCommand(c *apiClient, cfg config, args []string, out io.Writer) error {
	if len(args) == 0 {
		return usagef(`device needs "group", "ungroup" or "revoke"`)
	}
	switch args[0] {
	case "group":
		return setDeviceGroup(c, cfg, args[1:], out, true)
	case "ungroup":
		return setDeviceGroup(c, cfg, args[1:], out, false)
	case "revoke":
		return revokeDevice(c, cfg, args[1:], out)
	}
	return usagef("unknown device command %q", args[0])
}

// setDeviceGroup puts a device in a group a rollout wave can name, or takes it
// out with an empty group.
func setDeviceGroup(c *apiClient, cfg config, args []string, out io.Writer, withGroup bool) error {
	name := "device group"
	synopsis := "a device id and a group"
	if !withGroup {
		name, synopsis = "device ungroup", "a device id"
	}
	fs := newFlagSet(name)
	if err := fs.Parse(args); err != nil {
		return usagef("%s: %v", name, err)
	}
	want := 2
	if !withGroup {
		want = 1
	}
	pos, err := positional(fs, want, synopsis)
	if err != nil {
		return err
	}
	group := ""
	if withGroup {
		if strings.TrimSpace(pos[1]) == "" {
			return usagef("the group is empty; use device ungroup to take the device out of its group")
		}
		group = pos[1]
	}
	req := v1.DeviceGroupRequest{DeviceID: pos[0], Group: group}
	var resp v1.DeviceGroupResponse
	raw, err := c.post(v1.PathDeviceGroup, req, &resp)
	if err != nil {
		return err
	}
	if cfg.asJSON {
		return printJSON(out, raw)
	}
	if resp.Group == "" {
		fmt.Fprintf(out, "device %s is in no group\n", resp.DeviceID)
		return nil
	}
	fmt.Fprintf(out, "device %s is in group %q\n", resp.DeviceID, resp.Group)
	return nil
}

func revokeDevice(c *apiClient, cfg config, args []string, out io.Writer) error {
	fs := newFlagSet("device revoke")
	reason := fs.String("reason", "", "why the identity ends; recorded in the audit trail")
	if err := fs.Parse(args); err != nil {
		return usagef("device revoke: %v", err)
	}
	pos, err := positional(fs, 1, "one device id")
	if err != nil {
		return err
	}
	req := v1.RevokeRequest{DeviceID: pos[0], Reason: strings.TrimSpace(*reason)}
	var resp v1.RevokeResponse
	raw, err := c.post(v1.PathRevoke, req, &resp)
	if err != nil {
		return err
	}
	if cfg.asJSON {
		return printJSON(out, raw)
	}
	fmt.Fprintf(out, "revoked device %s at %s; its next sync is refused\n", resp.DeviceID, stamp(resp.RevokedAt))
	return nil
}

// --- job -------------------------------------------------------------------

func jobCommand(c *apiClient, cfg config, args []string, out io.Writer) error {
	if len(args) == 0 {
		return usagef(`job needs "collect"`)
	}
	if args[0] != "collect" {
		return usagef("unknown job kind %q: collect is the only kind this build assigns", args[0])
	}
	return assignCollect(c, cfg, args[1:], out)
}

func assignCollect(c *apiClient, cfg config, args []string, out io.Writer) error {
	fs := newFlagSet("job collect")
	profile := fs.String("profile", "", "collection profile to run")
	notBefore := fs.String("not-before", "", "RFC3339 start; the server uses now when omitted")
	notAfter := fs.String("not-after", "", "RFC3339 end; the server uses an hour when omitted")
	deadline := fs.String("deadline", "", "RFC3339 deadline; the server uses not_after when omitted")
	if err := fs.Parse(args); err != nil {
		return usagef("job collect: %v", err)
	}
	pos, err := positional(fs, 1, "one device id")
	if err != nil {
		return err
	}
	req := v1.JobAssignRequest{
		DeviceID: pos[0],
		Kind:     v1.JobKindCollect,
		Profile:  strings.TrimSpace(*profile),
	}
	for _, field := range []struct {
		flag  string
		value *string
		set   func(*time.Time)
	}{
		{"-not-before", notBefore, func(t *time.Time) { req.NotBefore = t }},
		{"-not-after", notAfter, func(t *time.Time) { req.NotAfter = t }},
		{"-deadline", deadline, func(t *time.Time) { req.Deadline = t }},
	} {
		if *field.value == "" {
			continue
		}
		at, err := parseStamp(*field.value)
		if err != nil {
			return err
		}
		field.set(&at)
	}

	var resp v1.JobAssignResponse
	raw, err := c.post(v1.PathJobs, req, &resp)
	if err != nil {
		return err
	}
	if cfg.asJSON {
		return printJSON(out, raw)
	}
	fmt.Fprintf(out, "assigned %s job %s to device %s\n", resp.Job.Kind, resp.Job.ID, req.DeviceID)
	fmt.Fprintf(out, "window %s to %s, deadline %s\n", stamp(resp.Job.NotBefore), stamp(resp.Job.NotAfter), stamp(resp.Job.Deadline))
	return nil
}
