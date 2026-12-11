package main

import (
	"strconv"
	"strings"
	"time"

	"cscanner/internal/protocol/v1"
)

// waveSpecs collects repeated -wave flags in the order they were given, because
// waves start in the order they are listed.
type waveSpecs []string

func (w *waveSpecs) String() string { return strings.Join(*w, " ") }

func (w *waveSpecs) Set(value string) error {
	*w = append(*w, value)
	return nil
}

// parseWaveSpec turns one -wave value into a rollout wave. The syntax is
// comma-separated key=value fields so a whole plan fits on one command line:
//
//	percent=10,starts_after=0,window=1h
//	group=ring-1,starts_after=1h,window=2h,promote_on_health
//	device=<id>,device=<id>
//
// Only the fields the rollout endpoint accepts are recognised: an unknown or
// misspelled key is refused here rather than silently dropped, because a plan
// that covers the wrong devices is worse than no plan.
func parseWaveSpec(spec string) (v1.RolloutWave, error) {
	var wave v1.RolloutWave
	if strings.TrimSpace(spec) == "" {
		return wave, usagef("a -wave spec is empty; it must name a percent, a device or a group")
	}
	for _, field := range strings.Split(spec, ",") {
		field = strings.TrimSpace(field)
		if field == "" {
			return wave, usagef("wave spec %q has an empty field", spec)
		}
		key, value, hasValue := strings.Cut(field, "=")
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)

		switch key {
		case "percent":
			if !hasValue {
				return wave, usagef("percent in %q needs a number", spec)
			}
			n, err := strconv.Atoi(value)
			if err != nil || n < 0 || n > 100 {
				return wave, usagef("percent %q is not a number from 0 to 100", value)
			}
			wave.Percent = n
		case "device", "devices":
			if value == "" {
				return wave, usagef("a device field in %q names no device", spec)
			}
			wave.DeviceIDs = append(wave.DeviceIDs, value)
		case "group", "groups":
			if value == "" {
				return wave, usagef("a group field in %q names no group", spec)
			}
			wave.Groups = append(wave.Groups, value)
		case "starts_after", "starts":
			span, err := parseSpan(value)
			if err != nil {
				return wave, err
			}
			wave.StartsAfterSeconds = int(span / time.Second)
		case "window":
			span, err := parseSpan(value)
			if err != nil {
				return wave, err
			}
			wave.WindowSeconds = int(span / time.Second)
		case "promote_on_health", "promote":
			if !hasValue || value == "" {
				wave.PromoteOnHealth = true
				continue
			}
			on, err := strconv.ParseBool(value)
			if err != nil {
				return wave, usagef("promote_on_health %q is not true or false", value)
			}
			wave.PromoteOnHealth = on
		default:
			return wave, usagef("unknown wave field %q; use percent, device, group, starts_after, window or promote_on_health", key)
		}
	}
	if wave.Percent == 0 && len(wave.DeviceIDs) == 0 && len(wave.Groups) == 0 {
		return wave, usagef("wave spec %q selects nothing: give percent, device or group", spec)
	}
	return wave, nil
}

// parseSpan reads a duration such as 30m or 1h30m and refuses one that is
// negative or not a whole number of seconds, because the API counts seconds.
func parseSpan(value string) (time.Duration, error) {
	span, err := time.ParseDuration(strings.TrimSpace(value))
	if err != nil {
		return 0, usagef("%q is not a duration such as 30m or 1h30m", value)
	}
	if span < 0 {
		return 0, usagef("duration %q must not be negative", value)
	}
	if span%time.Second != 0 {
		return 0, usagef("duration %q is not a whole number of seconds", value)
	}
	return span, nil
}
