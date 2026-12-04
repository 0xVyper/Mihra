// Package audit implements `czt audit`: read-only host checks meant to run
// on the server side through an allowlisted argv, so a peer can inspect a
// host over the channel without a shell.
//
// The checks are the "see the hidden" and "detect in production" lists of
// paper-anti-antidebug-unpacking-process-hiding.md §4. Each one records
// what it scanned, so an empty result is distinguishable from no coverage,
// and reports why it was skipped (almost always: needs root) instead of
// silently returning nothing.
//
// Nothing here loads code into the kernel or writes anywhere. Privileged
// checks (bpf(), /dev/kmsg, ftrace) degrade to "skipped" without root.
package audit

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"
)

type Severity uint8

const (
	Info Severity = iota
	Low
	Medium
	High
)

func (s Severity) String() string {
	switch s {
	case High:
		return "HIGH"
	case Medium:
		return "MEDIUM"
	case Low:
		return "LOW"
	}
	return "INFO"
}

func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

func (s *Severity) UnmarshalText(b []byte) error {
	for v := Info; v <= High; v++ {
		if v.String() == string(b) {
			*s = v
			return nil
		}
	}
	return fmt.Errorf("audit: unknown severity %q", b)
}

type Finding struct {
	Severity Severity `json:"severity"`
	Subject  string   `json:"subject"`
	Evidence string   `json:"evidence"`
}

type Check struct {
	Name string `json:"name"`
	Ref  string `json:"ref"` // section of the paper this check comes from
	// Skipped is why the check produced nothing, usually a permission
	// error. Empty when the check ran.
	Skipped  string    `json:"skipped,omitempty"`
	Scanned  int       `json:"scanned"` // objects examined
	Note     string    `json:"note,omitempty"`
	Findings []Finding `json:"findings"`
}

func (c *Check) add(sev Severity, subject, format string, args ...any) {
	c.Findings = append(c.Findings, Finding{sev, subject, fmt.Sprintf(format, args...)})
}

func (c *Check) skip(err error) { c.Skipped = err.Error() }

type Report struct {
	Host   string    `json:"host"`
	Time   time.Time `json:"time"`
	UID    int       `json:"uid"`
	Checks []Check   `json:"checks"`
}

// Hiding runs every process/kernel hiding check. It never fails: a check
// that cannot run is reported as skipped.
func Hiding() Report {
	host, _ := os.Hostname()
	r := Report{Host: host, Time: time.Now().UTC().Truncate(time.Second), UID: os.Getuid()}
	procs, seen := scanProcs()
	r.Checks = append(r.Checks,
		preloadFile(),
		preloadEnv(procs),
		injectedLibs(procs),
		masquerade(procs),
		tracers(procs),
		hiddenPIDs(seen),
		procMounts(),
		hiddenModules(),
		taint(),
		ftraceHooks(),
		bpfPrograms(),
		kernelLog(),
		posture(),
	)
	return r
}

// Max returns the highest severity across all findings, or Info when there
// are none.
func (r Report) Max() Severity {
	var m Severity
	for _, c := range r.Checks {
		for _, f := range c.Findings {
			m = max(m, f.Severity)
		}
	}
	return m
}

func (r Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

func (r Report) WriteText(w io.Writer) {
	fmt.Fprintf(w, "czt audit hiding  host=%s uid=%d %s\n", r.Host, r.UID, r.Time.Format(time.RFC3339))
	var counts [High + 1]int
	skipped := 0
	for _, c := range r.Checks {
		fmt.Fprintf(w, "== %s (%s)", c.Name, c.Ref)
		switch {
		case c.Skipped != "":
			skipped++
			fmt.Fprintf(w, "\n   skipped: %s\n", c.Skipped)
			continue
		case len(c.Findings) == 0:
			fmt.Fprintf(w, "  ok, scanned %d\n", c.Scanned)
		default:
			fmt.Fprintf(w, "  scanned %d\n", c.Scanned)
		}
		if c.Note != "" {
			fmt.Fprintf(w, "   note: %s\n", c.Note)
		}
		for _, f := range c.Findings {
			counts[f.Severity]++
			fmt.Fprintf(w, "   %-6s %s: %s\n", f.Severity, f.Subject, f.Evidence)
		}
	}
	fmt.Fprintf(w, "summary: %d high, %d medium, %d low, %d info; %d checks skipped\n",
		counts[High], counts[Medium], counts[Low], counts[Info], skipped)
}

// WriteFindings prints the skipped checks and the findings keep accepts,
// grouped by check, and returns how many findings it left out. It is the
// view a lab scenario wants next to its own output: what the scenario
// caused, without the host's baseline noise or the "ok" lines.
func (r Report) WriteFindings(w io.Writer, keep func(Finding) bool) (omitted int) {
	for _, c := range r.Checks {
		if c.Skipped != "" {
			fmt.Fprintf(w, "-- %s: skipped (%s)\n", c.Name, c.Skipped)
			continue
		}
		first := true
		for _, f := range c.Findings {
			if !keep(f) {
				omitted++
				continue
			}
			if first {
				fmt.Fprintf(w, "-- %s (%s)\n", c.Name, c.Ref)
				first = false
			}
			fmt.Fprintf(w, "   %-6s %s: %s\n", f.Severity, f.Subject, f.Evidence)
		}
	}
	return omitted
}
