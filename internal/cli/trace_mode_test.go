package cli

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestTraceModeFlagsAndDefaults(t *testing.T) {
	cfg, help, err := parseTraceArgs([]string{"8.8.8.8"})
	if err != nil || help || cfg.report || cfg.stream || cfg.tui {
		t.Fatalf("default trace args = %+v help=%v err=%v", cfg, help, err)
	}
	for _, tc := range []struct {
		flag string
		got  func(traceConfig) bool
	}{
		{"--report", func(c traceConfig) bool { return c.report }},
		{"--stream", func(c traceConfig) bool { return c.stream }},
		{"--tui", func(c traceConfig) bool { return c.tui }},
	} {
		cfg, help, err := parseTraceArgs([]string{tc.flag, "8.8.8.8"})
		if err != nil || help || !tc.got(cfg) {
			t.Fatalf("%s parse = %+v help=%v err=%v", tc.flag, cfg, help, err)
		}
	}
	for _, args := range [][]string{
		{"--report", "--stream", "8.8.8.8"},
		{"--report", "--tui", "8.8.8.8"},
		{"--stream", "--tui", "8.8.8.8"},
	} {
		if _, _, err := parseTraceArgs(args); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
			t.Fatalf("parse %v err = %v, want mutually exclusive", args, err)
		}
	}

	single := traceConfig{targets: []string{"8.8.8.8"}}
	if got := traceModeFor(single, true); got != "tui" {
		t.Fatalf("default TTY single target mode = %q, want tui", got)
	}
	if got := traceModeFor(single, false); got != "report" {
		t.Fatalf("default non-TTY mode = %q, want report", got)
	}
	multi := traceConfig{targets: []string{"8.8.8.8", "8.8.4.4"}}
	if got := traceModeFor(multi, true); got != "report" {
		t.Fatalf("default TTY multi-target mode = %q, want report", got)
	}
	if got := traceModeFor(traceConfig{report: true, targets: []string{"8.8.8.8"}}, true); got != "report" {
		t.Fatalf("explicit report mode = %q", got)
	}
	if got := traceModeFor(traceConfig{stream: true, targets: []string{"8.8.8.8"}}, true); got != "stream" {
		t.Fatalf("explicit stream mode = %q", got)
	}
	if got := traceModeFor(traceConfig{tui: true, targets: []string{"8.8.8.8"}}, false); got != "tui" {
		t.Fatalf("explicit tui mode = %q, want tui (runTrace enforces TTY)", got)
	}
}

func TestTraceUsageListsModesAndDefaults(t *testing.T) {
	for name, fn := range map[string]func(io.Writer){
		"general": usageGeneral,
		"trace":   usageTrace,
	} {
		var buf bytes.Buffer
		fn(&buf)
		out := buf.String()
		for _, want := range []string{
			"--report", "default when not a TTY or with multiple targets",
			"--stream", "single target only",
			"--tui", "default on a TTY for one target",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("%s usage missing %q:\n%s", name, want, out)
			}
		}
	}
}
