package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/wukgdu/followit"
)

func TestParseTraceJSONAndOutputFlags(t *testing.T) {
	cfg, help, err := parseTraceArgs([]string{"--json", "--show-mpls", "example.com"})
	if help || err != nil {
		t.Fatalf("parse --json: help=%v err=%v", help, err)
	}
	if !cfg.jsonOutput || cfg.opt.ShowMPLS != true || cfg.output != "" {
		t.Fatalf("trace json cfg = %+v", cfg)
	}
	if mode := traceModeFor(cfg, true); mode != "report" {
		t.Fatalf("--json TTY mode = %q, want report", mode)
	}
	cfg, _, err = parseTraceArgs([]string{"--stream", "--json", "example.com"})
	if err != nil || !cfg.jsonOutput || traceModeFor(cfg, true) != "stream" {
		t.Fatalf("--stream --json = %+v err=%v", cfg, err)
	}
	cfg, _, err = parseTraceArgs([]string{"--output", "out.json", "example.com"})
	if err != nil || cfg.output != "out.json" || !cfg.jsonOutput && traceModeFor(cfg, true) != "report" {
		t.Fatalf("--output cfg = %+v err=%v", cfg, err)
	}
	for _, args := range [][]string{
		{"--json", "--tui", "example.com"},
		{"--output", "out.json", "--tui", "example.com"},
	} {
		if _, _, err := parseTraceArgs(args); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
			t.Fatalf("parseTraceArgs(%v) err = %v, want mutual exclusion", args, err)
		}
	}
}

func TestParseMTRAndPingJSONFlags(t *testing.T) {
	var out bytes.Buffer
	cfg, help, err := parseMTRArgs([]string{"--json", "--show-mpls", "example.com"}, strings.NewReader(""), &out)
	if help || err != nil {
		t.Fatalf("parse mtr --json: help=%v err=%v", help, err)
	}
	if !cfg.jsonOutput || cfg.mode != "report" || !cfg.opt.ShowMPLS {
		t.Fatalf("mtr json cfg = %+v", cfg)
	}
	cfg, _, err = parseMTRArgs([]string{"--stream", "--json", "example.com"}, strings.NewReader(""), &out)
	if err != nil || cfg.mode != "stream" || !cfg.jsonOutput {
		t.Fatalf("mtr stream json cfg = %+v err=%v", cfg, err)
	}
	for _, args := range [][]string{
		{"--json", "--tui", "example.com"},
		{"--output", "x", "--tui", "example.com"},
	} {
		if _, _, err := parseMTRArgs(args, strings.NewReader(""), &out); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
			t.Fatalf("parseMTRArgs(%v) err = %v, want mutual exclusion", args, err)
		}
	}

	pingCfg, help, err := parsePingArgs([]string{"--json", "--output", "ping.json", "example.com"})
	if help || err != nil {
		t.Fatalf("parse ping --json: help=%v err=%v", help, err)
	}
	if !pingCfg.jsonOutput || pingCfg.output != "ping.json" {
		t.Fatalf("ping json cfg = %+v", pingCfg)
	}
	if _, _, err := parsePingArgs([]string{"--stream", "example.com"}); err == nil || !strings.Contains(err.Error(), "does not support --stream") {
		t.Fatalf("ping --stream err = %v", err)
	}
	if _, help, err := parsePingArgs([]string{"-h"}); !help || err != nil {
		t.Fatalf("ping help = %v, %v", help, err)
	}
}

func TestOutputHelpers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	if err := writeReportBytes(nil, path, []byte("first\n")); err != nil {
		t.Fatal(err)
	}
	if err := writeReportBytes(nil, path, []byte("second\n")); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "second\n" {
		t.Fatalf("atomic file = %q, %v", got, err)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0644 {
			t.Fatalf("new report mode = %v, %v, want 0644", info, err)
		}
		if err := os.Chmod(path, 0640); err != nil {
			t.Fatal(err)
		}
		if err := writeReportBytes(nil, path, []byte("third\n")); err != nil {
			t.Fatal(err)
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0640 {
			t.Fatalf("overwritten report mode = %v, %v, want preserved 0640", info, err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "report.json" {
		t.Fatalf("temp file left behind: %v, %v", entries, err)
	}

	var stdout bytes.Buffer
	if err := writeReportBytes(&stdout, "-", []byte("stdout\n")); err != nil || stdout.String() != "stdout\n" {
		t.Fatalf("stdout output = %q, %v", stdout.String(), err)
	}
	if err := writeReportBytes(nil, filepath.Join(dir, "missing", "x"), []byte("x")); err == nil {
		t.Fatal("write into missing directory should fail")
	}

	streamPath := filepath.Join(dir, "stream.ndjson")
	w, closeFn, err := openStreamOutput(nil, streamPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("line\n")); err != nil {
		t.Fatal(err)
	}
	if err := closeFn(); err != nil {
		t.Fatal(err)
	}
	got, err = os.ReadFile(streamPath)
	if err != nil || string(got) != "line\n" {
		t.Fatalf("stream file = %q, %v", got, err)
	}
	w, closeFn, err = openStreamOutput(&stdout, "")
	if err != nil || w != &stdout {
		t.Fatalf("stdout stream output = %v, %v", w, err)
	}
	if err := closeFn(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openStreamOutput(nil, filepath.Join(dir, "missing", "x")); err == nil {
		t.Fatal("open stream in missing dir should fail")
	}
}

func TestVersionAlias(t *testing.T) {
	if Version != followit.Version {
		t.Fatalf("cli.Version = %q, followit.Version = %q", Version, followit.Version)
	}
	if !strings.HasPrefix(Version, "0.6.") {
		t.Fatalf("unexpected version %q", Version)
	}
	var stdout, stderr bytes.Buffer
	code := Run(nil, []string{"version"}, nil, &stdout, &stderr)
	if code != 0 || strings.TrimSpace(stdout.String()) != "followit "+Version {
		t.Fatalf("version output = %q code=%d err=%q", stdout.String(), code, stderr.String())
	}
}
