// Command kubeguard scans Kubernetes YAML manifests for security and
// reliability best-practice violations — before they ever reach a cluster.
//
// Usage:
//
//	kubeguard [flags] <path> [path...]
//
// Each path is a YAML file or a directory of them. kubeguard exits with a
// non-zero status when it finds problems, which makes it usable as a CI gate.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/venkateswarisudalai/kubeguard/internal/rules"
	"github.com/venkateswarisudalai/kubeguard/internal/scanner"
)

// version is overridable at build time: -ldflags "-X main.version=v1.2.3".
var version = "dev"

func main() {
	var (
		minSev  string
		noColor bool
		showVer bool
	)
	flag.StringVar(&minSev, "min-severity", "low", "minimum severity to report: low | medium | high")
	flag.BoolVar(&noColor, "no-color", false, "disable colored output")
	flag.BoolVar(&showVer, "version", false, "print version and exit")
	flag.Usage = usage
	flag.Parse()

	if showVer {
		fmt.Println("kubeguard", version)
		return
	}

	paths := flag.Args()
	if len(paths) == 0 {
		usage()
		os.Exit(2)
	}

	threshold, ok := parseSeverity(minSev)
	if !ok {
		fmt.Fprintf(os.Stderr, "error: invalid -min-severity %q (want low, medium, or high)\n", minSev)
		os.Exit(2)
	}

	res, err := scanner.Scan(paths, threshold)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}

	printReport(res, !noColor)

	// Exit non-zero if we found anything, so CI pipelines fail on violations.
	if len(res.Findings) > 0 {
		os.Exit(1)
	}
}

func parseSeverity(s string) (rules.Severity, bool) {
	switch strings.ToLower(s) {
	case "low":
		return rules.Low, true
	case "medium":
		return rules.Medium, true
	case "high":
		return rules.High, true
	}
	return "", false
}

func printReport(res scanner.Result, color bool) {
	if len(res.Findings) == 0 {
		fmt.Printf("%s no issues found across %d object(s) in %d file(s)\n",
			tint(color, green, "PASS"), res.ObjectsScanned, res.FilesScanned)
		return
	}

	for _, f := range res.Findings {
		fmt.Printf("%s  %-26s %s\n    %s\n",
			severityBadge(color, f.Severity),
			f.RuleID,
			tint(color, gray, f.Resource),
			f.Message)
	}

	high, med, low := tally(res.Findings)
	fmt.Printf("\n%s %d issue(s) in %d object(s): %d high, %d medium, %d low\n",
		tint(color, red, "FAIL"), len(res.Findings), res.ObjectsScanned, high, med, low)
}

func tally(fs []rules.Finding) (high, med, low int) {
	for _, f := range fs {
		switch f.Severity {
		case rules.High:
			high++
		case rules.Medium:
			med++
		case rules.Low:
			low++
		}
	}
	return
}

// ---- tiny ANSI color helpers (no external dependency) ----------------------

const (
	red    = "\033[31m"
	green  = "\033[32m"
	yellow = "\033[33m"
	gray   = "\033[90m"
	bold   = "\033[1m"
	reset  = "\033[0m"
)

func tint(enabled bool, code, s string) string {
	if !enabled {
		return s
	}
	return code + s + reset
}

func severityBadge(color bool, s rules.Severity) string {
	label := fmt.Sprintf("%-6s", s)
	if !color {
		return label
	}
	switch s {
	case rules.High:
		return bold + red + label + reset
	case rules.Medium:
		return yellow + label + reset
	default:
		return gray + label + reset
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `kubeguard %s — scan Kubernetes manifests for best-practice violations

Usage:
  kubeguard [flags] <path> [path...]

Flags:
  -min-severity string   minimum severity to report: low | medium | high (default "low")
  -no-color              disable colored output
  -version               print version and exit

Examples:
  kubeguard examples/
  kubeguard -min-severity high deploy.yaml
`, version)
}
