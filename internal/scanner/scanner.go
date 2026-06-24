// Package scanner walks paths, parses the Kubernetes YAML it finds, and runs
// every rule against every object it parses.
package scanner

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/venkateswarisudalai/kubeguard/internal/rules"
	"gopkg.in/yaml.v3"
)

// Result is everything the scanner learned about one run.
type Result struct {
	FilesScanned   int
	ObjectsScanned int
	Findings       []rules.Finding
}

// Scan inspects every path (file or directory) and returns the collected
// findings, sorted most-severe first. minSeverity filters out findings below
// the given threshold.
func Scan(paths []string, minSeverity rules.Severity) (Result, error) {
	var res Result
	files, err := collectYAMLFiles(paths)
	if err != nil {
		return res, err
	}
	allRules := rules.All()

	for _, file := range files {
		objects, err := parseFile(file)
		if err != nil {
			return res, fmt.Errorf("parsing %s: %w", file, err)
		}
		res.FilesScanned++
		for _, obj := range objects {
			if obj.Kind == "" {
				continue // empty document between '---' separators
			}
			res.ObjectsScanned++
			for _, rule := range allRules {
				for _, f := range rule.Check(obj) {
					if f.Severity.AtLeast(minSeverity) {
						res.Findings = append(res.Findings, f)
					}
				}
			}
		}
	}

	sortFindings(res.Findings)
	return res, nil
}

// collectYAMLFiles expands directories into the .yaml/.yml files inside them.
func collectYAMLFiles(paths []string) ([]string, error) {
	var files []string
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			files = append(files, p)
			continue
		}
		err = filepath.WalkDir(p, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			if ext := strings.ToLower(filepath.Ext(path)); ext == ".yaml" || ext == ".yml" {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if len(files) == 0 {
		return nil, errors.New("no .yaml or .yml files found in the given paths")
	}
	return files, nil
}

// parseFile decodes a possibly-multi-document YAML file into objects.
func parseFile(path string) ([]rules.Object, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var objects []rules.Object
	dec := yaml.NewDecoder(f)
	for {
		var obj rules.Object
		err := dec.Decode(&obj)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		objects = append(objects, obj)
	}
	return objects, nil
}

// sortFindings orders by severity (high first), then resource, then rule.
func sortFindings(fs []rules.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Severity != b.Severity {
			return severityRank(a.Severity) > severityRank(b.Severity)
		}
		if a.Resource != b.Resource {
			return a.Resource < b.Resource
		}
		return a.RuleID < b.RuleID
	})
}

func severityRank(s rules.Severity) int {
	switch s {
	case rules.High:
		return 3
	case rules.Medium:
		return 2
	case rules.Low:
		return 1
	}
	return 0
}
