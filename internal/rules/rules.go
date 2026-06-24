package rules

import "strings"

// Rule is one best-practice check. Each rule inspects a single parsed object
// and returns zero or more findings. Keeping every rule as a small, independent
// function makes the set easy to read, test, and extend — add a rule by writing
// a function and appending it to All().
type Rule struct {
	ID    string
	Check func(Object) []Finding
}

// All returns every rule kubeguard knows about, in roughly most-to-least severe
// order. The scanner runs each rule against each object.
func All() []Rule {
	return []Rule{
		{"no-privileged-container", checkPrivileged},
		{"no-host-namespaces", checkHostNamespaces},
		{"run-as-non-root", checkRunAsNonRoot},
		{"no-privilege-escalation", checkPrivilegeEscalation},
		{"no-latest-image-tag", checkImageTag},
		{"set-resource-limits", checkResourceLimits},
		{"set-resource-requests", checkResourceRequests},
		{"read-only-root-filesystem", checkReadOnlyRootFS},
		{"liveness-probe", checkLivenessProbe},
		{"readiness-probe", checkReadinessProbe},
	}
}

// finding is a small helper so each rule below reads as one line.
func (o Object) finding(sev Severity, rule, msg string) Finding {
	return Finding{RuleID: rule, Severity: sev, Resource: o.describe(), Message: msg}
}

// isTrue / isFalse safely read *bool fields where nil means "not set".
func isTrue(b *bool) bool  { return b != nil && *b }
func isFalse(b *bool) bool { return b != nil && !*b }

func checkPrivileged(o Object) []Finding {
	var fs []Finding
	for _, c := range o.PodSpec().Containers {
		if c.SecurityContext != nil && isTrue(c.SecurityContext.Privileged) {
			fs = append(fs, o.finding(High, "no-privileged-container",
				"container '"+c.Name+"' runs in privileged mode (full host access)"))
		}
	}
	return fs
}

func checkHostNamespaces(o Object) []Finding {
	var fs []Finding
	ps := o.PodSpec()
	if len(ps.Containers) == 0 {
		return nil // not a pod-bearing object
	}
	if ps.HostNetwork {
		fs = append(fs, o.finding(High, "no-host-namespaces", "pod uses the host network namespace"))
	}
	if ps.HostPID {
		fs = append(fs, o.finding(High, "no-host-namespaces", "pod uses the host PID namespace"))
	}
	if ps.HostIPC {
		fs = append(fs, o.finding(High, "no-host-namespaces", "pod uses the host IPC namespace"))
	}
	return fs
}

func checkRunAsNonRoot(o Object) []Finding {
	var fs []Finding
	for _, c := range o.PodSpec().Containers {
		if c.SecurityContext == nil || !isTrue(c.SecurityContext.RunAsNonRoot) {
			fs = append(fs, o.finding(High, "run-as-non-root",
				"container '"+c.Name+"' may run as root (set securityContext.runAsNonRoot: true)"))
		}
	}
	return fs
}

func checkPrivilegeEscalation(o Object) []Finding {
	var fs []Finding
	for _, c := range o.PodSpec().Containers {
		if c.SecurityContext == nil || !isFalse(c.SecurityContext.AllowPrivilegeEscalation) {
			fs = append(fs, o.finding(Medium, "no-privilege-escalation",
				"container '"+c.Name+"' allows privilege escalation (set allowPrivilegeEscalation: false)"))
		}
	}
	return fs
}

func checkImageTag(o Object) []Finding {
	var fs []Finding
	for _, c := range o.PodSpec().Containers {
		tag := imageTag(c.Image)
		if tag == "" {
			fs = append(fs, o.finding(Medium, "no-latest-image-tag",
				"container '"+c.Name+"' image '"+c.Image+"' has no explicit tag (defaults to :latest)"))
		} else if tag == "latest" {
			fs = append(fs, o.finding(Medium, "no-latest-image-tag",
				"container '"+c.Name+"' uses the ':latest' tag (pin a specific version)"))
		}
	}
	return fs
}

// imageTag extracts the tag from an image ref like "nginx:1.25" -> "1.25".
// It correctly ignores the ':' in a registry port like "registry:5000/app".
func imageTag(image string) string {
	slash := strings.LastIndex(image, "/")
	lastColon := strings.LastIndex(image, ":")
	if lastColon == -1 || lastColon < slash {
		return "" // no tag after the final path segment
	}
	return image[lastColon+1:]
}

func checkResourceLimits(o Object) []Finding {
	var fs []Finding
	for _, c := range o.PodSpec().Containers {
		if len(c.Resources.Limits) == 0 {
			fs = append(fs, o.finding(Medium, "set-resource-limits",
				"container '"+c.Name+"' has no resource limits (a noisy neighbor can starve the node)"))
		}
	}
	return fs
}

func checkResourceRequests(o Object) []Finding {
	var fs []Finding
	for _, c := range o.PodSpec().Containers {
		if len(c.Resources.Requests) == 0 {
			fs = append(fs, o.finding(Medium, "set-resource-requests",
				"container '"+c.Name+"' has no resource requests (the scheduler can't place it well)"))
		}
	}
	return fs
}

func checkReadOnlyRootFS(o Object) []Finding {
	var fs []Finding
	for _, c := range o.PodSpec().Containers {
		if c.SecurityContext == nil || !isTrue(c.SecurityContext.ReadOnlyRootFilesystem) {
			fs = append(fs, o.finding(Low, "read-only-root-filesystem",
				"container '"+c.Name+"' has a writable root filesystem (set readOnlyRootFilesystem: true)"))
		}
	}
	return fs
}

func checkLivenessProbe(o Object) []Finding {
	var fs []Finding
	for _, c := range o.PodSpec().Containers {
		if c.LivenessProbe == nil {
			fs = append(fs, o.finding(Low, "liveness-probe",
				"container '"+c.Name+"' has no liveness probe (Kubernetes can't restart it when hung)"))
		}
	}
	return fs
}

func checkReadinessProbe(o Object) []Finding {
	var fs []Finding
	for _, c := range o.PodSpec().Containers {
		if c.ReadinessProbe == nil {
			fs = append(fs, o.finding(Low, "readiness-probe",
				"container '"+c.Name+"' has no readiness probe (traffic may hit it before it's ready)"))
		}
	}
	return fs
}
