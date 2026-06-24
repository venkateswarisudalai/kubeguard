// Package rules defines the data model for parsed Kubernetes objects and the
// best-practice checks that kubeguard runs against them.
package rules

// Severity expresses how serious a finding is. We keep it as a string so it
// prints nicely and is easy to sort/filter on.
type Severity string

const (
	High   Severity = "HIGH"
	Medium Severity = "MEDIUM"
	Low    Severity = "LOW"
)

// rank lets us compare severities (higher number = more severe).
func (s Severity) rank() int {
	switch s {
	case High:
		return 3
	case Medium:
		return 2
	case Low:
		return 1
	}
	return 0
}

// AtLeast reports whether this severity is as serious as min.
func (s Severity) AtLeast(min Severity) bool {
	return s.rank() >= min.rank()
}

// Finding is a single problem kubeguard discovered in a manifest.
type Finding struct {
	RuleID   string
	Severity Severity
	Resource string // e.g. "Deployment/web"
	Message  string
}

// ---- Minimal Kubernetes schema ---------------------------------------------
// We only model the fields our rules care about. Kubernetes manifests have
// hundreds of fields; decoding into a small struct means yaml.v3 simply ignores
// everything we don't ask for. Pointers (*bool) let us tell "not set" apart
// from "set to false" — that distinction matters for security checks.

type Object struct {
	APIVersion string   `yaml:"apiVersion"`
	Kind       string   `yaml:"kind"`
	Metadata   Metadata `yaml:"metadata"`
	Spec       struct {
		// Fields present when kind: Pod (containers live directly under spec).
		Containers  []Container `yaml:"containers"`
		HostNetwork bool        `yaml:"hostNetwork"`
		HostPID     bool        `yaml:"hostPID"`
		HostIPC     bool        `yaml:"hostIPC"`
		// Present for workloads (Deployment, StatefulSet, DaemonSet, Job...),
		// where the pod is nested under spec.template.spec.
		Template struct {
			Spec PodSpec `yaml:"spec"`
		} `yaml:"template"`
	} `yaml:"spec"`
}

type Metadata struct {
	Name      string `yaml:"name"`
	Namespace string `yaml:"namespace"`
}

type PodSpec struct {
	Containers  []Container `yaml:"containers"`
	HostNetwork bool        `yaml:"hostNetwork"`
	HostPID     bool        `yaml:"hostPID"`
	HostIPC     bool        `yaml:"hostIPC"`
}

type Container struct {
	Name            string           `yaml:"name"`
	Image           string           `yaml:"image"`
	Resources       Resources        `yaml:"resources"`
	SecurityContext *SecurityContext `yaml:"securityContext"`
	LivenessProbe   *Probe           `yaml:"livenessProbe"`
	ReadinessProbe  *Probe           `yaml:"readinessProbe"`
}

type Resources struct {
	Limits   map[string]string `yaml:"limits"`
	Requests map[string]string `yaml:"requests"`
}

type SecurityContext struct {
	Privileged               *bool `yaml:"privileged"`
	RunAsNonRoot             *bool `yaml:"runAsNonRoot"`
	AllowPrivilegeEscalation *bool `yaml:"allowPrivilegeEscalation"`
	ReadOnlyRootFilesystem   *bool `yaml:"readOnlyRootFilesystem"`
}

// Probe is intentionally empty: for our rules we only care whether a probe is
// present (non-nil pointer), not what is inside it.
type Probe struct{}

// PodSpec returns the effective pod spec regardless of whether the object is a
// bare Pod or a workload that wraps its pod in spec.template.spec.
func (o Object) PodSpec() PodSpec {
	if len(o.Spec.Template.Spec.Containers) > 0 {
		return o.Spec.Template.Spec
	}
	return PodSpec{
		Containers:  o.Spec.Containers,
		HostNetwork: o.Spec.HostNetwork,
		HostPID:     o.Spec.HostPID,
		HostIPC:     o.Spec.HostIPC,
	}
}

// describe gives a short, human "Kind/name" label for findings.
func (o Object) describe() string {
	name := o.Metadata.Name
	if name == "" {
		name = "<unnamed>"
	}
	return o.Kind + "/" + name
}
