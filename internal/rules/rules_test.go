package rules

import "testing"

// b is a tiny helper to take the address of a bool literal (Go won't let you
// write &true), which we need because our security fields are *bool.
func b(v bool) *bool { return &v }

// hardenedObject returns a Deployment that should pass every rule.
func hardenedObject() Object {
	var o Object
	o.Kind = "Deployment"
	o.Metadata.Name = "api"
	o.Spec.Template.Spec = PodSpec{
		Containers: []Container{{
			Name:  "api",
			Image: "ghcr.io/acme/api:1.4.2",
			Resources: Resources{
				Requests: map[string]string{"cpu": "100m"},
				Limits:   map[string]string{"cpu": "500m"},
			},
			SecurityContext: &SecurityContext{
				Privileged:               b(false),
				RunAsNonRoot:             b(true),
				AllowPrivilegeEscalation: b(false),
				ReadOnlyRootFilesystem:   b(true),
			},
			LivenessProbe:  &Probe{},
			ReadinessProbe: &Probe{},
		}},
	}
	return o
}

func runAll(o Object) []Finding {
	var fs []Finding
	for _, r := range All() {
		fs = append(fs, r.Check(o)...)
	}
	return fs
}

func TestHardenedObjectHasNoFindings(t *testing.T) {
	if fs := runAll(hardenedObject()); len(fs) != 0 {
		t.Fatalf("expected 0 findings, got %d: %+v", len(fs), fs)
	}
}

func TestPrivilegedContainerIsFlagged(t *testing.T) {
	o := hardenedObject()
	o.Spec.Template.Spec.Containers[0].SecurityContext.Privileged = b(true)
	if !hasRule(runAll(o), "no-privileged-container") {
		t.Fatal("expected privileged container to be flagged")
	}
}

func TestLatestTagIsFlagged(t *testing.T) {
	o := hardenedObject()
	o.Spec.Template.Spec.Containers[0].Image = "nginx:latest"
	if !hasRule(runAll(o), "no-latest-image-tag") {
		t.Fatal("expected :latest image to be flagged")
	}
}

func TestMissingTagIsFlagged(t *testing.T) {
	o := hardenedObject()
	o.Spec.Template.Spec.Containers[0].Image = "nginx"
	if !hasRule(runAll(o), "no-latest-image-tag") {
		t.Fatal("expected untagged image to be flagged")
	}
}

func TestRegistryPortIsNotMistakenForTag(t *testing.T) {
	// "registry:5000/app:2.0" -> tag is "2.0", not "5000/app:2.0".
	if got := imageTag("registry:5000/app:2.0"); got != "2.0" {
		t.Fatalf("imageTag = %q, want %q", got, "2.0")
	}
	// "registry:5000/app" has no tag at all.
	if got := imageTag("registry:5000/app"); got != "" {
		t.Fatalf("imageTag = %q, want empty", got)
	}
}

func TestBarePodSpecIsRead(t *testing.T) {
	// kind: Pod keeps containers directly under spec, not spec.template.spec.
	var o Object
	o.Kind = "Pod"
	o.Metadata.Name = "p"
	o.Spec.Containers = []Container{{Name: "c", Image: "busybox:1.36"}}
	if len(o.PodSpec().Containers) != 1 {
		t.Fatal("expected bare Pod containers to be read via PodSpec()")
	}
}

func hasRule(fs []Finding, id string) bool {
	for _, f := range fs {
		if f.RuleID == id {
			return true
		}
	}
	return false
}
