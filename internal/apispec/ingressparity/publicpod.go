package ingressparity

// ADR-0059 V3 (e): the public face's Deployment, as `helm template` renders it,
// holds nothing the scoring process holds. The claim of D7 is narrow on purpose
// (env, volume, secret, SA token, securityContext, probe), and every part of it is
// read from the render, never from the template source, so a values path cannot
// add what the template does not show. The Pod-level and container-level
// securityContext are read field by field, as the kubelet merges them.
//
// The typed reads below only see the fields they name, so the Pod spec, the
// container, its ports and both securityContexts are also read as maps and held
// to the closed allowlists here (publicShape): a key the render does not have
// today (runAsGroup 0, appArmorProfile, procMount, hostPort, sysctls, hostAliases,
// lifecycle, ...) is a violation until this table names it.
//
// Imported only from *_test.go files, like the rest of this package.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// PublicDeploymentName is the public face's Deployment (ADR-0059 D7).
const PublicDeploymentName = "scoreboard-public"

// PublicEnvKeys is the exact env of the public container: LISTEN_ADDR and D3's
// schedule (ADR-0059 D7, V3 (e)), sorted.
var PublicEnvKeys = []string{"LISTEN_ADDR", "PUBLIC_EVENT_ENDS_AT", "PUBLIC_EVENT_STARTS_AT"}

// The closed allowlists of the public Pod's shape (ADR-0059 V3 (e)): the keys the
// chart renders today, nodeSelector and tolerations included (values.yaml shares
// the scoreboard's node tier). Adding a key here is a reviewed change.
var (
	PublicPodSpecKeys   = []string{"automountServiceAccountToken", "containers", "enableServiceLinks", "nodeSelector", "securityContext", "tolerations"}
	PublicContainerKeys = []string{"args", "env", "image", "imagePullPolicy", "livenessProbe", "name", "ports", "readinessProbe", "resources", "securityContext"}
	PublicPortKeys      = []string{"containerPort", "name", "protocol"}
)

// The exact securityContexts: falco-ctf-common.podSecurityContext (no fsGroup) and
// falco-ctf-common.containerSecurityContext, the helpers the scoreboard uses (D7).
// Key set and values must both match.
var (
	PublicPodSecurityContext = map[string]any{
		"runAsNonRoot":   true,
		"runAsUser":      65532,
		"runAsGroup":     65532,
		"seccompProfile": map[string]any{"type": "RuntimeDefault"},
	}
	PublicContainerSecurityContext = map[string]any{
		"readOnlyRootFilesystem":   true,
		"allowPrivilegeEscalation": false,
		"capabilities":             map[string]any{"drop": []any{"ALL"}},
	}
)

// publicShape reads the public Deployment's Pod spec as maps and holds it to the
// allowlists above.
func publicShape(n *yaml.Node) []string {
	var raw struct {
		Spec struct {
			Template struct {
				Spec map[string]any `yaml:"spec"`
			} `yaml:"template"`
		} `yaml:"spec"`
	}
	if err := n.Decode(&raw); err != nil {
		return []string{fmt.Sprintf("parse %s: %v", PublicDeploymentName, err)}
	}
	var viol []string
	keysIn := func(where string, m map[string]any, allowed []string) {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if !slices.Contains(allowed, k) {
				viol = append(viol, fmt.Sprintf("%s: %s has key %q outside the allowlist %v", PublicDeploymentName, where, k, allowed))
			}
		}
	}
	exact := func(where string, got, want map[string]any) {
		if !reflect.DeepEqual(got, want) {
			viol = append(viol, fmt.Sprintf("%s: %s = %v, want exactly %v (the common helper's render)", PublicDeploymentName, where, got, want))
		}
	}
	pod := raw.Spec.Template.Spec
	keysIn("the Pod spec", pod, PublicPodSpecKeys)
	podSC, _ := pod["securityContext"].(map[string]any)
	exact("the Pod securityContext", podSC, PublicPodSecurityContext)
	containers, _ := pod["containers"].([]any)
	for i, c := range containers {
		cm, ok := c.(map[string]any)
		if !ok {
			viol = append(viol, fmt.Sprintf("%s: containers[%d] is not a mapping", PublicDeploymentName, i))
			continue
		}
		keysIn(fmt.Sprintf("containers[%d]", i), cm, PublicContainerKeys)
		sc, _ := cm["securityContext"].(map[string]any)
		exact(fmt.Sprintf("containers[%d].securityContext", i), sc, PublicContainerSecurityContext)
		ports, _ := cm["ports"].([]any)
		for j, p := range ports {
			pm, ok := p.(map[string]any)
			if !ok {
				viol = append(viol, fmt.Sprintf("%s: containers[%d].ports[%d] is not a mapping", PublicDeploymentName, i, j))
				continue
			}
			keysIn(fmt.Sprintf("containers[%d].ports[%d]", i, j), pm, PublicPortKeys)
		}
	}
	return viol
}

type secContext struct {
	RunAsNonRoot   *bool  `yaml:"runAsNonRoot"`
	RunAsUser      *int64 `yaml:"runAsUser"`
	SeccompProfile *struct {
		Type string `yaml:"type"`
	} `yaml:"seccompProfile"`
	ReadOnlyRootFilesystem   *bool `yaml:"readOnlyRootFilesystem"`
	AllowPrivilegeEscalation *bool `yaml:"allowPrivilegeEscalation"`
	Privileged               *bool `yaml:"privileged"`
	Capabilities             struct {
		Add  []string `yaml:"add"`
		Drop []string `yaml:"drop"`
	} `yaml:"capabilities"`
}

type probeSpec struct {
	TCPSocket *yaml.Node `yaml:"tcpSocket"`
	HTTPGet   *yaml.Node `yaml:"httpGet"`
	Exec      *yaml.Node `yaml:"exec"`
	GRPC      *yaml.Node `yaml:"grpc"`
}

type podContainer struct {
	Command []string `yaml:"command"`
	Args    []string `yaml:"args"`
	Env     []struct {
		Name      string     `yaml:"name"`
		ValueFrom *yaml.Node `yaml:"valueFrom"`
	} `yaml:"env"`
	EnvFrom         []yaml.Node `yaml:"envFrom"`
	VolumeMounts    []yaml.Node `yaml:"volumeMounts"`
	VolumeDevices   []yaml.Node `yaml:"volumeDevices"`
	SecurityContext secContext  `yaml:"securityContext"`
	ReadinessProbe  *probeSpec  `yaml:"readinessProbe"`
	LivenessProbe   *probeSpec  `yaml:"livenessProbe"`
}

type publicDeployment struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Spec struct {
		Template struct {
			Spec struct {
				AutomountServiceAccountToken *bool          `yaml:"automountServiceAccountToken"`
				EnableServiceLinks           *bool          `yaml:"enableServiceLinks"`
				HostNetwork                  bool           `yaml:"hostNetwork"`
				HostPID                      bool           `yaml:"hostPID"`
				HostIPC                      bool           `yaml:"hostIPC"`
				ShareProcessNamespace        bool           `yaml:"shareProcessNamespace"`
				SecurityContext              secContext     `yaml:"securityContext"`
				Volumes                      []yaml.Node    `yaml:"volumes"`
				InitContainers               []podContainer `yaml:"initContainers"`
				Containers                   []podContainer `yaml:"containers"`
			} `yaml:"spec"`
		} `yaml:"template"`
	} `yaml:"spec"`
}

// CheckPublicImageParity: the public Deployment's container runs the same image
// (string and imagePullPolicy) as the main Deployment's `scoreboard` container.
// The main Pod renders the hashed asset names and their SRI values (S5a); the
// public Pod serves the bytes (S5). Two images would send the portal names the
// public Pod does not have, or bytes the integrity values refuse. Each Deployment
// must appear once with that one container, and the values must be non-empty.
func CheckPublicImageParity(doc []byte) []string {
	type ctr struct{ Name, Image, ImagePullPolicy string }
	images := map[string][]ctr{}
	dec := yaml.NewDecoder(bytes.NewReader(doc))
	for {
		var d struct {
			Kind     string `yaml:"kind"`
			Metadata struct {
				Name string `yaml:"name"`
			} `yaml:"metadata"`
			Spec struct {
				Template struct {
					Spec struct {
						Containers []struct {
							Name            string `yaml:"name"`
							Image           string `yaml:"image"`
							ImagePullPolicy string `yaml:"imagePullPolicy"`
						} `yaml:"containers"`
					} `yaml:"spec"`
				} `yaml:"template"`
			} `yaml:"spec"`
		}
		if err := dec.Decode(&d); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return []string{fmt.Sprintf("parse helm output: %v", err)}
		}
		if d.Kind != "Deployment" || (d.Metadata.Name != MainService && d.Metadata.Name != PublicDeploymentName) {
			continue
		}
		for _, c := range d.Spec.Template.Spec.Containers {
			if d.Metadata.Name == PublicDeploymentName || c.Name == MainService {
				images[d.Metadata.Name] = append(images[d.Metadata.Name], ctr{c.Name, c.Image, c.ImagePullPolicy})
			}
		}
	}
	main, public := images[MainService], images[PublicDeploymentName]
	if len(main) != 1 || len(public) != 1 {
		return []string{fmt.Sprintf("the render has %d `scoreboard` containers in Deployment scoreboard and %d containers in Deployment %s, want 1 and 1", len(main), len(public), PublicDeploymentName)}
	}
	if main[0].Image == "" || main[0].ImagePullPolicy == "" || main[0].Image != public[0].Image || main[0].ImagePullPolicy != public[0].ImagePullPolicy {
		return []string{fmt.Sprintf("Deployment scoreboard runs %q (%s) and Deployment %s %q (%s): want the same non-empty image and pull policy (ADR-0059 S5a/S5)",
			main[0].Image, main[0].ImagePullPolicy, PublicDeploymentName, public[0].Image, public[0].ImagePullPolicy)}
	}
	return nil
}

func isTrue(b *bool) bool  { return b != nil && *b }
func isFalse(b *bool) bool { return b != nil && !*b }

// CheckPublicDeployment takes `helm template charts/scoreboard` output and returns
// one violation per departure from ADR-0059 D7 / V3 (e) in Deployment
// scoreboard-public (empty = clean). A render without exactly one such Deployment
// is a violation, never clean.
func CheckPublicDeployment(doc []byte) []string {
	var found []publicDeployment
	var nodes []*yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(doc))
	for {
		var n yaml.Node
		if err := dec.Decode(&n); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return []string{fmt.Sprintf("parse helm output: %v", err)}
		}
		var d publicDeployment
		if err := n.Decode(&d); err != nil {
			return []string{fmt.Sprintf("parse helm output: %v", err)}
		}
		if d.Kind == "Deployment" && d.Metadata.Name == PublicDeploymentName {
			found, nodes = append(found, d), append(nodes, &n)
		}
	}
	if len(found) != 1 {
		return []string{fmt.Sprintf("the render has %d Deployment %s, want exactly 1: extraction is broken or the public face is gone", len(found), PublicDeploymentName)}
	}
	viol := publicShape(nodes[0])
	bad := func(format string, a ...any) {
		viol = append(viol, PublicDeploymentName+": "+fmt.Sprintf(format, a...))
	}
	ps := found[0].Spec.Template.Spec
	if !isFalse(ps.AutomountServiceAccountToken) {
		bad("automountServiceAccountToken must be false (no SA token)")
	}
	if !isFalse(ps.EnableServiceLinks) {
		bad("enableServiceLinks must be false (no env beyond the three)")
	}
	if ps.HostNetwork || ps.HostPID || ps.HostIPC || ps.ShareProcessNamespace {
		bad("shares a host or process namespace")
	}
	if len(ps.Volumes) != 0 {
		bad("has %d volumes, want none", len(ps.Volumes))
	}
	if len(ps.InitContainers) != 0 || len(ps.Containers) != 1 {
		bad("has %d init and %d containers, want 0 and 1", len(ps.InitContainers), len(ps.Containers))
	}
	if len(ps.Containers) == 0 {
		return viol
	}
	c := ps.Containers[0]
	if len(c.Command) != 0 || len(c.Args) != 1 || c.Args[0] != "serve-public" {
		bad("command %q args %q, want no command and args [serve-public]", c.Command, c.Args)
	}
	var keys []string
	for _, e := range c.Env {
		keys = append(keys, e.Name)
		if e.ValueFrom != nil {
			bad("env %s takes valueFrom: a reference (a Secret or other) reaches the Pod", e.Name)
		}
	}
	sort.Strings(keys)
	if strings.Join(keys, ",") != strings.Join(PublicEnvKeys, ",") {
		bad("env keys %v, want exactly %v", keys, PublicEnvKeys)
	}
	if len(c.EnvFrom) != 0 || len(c.VolumeMounts) != 0 || len(c.VolumeDevices) != 0 {
		bad("has envFrom, volumeMounts or volumeDevices")
	}
	pod, ctr := ps.SecurityContext, c.SecurityContext
	if !isTrue(pod.RunAsNonRoot) || isFalse(ctr.RunAsNonRoot) {
		bad("runAsNonRoot must be true on the Pod and not overridden")
	}
	if pod.RunAsUser == nil || *pod.RunAsUser != 65532 || (ctr.RunAsUser != nil && *ctr.RunAsUser != 65532) {
		bad("runAsUser must be 65532 on the Pod and not overridden")
	}
	if pod.SeccompProfile == nil || pod.SeccompProfile.Type != "RuntimeDefault" || (ctr.SeccompProfile != nil && ctr.SeccompProfile.Type != "RuntimeDefault") {
		bad("seccompProfile must be RuntimeDefault on the Pod and not overridden")
	}
	if !isTrue(ctr.ReadOnlyRootFilesystem) || !isFalse(ctr.AllowPrivilegeEscalation) || isTrue(ctr.Privileged) {
		bad("the container needs readOnlyRootFilesystem true, allowPrivilegeEscalation false, no privileged")
	}
	dropsAll := false
	for _, d := range ctr.Capabilities.Drop {
		dropsAll = dropsAll || d == "ALL"
	}
	if !dropsAll || len(ctr.Capabilities.Add) != 0 {
		bad("capabilities must drop ALL and add none")
	}
	for name, p := range map[string]*probeSpec{"readinessProbe": c.ReadinessProbe, "livenessProbe": c.LivenessProbe} {
		if p == nil || p.TCPSocket == nil || p.HTTPGet != nil || p.Exec != nil || p.GRPC != nil {
			bad("%s must be tcpSocket alone (D7: not /healthz, not /)", name)
		}
	}
	return viol
}
