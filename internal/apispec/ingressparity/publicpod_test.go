package ingressparity

import (
	"strings"
	"testing"
)

// scoreboardEverythingOn is the scoreboard render with every value that adds
// something to the scoring process's Pod or to the chart's selectors: flags,
// answers, the SA token (detectRunner=k8s), the PDB and the ServiceMonitor. None
// of it may reach the public face (V3 (e)), and every selector must be seen (V9).
var scoreboardEverythingOn = []string{
	"--set", "ingress.enabled=true",
	"--set", "ingress.host=app.example.invalid",
	"--set", "ingress.journeyHost=app.example.invalid",
	"--set", "flagsSecret.enabled=true",
	"--set", "answersSecret.enabled=true",
	"--set", "env.detectRunner=k8s",
	"--set", "env.detectGraderNamespace=grader",
	"--set", "podDisruptionBudget.enabled=true",
	"--set", "monitoring.enabled=true",
	"--set", "publicFace.eventStartsAt=2026-12-01T10:00:00+09:00",
	"--set", "publicFace.eventEndsAt=2026-12-01T18:00:00+09:00",
	"--set", "nodeSelector.tier=fixed",
	"--set", "tolerations[0].key=ctf.falco/fixed-only",
	"--set", "tolerations[0].operator=Exists",
}

// ADR-0059 V3 (e): the rendered public Deployment, under the chart defaults, under
// the recipe V12 uses and with everything on.
func TestV3e_PublicDeploymentHoldsNothing(t *testing.T) {
	v12MustHelm(t)
	var recipe []string
	for _, r := range Recipes() {
		if r.Chart == "scoreboard" {
			recipe = r.Args
		}
	}
	for _, c := range []struct {
		name string
		args []string
	}{
		{"defaults", nil},
		{"V12 recipe", recipe},
		{"everything on", scoreboardEverythingOn},
		{"only the Deployment", []string{"--show-only", "templates/deployment-public.yaml"}},
	} {
		out, err := helmTemplate("scoreboard", c.args...)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		for _, v := range CheckPublicDeployment(out) {
			t.Errorf("%s: %s", c.name, v)
		}
	}
}

// V3 (e)'s planted cases: each is a one-place change to the real render of the
// public Deployment, and each must be caught.
func TestV3e_PublicDeploymentViolationsAreCaught(t *testing.T) {
	v12MustHelm(t)
	out, err := helmTemplate("scoreboard", "--show-only", "templates/deployment-public.yaml")
	if err != nil {
		t.Fatal(err)
	}
	base := string(out)
	if v := CheckPublicDeployment(out); len(v) != 0 {
		t.Fatalf("control already violates: %v", v)
	}
	const env = "          env:\n"
	const rofs = "            readOnlyRootFilesystem: true\n"
	const args = "          args: [\"serve-public\"]\n"
	muts := []struct{ name, old, new string }{
		{"FLAGS_FILE in env", env, env + "            - name: FLAGS_FILE\n              value: /etc/ctf-flags/flags.yaml\n"},
		{"a volume", "      containers:\n", "      volumes:\n        - name: data\n          emptyDir: {}\n      containers:\n"},
		{"automountServiceAccountToken: true", "automountServiceAccountToken: false", "automountServiceAccountToken: true"},
		{"readOnlyRootFilesystem: false", rofs, "            readOnlyRootFilesystem: false\n"},
		{"readiness probe on /healthz", "readinessProbe:\n            tcpSocket: { port: http }", "readinessProbe:\n            httpGet: { path: /healthz, port: http }"},
		{"liveness probe on /healthz", "livenessProbe:\n            tcpSocket: { port: http }", "livenessProbe:\n            httpGet: { path: /healthz, port: http }"},
		{"envFrom a Secret", env, "          envFrom:\n            - secretRef:\n                name: scoreboard-flags\n" + env},
		{"an env from a secretKeyRef", "            - name: PUBLIC_EVENT_ENDS_AT\n              value: \"\"\n", "            - name: PUBLIC_EVENT_ENDS_AT\n              valueFrom:\n                secretKeyRef: { name: scoreboard-flags, key: flags.yaml }\n"},
		{"LISTEN_ADDR dropped", "            - name: LISTEN_ADDR\n              value: \":8000\"\n", ""},
		{"the server mode (no args)", "          args: [\"serve-public\"]\n", ""},
		{"a second container", "      containers:\n", "      containers:\n        - name: side\n          image: x\n"},
		{"an init container", "      containers:\n", "      initContainers:\n        - name: init\n          image: x\n      containers:\n"},
		{"the container runs as root", rofs, rofs + "            runAsUser: 0\n"},
		{"seccomp Unconfined on the container", rofs, rofs + "            seccompProfile: { type: Unconfined }\n"},
		{"privileged", rofs, rofs + "            privileged: true\n"},
		{"Service links on", "enableServiceLinks: false", "enableServiceLinks: true"},
		{"the Deployment renamed", "  name: scoreboard-public\n  namespace", "  name: scoreboard-public2\n  namespace"},
		// The allowlists (publicShape): keys the typed reads above do not name.
		{"runAsGroup: 0 on the Pod", "        runAsGroup: 65532\n", "        runAsGroup: 0\n"},
		{"appArmorProfile Unconfined", rofs, rofs + "            appArmorProfile: { type: Unconfined }\n"},
		{"procMount Unmasked", rofs, rofs + "            procMount: Unmasked\n"},
		{"a hostPort", "              containerPort: 8000\n", "              containerPort: 8000\n              hostPort: 8000\n"},
		{"Pod sysctls", "          type: RuntimeDefault\n", "          type: RuntimeDefault\n        sysctls:\n          - { name: net.ipv4.ip_unprivileged_port_start, value: \"0\" }\n"},
		{"shareProcessNamespace: true", "      automountServiceAccountToken: false\n", "      automountServiceAccountToken: false\n      shareProcessNamespace: true\n"},
		{"a container lifecycle", args, args + "          lifecycle:\n            preStop:\n              exec: { command: [sh] }\n"},
		{"an unknown container key", args, args + "          workingDir: /\n"},
		{"an unknown Pod spec key", "      automountServiceAccountToken: false\n", "      automountServiceAccountToken: false\n      hostAliases:\n        - { ip: 10.0.0.1, hostnames: [x] }\n"},
	}
	for _, m := range muts {
		t.Run(m.name, func(t *testing.T) {
			if strings.Count(base, m.old) != 1 {
				t.Fatalf("anchor %q occurs %d times in the render, want 1: the case is vacuous", m.old, strings.Count(base, m.old))
			}
			if v := CheckPublicDeployment([]byte(strings.Replace(base, m.old, m.new, 1))); len(v) == 0 {
				t.Fatalf("planted %q went undetected", m.name)
			}
		})
	}
}
