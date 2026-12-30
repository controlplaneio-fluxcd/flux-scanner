// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
)

// installNamespace is the namespace of the manifests under config.
const installNamespace = "flux-system"

// readManifests reads the objects of a YAML stream.
func readManifests(g *WithT, data []byte) []*unstructured.Unstructured {
	var objects []*unstructured.Unstructured
	decoder := utilyaml.NewYAMLOrJSONDecoder(bytes.NewReader(data), 4096)
	for {
		obj := &unstructured.Unstructured{}
		err := decoder.Decode(&obj.Object)
		if errors.Is(err, io.EOF) {
			return objects
		}
		g.Expect(err).ToNot(HaveOccurred())
		if len(obj.Object) > 0 {
			objects = append(objects, obj)
		}
	}
}

// trackManifestInputs reads the files used by make or kustomize because the
// Go test cache does not track files opened by child processes.
func trackManifestInputs(g *WithT, paths ...string) {
	for _, path := range paths {
		err := filepath.WalkDir(filepath.Join("..", "..", path), func(path string, entry os.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			_, err = os.ReadFile(path)
			return err
		})
		g.Expect(err).ToNot(HaveOccurred())
	}
}

// kustomizeBuild tracks the inputs under config and builds the given directory
// with the kustomize that 'make test' gives in KUSTOMIZE. The test is skipped
// without it.
func kustomizeBuild(t *testing.T, g *WithT, dir string) []byte {
	t.Helper()
	kustomize := os.Getenv("KUSTOMIZE")
	if kustomize == "" {
		t.Skip("KUSTOMIZE is not set: run the test with 'make test'")
	}
	trackManifestInputs(g, "config")
	return buildKustomization(g, kustomize, filepath.Join("..", "..", "config", dir))
}

// buildKustomization renders the resources in dir with the given kustomize binary.
func buildKustomization(g *WithT, kustomize, dir string) []byte {
	cmd := exec.Command(kustomize, "build", ".")
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	g.Expect(err).ToNot(HaveOccurred(), stderr.String())
	return out
}

// findManifest returns the object of a kind and a name of a build, as the
// given type.
func findManifest[T any](g *WithT, objects []*unstructured.Unstructured, kind, name string) *T {
	for _, obj := range objects {
		if obj.GetKind() == kind && obj.GetName() == name {
			typed := new(T)
			g.Expect(runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, typed)).To(Succeed())
			return typed
		}
	}
	g.Expect(kind+"/"+name).To(BeEmpty(), "the object is not in the build")
	return nil
}

// The manifests under config are accepted by the API server with strict
// field validation: the sample and the test data follow the CRD of the
// VulnerabilityScan.
func TestManifests_Validation(t *testing.T) {
	tests := []struct {
		name string
		path []string
		kind string
	}{
		{
			name: "sample VulnerabilityScan",
			path: []string{"samples", "fluxcd_v1_vulnerabilityscan.yaml"},
			kind: fluxcdv1.VulnerabilityScanKind,
		},
		{
			name: "VulnerabilityScan with every field",
			path: []string{"testdata", "vulnerabilityscan.yaml"},
			kind: fluxcdv1.VulnerabilityScanKind,
		},
	}

	strictClient := client.WithFieldValidation(testClient, metav1.FieldValidationStrict)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()

			ns, err := testEnv.CreateNamespace(ctx, "test")
			g.Expect(err).ToNot(HaveOccurred())

			path := filepath.Join(append([]string{"..", "..", "config"}, tt.path...)...)
			data, err := os.ReadFile(path)
			g.Expect(err).ToNot(HaveOccurred())

			obj := &unstructured.Unstructured{}
			g.Expect(yaml.Unmarshal(data, &obj.Object)).To(Succeed())
			g.Expect(obj.GetKind()).To(Equal(tt.kind))
			obj.SetNamespace(ns.Name)

			g.Expect(strictClient.Create(ctx, obj)).To(Succeed())
		})
	}
}

// Each overlay in config/install selects a scanner for the engine-neutral
// base. A plain 'kustomize build' names the local :devel images, has what
// the SBOM Jobs need, and agrees with the names that the controller uses.
// The probes run the scanner image's entrypoint. The archive port has its
// own ingress rule and the two containers mount separate directories of the claim.
func TestManifests_Overlays(t *testing.T) {
	tests := []struct {
		engine      string
		wantImage   string
		wantStorage string
	}{
		{
			engine:      "grype",
			wantImage:   "flux-scanner-grype:devel",
			wantStorage: "30Gi",
		},
		{
			engine:      "trivy",
			wantImage:   "flux-scanner-trivy:devel",
			wantStorage: "30Gi",
		},
	}

	strictClient := client.WithFieldValidation(testClient, metav1.FieldValidationStrict)

	for _, tt := range tests {
		t.Run(tt.engine, func(t *testing.T) {
			g := NewWithT(t)
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()

			objects := readManifests(g, kustomizeBuild(t, g, filepath.Join("install", tt.engine)))

			// The namespace is not created, and everything that has a
			// namespace is in the one of Flux.
			kinds := make(map[string]int)
			for _, obj := range objects {
				kinds[obj.GetKind()]++
				if obj.GetNamespace() != "" {
					g.Expect(obj.GetNamespace()).To(Equal(installNamespace), obj.GetKind()+"/"+obj.GetName())
				}
			}
			g.Expect(kinds).ToNot(HaveKey("Namespace"))
			g.Expect(kinds).To(HaveKeyWithValue("CustomResourceDefinition", 2))
			settings := findManifest[fluxcdv1.ScannerConfig](g, objects, fluxcdv1.ScannerConfigKind, fluxcdv1.ScannerConfigName)
			g.Expect(settings.Namespace).To(Equal(installNamespace))
			g.Expect(settings.Spec).To(Equal(fluxcdv1.ScannerConfigSpec{}))

			// The scanner is the one of the engine, next to the controller.
			deployment := findManifest[appsv1.Deployment](g, objects, "Deployment", "flux-scanner")
			g.Expect(deployment.Spec.Strategy.Type).To(Equal(appsv1.RecreateDeploymentStrategyType))
			pod := deployment.Spec.Template.Spec
			g.Expect(pod.Containers).To(HaveLen(2))
			manager, scannerContainer := pod.Containers[0], pod.Containers[1]
			g.Expect(manager.Name).To(Equal("manager"))
			g.Expect(manager.Image).To(Equal("flux-scanner:devel"))
			g.Expect(scannerContainer.Name).To(Equal(ScannerContainerName))
			g.Expect(scannerContainer.Image).To(Equal(tt.wantImage))
			g.Expect(scannerContainer.Args).To(Equal([]string{"serve"}))

			// The probes of the scanner run the health command of its
			// program, by the path that the program has in the image of
			// every engine: the path and the command are what the
			// manifest and the images agree on.
			dockerfile, err := os.ReadFile(filepath.Join("..", "..", "scanners", tt.engine, "Dockerfile"))
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(strings.Split(string(dockerfile), "\n")).To(ContainElement(`ENTRYPOINT ["/scanner"]`))
			health := corev1.ProbeHandler{Exec: &corev1.ExecAction{Command: []string{"/scanner", "health"}}}
			probes := map[string]*corev1.Probe{
				"startup":   scannerContainer.StartupProbe,
				"liveness":  scannerContainer.LivenessProbe,
				"readiness": scannerContainer.ReadinessProbe,
			}
			for name, probe := range probes {
				g.Expect(probe).ToNot(BeNil(), name)
				g.Expect(probe.ProbeHandler).To(Equal(health), name)
				// The command gives up after 3 seconds, and is not
				// killed before it has answered.
				g.Expect(probe.TimeoutSeconds).To(BeNumerically(">", 3), name)
				g.Expect(probe.PeriodSeconds).To(BeNumerically(">=", probe.TimeoutSeconds), name)
				g.Expect(probe.InitialDelaySeconds).To(BeZero(), name)
			}
			// A scanner waits up to 2 minutes for the lock of its data
			// directory before it answers, and is not restarted for it.
			startup := scannerContainer.StartupProbe
			g.Expect(time.Duration(startup.FailureThreshold*startup.PeriodSeconds) * time.Second).
				To(BeNumerically(">", 2*time.Minute))
			g.Expect(scannerContainer.LivenessProbe.FailureThreshold).To(BeEquivalentTo(3))
			g.Expect(scannerContainer.ReadinessProbe.FailureThreshold).To(BeEquivalentTo(3))
			// The controller keeps its own probes, on its health port.
			g.Expect(manager.LivenessProbe.HTTPGet.Path).To(Equal("/healthz"))
			g.Expect(manager.ReadinessProbe.HTTPGet.Path).To(Equal("/readyz"))
			g.Expect(manager.StartupProbe).To(BeNil())
			g.Expect(*scannerContainer.SecurityContext.ReadOnlyRootFilesystem).To(BeTrue())
			g.Expect(*scannerContainer.SecurityContext.AllowPrivilegeEscalation).To(BeFalse())
			g.Expect(scannerContainer.SecurityContext.Capabilities.Drop).To(Equal([]corev1.Capability{"ALL"}))
			g.Expect(scannerContainer.Resources.Limits).To(HaveKey(corev1.ResourceMemory))
			g.Expect(pod.AutomountServiceAccountToken).To(HaveValue(BeFalse()))
			g.Expect(scannerContainer.VolumeMounts).To(ConsistOf(
				corev1.VolumeMount{Name: "data", MountPath: "/data", SubPath: "scanner"}))
			g.Expect(manager.VolumeMounts).To(ConsistOf(
				corev1.VolumeMount{Name: "data", MountPath: "/data", SubPath: "artifacts"},
				corev1.VolumeMount{Name: "data", MountPath: "/vex", SubPath: "vex"},
				corev1.VolumeMount{Name: "data", MountPath: "/history", SubPath: "history"},
				corev1.VolumeMount{Name: "tmp", MountPath: "/tmp"},
				corev1.VolumeMount{Name: "kube-api-access", MountPath: "/var/run/secrets/kubernetes.io/serviceaccount", ReadOnly: true}))
			g.Expect(manager.Args).To(ContainElements("--storage-path=/data", "--vex-path=/vex", "--history-path=/history", "--storage-addr=:9091",
				"--storage-adv-addr=flux-scanner.$(RUNTIME_NAMESPACE).svc.cluster.local."))
			sources := []corev1.VolumeProjection{
				{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Path: "token", ExpirationSeconds: new(int64(3607))}},
				{ConfigMap: &corev1.ConfigMapProjection{
					Name:  "kube-root-ca.crt",
					Items: []corev1.KeyToPath{{Key: "ca.crt", Path: "ca.crt"}},
				}},
				{DownwardAPI: &corev1.DownwardAPIProjection{Items: []corev1.DownwardAPIVolumeFile{{
					Path: "namespace", FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.namespace"},
				}}}},
			}
			g.Expect(pod.Volumes).To(ConsistOf(
				corev1.Volume{Name: "data",
					PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "flux-scanner"}},
				corev1.Volume{Name: "tmp", EmptyDir: &corev1.EmptyDirVolumeSource{}},
				corev1.Volume{Name: "kube-api-access", Projected: &corev1.ProjectedVolumeSource{Sources: sources}}))
			g.Expect(*pod.SecurityContext.FSGroup).To(BeEquivalentTo(65532))
			g.Expect(*pod.SecurityContext.FSGroupChangePolicy).To(Equal(corev1.FSGroupChangeOnRootMismatch))

			// The controller is told its namespace and its pod, where it
			// reads the image of the scanner, and has the upload port.
			g.Expect(manager.Env).To(ConsistOf(
				corev1.EnvVar{Name: "RUNTIME_NAMESPACE", ValueFrom: &corev1.EnvVarSource{
					FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.namespace"},
				}},
				corev1.EnvVar{Name: "POD_NAME", ValueFrom: &corev1.EnvVarSource{
					FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.name"},
				}},
			))
			g.Expect(manager.Ports).To(ContainElements(
				corev1.ContainerPort{Name: "http-artifacts", ContainerPort: 9091, Protocol: corev1.ProtocolTCP},
				corev1.ContainerPort{Name: "http-upload", ContainerPort: 9292, Protocol: corev1.ProtocolTCP}))

			// The volume of the scanner.
			claim := findManifest[corev1.PersistentVolumeClaim](g, objects, "PersistentVolumeClaim", "flux-scanner")
			g.Expect(claim.Spec.Resources.Requests.Storage().String()).To(Equal(tt.wantStorage))
			g.Expect(claim.Spec.AccessModes).To(Equal([]corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce}))

			// The service account of the SBOM Jobs.
			account := findManifest[corev1.ServiceAccount](g, objects, "ServiceAccount", SBOMJobName)
			g.Expect(*account.AutomountServiceAccountToken).To(BeFalse())

			role := findManifest[rbacv1.Role](g, objects, "Role", "flux-scanner-manager-role")
			configGroup := []string{fluxcdv1.GroupVersion.Group}
			g.Expect(role.Rules).To(ConsistOf(
				rbacv1.PolicyRule{APIGroups: []string{"source.toolkit.fluxcd.io"},
					Resources: []string{"buckets", "externalartifacts", "gitrepositories", "ocirepositories"}, Verbs: []string{"get"}},
				rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"pods", "secrets"}, Verbs: []string{"get"}},
				rbacv1.PolicyRule{APIGroups: configGroup, Resources: []string{"scannerconfigs"}, Verbs: []string{"get", "list", "watch"}},
				rbacv1.PolicyRule{APIGroups: configGroup, Resources: []string{"scannerconfigs/status"}, Verbs: []string{"get", "patch"}},
				rbacv1.PolicyRule{APIGroups: []string{"batch"}, Resources: []string{"jobs"}, Verbs: []string{"create", "delete", "get", "list", "watch"}},
			))
			binding := findManifest[rbacv1.RoleBinding](g, objects, "RoleBinding", "flux-scanner-manager-rolebinding")
			g.Expect(binding.RoleRef).To(Equal(rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "flux-scanner-manager-role"}))
			g.Expect(binding.Subjects).To(ConsistOf(
				rbacv1.Subject{Kind: "ServiceAccount", Name: pod.ServiceAccountName, Namespace: installNamespace}))
			clusterRole := findManifest[rbacv1.ClusterRole](g, objects, "ClusterRole", "flux-scanner-manager-role")
			var artifacts []rbacv1.PolicyRule
			for _, rule := range clusterRole.Rules {
				if slices.Contains(rule.APIGroups, "source.toolkit.fluxcd.io") {
					artifacts = append(artifacts, rule)
				}
			}
			for _, name := range []string{clusterRole.Name, "flux-scanner-vulnerabilityscan-editor-role", "flux-scanner-vulnerabilityscan-viewer-role"} {
				for _, rule := range findManifest[rbacv1.ClusterRole](g, objects, "ClusterRole", name).Rules {
					for _, res := range rule.Resources {
						g.Expect(res).NotTo(BeElementOf("*", "secrets"))
						g.Expect(res).NotTo(HavePrefix("scannerconfigs"))
					}
				}
			}
			group := []string{"source.toolkit.fluxcd.io"}
			names := []string{fluxcdv1.ResultArtifactName}
			g.Expect(artifacts).To(ConsistOf(
				rbacv1.PolicyRule{APIGroups: group, Resources: []string{"externalartifacts"}, Verbs: []string{"create"}},
				rbacv1.PolicyRule{APIGroups: group, Resources: []string{"externalartifacts"}, ResourceNames: names, Verbs: []string{"delete", "get", "update"}},
				rbacv1.PolicyRule{APIGroups: group, Resources: []string{"externalartifacts/status"}, ResourceNames: names, Verbs: []string{"update"}},
			))

			// The Jobs reach the upload port by the Service, which
			// selects the pod of the controller.
			podLabels := labels.Set(deployment.Spec.Template.Labels)
			service := findManifest[corev1.Service](g, objects, "Service", "flux-scanner")
			g.Expect(labels.SelectorFromSet(service.Spec.Selector).Matches(podLabels)).To(BeTrue())
			g.Expect(service.Spec.Ports).To(ConsistOf(corev1.ServicePort{
				Name:       "http-upload",
				Port:       9292,
				Protocol:   corev1.ProtocolTCP,
				TargetPort: intstr.FromString("http-upload"),
			}, corev1.ServicePort{
				Name: "http-artifacts", Port: 80, Protocol: corev1.ProtocolTCP, TargetPort: intstr.FromString("http-artifacts"),
			}))

			// The policy selects the pod of the controller, lets the pods
			// of the SBOM Jobs reach the upload port and nobody else, and
			// leaves the metrics port open.
			policy := findManifest[networkingv1.NetworkPolicy](g, objects, "NetworkPolicy", "flux-scanner")
			policySelector, err := metav1.LabelSelectorAsSelector(&policy.Spec.PodSelector)
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(policySelector.Matches(podLabels)).To(BeTrue())
			g.Expect(policy.Spec.PolicyTypes).To(Equal([]networkingv1.PolicyType{networkingv1.PolicyTypeIngress}))
			g.Expect(policy.Spec.Ingress).To(HaveLen(3))
			upload, metrics := policy.Spec.Ingress[0], policy.Spec.Ingress[1]
			g.Expect(upload.Ports).To(HaveLen(1))
			g.Expect(upload.Ports[0].Port.String()).To(Equal("http-upload"))
			g.Expect(upload.From).To(HaveLen(1))
			g.Expect(upload.From[0].NamespaceSelector).To(BeNil())
			g.Expect(upload.From[0].IPBlock).To(BeNil())
			from, err := metav1.LabelSelectorAsSelector(upload.From[0].PodSelector)
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(from.Matches(labels.Set(sbomJobLabels()))).To(BeTrue())
			g.Expect(from.Matches(podLabels)).To(BeFalse())
			g.Expect(metrics.From).To(BeEmpty())
			g.Expect(metrics.Ports).To(HaveLen(1))
			g.Expect(metrics.Ports[0].Port.String()).To(Equal("http-metrics"))
			archive := policy.Spec.Ingress[2]
			g.Expect(archive.Ports).To(HaveLen(1))
			g.Expect(archive.Ports[0].Port.String()).To(Equal("http-artifacts"))
			g.Expect(archive.From).To(ConsistOf(networkingv1.NetworkPolicyPeer{PodSelector: &metav1.LabelSelector{}}))

			// The API server accepts every object, with strict field
			// validation. The objects are not created: a cluster-scoped one
			// gets a name of its own, and the others a namespace.
			ns, err := testEnv.CreateNamespace(ctx, "test")
			g.Expect(err).ToNot(HaveOccurred())
			for _, obj := range objects {
				if obj.GetKind() == "CustomResourceDefinition" {
					continue
				}
				if obj.GetNamespace() != "" {
					obj.SetNamespace(ns.Name)
				} else {
					obj.SetName(obj.GetName() + "-" + ns.Name)
				}
				g.Expect(strictClient.Create(ctx, obj, client.DryRunAll)).To(Succeed(), obj.GetKind()+"/"+obj.GetName())
			}
		})
	}
}

// The release artifact has versioned images for both engines and an upload TLS
// component that mounts the serving certificate only in the manager.
func TestManifests_Release(t *testing.T) {
	kustomize := os.Getenv("KUSTOMIZE")
	if kustomize == "" {
		t.Skip("KUSTOMIZE is not set: run the test with 'make test'")
	}
	g := NewWithT(t)
	trackManifestInputs(g, "Makefile", "config")
	bin := t.TempDir()
	const version = "v0.0.0-rc.1"
	cmd := exec.Command("make", "build-manifests", "VERSION="+version, "LOCALBIN="+bin, "KUSTOMIZE="+kustomize)
	cmd.Dir = filepath.Join("..", "..")
	out, err := cmd.CombinedOutput()
	g.Expect(err).ToNot(HaveOccurred(), string(out))

	manifests := filepath.Join(bin, "manifests")
	g.Expect(filepath.Join(manifests, "components", "upload-tls")).To(BeADirectory())
	for _, engine := range []string{"grype", "trivy"} {
		t.Run(engine, func(t *testing.T) {
			g := NewWithT(t)
			dir := filepath.Join(manifests, engine)
			data, err := os.ReadFile(filepath.Join(dir, "install.yaml"))
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(string(data)).ToNot(ContainSubstring(":devel"))
			deployment := findManifest[appsv1.Deployment](g, readManifests(g, data), "Deployment", "flux-scanner")
			containers := deployment.Spec.Template.Spec.Containers
			g.Expect(containers).To(HaveLen(2))
			const image = "ghcr.io/controlplaneio-fluxcd/flux-scanner"
			g.Expect(containers[0].Name).To(Equal("manager"))
			g.Expect(containers[0].Image).To(Equal(image + ":" + version))
			g.Expect(containers[1].Name).To(Equal(ScannerContainerName))
			g.Expect(containers[1].Image).To(Equal(image + "-" + engine + ":" + version))

			const overlay = `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources: [install.yaml]
components: [../components/upload-tls]
`
			g.Expect(os.WriteFile(filepath.Join(dir, "kustomization.yaml"), []byte(overlay), 0o600)).To(Succeed())
			objects := readManifests(g, buildKustomization(g, kustomize, dir))
			pod := findManifest[appsv1.Deployment](g, objects, "Deployment", "flux-scanner").Spec.Template.Spec
			g.Expect(pod.Containers).To(HaveLen(2))
			manager := pod.Containers[0]
			const tlsDir = "/etc/flux-scanner/upload-tls"
			g.Expect(manager.Name).To(Equal("manager"))
			g.Expect(manager.Args).To(Equal(append(containers[0].Args, "--upload-tls-dir="+tlsDir)))
			g.Expect(manager.VolumeMounts).To(ContainElement(corev1.VolumeMount{Name: "upload-tls", MountPath: tlsDir, ReadOnly: true}))
			g.Expect(pod.Volumes).To(ContainElement(corev1.Volume{Name: "upload-tls",
				Secret: &corev1.SecretVolumeSource{SecretName: "flux-scanner-upload-tls"}}))
			sidecar := pod.Containers[1]
			g.Expect(sidecar.Name).To(Equal(ScannerContainerName))
			g.Expect(sidecar.Args).NotTo(ContainElement(HavePrefix("--upload-tls-dir")))
			g.Expect(sidecar.VolumeMounts).NotTo(ContainElement(HaveField("Name", "upload-tls")))
		})
	}
}

// The base install names no engine outside the ScannerConfig schema.
// Each overlay replaces the base's placeholder scanner image.
func TestManifests_BaseNamesNoEngine(t *testing.T) {
	g := NewWithT(t)

	base := kustomizeBuild(t, g, "default")
	objects := readManifests(g, base)
	deployment := findManifest[appsv1.Deployment](g, objects, "Deployment", "flux-scanner")
	g.Expect(deployment.Spec.Template.Spec.Containers[1].Image).To(Equal("scanner.invalid/flux-scanner-engine:devel"))

	for _, obj := range objects {
		// The ScannerConfig schema describes the settings of both engines.
		if obj.GetKind() == "CustomResourceDefinition" && obj.GetName() == "scannerconfigs.fluxcd.controlplane.io" {
			obj = obj.DeepCopy()
			spec := obj.Object["spec"].(map[string]any)
			for _, version := range spec["versions"].([]any) {
				delete(version.(map[string]any), "schema")
			}
		}
		data, err := yaml.Marshal(obj.Object)
		g.Expect(err).NotTo(HaveOccurred())
		for _, engine := range []string{"grype", "trivy"} {
			g.Expect(strings.ToLower(string(data))).ToNot(ContainSubstring(engine))
		}
	}
}
