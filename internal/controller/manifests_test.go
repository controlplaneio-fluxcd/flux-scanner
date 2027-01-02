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

// installNamespace is the namespace in the generated manager Role.
const installNamespace = "flux-system"

const chartDir = "../../charts/flux-scanner"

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

// trackManifestInputs reads the files used by Helm because the
// Go test cache does not track files opened by child processes.
func trackManifestInputs(g *WithT) {
	err := filepath.WalkDir(chartDir, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		_, err = os.ReadFile(path)
		return err
	})
	g.Expect(err).ToNot(HaveOccurred())
}

// helmTemplate renders the chart with the Helm binary provided by 'make test'.
func helmTemplate(t *testing.T, release, namespace string, args ...string) ([]byte, error) {
	t.Helper()
	helm := os.Getenv("HELM")
	if helm == "" {
		t.Skip("HELM is not set: run the test with 'make test'")
	}
	trackManifestInputs(NewWithT(t))
	cmd := append([]string{"template", release, chartDir, "--namespace", namespace, "--include-crds", "--kube-version", "1.35.0"}, args...)
	return exec.CommandContext(t.Context(), helm, cmd...).CombinedOutput()
}

// chartManifests returns the rendered objects and checks their namespace.
func chartManifests(t *testing.T, g *WithT, namespace, values string) []*unstructured.Unstructured {
	t.Helper()
	out, err := helmTemplate(t, "flux-scanner", namespace, "--set", values)
	g.Expect(err).ToNot(HaveOccurred(), string(out))
	objects := readManifests(g, out)
	for _, obj := range objects {
		switch obj.GetKind() {
		case "CustomResourceDefinition", "ClusterRole", "ClusterRoleBinding":
			g.Expect(obj.GetNamespace()).To(BeEmpty(), obj.GetName())
		default:
			g.Expect(obj.GetNamespace()).To(Equal(namespace), obj.GetKind()+"/"+obj.GetName())
		}
	}
	return objects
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

// Both engines get the images, permissions and pod configuration that the
// controller and its SBOM Jobs need.
func TestManifests_Chart(t *testing.T) {
	g := NewWithT(t)
	var chart struct {
		AppVersion string `json:"appVersion"`
	}
	data, err := os.ReadFile(filepath.Join(chartDir, "Chart.yaml"))
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(yaml.Unmarshal(data, &chart)).To(Succeed())
	g.Expect(chart.AppVersion).NotTo(BeEmpty())

	data, err = os.ReadFile(filepath.Join("..", "..", "config", "rbac", "role.yaml"))
	g.Expect(err).ToNot(HaveOccurred())
	roles := readManifests(g, data)
	paths, err := filepath.Glob("../../config/crd/bases/fluxcd.controlplane.io_*.yaml")
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(paths).To(HaveLen(2))
	wantCRDs := make([]*unstructured.Unstructured, 0, len(paths))
	for _, path := range paths {
		data, err := os.ReadFile(path)
		g.Expect(err).ToNot(HaveOccurred())
		wantCRDs = append(wantCRDs, readManifests(g, data)...)
	}
	strictClient := client.WithFieldValidation(testClient, metav1.FieldValidationStrict)

	for _, engine := range []string{"grype", "trivy"} {
		t.Run(engine, func(t *testing.T) {
			g := NewWithT(t)
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()

			ns, err := testEnv.CreateNamespace(ctx, "scanner")
			g.Expect(err).ToNot(HaveOccurred())
			objects := chartManifests(t, g, ns.Name, "engine="+engine)

			var crds []*unstructured.Unstructured
			for _, obj := range objects {
				g.Expect(obj.GetKind()).NotTo(Equal("Namespace"))
				if obj.GetKind() == "CustomResourceDefinition" {
					crds = append(crds, obj)
				}
			}
			g.Expect(crds).To(ConsistOf(wantCRDs))
			settings := findManifest[fluxcdv1.ScannerConfig](g, objects, fluxcdv1.ScannerConfigKind, fluxcdv1.ScannerConfigName)
			g.Expect(settings.Spec).To(Equal(fluxcdv1.ScannerConfigSpec{}))

			// The scanner is the one of the engine, next to the controller.
			deployment := findManifest[appsv1.Deployment](g, objects, "Deployment", "flux-scanner")
			g.Expect(deployment.Spec.Strategy.Type).To(Equal(appsv1.RecreateDeploymentStrategyType))
			pod := deployment.Spec.Template.Spec
			g.Expect(pod.Containers).To(HaveLen(2))
			manager, scannerContainer := pod.Containers[0], pod.Containers[1]
			g.Expect(manager.Name).To(Equal("manager"))
			const repository = "ghcr.io/controlplaneio-fluxcd/flux-scanner"
			g.Expect(manager.Image).To(Equal(repository + ":" + chart.AppVersion))
			g.Expect(scannerContainer.Name).To(Equal(ScannerContainerName))
			g.Expect(scannerContainer.Image).To(Equal(repository + "-" + engine + ":" + chart.AppVersion))
			g.Expect(scannerContainer.Args).To(Equal([]string{"serve"}))

			// The probes of the scanner run the health command of its
			// program, by the path that the program has in the image of
			// every engine: the path and the command are what the
			// manifest and the images agree on.
			dockerfile, err := os.ReadFile(filepath.Join("..", "..", "scanners", engine, "Dockerfile"))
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
			for _, container := range pod.Containers {
				sc := container.SecurityContext
				g.Expect(sc.RunAsNonRoot).To(HaveValue(BeTrue()))
				g.Expect(sc.ReadOnlyRootFilesystem).To(HaveValue(BeTrue()))
				g.Expect(sc.AllowPrivilegeEscalation).To(HaveValue(BeFalse()))
				g.Expect(sc.Capabilities.Drop).To(Equal([]corev1.Capability{"ALL"}))
				g.Expect(sc.SeccompProfile.Type).To(Equal(corev1.SeccompProfileTypeRuntimeDefault))
			}
			g.Expect(scannerContainer.Resources.Limits).To(HaveKey(corev1.ResourceMemory))
			g.Expect(pod.AutomountServiceAccountToken).To(HaveValue(BeFalse()))
			g.Expect(scannerContainer.VolumeMounts).To(ConsistOf(
				corev1.VolumeMount{Name: "data", MountPath: "/data", SubPath: "scanner"}))
			g.Expect(manager.VolumeMounts).To(ConsistOf(
				corev1.VolumeMount{Name: "data", MountPath: "/data", SubPath: "artifacts"},
				corev1.VolumeMount{Name: "data", MountPath: "/state", SubPath: "state"},
				corev1.VolumeMount{Name: "tmp", MountPath: "/tmp"},
				corev1.VolumeMount{Name: "kube-api-access", MountPath: "/var/run/secrets/kubernetes.io/serviceaccount", ReadOnly: true}))
			g.Expect(manager.Args).To(ContainElements("--storage-path=/data", "--state-path=/state", "--storage-addr=:9091",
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
			g.Expect(claim.Spec.Resources.Requests.Storage().String()).To(Equal("30Gi"))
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
			subject := rbacv1.Subject{Kind: "ServiceAccount", Name: pod.ServiceAccountName, Namespace: ns.Name}
			for _, name := range []string{"flux-scanner-manager-role", "flux-scanner-leader-election-role"} {
				binding := findManifest[rbacv1.RoleBinding](g, objects, "RoleBinding", name+"binding")
				g.Expect(binding.RoleRef).To(Equal(rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: name}))
				g.Expect(binding.Subjects).To(ConsistOf(subject))
			}
			clusterBinding := findManifest[rbacv1.ClusterRoleBinding](g, objects, "ClusterRoleBinding", "flux-scanner-manager-rolebinding")
			g.Expect(clusterBinding.Subjects).To(ConsistOf(subject))
			clusterRole := findManifest[rbacv1.ClusterRole](g, objects, "ClusterRole", "flux-scanner-manager-role")
			g.Expect(role.Rules).To(ConsistOf(findManifest[rbacv1.Role](g, roles, "Role", "manager-role").Rules))
			g.Expect(clusterRole.Rules).To(ConsistOf(findManifest[rbacv1.ClusterRole](g, roles, "ClusterRole", "manager-role").Rules))
			var artifacts []rbacv1.PolicyRule
			for _, rule := range clusterRole.Rules {
				if slices.Contains(rule.APIGroups, "source.toolkit.fluxcd.io") {
					artifacts = append(artifacts, rule)
				}
			}
			for _, name := range []string{clusterRole.Name, "flux-scanner-edit", "flux-scanner-view"} {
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

			// Cluster-scoped objects need a name of their own for the dry run.
			for _, obj := range objects {
				if obj.GetKind() == "CustomResourceDefinition" {
					continue
				}
				if obj.GetNamespace() == "" {
					obj.SetName(obj.GetName() + "-" + ns.Name)
				}
				g.Expect(strictClient.Create(ctx, obj, client.DryRunAll)).To(Succeed(), obj.GetKind()+"/"+obj.GetName())
			}
		})
	}
}

// Chart overrides reach the ScannerConfig, the SBOM Job account and the volume claim.
func TestManifests_ChartOverrides(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	ns, err := testEnv.CreateNamespace(ctx, "scanner")
	g.Expect(err).ToNot(HaveOccurred())
	objects := chartManifests(t, g, ns.Name, "engine=grype,config.sbom.job.runAsRoot=true,config.scan.concurrency=3"+
		",config.vex.sourceRef.kind=GitRepository,config.vex.sourceRef.name=vex-docs,sbom.imagePullSecrets[0].name=sbom-pull"+
		`,storage.size=50Gi,storage.className=fast,storage.annotations.helm\.sh/resource-policy=keep`)

	settings := findManifest[fluxcdv1.ScannerConfig](g, objects, fluxcdv1.ScannerConfigKind, fluxcdv1.ScannerConfigName)
	g.Expect(settings.Spec).To(Equal(fluxcdv1.ScannerConfigSpec{
		SBOM: &fluxcdv1.SBOMConfig{Job: &fluxcdv1.SBOMJobConfig{RunAsRoot: true}},
		Scan: &fluxcdv1.ScanConfig{Concurrency: new(int32(3))},
		VEX:  &fluxcdv1.VEXConfig{SourceRef: &fluxcdv1.VEXSourceReference{Kind: "GitRepository", Name: "vex-docs"}},
	}))
	// The typed conversion would discard unknown fields before strict validation.
	strictClient := client.WithFieldValidation(testClient, metav1.FieldValidationStrict)
	for _, obj := range objects {
		if obj.GetKind() == fluxcdv1.ScannerConfigKind {
			g.Expect(strictClient.Create(ctx, obj, client.DryRunAll)).To(Succeed())
		}
	}

	secret := corev1.LocalObjectReference{Name: "sbom-pull"}
	sbom := findManifest[corev1.ServiceAccount](g, objects, "ServiceAccount", SBOMJobName)
	controller := findManifest[corev1.ServiceAccount](g, objects, "ServiceAccount", "flux-scanner")
	g.Expect(sbom.ImagePullSecrets).To(ConsistOf(secret))
	g.Expect(controller.ImagePullSecrets).NotTo(ContainElement(secret))

	claim := findManifest[corev1.PersistentVolumeClaim](g, objects, "PersistentVolumeClaim", "flux-scanner")
	g.Expect(claim.Spec.Resources.Requests.Storage().String()).To(Equal("50Gi"))
	g.Expect(claim.Spec.StorageClassName).To(HaveValue(Equal("fast")))
	g.Expect(claim.Annotations).To(HaveKeyWithValue("helm.sh/resource-policy", "keep"))
}

// OpenShift assigns the pod's default group but honors a configured group.
func TestManifests_OpenShiftFSGroup(t *testing.T) {
	for _, tt := range []struct {
		name, values string
		want         OmegaMatcher
	}{
		{"default", "engine=grype", Not(HaveKey("fsGroup"))},
		{"override", "engine=grype,podSecurityContext.fsGroup=1234", HaveKeyWithValue("fsGroup", BeNumerically("==", 1234))},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			out, err := helmTemplate(t, "flux-scanner", installNamespace, "--set", tt.values,
				"--api-versions", "security.openshift.io/v1", "--show-only", "templates/deployment.yaml")
			g.Expect(err).ToNot(HaveOccurred(), string(out))
			objects := readManifests(g, out)
			g.Expect(objects).To(HaveLen(1))
			sc, found, err := unstructured.NestedMap(objects[0].Object, "spec", "template", "spec", "securityContext")
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(found).To(BeTrue())
			g.Expect(sc).To(HaveKeyWithValue("fsGroupChangePolicy", string(corev1.FSGroupChangeOnRootMismatch)))
			g.Expect(sc).To(tt.want)
		})
	}
}

// Extra namespaces can read artifacts under the same rule as pods in the release namespace.
func TestManifests_NetworkPolicyIngressNamespaces(t *testing.T) {
	g := NewWithT(t)
	base := chartManifests(t, g, installNamespace, "engine=grype")
	defaultIngress := findManifest[networkingv1.NetworkPolicy](g, base, "NetworkPolicy", "flux-scanner").Spec.Ingress
	objects := chartManifests(t, g, installNamespace, "engine=grype,networkPolicy.ingress.namespaces={apps,monitoring}")
	ingress := findManifest[networkingv1.NetworkPolicy](g, objects, "NetworkPolicy", "flux-scanner").Spec.Ingress
	g.Expect(defaultIngress).To(HaveLen(3))
	g.Expect(ingress).To(HaveLen(3))
	g.Expect(ingress[:2]).To(Equal(defaultIngress[:2]))
	g.Expect(ingress[2].Ports).To(ConsistOf(networkingv1.NetworkPolicyPort{
		Port: new(intstr.FromString("http-artifacts")), Protocol: new(corev1.ProtocolTCP),
	}))
	namespaces := []string{"apps", "monitoring"}
	peers := make([]networkingv1.NetworkPolicyPeer, 0, 1+len(namespaces))
	peers = append(peers, networkingv1.NetworkPolicyPeer{PodSelector: &metav1.LabelSelector{}})
	for _, ns := range namespaces {
		peers = append(peers, networkingv1.NetworkPolicyPeer{NamespaceSelector: &metav1.LabelSelector{
			MatchLabels: map[string]string{corev1.LabelMetadataName: ns},
		}})
	}
	g.Expect(ingress[2].From).To(ConsistOf(peers))
}

// Upload TLS uses the chart's CA or an existing issuer. Only the manager
// mounts the serving certificate.
func TestManifests_UploadTLS(t *testing.T) {
	for _, tt := range []struct{ engine, values string }{
		{"grype", ""},
		{"trivy", ",uploadTLS.issuerRef.name=test-issuer,uploadTLS.issuerRef.kind=ClusterIssuer"},
	} {
		t.Run(tt.engine, func(t *testing.T) {
			g := NewWithT(t)
			const namespace = "scanner-tls"
			values := "engine=" + tt.engine + ",image.repository=flux-scanner,image.tag=devel" +
				",scanner.image.repository=flux-scanner-" + tt.engine + ",scanner.image.tag=devel"
			base := chartManifests(t, g, namespace, values)
			containers := findManifest[appsv1.Deployment](g, base, "Deployment", "flux-scanner").Spec.Template.Spec.Containers
			g.Expect(containers).To(HaveLen(2))
			g.Expect(containers[0].Image).To(Equal("flux-scanner:devel"))
			g.Expect(containers[1].Image).To(Equal("flux-scanner-" + tt.engine + ":devel"))
			objects := chartManifests(t, g, namespace, values+",uploadTLS.enabled=true,podMonitor.create=true"+tt.values)
			pod := findManifest[appsv1.Deployment](g, objects, "Deployment", "flux-scanner").Spec.Template.Spec
			g.Expect(pod.Containers).To(HaveLen(2))
			manager := pod.Containers[0]
			const tlsDir = "/etc/flux-scanner/upload-tls"
			g.Expect(manager.Name).To(Equal("manager"))
			g.Expect(manager.Args).To(Equal(append(containers[0].Args, "--upload-tls-dir="+tlsDir)))
			g.Expect(manager.VolumeMounts).To(ContainElement(corev1.VolumeMount{Name: "upload-tls", MountPath: tlsDir, ReadOnly: true}))
			g.Expect(pod.Volumes).To(ContainElement(corev1.Volume{Name: "upload-tls",
				Secret: &corev1.SecretVolumeSource{SecretName: "flux-scanner-upload-tls"}}))
			g.Expect(pod.Containers[1]).To(Equal(containers[1]))

			specs := make(map[string]any)
			for _, obj := range objects {
				if obj.GetAPIVersion() == "cert-manager.io/v1" {
					specs[obj.GetKind()+"/"+obj.GetName()] = obj.Object["spec"]
				}
			}
			issuer := map[string]any{"name": "flux-scanner-ca"}
			if tt.values == "" {
				g.Expect(specs).To(HaveLen(4))
				g.Expect(specs["Issuer/flux-scanner-selfsigned"]).To(HaveKeyWithValue("selfSigned", map[string]any{}))
				g.Expect(specs["Certificate/flux-scanner-ca"]).To(And(
					HaveKeyWithValue("isCA", true), HaveKeyWithValue("secretName", "flux-scanner-ca"),
					HaveKeyWithValue("issuerRef", map[string]any{"name": "flux-scanner-selfsigned"})))
				g.Expect(specs["Issuer/flux-scanner-ca"]).To(HaveKeyWithValue("ca", map[string]any{"secretName": "flux-scanner-ca"}))
			} else {
				g.Expect(specs).To(HaveLen(1))
				issuer = map[string]any{"name": "test-issuer", "kind": "ClusterIssuer"}
			}
			g.Expect(specs["Certificate/flux-scanner-upload"]).To(And(
				HaveKeyWithValue("secretName", "flux-scanner-upload-tls"), HaveKeyWithValue("issuerRef", issuer),
				HaveKeyWithValue("dnsNames", ConsistOf("flux-scanner."+namespace+".svc"))))
		})
	}
}

func TestManifests_InvalidRelease(t *testing.T) {
	for _, tt := range []struct {
		release string
		args    []string
		want    string
	}{
		{"another-scanner", []string{"--set", "engine=grype"}, "the release must be named flux-scanner"},
		{"flux-scanner", nil, "engine"},
	} {
		t.Run(tt.release, func(t *testing.T) {
			g := NewWithT(t)
			out, err := helmTemplate(t, tt.release, installNamespace, tt.args...)
			g.Expect(err).To(HaveOccurred())
			g.Expect(string(out)).To(ContainSubstring(tt.want))
		})
	}
}
