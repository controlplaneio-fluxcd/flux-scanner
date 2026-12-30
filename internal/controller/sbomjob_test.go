// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// testScannerImage is the scanner image that the SBOM Jobs of the tests
// run, as the scanner container of the pod of the controller runs it.
var testScannerImage = SBOMJobTemplate{
	Image:      "ghcr.io/controlplaneio-fluxcd/flux-scanner-fake@" + testDigest("5ca9"),
	PullPolicy: corev1.PullIfNotPresent,
}

// testImageKey returns the key of an image of the tests on linux/arm64.
func testImageKey(digest string) scanner.ImageKey {
	return scanner.ImageKey{Digest: digest, OS: "linux", Arch: "arm64"}
}

func Test_newSBOMJob(t *testing.T) {
	for _, tt := range []struct {
		file string
		root bool
		tls  bool
	}{
		{file: "sbomjob.golden.yaml"},
		{file: "sbomjob-root.golden.yaml", root: true},
		{file: "sbomjob-tls.golden.yaml", tls: true},
	} {
		t.Run(tt.file, func(t *testing.T) {
			g := NewWithT(t)
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()

			opts := testJobOptions("flux-system")
			opts.RunAsRoot = tt.root
			template := testScannerImage
			if tt.tls {
				opts.UploadURL = "https://flux-scanner.flux-system.svc:9292"
				ca, err := ReadUploadCA(filepath.Join("testdata", "upload-ca.crt"))
				g.Expect(err).NotTo(HaveOccurred())
				template.uploadCA = ca
			}
			key := testImageKey(valkeyDigest)
			job := newSBOMJob(opts, key, valkeyName+"@"+valkeyDigest, template)

			// The API version and the kind are those the API server gives.
			job.TypeMeta = metav1.TypeMeta{APIVersion: "batch/v1", Kind: "Job"}
			got, err := yaml.Marshal(job)
			g.Expect(err).ToNot(HaveOccurred())
			want, err := os.ReadFile(filepath.Join("testdata", tt.file))
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(string(got)).To(Equal(string(want)))

			g.Expect(sbomJobImageKey(job)).To(Equal(key))
			g.Expect(SBOMJobSelector().Matches(labels.Set(job.Spec.Template.Labels))).To(BeTrue())

			// The API server accepts the Job, with strict field validation.
			ns, err := testEnv.CreateNamespace(ctx, "flux-scanner")
			g.Expect(err).ToNot(HaveOccurred())
			job.Namespace = ns.Name
			strictClient := client.WithFieldValidation(testClient, metav1.FieldValidationStrict)
			g.Expect(strictClient.Create(ctx, job)).To(Succeed())
			adopted := adoptedJobSettings(job)
			g.Expect(adopted.sameJob(opts.sbomJobSettings)).To(BeTrue())
			opts.RunAsRoot = !tt.root
			g.Expect(adopted.sameJob(opts.sbomJobSettings)).To(BeFalse())
		})
	}
}

// A Job uses the configured limits and tolerations and selects the image platform.
func Test_newSBOMJob_Settings(t *testing.T) {
	g := NewWithT(t)

	opts := testJobOptions("flux-system")
	opts.MemoryLimit = resource.MustParse("256Mi")
	opts.TempLimit = resource.MustParse("3Gi")
	opts.Deadline = 5 * time.Minute
	opts.Tolerations = []corev1.Toleration{{
		Key: "dedicated", Operator: corev1.TolerationOpExists,
		Effect: corev1.TaintEffectNoExecute, TolerationSeconds: new(int64(60)),
	}}
	template := SBOMJobTemplate{Image: "ghcr.io/controlplaneio-fluxcd/flux-scanner-fake:latest"}
	reference := valkeyName + "@" + valkeyDigest
	job := newSBOMJob(opts, testImageKey(valkeyDigest), reference, template)

	pod := job.Spec.Template.Spec
	g.Expect(pod.Containers[0].Image).To(Equal(template.Image))
	g.Expect(pod.Containers[0].ImagePullPolicy).To(BeEmpty())
	g.Expect(pod.Volumes).To(HaveLen(2))
	g.Expect(pod.Volumes[0].EmptyDir.SizeLimit.String()).To(Equal("3Gi"))
	g.Expect(pod.Volumes[1]).To(Equal(corev1.Volume{Name: "image",
		Image: &corev1.ImageVolumeSource{Reference: reference, PullPolicy: corev1.PullIfNotPresent}}))
	g.Expect(pod.SecurityContext.RunAsGroup).To(BeNil())
	g.Expect(*pod.ActiveDeadlineSeconds).To(BeEquivalentTo(300))
	g.Expect(*job.Spec.ActiveDeadlineSeconds).To(BeEquivalentTo(600))

	container := pod.Containers[0]
	g.Expect(container.Args).To(Equal([]string{
		"sbom",
		"--image=" + reference,
		"--image-dir=/image",
		"--platform=linux/arm64",
		"--upload-url=http://flux-scanner.flux-system.svc:9292",
		"--temp-dir=/tmp",
		"--deadline=4m0s",
	}))
	g.Expect(container.VolumeMounts).To(ConsistOf(
		corev1.VolumeMount{Name: "temp", MountPath: "/tmp"},
		corev1.VolumeMount{Name: "image", MountPath: "/image", ReadOnly: true},
	))
	g.Expect(container.SecurityContext.RunAsGroup).To(HaveValue(Equal(int64(0))))
	g.Expect(container.Resources.Limits.Memory().String()).To(Equal("256Mi"))
	g.Expect(container.Resources.Requests.Memory().String()).To(Equal("256Mi"))

	g.Expect(pod.NodeSelector).To(Equal(map[string]string{corev1.LabelArchStable: "arm64", corev1.LabelOSStable: "linux"}))
	g.Expect(pod.Tolerations).To(Equal(opts.Tolerations))
	g.Expect(pod.Affinity).To(BeNil())

	want := pod.DeepCopy()
	pod.Tolerations[0].Key = "other"
	*pod.Tolerations[0].TolerationSeconds = 0
	next := newSBOMJob(opts, testImageKey(valkeyDigest), reference, template)
	g.Expect(next.Spec.Template.Spec).To(Equal(*want))
}

func TestSameJobTolerations(t *testing.T) {
	g := NewWithT(t)
	var settings sbomJobSettings
	g.Expect(settings.sameJob(sbomJobSettings{Tolerations: []corev1.Toleration{}})).To(BeTrue())
	timed := corev1.Toleration{Key: "dedicated", Value: "sbom", Effect: corev1.TaintEffectNoExecute, TolerationSeconds: new(int64(0))}
	wildcard := corev1.Toleration{Operator: corev1.TolerationOpExists}
	settings.Tolerations = []corev1.Toleration{timed, wildcard}
	other := sbomJobSettings{Tolerations: []corev1.Toleration{*timed.DeepCopy(), wildcard}}
	other.Tolerations[0].Operator = corev1.TolerationOpEqual
	g.Expect(settings.sameJob(other)).To(BeTrue())
	*other.Tolerations[0].TolerationSeconds = 1
	g.Expect(settings.sameJob(other)).To(BeFalse())
	other.Tolerations[0].TolerationSeconds = nil
	g.Expect(settings.sameJob(other)).To(BeFalse())
	other.Tolerations = []corev1.Toleration{wildcard, timed}
	g.Expect(settings.sameJob(other)).To(BeFalse())
}

func TestSBOMJobs_RenewedUploadCA(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	tc := newTestController(t)
	opts := &tc.Jobs.options
	opts.UploadURL = "https://flux-scanner." + tc.namespace + ".svc:9292"
	opts.UploadCAPath = filepath.Join(t.TempDir(), "ca.crt")
	images := newTestImages(2)
	_, err := tc.Jobs.Request(ctx, images[0].key, images[0].reference)
	g.Expect(err).To(MatchError(ContainSubstring("ca.crt")))
	g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())
	first, err := os.ReadFile(filepath.Join("testdata", "upload-ca.crt"))
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(os.WriteFile(opts.UploadCAPath, first, 0o600)).To(Succeed())
	g.Expect(tc.Jobs.dispatch(ctx)).To(Succeed())
	second := writeUploadPair(t, t.TempDir())
	g.Expect(os.WriteFile(opts.UploadCAPath, second, 0o600)).To(Succeed())
	request(ctx, g, tc.Jobs, images[1])
	for i, ca := range [][]byte{first, second} {
		job := getSBOMJob(ctx, g, tc.namespace, images[i].key)
		g.Expect(job.Spec.Template.Spec.Containers[0].Env).To(ContainElement(corev1.EnvVar{Name: scanner.SBOMUploadCAEnv, Value: string(ca)}))
	}
}

func TestSBOMJobOptions_ValidateTolerations(t *testing.T) {
	tests := []struct {
		name    string
		tol     corev1.Toleration
		wantErr string
	}{
		{"default operator", corev1.Toleration{Key: "nodes.example.com/pool", Value: "gpu", Effect: corev1.TaintEffectNoSchedule}, ""},
		{"equal", corev1.Toleration{Key: "pool", Operator: corev1.TolerationOpEqual, Effect: corev1.TaintEffectPreferNoSchedule}, ""},
		{"all taints", corev1.Toleration{Operator: corev1.TolerationOpExists}, ""},
		{"immediate eviction", corev1.Toleration{Key: "pool", Effect: corev1.TaintEffectNoExecute, TolerationSeconds: new(int64(-1))}, ""},
		{"invalid key", corev1.Toleration{Key: "not a key"}, "invalid key"},
		{"empty key", corev1.Toleration{}, "operator must be Exists"},
		{"unknown operator", corev1.Toleration{Key: "pool", Operator: "In"}, "operator must be Equal or Exists"},
		{"feature-gated operator", corev1.Toleration{Key: "pool", Operator: corev1.TolerationOpLt, Value: "2"}, "operator must be Equal or Exists"},
		{"exists with value", corev1.Toleration{Key: "pool", Operator: corev1.TolerationOpExists, Value: "gpu"}, "value must be empty"},
		{"invalid value", corev1.Toleration{Key: "pool", Value: "not a label"}, "invalid value"},
		{"unknown effect", corev1.Toleration{Key: "pool", Effect: "Any"}, "effect must be"},
		{"seconds without effect", corev1.Toleration{Key: "pool", TolerationSeconds: new(int64(0))}, "effect must be NoExecute"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			opts := testJobOptions("flux-system")
			opts.Tolerations = []corev1.Toleration{{Key: "first"}, tt.tol}
			if tt.wantErr != "" {
				g.Expect(opts.Validate()).To(MatchError(ContainSubstring("spec.sbom.job.tolerations[1]: " + tt.wantErr)))
			} else {
				g.Expect(opts.Validate()).To(Succeed())
			}
		})
	}
}

// The name of the Job of an image depends on its key alone
// and is a name that a Job, its pod and its labels can have.
func Test_sbomJobName(t *testing.T) {
	g := NewWithT(t)

	arm64 := testImageKey(valkeyDigest)
	amd64 := scanner.ImageKey{Digest: valkeyDigest, OS: "linux", Arch: "amd64"}
	long := scanner.ImageKey{
		Digest: "sha512:" + strings.Repeat("ab", 64),
		OS:     strings.Repeat("o", 32), Arch: strings.Repeat("a", 32),
	}

	g.Expect(long.Validate()).To(Succeed())
	g.Expect(sbomJobName(arm64)).To(Equal(sbomJobName(testImageKey(valkeyDigest))))
	g.Expect(sbomJobName(arm64)).ToNot(Equal(sbomJobName(amd64)))
	g.Expect(sbomJobName(arm64)).ToNot(Equal(sbomJobName(testImageKey(nubisDigest))))

	for _, key := range []scanner.ImageKey{arm64, amd64, long} {
		name := sbomJobName(key)
		g.Expect(name).To(HavePrefix("flux-scanner-sbom-"))
		g.Expect(validation.IsDNS1123Label(name)).To(BeEmpty())
		// The Job controller adds a dash and five characters for the pod.
		g.Expect(len(name)).To(BeNumerically("<=", validation.DNS1123LabelMaxLength-6))
	}
}

func Test_parseImageKey(t *testing.T) {
	tests := []struct {
		name    string
		text    string
		want    scanner.ImageKey
		wantErr string
	}{
		{
			name: "a key",
			text: valkeyDigest + "/linux/arm64",
			want: testImageKey(valkeyDigest),
		},
		{
			name:    "no annotation",
			text:    "",
			wantErr: "is not written as digest/os/arch",
		},
		{
			name:    "no platform",
			text:    valkeyDigest,
			wantErr: "is not written as digest/os/arch",
		},
		{
			name:    "an image reference",
			text:    valkeyName + "@" + valkeyDigest,
			wantErr: "is not valid",
		},
		{
			name:    "a digest that cannot be a path",
			text:    "sha256:../linux/arm64",
			wantErr: "is not valid",
		},
		{
			name:    "a platform that cannot be a path",
			text:    valkeyDigest + "/linux/..",
			wantErr: "is not valid",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			key, err := parseImageKey(tt.text)
			if tt.wantErr != "" {
				g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
				return
			}
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(key).To(Equal(tt.want))
		})
	}
}

// A Job has ended once it says how, also before its last condition.
func Test_sbomJobFinished(t *testing.T) {
	tests := []struct {
		fixture       string
		wantFinished  bool
		wantSucceeded bool
	}{
		{fixture: "running"},
		{fixture: "complete", wantFinished: true, wantSucceeded: true},
		{fixture: "oom", wantFinished: true},
		{fixture: "drain", wantFinished: true},
		{fixture: "job-deadline", wantFinished: true},
		{fixture: "job-deadline-gone", wantFinished: true},
	}

	for _, tt := range tests {
		t.Run(tt.fixture, func(t *testing.T) {
			g := NewWithT(t)

			job, _ := loadJobFixture(g, tt.fixture).objects()
			finished, succeeded := sbomJobFinished(job)
			g.Expect(finished).To(Equal(tt.wantFinished))
			g.Expect(succeeded).To(Equal(tt.wantSucceeded))
		})
	}

	// A Job that is about to complete has succeeded.
	g := NewWithT(t)
	job, _ := loadJobFixture(g, "complete").objects()
	job.Status.Conditions = job.Status.Conditions[:1]
	g.Expect(job.Status.Conditions[0].Type).To(Equal(batchv1.JobSuccessCriteriaMet))
	finished, succeeded := sbomJobFinished(job)
	g.Expect(finished).To(BeTrue())
	g.Expect(succeeded).To(BeTrue())
}

func TestSBOMJobOptions_Validate(t *testing.T) {
	tests := []struct {
		name    string
		change  func(opts *SBOMJobOptions)
		wantErr string
	}{
		{
			name:   "the defaults",
			change: func(*SBOMJobOptions) {},
		},
		{
			name:    "no namespace",
			change:  func(opts *SBOMJobOptions) { opts.Namespace = "" },
			wantErr: "the namespace of the SBOM jobs is not set",
		},
		{
			name:    "no scanner image and no pod to read it from",
			change:  func(opts *SBOMJobOptions) { opts.ScannerImage = "" },
			wantErr: "neither the scanner image nor the name of the pod of the controller is set",
		},
		{
			name: "the scanner image of the pod of the controller",
			change: func(opts *SBOMJobOptions) {
				opts.ScannerImage = ""
				opts.PodName = "flux-scanner-6d5f7c9b8-x7k2p"
			},
		},
		{
			name:    "no upload URL",
			change:  func(opts *SBOMJobOptions) { opts.UploadURL = "" },
			wantErr: "the upload URL is not set",
		},
		{
			name:    "no memory limit",
			change:  func(opts *SBOMJobOptions) { opts.MemoryLimit = resource.Quantity{} },
			wantErr: "the memory limit of an SBOM job must be greater than zero",
		},
		{
			name:    "a negative temp directory limit",
			change:  func(opts *SBOMJobOptions) { opts.TempLimit = resource.MustParse("-1Gi") },
			wantErr: "the temp directory limit of an SBOM job must be greater than zero",
		},
		{
			name:    "a deadline that leaves the sbom command no time",
			change:  func(opts *SBOMJobOptions) { opts.Deadline = time.Minute },
			wantErr: "the deadline of an SBOM job must be at least 2m0s",
		},
		{
			name:    "no job at once",
			change:  func(opts *SBOMJobOptions) { opts.MaxJobs = 0 },
			wantErr: "the number of SBOM jobs at once must be at least 1",
		},
		{
			name: "maximum deadline and concurrency",
			change: func(opts *SBOMJobOptions) {
				opts.Deadline = 24 * time.Hour
				opts.MaxJobs = 64
			},
		},
		{
			name:    "deadline over 24h",
			change:  func(opts *SBOMJobOptions) { opts.Deadline = 24*time.Hour + time.Second },
			wantErr: "the deadline of an SBOM job must be at most 24h",
		},
		{
			name:    "more than 64 jobs",
			change:  func(opts *SBOMJobOptions) { opts.MaxJobs = 65 },
			wantErr: "the number of SBOM jobs at once must be at most 64",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			opts := testJobOptions("flux-system")
			tt.change(&opts)
			err := opts.Validate()
			if tt.wantErr != "" {
				g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
				return
			}
			g.Expect(err).ToNot(HaveOccurred())
		})
	}
}

// The Jobs read only the scanner image and pull policy from the controller pod.
func TestScannerImage(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	ns, err := testEnv.CreateNamespace(ctx, "flux-scanner")
	g.Expect(err).ToNot(HaveOccurred())

	const (
		repository = "ghcr.io/controlplaneio-fluxcd/flux-scanner-fake"
		tagged     = repository + ":latest"
	)
	digest := testDigest("5ca9")

	nodeSelector := map[string]string{"pool": "scanner"}
	tolerations := []corev1.Toleration{
		{Key: "dedicated", Operator: corev1.TolerationOpEqual, Value: "scanner", Effect: corev1.TaintEffectNoSchedule},
		{Operator: corev1.TolerationOpExists, Effect: corev1.TaintEffectNoExecute},
	}
	affinity := &corev1.Affinity{
		NodeAffinity: &corev1.NodeAffinity{
			PreferredDuringSchedulingIgnoredDuringExecution: []corev1.PreferredSchedulingTerm{{
				Weight: 10, Preference: corev1.NodeSelectorTerm{MatchExpressions: []corev1.NodeSelectorRequirement{
					{Key: "fast-disk", Operator: corev1.NodeSelectorOpExists},
				}},
			}},
		},
		PodAffinity:     &corev1.PodAffinity{},
		PodAntiAffinity: &corev1.PodAntiAffinity{},
	}
	controllerPod := func(name, image string, policy corev1.PullPolicy, status *corev1.ContainerStatus) string {
		pod := &corev1.Pod{
			Namespace: ns.Name, Name: name,
			Spec: corev1.PodSpec{
				NodeSelector: nodeSelector,
				Tolerations:  tolerations,
				Affinity:     affinity,
				Containers: []corev1.Container{
					{Name: "manager", Image: "ghcr.io/controlplaneio-fluxcd/flux-scanner:v1.0.0"},
					{Name: ScannerContainerName, Image: image, ImagePullPolicy: policy},
				},
			},
		}
		g.Expect(testClient.Create(ctx, pod)).To(Succeed())
		if status != nil {
			status.Name = ScannerContainerName
			pod.Status.ContainerStatuses = []corev1.ContainerStatus{
				{Name: "manager", ImageID: "ghcr.io/controlplaneio-fluxcd/flux-scanner@" + testDigest("c0de")},
				*status,
			}
			g.Expect(testClient.Status().Update(ctx, pod)).To(Succeed())
		}
		return pod.Name
	}
	wantTemplate := func(image string, policy corev1.PullPolicy) SBOMJobTemplate {
		return SBOMJobTemplate{Image: image, PullPolicy: policy}
	}
	running := corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}
	pending := controllerPod("flux-scanner-new", tagged, corev1.PullIfNotPresent, nil)

	other := &corev1.Pod{
		Namespace: ns.Name, Name: "source-controller-5c8d7f6b9-k2x7p",
		Spec: corev1.PodSpec{Containers: []corev1.Container{
			{Name: "manager", Image: "ghcr.io/fluxcd/source-controller:v1.9.0"},
		}},
	}
	g.Expect(testClient.Create(ctx, other)).To(Succeed())

	tests := []struct {
		name     string
		pod      string
		override string
		want     SBOMJobTemplate
		// wantWaiting says that the container has not reported its image.
		wantWaiting bool
		wantErr     string
	}{
		{
			name: "a tag that moves: the digest that runs",
			pod: controllerPod("flux-scanner-tag", tagged, corev1.PullAlways, &corev1.ContainerStatus{
				Image: tagged, ImageID: repository + "@" + digest, State: running,
			}),
			want: wantTemplate(repository+"@"+digest, corev1.PullAlways),
		},
		{
			name: "an image that was loaded onto the node, as kind does: the image of the spec",
			pod: controllerPod("flux-scanner-kind", "flux-scanner-fake:dev", corev1.PullIfNotPresent, &corev1.ContainerStatus{
				Image: "docker.io/library/flux-scanner-fake:dev", ImageID: "docker.io/library/import-2026-12-28@" + digest, State: running,
			}),
			want: wantTemplate("flux-scanner-fake:dev", corev1.PullIfNotPresent),
		},
		{
			name: "an image ID that is no registry digest: the image of the spec",
			pod: controllerPod("flux-scanner-local", tagged, corev1.PullNever, &corev1.ContainerStatus{
				Image: tagged, ImageID: digest, State: running,
			}),
			want: wantTemplate(tagged, corev1.PullNever),
		},
		{
			name:        "a container that has no status yet",
			pod:         pending,
			wantWaiting: true,
		},
		{
			name:     "an image override while the scanner has not started",
			pod:      pending,
			override: repository + ":override",
			want:     wantTemplate(repository+":override", ""),
		},
		{
			name:     "an image override outside of a cluster",
			override: tagged,
			want:     SBOMJobTemplate{Image: tagged},
		},
		{
			name:     "an image override with a pod that does not exist",
			pod:      "flux-scanner-0",
			override: tagged,
			want:     SBOMJobTemplate{Image: tagged},
		},
		{
			name:    "a pod without a scanner container",
			pod:     other.Name,
			wantErr: "has no container named scanner",
		},
		{
			name:    "a pod that does not exist",
			pod:     "flux-scanner-0",
			wantErr: "failed to get the pod of the controller",
		},
		{
			name:    "no pod name, as when the controller runs outside of a cluster",
			pod:     "",
			wantErr: "the name of the pod of the controller is not known",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			opts := SBOMJobOptions{Namespace: ns.Name, PodName: tt.pod, ScannerImage: tt.override}
			template, ready, err := opts.JobTemplate(ctx, testClient)
			if tt.wantErr != "" {
				g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
				return
			}
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(ready).To(Equal(!tt.wantWaiting))
			g.Expect(template).To(Equal(tt.want))
		})
	}
}
