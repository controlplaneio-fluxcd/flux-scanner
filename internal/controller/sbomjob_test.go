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
	return scanner.ImageKey{Digest: digest, Platform: scanner.Platform{OS: "linux", Arch: "arm64"}}
}

// The Job of an image is the one of testdata/sbomjob.golden.yaml: the
// file is the Job as the controller creates it, with the default settings,
// for a service account with two image pull secrets.
func Test_newSBOMJob(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	opts := testJobOptions("flux-system")
	key := testImageKey(valkeyDigest)
	job := newSBOMJob(opts, key, valkeyName+"@"+valkeyDigest, testScannerImage, []string{"ghcr-auth", "registry-credentials"})

	// The API version and the kind are those the API server gives.
	job.TypeMeta = metav1.TypeMeta{APIVersion: "batch/v1", Kind: "Job"}
	got, err := yaml.Marshal(job)
	g.Expect(err).ToNot(HaveOccurred())
	want, err := os.ReadFile(filepath.Join("testdata", "sbomjob.golden.yaml"))
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(string(got)).To(Equal(string(want)))

	g.Expect(sbomJobImageKey(job)).To(Equal(key))

	// The API server accepts the Job, with strict field validation.
	ns, err := testEnv.CreateNamespace(ctx, "flux-scanner")
	g.Expect(err).ToNot(HaveOccurred())
	job.Namespace = ns.Name
	strictClient := client.WithFieldValidation(testClient, metav1.FieldValidationStrict)
	g.Expect(strictClient.Create(ctx, job)).To(Succeed())
}

// A Job takes its resource limits, scanner image and node scheduling
// settings from its options and template.
func Test_newSBOMJob_Settings(t *testing.T) {
	g := NewWithT(t)

	opts := testJobOptions("flux-system")
	opts.MemoryLimit = resource.MustParse("256Mi")
	opts.TempLimit = resource.MustParse("1Gi")
	opts.Deadline = 5 * time.Minute
	opts.Provider = "aws"
	template := SBOMJobTemplate{
		Image:        "ghcr.io/controlplaneio-fluxcd/flux-scanner-fake:latest",
		NodeSelector: map[string]string{"pool": "scanner", corev1.LabelOSStable: "windows"},
		Tolerations: []corev1.Toleration{{
			Key: "dedicated", Operator: corev1.TolerationOpExists,
			Effect: corev1.TaintEffectNoExecute, TolerationSeconds: new(int64(60)),
		}},
		NodeAffinity: &corev1.NodeAffinity{
			RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{
				NodeSelectorTerms: []corev1.NodeSelectorTerm{{MatchExpressions: []corev1.NodeSelectorRequirement{
					{Key: "zone", Operator: corev1.NodeSelectorOpIn, Values: []string{"west"}},
				}}},
			},
		},
	}
	job := newSBOMJob(opts, testImageKey(valkeyDigest), valkeyName+"@"+valkeyDigest, template, nil)

	pod := job.Spec.Template.Spec
	g.Expect(pod.Containers[0].Image).To(Equal(template.Image))
	g.Expect(pod.Containers[0].ImagePullPolicy).To(BeEmpty())
	g.Expect(job.Spec.Template.Labels).ToNot(HaveKey("azure.workload.identity/use"))
	g.Expect(pod.Volumes).To(HaveLen(1))
	g.Expect(pod.Volumes[0].EmptyDir.SizeLimit.String()).To(Equal("1Gi"))
	g.Expect(*pod.ActiveDeadlineSeconds).To(BeEquivalentTo(300))
	g.Expect(*job.Spec.ActiveDeadlineSeconds).To(BeEquivalentTo(600))

	container := pod.Containers[0]
	g.Expect(container.Args).To(Equal([]string{
		"sbom",
		"--image=" + valkeyName + "@" + valkeyDigest,
		"--platform=linux/arm64",
		"--upload-url=http://flux-scanner.flux-system.svc:9292",
		"--temp-dir=/tmp",
		"--temp-limit=1Gi",
		"--deadline=4m0s",
		"--provider=aws",
	}))
	g.Expect(container.VolumeMounts).To(HaveLen(1))
	g.Expect(container.Resources.Limits.Memory().String()).To(Equal("256Mi"))
	g.Expect(container.Resources.Requests.Memory().String()).To(Equal("256Mi"))

	g.Expect(pod.NodeSelector).To(Equal(map[string]string{"pool": "scanner", corev1.LabelOSStable: "linux"}))
	g.Expect(template.NodeSelector[corev1.LabelOSStable]).To(Equal("windows"))
	g.Expect(pod.Tolerations).To(Equal(template.Tolerations))
	g.Expect(pod.Affinity).To(Equal(&corev1.Affinity{NodeAffinity: template.NodeAffinity}))

	want := pod.DeepCopy()
	pod.NodeSelector["pool"] = "other"
	pod.Tolerations[0].Key = "other"
	*pod.Tolerations[0].TolerationSeconds = 0
	pod.Affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution.NodeSelectorTerms[0].MatchExpressions[0].Values[0] = "east"
	next := newSBOMJob(opts, testImageKey(valkeyDigest), valkeyName+"@"+valkeyDigest, template, nil)
	g.Expect(next.Spec.Template.Spec).To(Equal(*want))
}

// With the azure provider the pod of a Job has the label that the workload
// identity webhook of Azure selects by: without it the pod gets no token.
// The Job itself does not have the label, and no other provider has it.
func Test_newSBOMJob_Azure(t *testing.T) {
	for _, provider := range []string{"generic", "aws", "azure", "gcp"} {
		t.Run(provider, func(t *testing.T) {
			g := NewWithT(t)

			opts := testJobOptions("flux-system")
			opts.Provider = provider
			g.Expect(opts.Validate()).To(Succeed())
			job := newSBOMJob(opts, testImageKey(valkeyDigest), valkeyName+"@"+valkeyDigest, testScannerImage, nil)

			g.Expect(job.Labels).To(Equal(sbomJobLabels()))
			if provider == "azure" {
				g.Expect(job.Spec.Template.Labels).To(HaveKeyWithValue("azure.workload.identity/use", "true"))
			} else {
				g.Expect(job.Spec.Template.Labels).To(Equal(sbomJobLabels()))
			}
			// The cache, the upload endpoint and the network policy find
			// the pod by the labels of an SBOM Job, with or without the
			// label of Azure.
			g.Expect(SBOMJobSelector().Matches(labels.Set(job.Spec.Template.Labels))).To(BeTrue())
			g.Expect(job.Spec.Template.Spec.Containers[0].Args).To(ContainElement("--provider=" + provider))
		})
	}
}

// The name of the Job of an image depends on its key alone
// and is a name that a Job, its pod and its labels can have.
func Test_sbomJobName(t *testing.T) {
	g := NewWithT(t)

	arm64 := testImageKey(valkeyDigest)
	amd64 := scanner.ImageKey{Digest: valkeyDigest, Platform: scanner.Platform{OS: "linux", Arch: "amd64"}}
	long := scanner.ImageKey{
		Digest:   "sha512:" + strings.Repeat("ab", 64),
		Platform: scanner.Platform{OS: strings.Repeat("o", 32), Arch: strings.Repeat("a", 32)},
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
			name:    "a provider that is not known",
			change:  func(opts *SBOMJobOptions) { opts.Provider = "github" },
			wantErr: `provider "github" is not one of generic, aws, azure and gcp`,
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

// The Jobs use the scheduling settings of the controller pod and, unless
// overridden, the image and pull policy of its scanner container.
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
			ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: name},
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
		return SBOMJobTemplate{
			Image: image, PullPolicy: policy,
			NodeSelector: nodeSelector, Tolerations: tolerations, NodeAffinity: affinity.NodeAffinity,
		}
	}
	running := corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}
	pending := controllerPod("flux-scanner-new", tagged, corev1.PullIfNotPresent, nil)

	other := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: "source-controller-5c8d7f6b9-k2x7p"},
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
			wantErr:  "failed to get the pod of the controller",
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
