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
var testScannerImage = SBOMJobImage{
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

	// What the rest of the controller and the install depend on.
	g.Expect(job.Name).To(Equal(sbomJobName(key)))
	g.Expect(SBOMJobSelector().Matches(labels.Set(job.Labels))).To(BeTrue())
	g.Expect(SBOMJobSelector().Matches(labels.Set(job.Spec.Template.Labels))).To(BeTrue())
	g.Expect(job.Labels).To(HaveKeyWithValue("app.kubernetes.io/name", "flux-scanner-sbom"))
	g.Expect(sbomJobImageKey(job)).To(Equal(key))
	g.Expect(job.Spec.Template.Spec.NodeSelector).To(Equal(map[string]string{"kubernetes.io/os": "linux"}))
	g.Expect(job.Spec.Template.Labels).ToNot(HaveKey("azure.workload.identity/use"))
	g.Expect(job.Spec.Template.Spec.Containers[0].Name).To(Equal("sbom"))
	g.Expect(job.Spec.Template.Spec.Containers[0].Image).To(Equal(testScannerImage.Image))
	g.Expect(job.Spec.Template.Spec.Containers[0].ImagePullPolicy).To(Equal(corev1.PullIfNotPresent))
	g.Expect(job.Spec.PodFailurePolicy).To(BeNil())
	g.Expect(*job.Spec.ActiveDeadlineSeconds).To(BeNumerically(">", *job.Spec.Template.Spec.ActiveDeadlineSeconds))

	// The API server accepts the Job, with strict field validation.
	ns, err := testEnv.CreateNamespace(ctx, "flux-scanner")
	g.Expect(err).ToNot(HaveOccurred())
	job.Namespace = ns.Name
	strictClient := client.WithFieldValidation(testClient, metav1.FieldValidationStrict)
	g.Expect(strictClient.Create(ctx, job)).To(Succeed())
}

// Without pull secrets the Job has no volume for them and the sbom command
// is not given a directory to read. A memory limit under the usual request
// lowers the request. A scanner image without a pull policy leaves the
// policy to Kubernetes.
func Test_newSBOMJob_Settings(t *testing.T) {
	g := NewWithT(t)

	opts := testJobOptions("flux-system")
	opts.MemoryLimit = resource.MustParse("256Mi")
	opts.TempLimit = resource.MustParse("1Gi")
	opts.Deadline = 5 * time.Minute
	opts.Provider = "aws"
	image := SBOMJobImage{Image: "ghcr.io/controlplaneio-fluxcd/flux-scanner-fake:latest"}
	job := newSBOMJob(opts, testImageKey(valkeyDigest), valkeyName+"@"+valkeyDigest, image, nil)

	pod := job.Spec.Template.Spec
	g.Expect(pod.Containers[0].Image).To(Equal(image.Image))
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
			text:    "sha256:../../etc/linux/arm64",
			wantErr: "is not written as digest/os/arch",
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

// The image of the SBOM Jobs is the one that the scanner container of the
// pod of the controller runs: the repository of its spec with the digest of
// its status, so that a tag that moved does not give the Jobs another build
// than the scanner that takes their uploads. An image that the node has from
// no registry is used as the spec writes it. The pull policy of the
// container is the one of the Jobs.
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

	// controllerPod creates the pod of a controller whose scanner
	// container has the given image, pull policy and status.
	controllerPod := func(name, image string, policy corev1.PullPolicy, status *corev1.ContainerStatus) string {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: name},
			Spec: corev1.PodSpec{Containers: []corev1.Container{
				{Name: "manager", Image: "ghcr.io/controlplaneio-fluxcd/flux-scanner:v1.0.0"},
				{Name: ScannerContainerName, Image: image, ImagePullPolicy: policy},
			}},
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
	running := corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}

	other := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: "source-controller-5c8d7f6b9-k2x7p"},
		Spec: corev1.PodSpec{Containers: []corev1.Container{
			{Name: "manager", Image: "ghcr.io/fluxcd/source-controller:v1.9.0"},
		}},
	}
	g.Expect(testClient.Create(ctx, other)).To(Succeed())

	tests := []struct {
		name string
		pod  string
		want SBOMJobImage
		// wantWaiting says that the container has not reported its image.
		wantWaiting bool
		wantErr     string
	}{
		{
			name: "a tag that moves: the digest that runs",
			pod: controllerPod("flux-scanner-tag", tagged, corev1.PullIfNotPresent, &corev1.ContainerStatus{
				Image: tagged, ImageID: repository + "@" + digest, State: running,
			}),
			want: SBOMJobImage{Image: repository + "@" + digest, PullPolicy: corev1.PullIfNotPresent},
		},
		{
			name: "a tag and a digest in the spec: the digest that runs",
			pod: controllerPod("flux-scanner-pinned", repository+":v1.0.0@"+digest, corev1.PullAlways, &corev1.ContainerStatus{
				Image: repository + ":v1.0.0", ImageID: repository + "@" + digest, State: running,
			}),
			want: SBOMJobImage{Image: repository + "@" + digest, PullPolicy: corev1.PullAlways},
		},
		{
			name: "an image that was pulled under another repository: the repository of the spec",
			pod: controllerPod("flux-scanner-mirror", tagged, corev1.PullIfNotPresent, &corev1.ContainerStatus{
				Image: tagged, ImageID: "mirror.example.com/flux-scanner-fake@" + digest, State: running,
			}),
			want: SBOMJobImage{Image: repository + "@" + digest, PullPolicy: corev1.PullIfNotPresent},
		},
		{
			name: "an image that was loaded onto the node, as kind does: the image of the spec",
			pod: controllerPod("flux-scanner-kind", "flux-scanner-fake:dev", corev1.PullIfNotPresent, &corev1.ContainerStatus{
				Image: "docker.io/library/flux-scanner-fake:dev", ImageID: "docker.io/library/import-2026-12-28@" + digest, State: running,
			}),
			want: SBOMJobImage{Image: "flux-scanner-fake:dev", PullPolicy: corev1.PullIfNotPresent},
		},
		{
			name: "an image ID that is no registry digest: the image of the spec",
			pod: controllerPod("flux-scanner-local", tagged, corev1.PullNever, &corev1.ContainerStatus{
				Image: tagged, ImageID: digest, State: running,
			}),
			want: SBOMJobImage{Image: tagged, PullPolicy: corev1.PullNever},
		},
		{
			name:        "a container that has no status yet",
			pod:         controllerPod("flux-scanner-new", tagged, corev1.PullIfNotPresent, nil),
			wantWaiting: true,
		},
		{
			name: "a container that waits for its image",
			pod: controllerPod("flux-scanner-pulling", tagged, corev1.PullIfNotPresent, &corev1.ContainerStatus{
				Image: tagged,
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ContainerCreating"}},
			}),
			wantWaiting: true,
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

			image, started, err := ScannerImage(ctx, testClient, ns.Name, tt.pod)
			if tt.wantErr != "" {
				g.Expect(err).To(MatchError(ContainSubstring(tt.wantErr)))
				return
			}
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(started).To(Equal(!tt.wantWaiting))
			g.Expect(image).To(Equal(tt.want))
		})
	}
}
