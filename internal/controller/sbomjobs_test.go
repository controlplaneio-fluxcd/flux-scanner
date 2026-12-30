// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation/field"
	clocktesting "k8s.io/utils/clock/testing"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	scannerclient "github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
)

// kubeletFinalizer keeps a pod that a test deletes, as a pod stays with a
// deletion timestamp until the kubelet has stopped its containers.
const kubeletFinalizer = "test.fluxcd.controlplane.io/kubelet"

// testPlatform is the platform of the images of the tests.
var testPlatform = scanner.Platform{OS: "linux", Arch: "arm64"}

// testImage is an image that the tests of the SBOM Jobs ask an SBOM for.
type testImage struct {
	// reference is the image mounted by the Job.
	reference string

	// key is its key on linux/arm64.
	key scanner.ImageKey
}

// newTestImages returns n images of n repositories.
func newTestImages(n int) []testImage {
	images := make([]testImage, n)
	for i := range images {
		reference := fmt.Sprintf("registry.example.com/apps/app-%d@%s", i+1, testDigest(fmt.Sprintf("a%03d", i+1)))
		images[i] = testImage{reference: reference, key: fake.Key(reference, testPlatform)}
	}
	return images
}

// references returns the references of the images.
func references(images ...testImage) []string {
	refs := make([]string, len(images))
	for i := range images {
		refs[i] = images[i].reference
	}
	return refs
}

// requestsOf returns the images as a VulnerabilityScan records them.
func requestsOf(images ...testImage) []imageRequest {
	requests := make([]imageRequest, len(images))
	for i := range images {
		requests[i] = imageRequest{Key: images[i].key, Reference: images[i].reference}
	}
	return requests
}

// endPod plays the kubelet for a pod that is being deleted: its
// containers have stopped, and the pod is gone.
func endPod(ctx context.Context, g *WithT, pod *corev1.Pod) {
	g.Expect(testClient.Get(ctx, client.ObjectKeyFromObject(pod), pod)).To(Succeed())
	pod.Finalizers = nil
	g.Expect(testClient.Update(ctx, pod)).To(Succeed())
	err := testClient.Get(ctx, client.ObjectKeyFromObject(pod), pod)
	g.Expect(client.IgnoreNotFound(err)).To(Succeed())
	g.Expect(err).To(HaveOccurred())
}

// jobImages returns the images of the SBOM Jobs
// that exist in a namespace, from their annotations.
func jobImages(ctx context.Context, g *WithT, namespace string) []string {
	var list batchv1.JobList
	g.Expect(testClient.List(ctx, &list, client.InNamespace(namespace))).To(Succeed())
	images := make([]string, 0, len(list.Items))
	for i := range list.Items {
		images = append(images, list.Items[i].Annotations[ImageAnnotation])
	}
	return images
}

// getSBOMJob returns the SBOM Job of an image.
func getSBOMJob(ctx context.Context, g *WithT, namespace string, key scanner.ImageKey) *batchv1.Job {
	job := &batchv1.Job{}
	g.Expect(testClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: sbomJobName(key)}, job)).To(Succeed())
	return job
}

// testJobPod returns a pod of the Job as its controller would create it.
func testJobPod(job *batchv1.Job) *corev1.Pod {
	return &corev1.Pod{
		Namespace:    job.Namespace,
		GenerateName: job.Name + "-",
		Labels:       maps.Clone(job.Spec.Template.Labels),
		Annotations:  maps.Clone(job.Spec.Template.Annotations),
		OwnerReferences: []metav1.OwnerReference{
			*metav1.NewControllerRef(job, batchv1.SchemeGroupVersion.WithKind("Job")),
		},
		Spec: *job.Spec.Template.Spec.DeepCopy(),
	}
}

func TestSBOMJobs_RunAsRootRetriesUnreadableImage(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	tc := newTestController(t)
	image := newTestImages(1)[0]
	request(ctx, g, tc.Jobs, image)
	playJob(ctx, g, getSBOMJob(ctx, g, tc.namespace, image.key), "exit-code",
		exitWith(g, scanner.ExitImageNotReadable, "package database is closed"))
	g.Expect(tc.Jobs.Sync(ctx)).To(Succeed())
	state := request(ctx, g, tc.Jobs, image)
	g.Expect(state.Failure.Reason).To(Equal(scanner.ExitImageNotReadable.Reason()))
	g.Expect(state.RetryAfter).To(Equal(time.Hour))
	settings := tc.Jobs.currentOptions().sbomJobSettings
	settings.RunAsRoot = true
	tc.Jobs.setJobSettings(settings)
	g.Expect(request(ctx, g, tc.Jobs, image).RetryAfter).To(Equal(minRetryDelay))
	tc.clock.Advance(minRetryDelay)
	request(ctx, g, tc.Jobs, image)
	job := getSBOMJob(ctx, g, tc.namespace, image.key)
	g.Expect(job.Spec.Template.Spec.Containers[0].SecurityContext.RunAsUser).To(HaveValue(Equal(int64(0))))
}

// playJob plays the Job controller and the kubelet for a Job, which
// envtest does not have: it creates the pod of the Job, from its template,
// and writes the status of the pod and of the Job that were measured on a
// cluster for one way a Job ends, from a file of testdata/sbomjob. The
// changes are made to the status of the pod before it is written. The pod is
// returned, nil for a measurement in which the pod was gone.
func playJob(ctx context.Context, g *WithT, job *batchv1.Job, name string, changes ...func(status *corev1.PodStatus)) *corev1.Pod {
	fixture := loadJobFixture(g, name)

	var pod *corev1.Pod
	if fixture.Pod != nil {
		// The API server has put the labels of the Job on its template.
		g.Expect(job.Spec.Template.Labels).To(HaveKeyWithValue(jobNameLabel, job.Name))
		pod = testJobPod(job)
		if fixture.PodDeleting {
			pod.Finalizers = []string{kubeletFinalizer}
		}
		g.Expect(testClient.Create(ctx, pod)).To(Succeed())

		pod.Status = measuredPodStatus(fixture, pod)
		for _, change := range changes {
			change(&pod.Status)
		}
		g.Expect(testClient.Status().Update(ctx, pod)).To(Succeed())

		if fixture.PodDeleting {
			g.Expect(testClient.Delete(ctx, pod)).To(Succeed())
			g.Expect(testClient.Get(ctx, client.ObjectKeyFromObject(pod), pod)).To(Succeed())
			g.Expect(pod.DeletionTimestamp.IsZero()).To(BeFalse())
		}
	}

	g.Expect(testClient.Get(ctx, client.ObjectKeyFromObject(job), job)).To(Succeed())
	job.Status = *fixture.Job.DeepCopy()
	g.Expect(testClient.Status().Update(ctx, job)).To(Succeed())
	return pod
}

// measuredPodStatus returns the status of the pod of a measurement, for a
// pod of the test. What the API server sets and never lets change is the
// pod's own: its QoS class, and the generation that the kubelet has seen.
func measuredPodStatus(fixture jobFixture, pod *corev1.Pod) corev1.PodStatus {
	status := *fixture.Pod.DeepCopy()
	status.QOSClass = pod.Status.QOSClass
	status.ObservedGeneration = 0
	for i := range status.Conditions {
		status.Conditions[i].ObservedGeneration = 0
	}
	return status
}

// exitWith returns a change of the status of a pod that gives its
// container an exit code of the sbom command, with the termination message
// that the command writes.
func exitWith(g *WithT, code scanner.ExitCode, message string) func(status *corev1.PodStatus) {
	return func(status *corev1.PodStatus) {
		terminated := status.ContainerStatuses[0].State.Terminated
		g.Expect(terminated).ToNot(BeNil())
		terminated.ExitCode = int32(code)
		terminated.Message = terminationMessage(g, code, message)
	}
}

// backoffPod creates a pod whose kubelet reports a failed pull of the image volume.
func backoffPod(ctx context.Context, g *WithT, job *batchv1.Job) *corev1.Pod {
	pod := testJobPod(job)
	pod.Spec.NodeName = "scanner-node"
	g.Expect(testClient.Create(ctx, pod)).To(Succeed())
	pod.Status.Phase = corev1.PodPending
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: sbomContainerName,
		State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{
			Reason: "ImagePullBackOff", Message: fmt.Sprintf("Back-off pulling image %q: pull access denied: no basic auth credentials", job.Annotations[ImageAnnotation]),
		}},
	}}
	g.Expect(testClient.Status().Update(ctx, pod)).To(Succeed())
	return pod
}

// failImagePull plays the failed pull and the garbage collection of the pod after its Job is deleted.
func failImagePull(ctx context.Context, g *WithT, tc *testController, image testImage) {
	job := getSBOMJob(ctx, g, tc.namespace, image.key)
	g.Expect(job.Annotations[ImageAnnotation]).To(Equal(image.reference))
	pod := backoffPod(ctx, g, job)
	g.Expect(tc.Jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobImages(ctx, g, tc.namespace)).NotTo(ContainElement(image.reference))
	g.Expect(testClient.Delete(ctx, pod, client.GracePeriodSeconds(0))).To(Succeed())
	g.Expect(tc.Jobs.Sync(ctx)).To(Succeed())
}

// staleCache is a client whose lists of the Jobs and of the pods can be
// held back, as the cache of the controller is behind the API server.
type staleCache struct {
	client.Client

	// jobs is the list of Jobs that is given, when it is set.
	jobs *batchv1.JobList

	// pods is the list of pods that is given, when it is set.
	pods *corev1.PodList
}

// holdJobs keeps the Jobs of a namespace as they are now.
func (c *staleCache) holdJobs(ctx context.Context, g *WithT, namespace string) {
	c.jobs = &batchv1.JobList{}
	g.Expect(c.Client.List(ctx, c.jobs, client.InNamespace(namespace))).To(Succeed())
}

// holdPods keeps the pods of a namespace as they are now.
func (c *staleCache) holdPods(ctx context.Context, g *WithT, namespace string) {
	c.pods = &corev1.PodList{}
	g.Expect(c.Client.List(ctx, c.pods, client.InNamespace(namespace))).To(Succeed())
}

// List gives the lists that are held back, and reads the others.
func (c *staleCache) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	switch l := list.(type) {
	case *batchv1.JobList:
		if c.jobs != nil {
			c.jobs.DeepCopyInto(l)
			return nil
		}
	case *corev1.PodList:
		if c.pods != nil {
			c.pods.DeepCopyInto(l)
			return nil
		}
	}
	return c.Client.List(ctx, list, opts...)
}

// request asks for the SBOM of an image and expects the question to work.
func request(ctx context.Context, g *WithT, jobs *SBOMJobs, image testImage) sbomState {
	state, err := jobs.Request(ctx, image.key, image.reference)
	g.Expect(err).ToNot(HaveOccurred())
	return state
}

func TestSBOMJobs_QueuedRootReplacement(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	tc := newTestController(t)
	jobs := tc.Jobs
	image := newTestImages(1)[0]
	request(ctx, g, jobs, image)
	job := getSBOMJob(ctx, g, tc.namespace, image.key)
	jobs.Uploaded(job.UID)
	playJob(ctx, g, job, "complete")
	g.Expect(jobs.Sync(ctx)).To(Succeed())

	settings := jobs.currentOptions().sbomJobSettings
	settings.RunAsRoot = true
	jobs.setJobSettings(settings)
	_, queued := jobs.request(image.key, image.reference, true)
	g.Expect(queued).To(BeTrue(), "a non-root upload does not delay a root replacement")
	g.Expect(jobs.queue).To(ConsistOf(image.key))

	settings.RunAsRoot = false
	jobs.setJobSettings(settings)
	g.Expect(jobs.dispatch(ctx)).To(Succeed())
	g.Expect(jobs.queue).To(BeEmpty())
	g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty(), "only a root Job could improve the SBOM")
}

func TestSBOMJobs_QueuedPlatformLost(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	s := newScanTest(ctx, t, g)
	jobs := s.Jobs
	jobs.options.MaxJobs = 1
	images := newTestImages(3)
	images[2].key.Arch = "amd64"
	createNode(ctx, t, g, "linux", "amd64")
	obj := client.ObjectKeyFromObject(s.obj)
	jobs.SetImages(obj, requestsOf(images...))
	for _, image := range images {
		request(ctx, g, jobs, image)
	}
	g.Expect(jobImages(ctx, g, s.namespace)).To(ConsistOf(images[0].reference))
	g.Expect(jobs.queue).To(Equal([]scanner.ImageKey{images[1].key, images[2].key}))
	s.node.Status.NodeInfo.ContainerRuntimeVersion = "containerd://2.0"
	g.Expect(testClient.Status().Update(ctx, s.node)).To(Succeed())
	playJob(ctx, g, getSBOMJob(ctx, g, s.namespace, images[0].key), "oom")
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobImages(ctx, g, s.namespace)).To(ConsistOf(images[2].reference))
	g.Expect(jobs.queue).To(BeEmpty())
	g.Expect(jobs.jobChanges).To(Receive())
	g.Expect(jobs.requestsForJobChanges(ctx, struct{}{})).To(ConsistOf(HaveField("NamespacedName", obj)))
	list := []Image{{Reference: images[1].reference, OS: "linux", Arch: "arm64"}}
	status, err := s.ScannerMonitor.Status()
	g.Expect(err).NotTo(HaveOccurred())
	round, err := s.scanImages(ctx, list, status)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(round.Images).To(ConsistOf(HaveField("Reason", ReasonPlatformNotSupported)))
	g.Expect(round.RetryAfter).To(BeZero())

	s.node.Status.NodeInfo.ContainerRuntimeVersion = "containerd://2.1"
	g.Expect(testClient.Status().Update(ctx, s.node)).To(Succeed())
	playJob(ctx, g, getSBOMJob(ctx, g, s.namespace, images[2].key), "oom")
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	round, err = s.scanImages(ctx, list, status)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(round.PendingSBOM).To(Equal(1))
	g.Expect(jobImages(ctx, g, s.namespace)).To(ConsistOf(images[1].reference))
}

// At most MaxJobs Jobs exist at any time, and the images that wait get
// their Job in the order they asked for it: an image whose Job failed waits
// behind the images that asked while its delay ran, so no image starves.
func TestSBOMJobs_LimitAndOrder(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	tc := newTestController(t)
	jobs := tc.Jobs
	images := newTestImages(8)
	jobs.SetImages(types.NamespacedName{Namespace: "apps", Name: fluxcdv1.VulnerabilityScanName}, requestsOf(images...))

	// uploaded plays a Job that uploads its SBOM and completes.
	uploaded := func(image testImage) {
		tc.scanner.Upload(image.reference, testPlatform)
		playJob(ctx, g, getSBOMJob(ctx, g, tc.namespace, image.key), "complete")
		g.Expect(jobs.Sync(ctx)).To(Succeed())
	}

	// Six images ask for an SBOM: the first four get a Job.
	for _, image := range images[:6] {
		g.Expect(request(ctx, g, jobs, image)).To(Equal(sbomState{}))
	}
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(references(images[:4]...)))

	// Asking again changes nothing, for an image
	// that has a Job and for one that waits.
	for _, image := range images[:6] {
		g.Expect(request(ctx, g, jobs, image)).To(Equal(sbomState{}))
	}
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(references(images[:4]...)))

	// The Job of the second image completes. It is deleted, and the image
	// that waited longest gets its Job.
	uploaded(images[1])
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(references(images[0], images[2], images[3], images[4])))

	// The Job of the first image fails: the sixth image gets its Job, and
	// the first one waits for its delay.
	playJob(ctx, g, getSBOMJob(ctx, g, tc.namespace, images[0].key), "exit-1")
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(references(images[2], images[3], images[4], images[5])))
	state := request(ctx, g, jobs, images[0])
	g.Expect(state.Failure).ToNot(BeNil())
	g.Expect(state.Failure.Reason).To(Equal(ReasonUnknown))
	g.Expect(state.RetryAfter).To(Equal(time.Minute))

	// Two more images ask while that delay runs. When it has passed, the
	// first image asks again, and waits behind them.
	g.Expect(request(ctx, g, jobs, images[6])).To(Equal(sbomState{}))
	g.Expect(request(ctx, g, jobs, images[7])).To(Equal(sbomState{}))
	tc.clock.Advance(time.Minute)
	g.Expect(request(ctx, g, jobs, images[0])).To(Equal(sbomState{}))
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(references(images[2], images[3], images[4], images[5])))

	// The Jobs end one after the other, and the images of the queue get
	// theirs in their order.
	uploaded(images[2])
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(references(images[3], images[4], images[5], images[6])))
	uploaded(images[3])
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(references(images[4], images[5], images[6], images[7])))
	uploaded(images[4])
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(references(images[5], images[6], images[7], images[0])))
}

// The limit holds when the cache is behind the API server: a Job that was
// just created counts before the cache shows it, and a Job that ended is
// read once, however long the cache shows it.
func TestSBOMJobs_CacheBehind(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	tc := newTestController(t)
	jobs := tc.Jobs
	jobs.options.MaxJobs = 2
	cache := &staleCache{Client: testClient}
	jobs.Client = cache
	images := newTestImages(4)
	jobs.SetImages(types.NamespacedName{Namespace: "apps", Name: fluxcdv1.VulnerabilityScanName}, requestsOf(images...))

	// The cache shows no Job, before and after two are created.
	cache.holdJobs(ctx, g, tc.namespace)
	g.Expect(request(ctx, g, jobs, images[0])).To(Equal(sbomState{}))
	g.Expect(request(ctx, g, jobs, images[1])).To(Equal(sbomState{}))
	g.Expect(request(ctx, g, jobs, images[2])).To(Equal(sbomState{}))
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(references(images[:2]...)))

	// The cache shows the two Jobs, and the first one fails.
	cache.jobs = nil
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	playJob(ctx, g, getSBOMJob(ctx, g, tc.namespace, images[0].key), "exit-1")
	cache.holdJobs(ctx, g, tc.namespace)

	// Its end is read, the Job is deleted and the third image gets its
	// Job. The cache keeps showing the failed Job, and neither that Job
	// nor the new one: the failure is not counted again, and the fourth
	// image gets no Job.
	for range 3 {
		g.Expect(jobs.Sync(ctx)).To(Succeed())
		g.Expect(request(ctx, g, jobs, images[3])).To(Equal(sbomState{}))
	}
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(references(images[1], images[2])))
	state := request(ctx, g, jobs, images[0])
	g.Expect(state.Failure).ToNot(BeNil())
	g.Expect(state.RetryAfter).To(Equal(time.Minute))

	// The cache catches up, and nothing changes.
	cache.jobs = nil
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(references(images[1], images[2])))
	g.Expect(request(ctx, g, jobs, images[0]).RetryAfter).To(Equal(time.Minute))
}

// The events of a Job and of its pod do not come in order: a Job that
// failed for its pod can be seen before the end of the pod, and before the
// pod itself. The pod is then read from the API server, and it is gone only
// when the API server says so.
func TestSBOMJobs_PodBehind(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	tc := newTestController(t)
	jobs := tc.Jobs
	cache := &staleCache{Client: testClient}
	jobs.Client = cache
	images := newTestImages(3)

	// The cache shows the pod of the first image as it ran, and no pod
	// for the two other images.
	for _, image := range images {
		g.Expect(request(ctx, g, jobs, image)).To(Equal(sbomState{}))
	}
	job := getSBOMJob(ctx, g, tc.namespace, images[0].key)
	pod := playJob(ctx, g, job, "running")
	cache.holdPods(ctx, g, tc.namespace)

	// The container is killed for its memory, and the Job fails.
	oom := loadJobFixture(g, "oom")
	pod.Status = measuredPodStatus(oom, pod)
	g.Expect(testClient.Status().Update(ctx, pod)).To(Succeed())
	started := job.Status.StartTime
	job.Status = oom.Job
	job.Status.StartTime = started
	g.Expect(testClient.Status().Update(ctx, job)).To(Succeed())

	// The pod of the second image is evicted for its temp directory,
	// and the pod of the third one is gone.
	playJob(ctx, g, getSBOMJob(ctx, g, tc.namespace, images[1].key), "tempdir")
	playJob(ctx, g, getSBOMJob(ctx, g, tc.namespace, images[2].key), "pod-gone")

	g.Expect(jobs.Sync(ctx)).To(Succeed())
	state := request(ctx, g, jobs, images[0])
	g.Expect(state.Failure.Reason).To(Equal(ReasonOutOfMemory))

	// The eviction is visible even while the pod is missing from the cache.
	state = request(ctx, g, jobs, images[1])
	g.Expect(state.Failure.Reason).To(Equal(ReasonTempDirFull))
	g.Expect(state.Failure.Message).To(Equal("SBOM job was evicted because its temp directory is full"))
	g.Expect(state.RetryAfter).To(Equal(time.Hour))

	// A pod that the API server does not have is gone.
	state = request(ctx, g, jobs, images[2])
	g.Expect(state.Failure).To(Equal(&imageFailure{
		Reason:  ReasonInterrupted,
		Message: "SBOM job was interrupted",
		Detail:  "the pod of the job is gone",
	}))
	g.Expect(state.RetryAfter).To(Equal(time.Minute))
}

// Sync records the failure and retry delay from the Job and pod statuses,
// then deletes the Job.
func TestSBOMJobs_Failures(t *testing.T) {
	tests := []struct {
		// fixture is the name of the measured statuses.
		fixture string
		// change is made to the status of the pod.
		change     func(g *WithT) func(status *corev1.PodStatus)
		wantReason string
		// wantDetail is what the log says, with the words of the Job and
		// of the kubelet. The message is the sentence of the reason.
		wantDetail string
		wantDelay  time.Duration
	}{
		{
			fixture:    "oom",
			wantReason: ReasonOutOfMemory,
			wantDetail: "the container was killed with exit code 137",
			wantDelay:  time.Hour,
		},
		{
			fixture: "exit-code",
			change: func(g *WithT) func(status *corev1.PodStatus) {
				return exitWith(g, scanner.ExitImageNotReadable, "open /image/lib/apk/db/installed: permission denied")
			},
			wantReason: "ImageNotReadable",
			wantDetail: "open /image/lib/apk/db/installed: permission denied",
			wantDelay:  time.Hour,
		},
		{
			fixture:    "job-deadline",
			wantReason: ReasonJobDeadlineExceeded,
			wantDetail: "the job passed its deadline",
			wantDelay:  time.Minute,
		},
		{
			fixture:    "drain",
			wantReason: ReasonInterrupted,
			wantDetail: "Eviction API: evicting",
			wantDelay:  time.Minute,
		},
		{
			fixture:    "pod-gone",
			wantReason: ReasonInterrupted,
			wantDetail: "the pod of the job is gone",
			wantDelay:  time.Minute,
		},
	}

	tc := newTestController(t)
	jobs := tc.Jobs
	jobs.options.MaxJobs = len(tests)
	images := newTestImages(len(tests))

	for i, tt := range tests {
		t.Run(fmt.Sprintf("%s %s", tt.fixture, tt.wantReason), func(t *testing.T) {
			g := NewWithT(t)
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()

			image := images[i]
			g.Expect(request(ctx, g, jobs, image)).To(Equal(sbomState{}))
			job := getSBOMJob(ctx, g, tc.namespace, image.key)
			var changes []func(status *corev1.PodStatus)
			if tt.change != nil {
				changes = append(changes, tt.change(g))
			}
			playJob(ctx, g, job, tt.fixture, changes...)

			g.Expect(jobs.Sync(ctx)).To(Succeed())
			g.Expect(request(ctx, g, jobs, image)).To(Equal(sbomState{
				Failure: &imageFailure{
					Reason:  tt.wantReason,
					Message: failureMessages[tt.wantReason],
					Detail:  tt.wantDetail,
				},
				RetryAfter: tt.wantDelay,
			}))
			err := testClient.Get(ctx, client.ObjectKeyFromObject(job), job)
			g.Expect(client.IgnoreNotFound(err)).To(Succeed())
			g.Expect(err).To(HaveOccurred())
		})
	}
}

// The delay before the next Job of an image doubles with every Job that
// fails, and starts again once the image is scanned.
func TestSBOMJobs_RetryDelays(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	tc := newTestController(t)
	jobs := tc.Jobs
	image := newTestImages(1)[0]

	fail := func() sbomState {
		failImagePull(ctx, g, tc, image)
		g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())
		return request(ctx, g, jobs, image)
	}

	for _, delay := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute} {
		g.Expect(request(ctx, g, jobs, image)).To(Equal(sbomState{}))
		state := fail()
		g.Expect(state.Failure).To(Equal(&imageFailure{
			Reason:  ReasonImagePullFailed,
			Message: "node could not pull the image",
			Detail:  fmt.Sprintf("Back-off pulling image %q: pull access denied: no basic auth credentials", image.reference),
		}))
		g.Expect(state.RetryAfter).To(Equal(delay))

		// No Job is started before the delay has passed.
		tc.clock.Advance(delay - time.Second)
		g.Expect(request(ctx, g, jobs, image).RetryAfter).To(Equal(time.Second))
		g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())
		tc.clock.Advance(time.Second)
	}

	g.Expect(request(ctx, g, jobs, image)).To(Equal(sbomState{}))
	settings := jobs.currentOptions().sbomJobSettings
	settings.Deadline += time.Minute
	jobs.setJobSettings(settings)
	g.Expect(fail().RetryAfter).To(Equal(minRetryDelay))
	tc.clock.Advance(minRetryDelay)
	g.Expect(request(ctx, g, jobs, image)).To(Equal(sbomState{}))
	g.Expect(fail().RetryAfter).To(Equal(16 * time.Minute))

	jobs.Scanned(image.key)
	g.Expect(request(ctx, g, jobs, image)).To(Equal(sbomState{}))
	g.Expect(fail().RetryAfter).To(Equal(time.Minute))
}

// A controller that starts finds the Jobs of the one before it: those that
// run keep their place, those that ended are read, and an image that failed
// before is tried again at once. Jobs with invalid or mismatched image keys
// are left alone.
func TestSBOMJobs_Adoption(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	tc := newTestController(t)
	images := newTestImages(8)
	obj := types.NamespacedName{Namespace: "apps", Name: fluxcdv1.VulnerabilityScanName}
	tc.Jobs.SetImages(obj, requestsOf(images...))

	// The first controller starts four Jobs. One fails and is read, one
	// fails and one completes with no time left to read them, and one
	// runs. A fifth image waits.
	for _, image := range images[:5] {
		g.Expect(request(ctx, g, tc.Jobs, image)).To(Equal(sbomState{}))
	}
	playJob(ctx, g, getSBOMJob(ctx, g, tc.namespace, images[0].key), "oom")
	g.Expect(tc.Jobs.Sync(ctx)).To(Succeed())
	g.Expect(request(ctx, g, tc.Jobs, images[0]).RetryAfter).To(Equal(time.Hour))
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(references(images[1:5]...)))
	playJob(ctx, g, getSBOMJob(ctx, g, tc.namespace, images[1].key), "oom")
	tc.scanner.Upload(images[2].reference, testPlatform)
	playJob(ctx, g, getSBOMJob(ctx, g, tc.namespace, images[2].key), "complete")
	schedule := func(image testImage) *corev1.Pod {
		pod := testJobPod(getSBOMJob(ctx, g, tc.namespace, image.key))
		pod.Spec.NodeName = "scanner-node"
		g.Expect(testClient.Create(ctx, pod)).To(Succeed())
		return pod
	}
	pod := schedule(images[3])
	schedule(images[4])

	// Neither a Job missing its annotations nor one with the wrong name
	// takes a place, even though both have the labels of an SBOM Job.
	other := newSBOMJob(tc.Jobs.options, images[7].key, images[7].reference, testScannerImage)
	unannotated := other.DeepCopy()
	unannotated.Annotations = nil
	g.Expect(testClient.Create(ctx, unannotated)).To(Succeed())
	other.Name = "flux-scanner-sbom-other"
	g.Expect(testClient.Create(ctx, other)).To(Succeed())

	// The second controller knows nothing.
	cache := &staleCache{Client: testClient, pods: &corev1.PodList{}}
	jobs := NewSBOMJobs(cache, testClient, tc.scanner.Client, tc.ScannerMonitor, tc.Jobs.options)
	jobs.now = tc.clock.Now
	jobs.SetImages(obj, requestsOf(images...))
	g.Expect(jobs.Sync(ctx)).To(Succeed())

	// The Jobs that ended are deleted, and the two that run are left.
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(images[3].reference, images[4].reference, images[7].reference, ""))

	// The image that failed before the restart is tried again at once,
	// and so is one more image: four Jobs run. The image whose failed Job
	// was read after the restart waits for its delay, and the next image
	// waits for its turn.
	g.Expect(jobs.checkCluster(ctx, testDiscovery)).To(Succeed())
	g.Expect(request(ctx, g, jobs, images[0])).To(Equal(sbomState{}))
	state := request(ctx, g, jobs, images[1])
	g.Expect(state.Failure).ToNot(BeNil())
	g.Expect(state.Failure.Reason).To(Equal(ReasonOutOfMemory))
	g.Expect(state.RetryAfter).To(Equal(time.Hour))
	g.Expect(request(ctx, g, jobs, images[5])).To(Equal(sbomState{}))
	g.Expect(request(ctx, g, jobs, images[6])).To(Equal(sbomState{}))
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(
		images[3].reference, images[4].reference, images[0].reference, images[5].reference, images[7].reference, ""))

	// The second controller deletes the first controller's failed Job,
	// but leaves the failed Job with the wrong name alone.
	g.Expect(jobs.Objects(images[3].key)).To(Equal([]types.NamespacedName{obj}))
	job := getSBOMJob(ctx, g, tc.namespace, images[3].key)
	failed := loadJobFixture(g, "exit-1")
	pod.Status = measuredPodStatus(failed, pod)
	g.Expect(testClient.Status().Update(ctx, pod)).To(Succeed())
	job.Status = failed.Job
	g.Expect(testClient.Status().Update(ctx, job)).To(Succeed())
	playJob(ctx, g, other, "exit-1")
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(request(ctx, g, jobs, images[3]).RetryAfter).To(Equal(time.Minute))
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(
		images[4].reference, images[0].reference, images[5].reference, images[6].reference, images[7].reference, ""))
}

func TestSBOMJobs_EarlyDelete(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	tc := newTestController(t)
	jobs := tc.Jobs
	jobs.options.MaxJobs = 1
	images := newTestImages(2)
	request(ctx, g, jobs, images[0])
	request(ctx, g, jobs, images[1])
	job := getSBOMJob(ctx, g, tc.namespace, images[0].key)
	pod := backoffPod(ctx, g, job)
	c, err := client.NewWithWatch(testEnv.Config, client.Options{Scheme: tc.Scheme})
	g.Expect(err).NotTo(HaveOccurred())
	unlocked := func() {
		g.Expect(jobs.mu.TryLock()).To(BeTrue(), "the SBOM Jobs lock was held across an API call")
		jobs.mu.Unlock()
	}
	deleteErr := errors.New("delete failed")
	deletes := 0
	jobs.Client = interceptor.NewClient(c, interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			unlocked()
			return c.List(ctx, list, opts...)
		},
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			unlocked()
			return c.Get(ctx, key, obj, opts...)
		},
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			unlocked()
			g.Expect(jobs.recorded).To(HaveKey(job.UID))
			img := jobs.images[images[0].key]
			g.Expect(img.failure).To(BeNil())
			g.Expect(img.pulls[images[0].reference].failures).To(Equal(1))
			g.Expect(img.pulls[images[0].reference].failure.Reason).To(Equal(ReasonImagePullFailed))
			g.Expect((&client.DeleteOptions{}).ApplyOptions(opts).Preconditions.UID).To(HaveValue(Equal(job.UID)))
			deletes++
			if deletes == 1 {
				return deleteErr
			}
			return c.Delete(ctx, obj, opts...)
		},
	})
	jobs.APIReader = jobs.Client
	g.Expect(jobs.Sync(ctx)).To(MatchError(deleteErr))
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(deletes).To(Equal(2))
	pod.Status.Phase = corev1.PodFailed
	g.Expect(testClient.Status().Update(ctx, pod)).To(Succeed())
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())
	pod.Finalizers = []string{kubeletFinalizer}
	g.Expect(testClient.Update(ctx, pod)).To(Succeed())
	g.Expect(testClient.Delete(ctx, pod, client.GracePeriodSeconds(0))).To(Succeed())
	g.Expect(testClient.Get(ctx, client.ObjectKeyFromObject(pod), pod)).To(Succeed())
	g.Expect(pod.DeletionTimestamp.IsZero()).To(BeFalse())
	tc.clock.Advance(pod.DeletionTimestamp.Add(podGoneGrace).Sub(tc.clock.Now()))
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())
	tc.clock.Advance(time.Second)
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(images[1].reference))
	g.Expect(testClient.Get(ctx, client.ObjectKeyFromObject(pod), pod)).To(Succeed())
}

func TestSBOMJobs_EarlyEndBeforeCache(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	tc := newTestController(t)
	jobs := tc.Jobs
	cache := &staleCache{Client: testClient, jobs: &batchv1.JobList{}}
	jobs.Client = cache
	clock := clocktesting.NewFakeClock(time.Now())
	jobs.schedulingClock = clock
	image := newTestImages(1)[0]
	request(ctx, g, jobs, image)
	job := getSBOMJob(ctx, g, tc.namespace, image.key)
	pod := testJobPod(job)
	g.Expect(testClient.Create(ctx, pod)).To(Succeed())
	pod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodScheduled, Status: corev1.ConditionFalse}}
	g.Expect(testClient.Status().Update(ctx, pod)).To(Succeed())
	clock.SetTime(job.CreationTimestamp.Add(schedulingTimeout))
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobs.recorded).To(HaveKey(job.UID))

	cache.jobs.Items = []batchv1.Job{*job}
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(request(ctx, g, jobs, image).Failure).To(HaveField("Reason", ReasonUnschedulable))
	cache.jobs = nil
	g.Expect(testClient.Delete(ctx, pod)).To(Succeed())
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobs.recorded).NotTo(HaveKey(job.UID))
	g.Expect(jobs.images[image.key].failures).To(Equal(1))
	tc.clock.Advance(minRetryDelay)
	request(ctx, g, jobs, image)
	g.Expect(getSBOMJob(ctx, g, tc.namespace, image.key).UID).NotTo(Equal(job.UID))
}

func TestSBOMJobs_SchedulingTimerBeforeCache(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	tc := newTestController(t)
	jobs := tc.Jobs
	image := newTestImages(1)[0]
	scan := types.NamespacedName{Namespace: "apps", Name: fluxcdv1.VulnerabilityScanName}
	jobs.SetImages(scan, requestsOf(image))
	cache := &staleCache{Client: testClient}
	cache.holdJobs(ctx, g, tc.namespace)
	jobs.Client = cache
	old := newSBOMJob(jobs.options, image.key, image.reference, testScannerImage)
	g.Expect(testClient.Create(ctx, old)).To(Succeed())
	clock := clocktesting.NewFakeClock(old.CreationTimestamp.Add(40 * time.Second))
	jobs.schedulingClock = clock
	request(ctx, g, jobs, image)
	clock.Step(20 * time.Second)
	g.Expect(jobs.jobChanges).To(Receive())
	g.Expect(jobs.requestsForJobChanges(ctx, struct{}{})).To(ConsistOf(HaveField("NamespacedName", scan)))

	c, err := client.NewWithWatch(testEnv.Config, client.Options{Scheme: tc.Scheme})
	g.Expect(err).NotTo(HaveOccurred())
	deleteErr := errors.New("delete failed")
	cache.Client = interceptor.NewClient(c, interceptor.Funcs{
		Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error { return deleteErr },
	})
	g.Expect(jobs.Sync(ctx)).To(MatchError(deleteErr))
	g.Expect(jobs.images[image.key].failure.Reason).To(Equal(ReasonUnschedulable))
	g.Expect(jobs.jobs).To(HaveKey(old.Name))

	// The retry races with an external replacement of the Job under the same name.
	g.Expect(testClient.Delete(ctx, old, client.PropagationPolicy(metav1.DeletePropagationBackground))).To(Succeed())
	replacement := newSBOMJob(jobs.options, image.key, image.reference, testScannerImage)
	g.Expect(testClient.Create(ctx, replacement)).To(Succeed())
	cache.Client = testClient
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobs.images[image.key].failures).To(Equal(1))
	g.Expect(jobs.jobs).NotTo(HaveKey(old.Name))
	g.Expect(getSBOMJob(ctx, g, tc.namespace, image.key).UID).To(Equal(replacement.UID))
}

func TestSBOMJobs_EarlyFailureOvertaken(t *testing.T) {
	for _, outcome := range []string{"upload", "complete", "deadline", "replacement pod"} {
		t.Run(outcome, func(t *testing.T) {
			ctx, g := t.Context(), NewWithT(t)
			tc := newTestController(t)
			jobs := tc.Jobs
			image := newTestImages(1)[0]
			request(ctx, g, jobs, image)
			job := getSBOMJob(ctx, g, tc.namespace, image.key)
			old := backoffPod(ctx, g, job)
			cache := &staleCache{Client: testClient}
			cache.holdJobs(ctx, g, tc.namespace)
			cache.holdPods(ctx, g, tc.namespace)
			jobs.Client = cache
			switch outcome {
			case "upload":
				jobs.Uploaded(job.UID)
			case "complete":
				tc.scanner.Upload(image.reference, testPlatform)
				job.Status = loadJobFixture(g, "complete").Job
				g.Expect(testClient.Status().Update(ctx, job)).To(Succeed())
			case "deadline":
				job.Status = loadJobFixture(g, "job-deadline").Job
				g.Expect(testClient.Status().Update(ctx, job)).To(Succeed())
			case "replacement pod":
				old.Finalizers = []string{kubeletFinalizer}
				g.Expect(testClient.Update(ctx, old)).To(Succeed())
				g.Expect(testClient.Delete(ctx, old)).To(Succeed())
				playJob(ctx, g, job, "running")
			}
			g.Expect(jobs.Sync(ctx)).To(Succeed())
			img := jobs.images[image.key]
			g.Expect(img.pulls).To(BeEmpty())
			switch outcome {
			case "deadline":
				g.Expect(img.failure.Reason).To(Equal(ReasonJobDeadlineExceeded))
			case "complete":
				g.Expect(img.retryAt).To(Equal(tc.clock.Now().Add(uploadedDelay)))
			default:
				g.Expect(getSBOMJob(ctx, g, tc.namespace, image.key).UID).To(Equal(job.UID))
				g.Expect(img.failure).To(BeNil())
			}
		})
	}
}

func TestSBOMJobs_TerminatingPodAfterSchedulingDeadline(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	tc := newTestController(t)
	jobs := tc.Jobs
	clock := clocktesting.NewFakeClock(time.Now())
	jobs.schedulingClock = clock
	image := newTestImages(1)[0]
	request(ctx, g, jobs, image)
	job := getSBOMJob(ctx, g, tc.namespace, image.key)
	pod := testJobPod(job)
	pod.Spec.NodeName = tc.node.Name
	pod.Finalizers = []string{kubeletFinalizer}
	g.Expect(testClient.Create(ctx, pod)).To(Succeed())
	pod.Status.Phase = corev1.PodRunning
	g.Expect(testClient.Status().Update(ctx, pod)).To(Succeed())
	g.Expect(testClient.Delete(ctx, pod, client.GracePeriodSeconds(0))).To(Succeed())
	clock.SetTime(job.CreationTimestamp.Add(schedulingTimeout + time.Second))

	// Only the API server has seen the terminating pod.
	cache := &staleCache{Client: testClient, pods: &corev1.PodList{}}
	jobs.Client = cache
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(getSBOMJob(ctx, g, tc.namespace, image.key).UID).To(Equal(job.UID))

	// The cache still shows the terminating pod when the kubelet finishes.
	cache.holdPods(ctx, g, tc.namespace)
	endPod(ctx, g, pod)
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(getSBOMJob(ctx, g, tc.namespace, image.key).UID).To(Equal(job.UID))
	job.Status = loadJobFixture(g, "drain").Job
	g.Expect(testClient.Status().Update(ctx, job)).To(Succeed())
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(request(ctx, g, jobs, image).Failure).To(HaveField("Reason", ReasonInterrupted))
}

func TestSBOMJobs_AdoptSchedulingDeadline(t *testing.T) {
	for _, tt := range []struct {
		name      string
		age       time.Duration
		pod, bind bool
	}{
		{"older than a minute", 70 * time.Second, true, false},
		{"no pod at the minute", 20 * time.Second, false, false},
		{"still unscheduled", 20 * time.Second, true, false},
		{"bound at 59 seconds", 20 * time.Second, true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, g := t.Context(), NewWithT(t)
			tc := newTestController(t)
			jobs := tc.Jobs
			image := newTestImages(1)[0]
			mirror := testImage{key: image.key, reference: "mirror/app@" + image.key.Digest}
			obj := types.NamespacedName{Namespace: "apps", Name: fluxcdv1.VulnerabilityScanName}
			jobs.SetImages(obj, requestsOf(image, mirror))
			job := newSBOMJob(jobs.options, image.key, image.reference, testScannerImage)
			g.Expect(testClient.Create(ctx, job)).To(Succeed())
			var pod *corev1.Pod
			if tt.pod {
				pod = testJobPod(job)
				g.Expect(testClient.Create(ctx, pod)).To(Succeed())
				pod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodScheduled, Status: corev1.ConditionFalse}}
				g.Expect(testClient.Status().Update(ctx, pod)).To(Succeed())
			}
			clock := clocktesting.NewFakeClock(job.CreationTimestamp.Add(tt.age))
			jobs.schedulingClock = clock
			g.Expect(jobs.Sync(ctx)).To(Succeed())
			if tt.age < time.Minute {
				clock.Step(time.Minute - tt.age - time.Second)
				g.Expect(jobs.jobChanges).NotTo(Receive())
				g.Expect(jobs.Sync(ctx)).To(Succeed())
				g.Expect(getSBOMJob(ctx, g, tc.namespace, image.key).UID).To(Equal(job.UID))
				if tt.bind {
					binding := &corev1.Binding{Name: pod.Name, Namespace: pod.Namespace,
						Target: corev1.ObjectReference{Kind: "Node", Name: tc.node.Name}}
					g.Expect(testClient.SubResource("binding").Create(ctx, pod, binding)).To(Succeed())
				}
				clock.Step(time.Second)
				g.Expect(jobs.jobChanges).To(Receive())
				g.Expect(jobs.requestsForJobChanges(ctx, struct{}{})).To(ConsistOf(HaveField("NamespacedName", obj)))
				g.Expect(jobs.Sync(ctx)).To(Succeed())
			}
			if tt.bind {
				g.Expect(getSBOMJob(ctx, g, tc.namespace, image.key).UID).To(Equal(job.UID))
				return
			}
			g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())
			var detail string
			if !tt.pod {
				detail = "the Job has no pod; its events say why"
			}
			for _, ref := range []testImage{image, mirror} {
				state := request(ctx, g, jobs, ref)
				g.Expect(state.Failure).To(Equal(&imageFailure{Reason: ReasonUnschedulable, Message: "no node can run the SBOM job", Detail: detail}))
				g.Expect(state.RetryAfter).To(Equal(time.Minute))
			}
		})
	}
}

// A Job that completes has uploaded the SBOM of its image, which the
// scanner is asked for. The image gets no other Job for an hour.
func TestSBOMJobs_Completed(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	tc := newTestController(t)
	jobs := tc.Jobs
	images := newTestImages(3)

	// The scanner has the SBOM.
	g.Expect(request(ctx, g, jobs, images[0])).To(Equal(sbomState{}))
	tc.scanner.Upload(images[0].reference, testPlatform)
	playJob(ctx, g, getSBOMJob(ctx, g, tc.namespace, images[0].key), "complete")
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())

	// An image that still asks, as one does whose new SBOM is not scanned
	// yet, gets no Job and is not failed.
	g.Expect(request(ctx, g, jobs, images[0])).To(Equal(sbomState{}))
	tc.clock.Advance(time.Hour - time.Second)
	g.Expect(request(ctx, g, jobs, images[0])).To(Equal(sbomState{}))
	g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())
	tc.clock.Advance(time.Second)
	g.Expect(request(ctx, g, jobs, images[0])).To(Equal(sbomState{}))
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(images[0].reference))

	// The scanner has no SBOM: the Job failed.
	g.Expect(request(ctx, g, jobs, images[1])).To(Equal(sbomState{}))
	playJob(ctx, g, getSBOMJob(ctx, g, tc.namespace, images[1].key), "complete")
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(request(ctx, g, jobs, images[1])).To(Equal(sbomState{
		Failure: &imageFailure{
			Reason:  ReasonSBOMNotUploaded,
			Message: "SBOM job completed and the scanner has no SBOM of the image",
			Detail:  "the job completed",
		},
		RetryAfter: time.Minute,
	}))

	// The scanner does not answer: the Job is left, and read when the
	// scanner answers again.
	g.Expect(request(ctx, g, jobs, images[2])).To(Equal(sbomState{}))
	playJob(ctx, g, getSBOMJob(ctx, g, tc.namespace, images[2].key), "complete")
	working := jobs.Scanner
	unreachable, err := scannerclient.New("http://127.0.0.1:1", nil)
	g.Expect(err).ToNot(HaveOccurred())
	jobs.Scanner = unreachable
	var log bytes.Buffer
	jobs.log = debugLogger(&log)
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(readLog(t, &log)).To(ContainElement(SatisfyAll(
		HaveKeyWithValue("msg", "Failed to ask the scanner for the SBOM of a completed job"),
		HaveKeyWithValue("level", "debug"), HaveKey("error"), HaveKeyWithValue("job", sbomJobName(images[2].key)))))
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(images[0].reference, images[2].reference))
	g.Expect(request(ctx, g, jobs, images[2])).To(Equal(sbomState{}))

	jobs.Scanner = working
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(images[0].reference))
	g.Expect(request(ctx, g, jobs, images[2]).Failure.Reason).To(Equal(ReasonSBOMNotUploaded))
}

// A Job that is gone before it ended is an interruption, whether the
// cache had shown it or not, and so is a Job that is being deleted.
func TestSBOMJobs_Gone(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	tc := newTestController(t)
	jobs := tc.Jobs
	images := newTestImages(3)

	// One Job is seen and one is not, and both are deleted.
	g.Expect(request(ctx, g, jobs, images[0])).To(Equal(sbomState{}))
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(request(ctx, g, jobs, images[1])).To(Equal(sbomState{}))
	for _, image := range images[:2] {
		g.Expect(testClient.Delete(ctx, getSBOMJob(ctx, g, tc.namespace, image.key),
			client.PropagationPolicy(metav1.DeletePropagationBackground))).To(Succeed())
	}
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	for _, image := range images[:2] {
		g.Expect(request(ctx, g, jobs, image)).To(Equal(sbomState{
			Failure: &imageFailure{
				Reason:  ReasonInterrupted,
				Message: "SBOM job was interrupted",
				Detail:  "the job is gone",
			},
			RetryAfter: time.Minute,
		}))
	}

	// A Job is deleted with its pods first, and stays until they are gone.
	g.Expect(request(ctx, g, jobs, images[2])).To(Equal(sbomState{}))
	job := getSBOMJob(ctx, g, tc.namespace, images[2].key)
	pod := playJob(ctx, g, job, "running")
	g.Expect(testClient.Delete(ctx, job, client.PropagationPolicy(metav1.DeletePropagationForeground))).To(Succeed())
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(request(ctx, g, jobs, images[2])).To(Equal(sbomState{
		Failure: &imageFailure{
			Reason:  ReasonInterrupted,
			Message: "SBOM job was interrupted",
			Detail:  "the job was deleted",
		},
		RetryAfter: time.Minute,
	}))

	// The next Job of the image has the name of the one that is being
	// deleted: the image waits until that one is gone.
	tc.clock.Advance(time.Minute)
	g.Expect(request(ctx, g, jobs, images[2])).To(Equal(sbomState{}))
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(testClient.Get(ctx, client.ObjectKeyFromObject(job), job)).To(Succeed())
	g.Expect(job.DeletionTimestamp.IsZero()).To(BeFalse())
	deleting := job.UID

	// The Job is gone and its pod is not: the image still waits, as its
	// next Job would run next to that pod.
	job.Finalizers = nil
	g.Expect(testClient.Update(ctx, job)).To(Succeed())
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())
	g.Expect(request(ctx, g, jobs, images[2])).To(Equal(sbomState{}))

	g.Expect(testClient.Delete(ctx, pod)).To(Succeed())
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	job = getSBOMJob(ctx, g, tc.namespace, images[2].key)
	g.Expect(job.UID).ToNot(Equal(deleting))
	g.Expect(job.DeletionTimestamp.IsZero()).To(BeTrue())
	g.Expect(request(ctx, g, jobs, images[2])).To(Equal(sbomState{}))
}

// An image that no VulnerabilityScan runs any more leaves the queue, and
// the Job of an image tells which VulnerabilityScans run it.
func TestSBOMJobs_SetImages(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	tc := newTestController(t)
	jobs := tc.Jobs
	jobs.options.MaxJobs = 1
	images := newTestImages(3)
	apps := types.NamespacedName{Namespace: "apps", Name: fluxcdv1.VulnerabilityScanName}
	infra := types.NamespacedName{Namespace: "infra", Name: fluxcdv1.VulnerabilityScanName}

	jobs.SetImages(infra, requestsOf(images[0], images[1]))
	jobs.SetImages(apps, requestsOf(images[0], images[2]))
	g.Expect(jobs.Objects(images[0].key)).To(Equal([]types.NamespacedName{apps, infra}))
	g.Expect(jobs.Objects(images[1].key)).To(Equal([]types.NamespacedName{infra}))
	g.Expect(jobs.Objects(images[2].key)).To(Equal([]types.NamespacedName{apps}))
	g.Expect(jobs.Objects(testImageKey(valkeyDigest))).To(BeEmpty())

	for _, image := range images {
		g.Expect(request(ctx, g, jobs, image)).To(Equal(sbomState{}))
	}
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(images[0].reference))

	// The pods of the second image are gone, and the VulnerabilityScan of
	// the other namespace is deleted: the first image is still run, the
	// second one is not, and the third one neither.
	jobs.SetImages(infra, requestsOf(images[0]))
	jobs.SetImages(apps, nil)
	g.Expect(jobs.Objects(images[0].key)).To(Equal([]types.NamespacedName{infra}))
	g.Expect(jobs.Objects(images[1].key)).To(BeEmpty())
	g.Expect(jobs.Objects(images[2].key)).To(BeEmpty())

	tc.scanner.Upload(images[0].reference, testPlatform)
	playJob(ctx, g, getSBOMJob(ctx, g, tc.namespace, images[0].key), "complete")
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())

	// A Job that runs for an image that nothing runs any more is left to
	// end, and what is known of the image is dropped after it.
	g.Expect(request(ctx, g, jobs, images[1])).To(Equal(sbomState{}))
	jobs.SetImages(infra, nil)
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(images[1].reference))
	playJob(ctx, g, getSBOMJob(ctx, g, tc.namespace, images[1].key), "exit-1")
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobs.images).To(HaveKey(images[1].key))
	tc.clock.Advance(time.Hour)
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobs.images).To(BeEmpty())
}

// No Job is started while the scanner cannot scan: the images wait, and
// get their Jobs when the scanner is ready.
func TestSBOMJobs_ScannerNotReady(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	tc := newTestController(t, fake.WithoutDatabase())
	jobs := tc.Jobs
	images := newTestImages(2)

	g.Expect(tc.ScannerMonitor.Ready()).To(BeFalse())
	for _, image := range images {
		g.Expect(request(ctx, g, jobs, image)).To(Equal(sbomState{}))
	}
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())

	g.Expect(tc.scanner.Engine.PublishDatabase(fake.DefaultDatabaseBuild, tc.scanner.Clock.Now(), fake.DefaultAdvisories()...)).To(Succeed())
	tc.scanner.Update()
	tc.ScannerMonitor.Poll(ctx)
	g.Expect(tc.ScannerMonitor.Ready()).To(BeTrue())
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(references(images...)))
}

// A Job that ended keeps its place until its pod has ended or is gone: a
// Job fails for its deadline, for a drain or for a node that is lost while
// its pod still runs, and the next Job would run next to that pod, with its
// memory and its temp directory.
func TestSBOMJobs_PlaceHeld(t *testing.T) {
	tests := []struct {
		name string
		// fixture is a measurement in which the Job has failed and its
		// pod runs, with a deletion timestamp.
		fixture string
		// end is what gives the place back.
		end func(ctx context.Context, g *WithT, tc *testController, pod *corev1.Pod)
	}{
		{
			name:    "the pod is gone",
			fixture: "drain",
			end: func(ctx context.Context, g *WithT, _ *testController, pod *corev1.Pod) {
				endPod(ctx, g, pod)
			},
		},
		{
			name:    "the pod has failed",
			fixture: "job-deadline",
			end: func(ctx context.Context, g *WithT, _ *testController, pod *corev1.Pod) {
				g.Expect(testClient.Get(ctx, client.ObjectKeyFromObject(pod), pod)).To(Succeed())
				pod.Status.Phase = corev1.PodFailed
				g.Expect(testClient.Status().Update(ctx, pod)).To(Succeed())
			},
		},
		{
			name:    "the pod is still there a minute after its deletion was due, as on a node that is lost",
			fixture: "node-lost",
			end: func(ctx context.Context, g *WithT, tc *testController, pod *corev1.Pod) {
				g.Expect(testClient.Get(ctx, client.ObjectKeyFromObject(pod), pod)).To(Succeed())
				due := pod.DeletionTimestamp.Sub(tc.clock.Now())
				tc.clock.Advance(due + podGoneGrace)
				g.Expect(tc.Jobs.Sync(ctx)).To(Succeed())
				g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())
				tc.clock.Advance(time.Second)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()

			tc := newTestController(t)
			jobs := tc.Jobs
			jobs.options.MaxJobs = 1
			images := newTestImages(2)
			obj := types.NamespacedName{Namespace: "apps", Name: fluxcdv1.VulnerabilityScanName}
			jobs.SetImages(obj, requestsOf(images...))
			g.Expect(jobs.objectsForJobPod(nil)).To(BeEmpty())

			g.Expect(request(ctx, g, jobs, images[0])).To(Equal(sbomState{}))
			g.Expect(request(ctx, g, jobs, images[1])).To(Equal(sbomState{}))
			g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(images[0].reference))
			g.Expect(jobs.objectsForJobPod(nil)).To(Equal([]types.NamespacedName{obj}))

			// The Job has failed, and its pod runs.
			job := getSBOMJob(ctx, g, tc.namespace, images[0].key)
			pod := playJob(ctx, g, job, tt.fixture)
			g.Expect(pod.Status.Phase).To(Equal(corev1.PodRunning))
			g.Expect(pod.DeletionTimestamp.IsZero()).To(BeFalse())

			// The failure is read and the Job is deleted, and the next
			// image gets no Job, however often it is looked at.
			for range 3 {
				g.Expect(jobs.Sync(ctx)).To(Succeed())
				g.Expect(request(ctx, g, jobs, images[1])).To(Equal(sbomState{}))
				g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())
			}
			g.Expect(request(ctx, g, jobs, images[0]).Failure).ToNot(BeNil())
			g.Expect(jobs.objectsForJobPod(nil)).To(Equal([]types.NamespacedName{obj}))

			// The pod has ended: the next image gets its Job.
			tt.end(ctx, g, tc, pod)
			g.Expect(jobs.Sync(ctx)).To(Succeed())
			g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(images[1].reference))
			g.Expect(jobs.objectsForJobPod(nil)).To(BeEmpty())
		})
	}
}

// A Job that cannot be created because a Job of its name exists is a
// failure of its image, which is tried again later: the image gives its
// place to the next one and does not keep the queue.
func TestSBOMJobs_JobExists(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	tc := newTestController(t)
	jobs := tc.Jobs
	jobs.options.MaxJobs = 1
	images := newTestImages(3)

	// Something else made a Job with the name of the Job of the first
	// image. It does not have the labels of an SBOM Job, so the
	// controller does not see it.
	foreign := newSBOMJob(jobs.options, images[0].key, images[0].reference, testScannerImage)
	foreign.Labels = map[string]string{"app.kubernetes.io/name": "something-else"}
	foreign.Spec.Template.Labels = maps.Clone(foreign.Labels)
	g.Expect(testClient.Create(ctx, foreign)).To(Succeed())

	for _, image := range images {
		_, err := jobs.Request(ctx, image.key, image.reference)
		g.Expect(err).ToNot(HaveOccurred())
	}
	g.Expect(jobs.Sync(ctx)).To(Succeed())

	// The first image is failed, and the second one has the one place.
	state := request(ctx, g, jobs, images[0])
	g.Expect(state.Failure).ToNot(BeNil())
	g.Expect(state.Failure.Reason).To(Equal(ReasonJobExists))
	g.Expect(state.Failure.Message).To(Equal("SBOM job could not be created because a job of its name exists"))
	g.Expect(state.Failure.Detail).To(ContainSubstring(`"` + foreign.Name + `" already exists`))
	g.Expect(state.RetryAfter).To(Equal(time.Minute))
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(images[0].reference, images[1].reference))
	g.Expect(getSBOMJob(ctx, g, tc.namespace, images[1].key).Labels).To(Equal(sbomJobLabels()))

	// The Job of that name is left as it is.
	g.Expect(getSBOMJob(ctx, g, tc.namespace, images[0].key).UID).To(Equal(foreign.UID))

	// It is gone, and the delay has passed: the first image waits behind
	// the third one, and gets its Job in its turn.
	g.Expect(testClient.Delete(ctx, foreign, client.PropagationPolicy(metav1.DeletePropagationBackground))).To(Succeed())
	tc.clock.Advance(time.Minute)
	g.Expect(request(ctx, g, jobs, images[0])).To(Equal(sbomState{}))
	for _, image := range []testImage{images[1], images[2]} {
		tc.scanner.Upload(image.reference, testPlatform)
		playJob(ctx, g, getSBOMJob(ctx, g, tc.namespace, image.key), "complete")
		g.Expect(jobs.Sync(ctx)).To(Succeed())
	}
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(images[0].reference))
	g.Expect(getSBOMJob(ctx, g, tc.namespace, images[0].key).Labels).To(Equal(sbomJobLabels()))
}

func TestSBOMJobs_JobRefused(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	s := newScanTest(ctx, t, g)
	serveArchives(t, s)
	jobs := s.Jobs
	jobs.options.MaxJobs = 1
	images := newTestImages(4)
	refused := images[:3]
	for i, image := range refused {
		s.run(ctx, g, s.obj, fmt.Sprintf("app-%d", i), image)
	}
	jobs.SetImages(client.ObjectKeyFromObject(s.obj), requestsOf(refused...))
	for _, image := range images {
		_, queued := jobs.request(image.key, image.reference, false)
		g.Expect(queued).To(BeTrue())
	}

	const detail = "private admission diagnostic"
	c, err := client.NewWithWatch(testEnv.Config, client.Options{Scheme: s.Scheme})
	g.Expect(err).NotTo(HaveOccurred())
	jobs.Client = interceptor.NewClient(c, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			switch obj.GetName() {
			case sbomJobName(images[0].key):
				return apierrors.NewForbidden(batchv1.Resource("jobs"), obj.GetName(), errors.New(detail))
			case sbomJobName(images[1].key):
				return apierrors.NewInvalid(batchv1.SchemeGroupVersion.WithKind("Job").GroupKind(), obj.GetName(),
					field.ErrorList{field.Forbidden(field.NewPath("spec"), detail)})
			case sbomJobName(images[2].key):
				// A webhook denial without a code comes back as HTTP 400 with no reason.
				return &apierrors.StatusError{ErrStatus: metav1.Status{Code: http.StatusBadRequest, Message: detail}}
			default:
				return c.Create(ctx, obj, opts...)
			}
		},
	})
	var log bytes.Buffer
	jobs.log = debugLogger(&log)
	other := s.addScan(ctx, g)
	s.reconcile(ctx, g, other)
	g.Expect(s.sent()).To(ConsistOf(HavePrefix("Normal ReconciliationSucceeded ")))
	g.Expect(jobImages(ctx, g, s.namespace)).To(ConsistOf(images[3].reference))
	g.Expect(jobs.jobChanges).To(Receive())
	g.Expect(jobs.requestsForJobChanges(ctx, struct{}{})).To(ConsistOf(HaveField("NamespacedName", client.ObjectKeyFromObject(s.obj))))
	entries := readLog(t, &log)
	for _, image := range refused {
		g.Expect(entries).To(ContainElement(SatisfyAll(HaveKeyWithValue("reason", ReasonJobRefused),
			HaveKeyWithValue("job", sbomJobName(image.key)), HaveKeyWithValue("image", image.reference),
			HaveKeyWithValue("key", image.key.String()), HaveKeyWithValue("detail", ContainSubstring(detail)))))
	}

	g.Expect(s.reconcile(ctx, g, s.obj).RequeueAfter).To(Equal(minRetryDelay))
	g.Expect(s.obj.Status.Coverage).To(Equal(&fluxcdv1.Coverage{Failed: len(refused)}))
	g.Expect(s.sent()).To(ConsistOf(SatisfyAll(HavePrefix("Warning ScanFailed "),
		ContainSubstring("JobRefused: API server refused to create the SBOM job"), Not(ContainSubstring(detail)))))
	files := publishedFiles(t, resultArtifact(ctx, g, s.obj.Namespace).Status.Artifact)
	g.Expect(fmt.Sprint(files["index.csv"])).To(ContainSubstring("API server refused to create the SBOM job"))
	g.Expect(fmt.Sprint(files)).NotTo(ContainSubstring(detail))
	g.Expect(fmt.Sprint(s.obj.Status.Conditions)).NotTo(ContainSubstring(detail))

	jobs.Client = c
	jobs.options.MaxJobs = len(images)
	s.clock.Advance(minRetryDelay - time.Second)
	g.Expect(s.reconcile(ctx, g, s.obj).RequeueAfter).To(Equal(time.Second))
	g.Expect(jobImages(ctx, g, s.namespace)).To(ConsistOf(images[3].reference))
	s.clock.Advance(time.Second)
	s.reconcile(ctx, g, s.obj)
	g.Expect(jobImages(ctx, g, s.namespace)).To(ConsistOf(references(images...)))
}

func TestSBOMJobs_RetryableCreateErrorsYieldToNextImage(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	s := newScanTest(ctx, t, g)
	images := newTestImages(2)
	for i, image := range images {
		s.run(ctx, g, s.obj, fmt.Sprintf("app-%d", i), image)
		_, queued := s.Jobs.request(image.key, image.reference, false)
		g.Expect(queued).To(BeTrue())
	}
	c, err := client.NewWithWatch(testEnv.Config, client.Options{Scheme: s.Scheme})
	g.Expect(err).NotTo(HaveOccurred())
	var code int32
	s.Jobs.Client = interceptor.NewClient(c, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if obj.GetName() == sbomJobName(images[0].key) {
				return &apierrors.StatusError{ErrStatus: metav1.Status{Code: code}}
			}
			return c.Create(ctx, obj, opts...)
		},
	})
	code = http.StatusRequestTimeout
	g.Expect(s.reconcile(ctx, g, s.obj).RequeueAfter).To(Equal(jobRequeueDelay))
	g.Expect(s.Jobs.queue).To(Equal([]scanner.ImageKey{images[1].key, images[0].key}))
	g.Expect(jobImages(ctx, g, s.namespace)).To(BeEmpty())
	for _, code = range []int32{http.StatusRequestTimeout, http.StatusConflict, http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		g.Expect(s.reconcile(ctx, g, s.obj).RequeueAfter).To(Equal(jobRequeueDelay))
		g.Expect(s.Jobs.queue).To(Equal([]scanner.ImageKey{images[0].key}))
		g.Expect(jobImages(ctx, g, s.namespace)).To(ConsistOf(images[1].reference))
		g.Expect(s.sent()).To(BeEmpty())
	}
}

func TestSBOMJobs_TransientCreateError(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	s := newScanTest(ctx, t, g)
	image := newTestImages(1)[0]
	s.run(ctx, g, s.obj, "app", image)
	c, err := client.NewWithWatch(testEnv.Config, client.Options{Scheme: s.Scheme})
	g.Expect(err).NotTo(HaveOccurred())
	var createErr error
	s.Jobs.Client = interceptor.NewClient(c, interceptor.Funcs{
		Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error {
			return createErr
		},
	})
	var log bytes.Buffer
	s.Jobs.log = debugLogger(&log)
	for port := range 3 {
		createErr = &net.OpError{Op: "read", Net: "tcp", Source: &net.TCPAddr{Port: 50000 + port},
			Addr: &net.TCPAddr{Port: 6443}, Err: errors.New("connection reset by peer")}
		g.Expect(s.reconcile(ctx, g, s.obj).RequeueAfter).To(Equal(jobRequeueDelay))
		g.Expect(s.Jobs.queue).To(Equal([]scanner.ImageKey{image.key}))
		g.Expect(s.sent()).To(BeEmpty())
		if port == 0 {
			g.Expect(readLog(t, &log)).To(ConsistOf(SatisfyAll(HaveKeyWithValue("error", createErr.Error()),
				HaveKeyWithValue("job", sbomJobName(image.key)), HaveKeyWithValue("image", image.reference),
				HaveKeyWithValue("key", image.key.String()))))
		} else {
			g.Expect(log.Len()).To(BeZero())
		}
	}
	createErr = apierrors.NewServiceUnavailable("a different error")
	s.reconcile(ctx, g, s.obj)
	g.Expect(readLog(t, &log)).To(ConsistOf(HaveKeyWithValue("error", createErr.Error())))
	s.Jobs.Client = c
	s.reconcile(ctx, g, s.obj)
	g.Expect(jobImages(ctx, g, s.namespace)).To(ConsistOf(image.reference))
	g.Expect(s.Jobs.queue).To(BeEmpty())
}

// A failed pull delays only the reference the node could not pull.
// Other failures and successful uploads apply to all references of the image.
func TestSBOMJobs_References(t *testing.T) {
	apps := types.NamespacedName{Namespace: "apps", Name: fluxcdv1.VulnerabilityScanName}
	infra := types.NamespacedName{Namespace: "infra", Name: fluxcdv1.VulnerabilityScanName}

	// setup returns the Jobs of a controller, and one image that the
	// apps namespace runs from a mirror and the infra namespace from its
	// registry. The mirror is the first of the two by name.
	setup := func(t *testing.T) (tc *testController, mirror, registry testImage) {
		tc = newTestController(t)
		digest := testDigest("a001")
		registry = testImage{reference: "registry.example.com/apps/app@" + digest}
		registry.key = fake.Key(registry.reference, testPlatform)
		mirror = testImage{reference: "mirror.example.com/apps/app@" + digest, key: registry.key}
		tc.Jobs.SetImages(apps, requestsOf(mirror))
		tc.Jobs.SetImages(infra, requestsOf(registry))
		return tc, mirror, registry
	}
	mounted := func(ctx context.Context, g *WithT, tc *testController, key scanner.ImageKey) string {
		job := getSBOMJob(ctx, g, tc.namespace, key)
		return job.Spec.Template.Spec.Volumes[1].Image.Reference
	}

	t.Run("the mirror cannot be reached and the registry can", func(t *testing.T) {
		g := NewWithT(t)
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()

		tc, mirror, registry := setup(t)
		jobs := tc.Jobs
		g.Expect(jobs.Objects(registry.key)).To(Equal([]types.NamespacedName{apps, infra}))

		// Both scans share the first Job, which mounts the mirror reference.
		g.Expect(request(ctx, g, jobs, registry)).To(Equal(sbomState{}))
		g.Expect(request(ctx, g, jobs, mirror)).To(Equal(sbomState{}))
		g.Expect(mounted(ctx, g, tc, mirror.key)).To(Equal(mirror.reference))

		failImagePull(ctx, g, tc, mirror)
		g.Expect(mounted(ctx, g, tc, registry.key)).To(Equal(registry.reference))

		// The image is failed for the namespace of the mirror, and waits
		// for its SBOM for the other one.
		state := request(ctx, g, jobs, mirror)
		g.Expect(state.Failure).ToNot(BeNil())
		g.Expect(state.Failure.Reason).To(Equal(ReasonImagePullFailed))
		g.Expect(state.RetryAfter).To(Equal(time.Minute))
		g.Expect(request(ctx, g, jobs, registry)).To(Equal(sbomState{}))

		// The SBOM is uploaded: it is the SBOM of the image, for both.
		tc.scanner.Upload(registry.reference, testPlatform)
		playJob(ctx, g, getSBOMJob(ctx, g, tc.namespace, registry.key), "complete")
		g.Expect(jobs.Sync(ctx)).To(Succeed())
		g.Expect(request(ctx, g, jobs, mirror)).To(Equal(sbomState{}))
		g.Expect(request(ctx, g, jobs, registry)).To(Equal(sbomState{}))
		g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())
	})

	t.Run("both fail, each with its own delay", func(t *testing.T) {
		g := NewWithT(t)
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()

		tc, mirror, registry := setup(t)
		jobs := tc.Jobs

		g.Expect(request(ctx, g, jobs, registry)).To(Equal(sbomState{}))
		failImagePull(ctx, g, tc, mirror)
		g.Expect(mounted(ctx, g, tc, registry.key)).To(Equal(registry.reference))
		tc.clock.Advance(30 * time.Second)
		failImagePull(ctx, g, tc, registry)
		g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())

		state := request(ctx, g, jobs, mirror)
		g.Expect(state.Failure.Reason).To(Equal(ReasonImagePullFailed))
		g.Expect(state.RetryAfter).To(Equal(30 * time.Second))
		state = request(ctx, g, jobs, registry)
		g.Expect(state.Failure.Reason).To(Equal(ReasonImagePullFailed))
		g.Expect(state.RetryAfter).To(Equal(time.Minute))
		g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())

		// The delay of the mirror has passed: it is pulled again, while
		// the registry still waits for its own.
		tc.clock.Advance(30 * time.Second)
		g.Expect(request(ctx, g, jobs, registry).RetryAfter).To(Equal(30 * time.Second))
		g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())
		g.Expect(request(ctx, g, jobs, mirror)).To(Equal(sbomState{}))
		g.Expect(mounted(ctx, g, tc, mirror.key)).To(Equal(mirror.reference))

		failImagePull(ctx, g, tc, mirror)
		g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())
		g.Expect(request(ctx, g, jobs, mirror).RetryAfter).To(Equal(2 * time.Minute))
		g.Expect(request(ctx, g, jobs, registry).RetryAfter).To(Equal(30 * time.Second))

		// A scanned image has no failure left.
		jobs.Scanned(mirror.key)
		g.Expect(request(ctx, g, jobs, registry)).To(Equal(sbomState{}))
		g.Expect(mounted(ctx, g, tc, mirror.key)).To(Equal(mirror.reference))
	})

	t.Run("an unreadable image fails every reference", func(t *testing.T) {
		g := NewWithT(t)
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()

		tc, mirror, registry := setup(t)
		jobs := tc.Jobs

		g.Expect(request(ctx, g, jobs, mirror)).To(Equal(sbomState{}))
		playJob(ctx, g, getSBOMJob(ctx, g, tc.namespace, mirror.key), "exit-code",
			exitWith(g, scanner.ExitImageNotReadable, "permission denied"))
		g.Expect(jobs.Sync(ctx)).To(Succeed())
		g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())
		for _, image := range []testImage{mirror, registry} {
			state := request(ctx, g, jobs, image)
			g.Expect(state.Failure).ToNot(BeNil())
			g.Expect(state.Failure.Reason).To(Equal("ImageNotReadable"))
			g.Expect(state.RetryAfter).To(Equal(time.Hour))
		}
		g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())
	})

	t.Run("the namespace of the mirror is gone", func(t *testing.T) {
		g := NewWithT(t)
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()

		tc, mirror, registry := setup(t)
		jobs := tc.Jobs

		// Nothing runs the image from the mirror any more: it is pulled
		// from the registry.
		jobs.SetImages(apps, nil)
		g.Expect(jobs.Objects(registry.key)).To(Equal([]types.NamespacedName{infra}))
		g.Expect(request(ctx, g, jobs, registry)).To(Equal(sbomState{}))
		g.Expect(mounted(ctx, g, tc, mirror.key)).To(Equal(registry.reference))
	})
}

// hangingScanner returns a client of a scanner that takes a connection and
// never answers, and a channel that gets a value for every connection.
func hangingScanner(t *testing.T) (*scannerclient.Client, <-chan struct{}) {
	t.Helper()
	g := NewWithT(t)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	g.Expect(err).ToNot(HaveOccurred())
	accepted := make(chan struct{}, 64)
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, conn)
			mu.Unlock()
			accepted <- struct{}{}
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, conn := range conns {
			_ = conn.Close()
		}
	})

	c, err := scannerclient.New("http://"+listener.Addr().String(), nil)
	g.Expect(err).ToNot(HaveOccurred())
	return c, accepted
}

// A scanner that takes a connection and stops answering keeps one
// reconciliation waiting, for the time a call to the scanner has, and no
// other: nothing of the Jobs is locked while the scanner is asked.
func TestSBOMJobs_ScannerHangs(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	tc := newTestController(t)
	jobs := tc.Jobs
	images := newTestImages(3)
	obj := types.NamespacedName{Namespace: "apps", Name: fluxcdv1.VulnerabilityScanName}
	jobs.SetImages(obj, requestsOf(images...))

	// A Job completes, so the scanner is asked for its SBOM.
	g.Expect(request(ctx, g, jobs, images[0])).To(Equal(sbomState{}))
	playJob(ctx, g, getSBOMJob(ctx, g, tc.namespace, images[0].key), "complete")

	hanging, accepted := hangingScanner(t)
	jobs.Scanner = hanging
	jobs.scannerTimeout = time.Hour
	syncCtx, stopSync := context.WithCancel(ctx)
	defer stopSync()
	synced := make(chan error, 1)
	go func() { synced <- jobs.Sync(syncCtx) }()
	g.Eventually(accepted, timeout).Should(Receive())

	// While that call waits, the other reconciliations go on.
	others := make(chan error, 1)
	go func() {
		jobs.SetImages(types.NamespacedName{Namespace: "infra", Name: fluxcdv1.VulnerabilityScanName}, requestsOf(images[1]))
		_ = jobs.Objects(images[1].key)
		_ = jobs.objectsForJobPod(nil)
		jobs.Scanned(images[2].key)
		_, err := jobs.Request(ctx, images[1].key, images[1].reference)
		others <- err
	}()
	g.Eventually(others, timeout).Should(Receive(BeNil()))
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(images[0].reference, images[1].reference))
	g.Expect(synced).ToNot(Receive())
	stopSync()
	g.Eventually(synced, timeout).Should(Receive())

	// A call to the scanner ends at its time limit: the Job is left for
	// the next look, which is not an error.
	jobs.scannerTimeout = 200 * time.Millisecond
	start := time.Now()
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(time.Since(start)).To(BeNumerically(">=", jobs.scannerTimeout))
	g.Expect(ctx.Err()).ToNot(HaveOccurred())
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(images[0].reference, images[1].reference))

	// The scan round has the same limit, and fails at it.
	start = time.Now()
	status, err := tc.ScannerMonitor.Status()
	g.Expect(err).ToNot(HaveOccurred())
	_, err = tc.scanImages(ctx, []Image{{Reference: images[2].reference, OS: "linux", Arch: "arm64"}}, status)
	g.Expect(err).To(MatchError(context.DeadlineExceeded))
	g.Expect(err).To(MatchError(ContainSubstring("failed to get the findings of " + images[2].reference)))
	g.Expect(time.Since(start)).To(BeNumerically(">=", jobs.scannerTimeout))
	g.Expect(ctx.Err()).ToNot(HaveOccurred())
}

// The images of a VulnerabilityScan are recorded in a time that grows with
// their number and not with its square: a namespace can run thousands of
// images, and every reconciliation records them, with the other
// reconciliations waiting.
func TestSBOMJobs_SetImages_Many(t *testing.T) {
	g := NewWithT(t)

	const count = 100_000
	// list returns count images of a namespace, the n-th list of them.
	list := func(n int) []imageRequest {
		requests := make([]imageRequest, count)
		for i := range requests {
			digest := testDigest(fmt.Sprintf("%02x%06x", n, i))
			requests[i] = imageRequest{
				Key:       scanner.ImageKey{Digest: digest, Platform: testPlatform},
				Reference: "registry.example.com/apps/app@" + digest,
			}
		}
		return requests
	}
	first, second := list(1), list(2)

	jobs := NewSBOMJobs(testClient, testClient, nil, nil, testJobOptions("flux-system"))
	obj := types.NamespacedName{Namespace: "apps", Name: fluxcdv1.VulnerabilityScanName}
	jobs.SetImages(obj, first)
	for _, image := range first {
		jobs.request(image.Key, image.Reference, false)
	}
	g.Expect(len(jobs.queue)).To(Equal(count))
	done := make(chan struct{})
	go func() {
		defer close(done)
		// The same images, then all other images, then none.
		jobs.SetImages(obj, first)
		jobs.SetImages(obj, second)
		jobs.SetImages(obj, nil)
	}()
	g.Eventually(done, 20*time.Second).Should(BeClosed())

	g.Expect(jobs.queue).To(BeEmpty())
	g.Expect(jobs.objects).To(BeEmpty())
	g.Expect(jobs.Objects(first[0].Key)).To(BeEmpty())
	g.Expect(jobs.Objects(second[0].Key)).To(BeEmpty())
}

// Jobs wait for the scanner image unless overridden and never inherit placement from the controller pod.
func TestSBOMJobs_ScannerImage(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	const repository = "ghcr.io/controlplaneio-fluxcd/flux-scanner-fake"
	tc := newTestController(t)
	jobs := tc.Jobs
	jobs.options.ScannerImage = ""
	jobs.options.PodName = "flux-scanner-6d5f7c9b8-x7k2p"
	g.Expect(jobs.options.Validate()).To(Succeed())
	images := newTestImages(3)

	// The pod of the controller is not there, as when its name is wrong:
	// the image keeps its place.
	_, err := jobs.Request(ctx, images[0].key, images[0].reference)
	g.Expect(err).To(MatchError(ContainSubstring("failed to get the pod of the controller")))
	g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())

	// The scanner container has not started.
	pod := &corev1.Pod{
		Namespace: tc.namespace, Name: jobs.options.PodName,
		Spec: corev1.PodSpec{
			NodeSelector: map[string]string{"pool": "controller"},
			Tolerations: []corev1.Toleration{{
				Key: "dedicated", Operator: corev1.TolerationOpEqual, Value: "scanner", Effect: corev1.TaintEffectNoSchedule,
			}},
			Affinity: &corev1.Affinity{NodeAffinity: &corev1.NodeAffinity{
				PreferredDuringSchedulingIgnoredDuringExecution: []corev1.PreferredSchedulingTerm{{
					Weight: 1, Preference: corev1.NodeSelectorTerm{MatchExpressions: []corev1.NodeSelectorRequirement{{
						Key: "controller", Operator: corev1.NodeSelectorOpExists,
					}}},
				}},
			}},
			Containers: []corev1.Container{
				{Name: "manager", Image: "ghcr.io/controlplaneio-fluxcd/flux-scanner:latest"},
				{Name: ScannerContainerName, Image: repository + ":latest", ImagePullPolicy: corev1.PullIfNotPresent},
			},
		},
	}
	g.Expect(testClient.Create(ctx, pod)).To(Succeed())
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(request(ctx, g, jobs, images[0])).To(Equal(sbomState{}))
	g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())

	// It runs: the image that waited gets its Job, with the image that
	// runs and not with the tag, which a Job could pull as another build.
	runs := func(digest string) {
		pod.Status.ContainerStatuses = []corev1.ContainerStatus{{
			Name:    ScannerContainerName,
			Image:   repository + ":latest",
			ImageID: repository + "@" + digest,
			State:   corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
		}}
		g.Expect(testClient.Status().Update(ctx, pod)).To(Succeed())
	}
	runs(testDigest("5ca9"))
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	jobPod := getSBOMJob(ctx, g, tc.namespace, images[0].key).Spec.Template.Spec
	g.Expect(jobPod.Tolerations).To(BeEmpty())
	g.Expect(jobPod.NodeSelector).To(Equal(map[string]string{corev1.LabelArchStable: "arm64", corev1.LabelOSStable: "linux"}))
	g.Expect(jobPod.Affinity).To(BeNil())
	container := jobPod.Containers[0]
	g.Expect(container.Image).To(Equal(repository + "@" + testDigest("5ca9")))
	g.Expect(container.ImagePullPolicy).To(Equal(corev1.PullIfNotPresent))

	// The image is read for every Job: a scanner container that restarts
	// with another build gives the next Job that build.
	runs(testDigest("5caa"))
	g.Expect(request(ctx, g, jobs, images[1])).To(Equal(sbomState{}))
	container = getSBOMJob(ctx, g, tc.namespace, images[1].key).Spec.Template.Spec.Containers[0]
	g.Expect(container.Image).To(Equal(repository + "@" + testDigest("5caa")))

	// The image of the settings is used as it is written, and the pull
	// policy is left to Kubernetes.
	jobs.options.ScannerImage = repository + ":latest"
	g.Expect(request(ctx, g, jobs, images[2])).To(Equal(sbomState{}))
	jobPod = getSBOMJob(ctx, g, tc.namespace, images[2].key).Spec.Template.Spec
	g.Expect(jobPod.Containers[0].Image).To(Equal(repository + ":latest"))
	g.Expect(jobPod.Tolerations).To(BeEmpty())
}

// A retry cuts the delay of the failed images of one VulnerabilityScan
// down to one minute from the end of the Job that failed, and never below,
// however often it is asked for. It changes nothing else: an image whose
// Job uploaded its SBOM keeps its hour, a reference that the object does
// not run keeps its delay, and the failures of an image stay counted.
func TestSBOMJobs_Retry(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	tc := newTestController(t)
	jobs := tc.Jobs
	jobs.options.MaxJobs = 8
	images := newTestImages(5)
	flaky, killed, pulled, uploaded, elsewhere := images[0], images[1], images[2], images[3], images[4]
	mirror := testImage{
		reference: strings.Replace(pulled.reference, "registry.example.com", "mirror.example.com", 1),
		key:       pulled.key,
	}
	apps := types.NamespacedName{Namespace: "apps", Name: fluxcdv1.VulnerabilityScanName}
	infra := types.NamespacedName{Namespace: "infra", Name: fluxcdv1.VulnerabilityScanName}
	jobs.SetImages(apps, requestsOf(flaky, killed, pulled, uploaded))
	jobs.SetImages(infra, requestsOf(mirror, elsewhere))

	// end plays the Job of an image, and has its end read.
	end := func(image testImage, fixture string) {
		playJob(ctx, g, getSBOMJob(ctx, g, tc.namespace, image.key), fixture)
		g.Expect(jobs.Sync(ctx)).To(Succeed())
	}

	// Two failures per reference put both pull delays above the minimum retry.
	g.Expect(request(ctx, g, jobs, pulled)).To(Equal(sbomState{}))
	failImagePull(ctx, g, tc, mirror)
	failImagePull(ctx, g, tc, pulled)
	g.Expect(request(ctx, g, jobs, flaky)).To(Equal(sbomState{}))
	end(flaky, "exit-1")
	g.Expect(request(ctx, g, jobs, flaky).RetryAfter).To(Equal(time.Minute))
	tc.clock.Advance(time.Minute)
	for _, image := range []testImage{flaky, killed, pulled, uploaded, elsewhere} {
		g.Expect(request(ctx, g, jobs, image)).To(Equal(sbomState{}))
	}
	end(flaky, "exit-1")
	end(killed, "oom")
	failImagePull(ctx, g, tc, mirror)
	failImagePull(ctx, g, tc, pulled)
	tc.scanner.Upload(uploaded.reference, testPlatform)
	end(uploaded, "complete")
	end(elsewhere, "oom")
	g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())
	g.Expect(request(ctx, g, jobs, flaky).RetryAfter).To(Equal(2 * time.Minute))
	for _, image := range []testImage{pulled, mirror} {
		g.Expect(request(ctx, g, jobs, image).RetryAfter).To(Equal(2*time.Minute), image.reference)
	}
	for _, image := range []testImage{killed, elsewhere} {
		g.Expect(request(ctx, g, jobs, image).RetryAfter).To(Equal(time.Hour), image.reference)
	}

	// An object that the Jobs do not know has nothing to retry.
	tc.clock.Advance(20 * time.Second)
	g.Expect(jobs.Retry(types.NamespacedName{Namespace: "other", Name: fluxcdv1.VulnerabilityScanName})).To(BeZero())

	// The retry of the first namespace is for its three failed images, as
	// it runs them. Each waits for the rest of the minute after its Job,
	// and no Job starts before.
	g.Expect(jobs.Retry(apps)).To(Equal(3))
	for range 2 {
		for _, image := range []testImage{flaky, killed, pulled} {
			state := request(ctx, g, jobs, image)
			g.Expect(state.Failure).ToNot(BeNil(), image.reference)
			g.Expect(state.RetryAfter).To(Equal(40*time.Second), image.reference)
		}
		g.Expect(request(ctx, g, jobs, mirror).RetryAfter).To(Equal(2*time.Minute - 20*time.Second))
		g.Expect(request(ctx, g, jobs, elsewhere).RetryAfter).To(Equal(time.Hour - 20*time.Second))
		g.Expect(request(ctx, g, jobs, uploaded)).To(Equal(sbomState{}))
		g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())

		// Asking again changes nothing.
		g.Expect(jobs.Retry(apps)).To(BeZero())
	}
	tc.clock.Advance(39 * time.Second)
	g.Expect(jobs.Retry(apps)).To(BeZero())
	g.Expect(request(ctx, g, jobs, killed).RetryAfter).To(Equal(time.Second))
	g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())

	// The minute has passed: the three images get their Jobs, and the
	// third one is pulled as the namespace runs it, from the registry.
	tc.clock.Advance(time.Second)
	for _, image := range []testImage{flaky, killed, pulled} {
		g.Expect(request(ctx, g, jobs, image)).To(Equal(sbomState{}), image.reference)
	}
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(flaky.reference, killed.reference, pulled.reference))
	g.Expect(request(ctx, g, jobs, uploaded)).To(Equal(sbomState{}))

	// The first image fails for the third time: it waits four minutes,
	// as it would have without the retry.
	end(flaky, "exit-1")
	g.Expect(request(ctx, g, jobs, flaky).RetryAfter).To(Equal(4 * time.Minute))

	// The second one fails for the second time. A retry brings the two
	// to the first delay, and one more changes nothing.
	end(killed, "exit-1")
	g.Expect(request(ctx, g, jobs, killed).RetryAfter).To(Equal(2 * time.Minute))
	g.Expect(jobs.Retry(apps)).To(Equal(2))
	g.Expect(jobs.Retry(apps)).To(BeZero())
	g.Expect(request(ctx, g, jobs, killed).RetryAfter).To(Equal(time.Minute))
	g.Expect(request(ctx, g, jobs, flaky).RetryAfter).To(Equal(time.Minute))
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(pulled.reference))
}

// A Job that cannot be created because it exists is the Job of the image
// when the controller made it: an earlier leader did, a moment ago, and
// the cache does not show it yet. It is taken as the Job that was to be
// created, with its place, and is no failure.
func TestSBOMJobs_JobExists_Own(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	tc := newTestController(t)
	jobs := tc.Jobs
	jobs.options.MaxJobs = 1
	cache := &staleCache{Client: testClient}
	jobs.Client = cache
	images := newTestImages(3)
	jobs.SetImages(types.NamespacedName{Namespace: "apps", Name: fluxcdv1.VulnerabilityScanName}, requestsOf(images...))

	// The cache shows no Job, and the Job of the first image exists.
	cache.holdJobs(ctx, g, tc.namespace)
	own := newSBOMJob(jobs.options, images[0].key, images[0].reference, testScannerImage)
	g.Expect(testClient.Create(ctx, own)).To(Succeed())
	pod := testJobPod(own)
	pod.Spec.NodeName = "scanner-node"
	g.Expect(testClient.Create(ctx, pod)).To(Succeed())

	// The image has its Job, which has the one place: the image is not
	// failed, and the next image waits.
	for range 2 {
		for _, image := range images[:2] {
			g.Expect(request(ctx, g, jobs, image)).To(Equal(sbomState{}), image.reference)
		}
		g.Expect(jobs.Sync(ctx)).To(Succeed())
		g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(images[0].reference))
	}
	g.Expect(getSBOMJob(ctx, g, tc.namespace, images[0].key).UID).To(Equal(own.UID))

	// The cache shows the Job, and nothing changes. The Job uploads, and
	// the next image gets the place.
	cache.jobs = nil
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(images[0].reference))
	tc.scanner.Upload(images[0].reference, testPlatform)
	own.Status = loadJobFixture(g, "complete").Job
	g.Expect(testClient.Status().Update(ctx, own)).To(Succeed())
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobImages(ctx, g, tc.namespace)).To(ConsistOf(images[1].reference))
	tc.scanner.Upload(images[1].reference, testPlatform)
	playJob(ctx, g, getSBOMJob(ctx, g, tc.namespace, images[1].key), "complete")
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())

	// A Job of the controller that is being deleted is not the Job of
	// the image: the image is failed until the Job is gone. Nothing
	// removes the pods of a Job in the tests, so the Job stays.
	deleting := newSBOMJob(jobs.options, images[2].key, images[2].reference, testScannerImage)
	g.Expect(testClient.Create(ctx, deleting)).To(Succeed())
	g.Expect(testClient.Delete(ctx, deleting, client.PropagationPolicy(metav1.DeletePropagationForeground))).To(Succeed())
	g.Expect(testClient.Get(ctx, client.ObjectKeyFromObject(deleting), deleting)).To(Succeed())
	g.Expect(deleting.DeletionTimestamp.IsZero()).To(BeFalse())
	cache.holdJobs(ctx, g, tc.namespace)
	cache.jobs.Items = nil
	g.Expect(request(ctx, g, jobs, images[2])).To(Equal(sbomState{}))
	state := request(ctx, g, jobs, images[2])
	g.Expect(state.Failure).ToNot(BeNil())
	g.Expect(state.Failure.Reason).To(Equal(ReasonJobExists))
	g.Expect(state.RetryAfter).To(Equal(time.Minute))
}

// A Job that completed did its work when it left an SBOM of the revision
// that the scanner takes. The findings that the scanner has of an older
// SBOM of the image prove nothing: it had them before the Job, and it
// serves them until a new SBOM is scanned.
func TestSBOMJobs_Completed_OldRevision(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	tc := newTestController(t)
	jobs := tc.Jobs
	images := newTestImages(2)
	silent, uploading := images[0], images[1]
	jobs.SetImages(types.NamespacedName{Namespace: "apps", Name: fluxcdv1.VulnerabilityScanName}, requestsOf(images...))

	// The scanner has the SBOMs of the two images, and is upgraded to
	// an engine whose SBOMs hold more.
	for _, image := range images {
		tc.scanner.Upload(image.reference, testPlatform)
	}
	info := tc.scanner.Engine.Info()
	info.Version = "2.0.0"
	info.SBOMRevision = 2
	tc.scanner.Engine.SetInfo(info)
	tc.scanner.Restart()
	tc.scanner.Wait()
	tc.ScannerMonitor.Poll(ctx)
	// revision returns the revision of the SBOM that the findings
	// of an image are from.
	revision := func(image testImage) int {
		result, err := tc.scanner.Client.Findings(ctx, image.key)
		g.Expect(err).ToNot(HaveOccurred())
		return result.SBOMRevision
	}

	// A Job completes and has uploaded nothing: the image still has the
	// findings of its old SBOM, and the Job failed.
	g.Expect(request(ctx, g, jobs, silent)).To(Equal(sbomState{}))
	playJob(ctx, g, getSBOMJob(ctx, g, tc.namespace, silent.key), "complete")
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(revision(silent)).To(Equal(1))
	g.Expect(request(ctx, g, jobs, silent)).To(Equal(sbomState{
		Failure: &imageFailure{
			Reason:  ReasonSBOMNotUploaded,
			Message: "SBOM job completed and the scanner has no SBOM of the image",
			Detail:  "the job completed",
		},
		RetryAfter: time.Minute,
	}))

	// A Job uploads its SBOM through the upload endpoint, which says so,
	// and completes before the scanner has scanned it: the scanner still
	// serves the findings of the old SBOM, and the Job did its work.
	scanning := make(chan struct{}, 1)
	release := make(chan struct{})
	tc.scanner.Engine.OnScan(func(ctx context.Context, _, _ string) error {
		scanning <- struct{}{}
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	g.Expect(request(ctx, g, jobs, uploading)).To(Equal(sbomState{}))
	job := getSBOMJob(ctx, g, tc.namespace, uploading.key)
	putSBOM(ctx, g, tc.scanner, uploading)
	jobs.Uploaded(job.UID)
	g.Eventually(scanning, timeout).Should(Receive())
	playJob(ctx, g, job, "complete")
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(revision(uploading)).To(Equal(1))
	g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())
	g.Expect(request(ctx, g, jobs, uploading)).To(Equal(sbomState{}))
	g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())

	// What was said of the upload is forgotten with the Job.
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(jobs.uploads).To(BeEmpty())

	// The scan ends, and a Job that completes after it is known to have
	// uploaded by what the scanner has, as after a restart of the
	// controller.
	close(release)
	tc.scanner.Wait()
	g.Expect(revision(uploading)).To(Equal(2))
	tc.clock.Advance(time.Minute)
	g.Expect(request(ctx, g, jobs, silent)).To(Equal(sbomState{}))
	putSBOM(ctx, g, tc.scanner, silent)
	tc.scanner.Wait()
	playJob(ctx, g, getSBOMJob(ctx, g, tc.namespace, silent.key), "complete")
	g.Expect(jobs.Sync(ctx)).To(Succeed())
	g.Expect(revision(silent)).To(Equal(2))
	g.Expect(request(ctx, g, jobs, silent)).To(Equal(sbomState{}))
	g.Expect(jobImages(ctx, g, tc.namespace)).To(BeEmpty())
}

// The failed pulls of a reference are forgotten with the last
// VulnerabilityScan that runs the image under it: an image that stays
// wanted keeps nothing of the repositories it was once run from.
func TestSBOMJobs_SetImages_Pulls(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	tc := newTestController(t)
	jobs := tc.Jobs
	image := newTestImages(1)[0]
	// under returns the image as it runs from another registry.
	under := func(registry string) testImage {
		return testImage{
			reference: strings.Replace(image.reference, "registry.example.com", registry, 1),
			key:       image.key,
		}
	}
	apps := types.NamespacedName{Namespace: "apps", Name: fluxcdv1.VulnerabilityScanName}
	infra := types.NamespacedName{Namespace: "infra", Name: fluxcdv1.VulnerabilityScanName}
	// fail has the image pulled as it is given, and not found.
	fail := func(from testImage) {
		g.Expect(request(ctx, g, jobs, from)).To(Equal(sbomState{}))
		failImagePull(ctx, g, tc, from)
		g.Expect(request(ctx, g, jobs, from).RetryAfter).To(Equal(time.Minute))
	}

	// A namespace runs the image from one registry after another, and
	// the image is found in none.
	const registries = 3
	for i := range registries {
		from := under(fmt.Sprintf("registry-%02d.example.com", i))
		jobs.SetImages(apps, requestsOf(from))
		if i == 0 {
			// Another namespace runs it from the first registry too.
			jobs.SetImages(infra, requestsOf(from))
		}
		fail(from)
	}
	jobs.mu.Lock()
	pulls := slices.Sorted(maps.Keys(jobs.images[image.key].pulls))
	jobs.mu.Unlock()
	g.Expect(pulls).To(Equal([]string{
		under("registry-00.example.com").reference,
		under(fmt.Sprintf("registry-%02d.example.com", registries-1)).reference,
	}))

	// The reference that another namespace still runs keeps its failure,
	// until that namespace stops running it. A reference that is run
	// again after that starts anew.
	first := under("registry-00.example.com")
	g.Expect(request(ctx, g, jobs, first).RetryAfter).To(Equal(time.Minute))
	jobs.SetImages(infra, nil)
	jobs.SetImages(apps, requestsOf(first))
	g.Expect(request(ctx, g, jobs, first)).To(Equal(sbomState{}))
	g.Expect(getSBOMJob(ctx, g, tc.namespace, image.key).Annotations[ImageAnnotation]).To(Equal(first.reference))
	jobs.mu.Lock()
	g.Expect(jobs.images[image.key].pulls).To(BeEmpty())
	jobs.mu.Unlock()
}
