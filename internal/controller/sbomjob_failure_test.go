// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/artifact"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// jobFixture is the status of a Job and of its pod as they were measured
// on a cluster, when the Job ended in one of the ways that the controller
// tells apart. The files are in testdata/sbomjob, and each one says what it
// shows. The Jobs of the measurement ran a busybox container named c, which
// is given the name of the container of an SBOM Job when a file is read.
type jobFixture struct {
	// Job is the status of the Job.
	Job batchv1.JobStatus `json:"job"`

	// Pod is the status of its pod, nil when the pod was gone.
	Pod *corev1.PodStatus `json:"pod"`

	// PodDeleting says that the pod had a deletion timestamp.
	PodDeleting bool `json:"podDeleting"`
}

// loadJobFixture reads a fixture by the name of its file, without .yaml.
func loadJobFixture(g *WithT, name string) jobFixture {
	data, err := os.ReadFile(filepath.Join("testdata", "sbomjob", name+".yaml"))
	g.Expect(err).ToNot(HaveOccurred())
	var fixture jobFixture
	g.Expect(yaml.UnmarshalStrict(data, &fixture)).To(Succeed())
	if fixture.Pod != nil {
		for i := range fixture.Pod.ContainerStatuses {
			g.Expect(fixture.Pod.ContainerStatuses[i].Name).To(Equal("c"))
			fixture.Pod.ContainerStatuses[i].Name = sbomContainerName
		}
	}
	return fixture
}

// fixtureNamespace is the namespace of the
// objects that are made from a fixture.
const fixtureNamespace = "flux-system"

// objects returns a Job and a pod with the statuses of the fixture, in
// the namespace of the fixtures and with the labels of an SBOM Job. The
// pod is nil when the fixture has none.
func (f jobFixture) objects() (*batchv1.Job, *corev1.Pod) {
	job := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Namespace: fixtureNamespace, Name: "flux-scanner-sbom-1789cb9924bd", UID: "job-1"},
		Status:     f.Job,
	}
	if f.Pod == nil {
		return job, nil
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: fixtureNamespace,
			Name:      job.Name + "-x7k2p",
			Labels:    sbomJobLabels(),
		},
		Status: *f.Pod,
	}
	if f.PodDeleting {
		pod.DeletionTimestamp = new(metav1.Now())
	}
	return job, pod
}

// terminationMessage returns the termination message
// of the sbom command for an exit code, as the command writes it.
func terminationMessage(g *WithT, code scanner.ExitCode, message string) string {
	data, err := json.Marshal(scanner.TerminationMessage{Code: code, Reason: code.Reason(), Message: message})
	g.Expect(err).ToNot(HaveOccurred())
	return string(data)
}

// Every way an SBOM Job ends without an SBOM has a reason, a delay before
// the next Job, the sentence of the reason, and a detail for the log, which
// is where the words of the Job and of the kubelet go. The statuses are the
// measured ones. The pod is read as the API server gives it and as the cache
// keeps it, which must give the same answer.
func Test_sbomJobFailure(t *testing.T) {
	tests := []struct {
		name string
		// fixture is the name of the measured statuses.
		fixture string
		// exit replaces the exit code and the termination message of the
		// container, for an exit code of the sbom command: the Jobs of
		// the measurement ran a shell.
		exit *scanner.ExitCode
		// exitMessage is the message of the command for that exit code.
		exitMessage string
		// noPod drops the pod of the fixture.
		noPod      bool
		wantReason string
		// wantDetail is what goes to the log.
		wantDetail string
		// wantDelay is the delay after the first failure.
		wantDelay time.Duration
	}{
		{
			name:       "out of memory",
			fixture:    "oom",
			wantReason: ReasonOutOfMemory,
			wantDetail: "the container was killed with exit code 137",
			wantDelay:  time.Hour,
		},
		{
			name:       "temp directory over its limit, killed",
			fixture:    "tempdir",
			wantReason: ReasonTempDirFull,
			wantDetail: "Usage of EmptyDir volume \"tmp\" exceeds the limit \"64Mi\"",
			wantDelay:  time.Hour,
		},
		{
			name:       "temp directory over its limit, a program that ends on SIGTERM",
			fixture:    "tempdir-sigterm",
			wantReason: ReasonTempDirFull,
			wantDetail: "Usage of EmptyDir volume \"tmp\" exceeds the limit \"64Mi\"",
			wantDelay:  time.Hour,
		},
		{
			name:        "temp directory over its limit, the sbom command ends on SIGTERM",
			fixture:     "tempdir-sigterm",
			exit:        new(scanner.ExitTerminated),
			exitMessage: "terminated by a signal",
			wantReason:  ReasonTempDirFull,
			wantDetail:  "Usage of EmptyDir volume \"tmp\" exceeds the limit \"64Mi\"",
			wantDelay:   time.Hour,
		},
		{
			name:        "the sbom command refuses an image that is too large, and its pod is evicted after",
			fixture:     "tempdir-sigterm",
			exit:        new(scanner.ExitImageTooLarge),
			exitMessage: "image needs about 14 GiB of temp space and the limit is 12Gi",
			wantReason:  "ImageTooLarge",
			wantDetail:  "image needs about 14 GiB of temp space and the limit is 12Gi",
			wantDelay:   time.Hour,
		},
		{
			name:       "another eviction is an interruption",
			fixture:    "ephemeral-storage",
			wantReason: ReasonInterrupted,
			wantDetail: "Pod ephemeral local storage usage exceeds the total limit of containers 64Mi",
			wantDelay:  time.Minute,
		},
		{
			name:       "a node under disk pressure",
			fixture:    "node-pressure",
			wantReason: ReasonInterrupted,
			wantDetail: "Pod was rejected: The node had condition: [DiskPressure]",
			wantDelay:  time.Minute,
		},
		{
			name:       "the exit code and the termination message of the program",
			fixture:    "exit-code",
			wantReason: "ImageNotFound",
			wantDetail: "UNAUTHORIZED: authentication required",
			wantDelay:  time.Hour,
		},
		{
			name:        "the registry refuses the credentials",
			fixture:     "exit-code",
			exit:        new(scanner.ExitRegistryUnauthorized),
			exitMessage: "registry refused the credentials: 401 Unauthorized",
			wantReason:  "RegistryUnauthorized",
			wantDetail:  "registry refused the credentials: 401 Unauthorized",
			wantDelay:   time.Minute,
		},
		{
			name:        "no manifest for the platform",
			fixture:     "exit-code",
			exit:        new(scanner.ExitNoSuchPlatform),
			exitMessage: "image has no manifest for linux/arm64",
			wantReason:  "NoSuchPlatform",
			wantDetail:  "image has no manifest for linux/arm64",
			wantDelay:   time.Hour,
		},
		{
			name:        "the deadline of the sbom command",
			fixture:     "exit-code",
			exit:        new(scanner.ExitDeadlineExceeded),
			exitMessage: "deadline of 14m0s passed while pulling the image",
			wantReason:  ReasonDeadlineExceeded,
			wantDetail:  "deadline of 14m0s passed while pulling the image",
			wantDelay:   time.Minute,
		},
		{
			name:        "the upload is refused",
			fixture:     "exit-code",
			exit:        new(scanner.ExitUploadRefused),
			exitMessage: "upload refused: 507 VolumeFull: the volume is full",
			wantReason:  "UploadRefused",
			wantDetail:  "upload refused: 507 VolumeFull: the volume is full",
			wantDelay:   time.Minute,
		},
		{
			name:        "a flag of the sbom command is wrong",
			fixture:     "exit-code",
			exit:        new(scanner.ExitUsage),
			exitMessage: "--temp-dir /tmp does not exist",
			wantReason:  "Usage",
			wantDetail:  "--temp-dir /tmp does not exist",
			wantDelay:   time.Hour,
		},
		{
			name:       "an exit code of the sbom command without a termination message",
			fixture:    "exit-1",
			exit:       new(scanner.ExitSBOMFailed),
			wantReason: "SBOMFailed",
			wantDetail: "sbom command ended with exit code 18 (SBOMFailed)",
			wantDelay:  time.Minute,
		},
		{
			name:        "the sbom command ends on SIGTERM and the pod says nothing",
			fixture:     "exit-code",
			exit:        new(scanner.ExitTerminated),
			exitMessage: "terminated by a signal",
			wantReason:  ReasonInterrupted,
			wantDetail:  "terminated by a signal",
			wantDelay:   time.Minute,
		},
		{
			name:       "the deadline of the pod",
			fixture:    "pod-deadline",
			wantReason: ReasonDeadlineExceeded,
			wantDetail: "the pod passed its deadline",
			wantDelay:  time.Minute,
		},
		{
			name:        "the deadline of the pod, the sbom command ends on SIGTERM",
			fixture:     "pod-deadline",
			exit:        new(scanner.ExitTerminated),
			exitMessage: "terminated by a signal",
			wantReason:  ReasonDeadlineExceeded,
			wantDetail:  "the pod passed its deadline",
			wantDelay:   time.Minute,
		},
		{
			name:       "the deadline of the Job, the pod runs",
			fixture:    "job-deadline",
			wantReason: ReasonJobDeadlineExceeded,
			wantDetail: "the job passed its deadline",
			wantDelay:  time.Minute,
		},
		{
			name:       "the deadline of the Job, the pod is gone",
			fixture:    "job-deadline-gone",
			wantReason: ReasonJobDeadlineExceeded,
			wantDetail: "the job passed its deadline",
			wantDelay:  time.Minute,
		},
		{
			name:       "the deadline of the Job, no node takes the pod",
			fixture:    "job-deadline-unschedulable",
			wantReason: ReasonJobDeadlineExceeded,
			wantDetail: "the pod did not start: 0/3 nodes are available: " +
				"1 node(s) had untolerated taint(s), 2 Insufficient memory. no new claims to deallocate, " +
				"preemption: 0/3 nodes are available: 3 Preemption is not helpful for scheduling",
			wantDelay: time.Minute,
		},
		{
			name:       "the deadline of the Job, the pod that no node took is gone",
			fixture:    "job-deadline-unschedulable",
			noPod:      true,
			wantReason: ReasonJobDeadlineExceeded,
			wantDetail: "the job passed its deadline",
			wantDelay:  time.Minute,
		},
		{
			name:       "a drain",
			fixture:    "drain",
			wantReason: ReasonInterrupted,
			wantDetail: "Eviction API: evicting",
			wantDelay:  time.Minute,
		},
		{
			name:       "a preemption",
			fixture:    "preemption",
			wantReason: ReasonInterrupted,
			wantDetail: "default-scheduler: preempting to accommodate a higher priority pod",
			wantDelay:  time.Minute,
		},
		{
			name:       "a node that is lost",
			fixture:    "node-lost",
			wantReason: ReasonInterrupted,
			wantDetail: "Taint manager: deleting due to NoExecute taint",
			wantDelay:  time.Minute,
		},
		{
			name:       "a node that restarts",
			fixture:    "node-restart",
			wantReason: ReasonInterrupted,
			wantDetail: "the container was lost, as when a node restarts",
			wantDelay:  time.Minute,
		},
		{
			name:       "a pod that is being deleted",
			fixture:    "pod-deleted",
			wantReason: ReasonInterrupted,
			wantDetail: "the pod of the job was deleted",
			wantDelay:  time.Minute,
		},
		{
			name:       "a pod that is gone",
			fixture:    "pod-gone",
			wantReason: ReasonInterrupted,
			wantDetail: "the pod of the job is gone",
			wantDelay:  time.Minute,
		},
		{
			name:       "a Job that is deleted before it ends",
			fixture:    "running",
			wantReason: ReasonInterrupted,
			wantDetail: "the job was deleted",
			wantDelay:  time.Minute,
		},
		{
			name:       "an exit code that is not one of the sbom command",
			fixture:    "exit-1",
			wantReason: ReasonUnknown,
			wantDetail: "the container ended with exit code 1",
			wantDelay:  time.Minute,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			job, pod := loadJobFixture(g, tt.fixture).objects()
			if tt.noPod {
				pod = nil
			}
			if tt.exit != nil {
				terminated := pod.Status.ContainerStatuses[0].State.Terminated
				g.Expect(terminated).ToNot(BeNil())
				terminated.ExitCode = int32(*tt.exit)
				terminated.Message = ""
				if tt.exitMessage != "" {
					terminated.Message = terminationMessage(g, *tt.exit, tt.exitMessage)
				}
			}

			failure := sbomJobFailure(job, pod)
			g.Expect(failure).To(Equal(&imageFailure{
				Reason:  tt.wantReason,
				Message: failureMessages[tt.wantReason],
				Detail:  tt.wantDetail,
			}))
			g.Expect(failure.Message).ToNot(BeEmpty())
			g.Expect(retryDelay(failure.Reason, 1)).To(Equal(tt.wantDelay))

			// The pod of the cache gives the same answer.
			if pod != nil {
				cached, err := NewPodTransform(fixtureNamespace)(pod)
				g.Expect(err).ToNot(HaveOccurred())
				g.Expect(sbomJobFailure(job, cached.(*corev1.Pod))).To(Equal(failure))
			}
		})
	}
}

// The message of a failure is the sentence of its reason, and its detail is
// one line that is cut at the length of the error column of the index.
func Test_newImageFailure(t *testing.T) {
	g := NewWithT(t)

	failure := newImageFailure(ReasonInterrupted, "%s", " first line\n\tsecond line  ")
	g.Expect(failure).To(Equal(&imageFailure{
		Reason:  ReasonInterrupted,
		Message: "SBOM job was interrupted",
		Detail:  "first line second line",
	}))

	failure = newImageFailure(ReasonUnknown, "%s", strings.Repeat("é", 2*artifact.MaxErrorLength))
	g.Expect([]rune(failure.Detail)).To(HaveLen(artifact.MaxErrorLength))

	// A reason without a sentence, which no code gives, has the one of a
	// failure that cannot be told, and never the detail.
	failure = newImageFailure("SomethingNew", "%s", "the words of a job")
	g.Expect(failure.Message).To(Equal(failureMessages[ReasonUnknown]))
}

// Every reason of a failed image has a sentence of the controller, which
// fits the index of the artifact: the reasons of the exit codes of the sbom
// command, the reasons that the controller reads from a Job and its pod, and
// the reason of a scan that failed.
func Test_failureMessages(t *testing.T) {
	g := NewWithT(t)

	reasons := []string{
		ReasonOutOfMemory, ReasonTempDirFull, ReasonDeadlineExceeded, ReasonJobDeadlineExceeded,
		ReasonInterrupted, ReasonSBOMNotUploaded, ReasonJobExists, ReasonUnknown, scanner.ReasonScanFailed,
	}
	// The exit codes of the sbom command are the numbers from ExitUsage
	// to ExitInternal. The code of a SIGTERM is read as an interruption.
	for code := scanner.ExitUsage; code <= scanner.ExitInternal; code++ {
		g.Expect(code.Reason()).ToNot(Equal(ReasonUnknown), "exit code %d", code)
		if code != scanner.ExitTerminated {
			reasons = append(reasons, code.Reason())
		}
	}
	g.Expect((scanner.ExitInternal + 1).Reason()).To(Equal(ReasonUnknown))

	for _, reason := range reasons {
		message, ok := failureMessages[reason]
		g.Expect(ok).To(BeTrue(), "reason %s has no sentence", reason)
		g.Expect(message).ToNot(BeEmpty(), reason)
		g.Expect(len(message)).To(BeNumerically("<=", artifact.MaxErrorLength), reason)
		g.Expect(message).ToNot(HaveSuffix("."), reason)
		g.Expect(strings.Join(strings.Fields(message), " ")).To(Equal(message), reason)
		g.Expect(newImageFailure(reason, "%s", "detail").Message).To(Equal(message))
	}
	// No sentence is left for a reason that nothing gives. The deadline
	// of the sbom command and the one of the pod have one reason.
	slices.Sort(reasons)
	g.Expect(slices.Sorted(maps.Keys(failureMessages))).To(Equal(slices.Compact(reasons)))
}

// Nothing that an SBOM Job, the kubelet or the scheduler wrote is in the
// message of a failure, which the users of a namespace read: a Job that an
// image takes over can write what it likes as its termination message, with
// the registry credentials mounted. It is all in the detail, for the log.
func Test_sbomJobFailure_NothingFromTheJob(t *testing.T) {
	const marker = "dockerconfigjson-of-the-pull-secret"

	fixtures := []string{
		"oom", "tempdir", "tempdir-sigterm", "ephemeral-storage", "node-pressure", "exit-code", "exit-1",
		"pod-deadline", "job-deadline", "job-deadline-unschedulable", "drain", "preemption", "node-lost",
		"node-restart", "pod-deleted", "running",
	}
	// mark writes the marker wherever a pod has a text.
	mark := func(pod *corev1.Pod) {
		pod.Status.Message += " " + marker
		for i := range pod.Status.Conditions {
			pod.Status.Conditions[i].Message += " " + marker
		}
		for i := range pod.Status.ContainerStatuses {
			state := &pod.Status.ContainerStatuses[i].State
			if state.Terminated != nil {
				state.Terminated.Message += " " + marker
			}
			if state.Waiting != nil {
				state.Waiting.Message += " " + marker
			}
		}
	}

	for _, name := range fixtures {
		t.Run(name, func(t *testing.T) {
			g := NewWithT(t)

			job, pod := loadJobFixture(g, name).objects()
			mark(pod)
			failure := sbomJobFailure(job, pod)
			g.Expect(failure.Message).To(Equal(failureMessages[failure.Reason]))
			g.Expect(failure.Message).ToNot(ContainSubstring(marker))
		})
	}

	// Every exit code of the sbom command, with a termination message
	// that the command did not write.
	for code := scanner.ExitUsage; code <= scanner.ExitInternal; code++ {
		t.Run(code.Reason(), func(t *testing.T) {
			g := NewWithT(t)

			job, pod := loadJobFixture(g, "exit-code").objects()
			terminated := pod.Status.ContainerStatuses[0].State.Terminated
			terminated.ExitCode = int32(code)
			terminated.Message = terminationMessage(g, code, "pulled with "+marker)
			failure := sbomJobFailure(job, pod)
			g.Expect(failure.Message).To(Equal(failureMessages[failure.Reason]))
			g.Expect(failure.Message).ToNot(ContainSubstring(marker))
			g.Expect(failure.Detail).To(Equal("pulled with " + marker))

			// A message that is not the one of the command is not shown
			// either, not even in the log.
			terminated.Message = marker
			failure = sbomJobFailure(job, pod)
			g.Expect(failure.Message).ToNot(ContainSubstring(marker))
			g.Expect(failure.Detail).ToNot(ContainSubstring(marker))
		})
	}
}

// The failure of a Job is read from the container of the sbom command.
// A container that something else put in the pod does not decide, wherever
// it is in the list and however it ended.
func Test_sbomJobFailure_OtherContainers(t *testing.T) {
	// sidecar returns the status of a container that is not the one of
	// the sbom command.
	sidecar := func(terminated corev1.ContainerStateTerminated) corev1.ContainerStatus {
		return corev1.ContainerStatus{
			Name:  "istio-proxy",
			State: corev1.ContainerState{Terminated: &terminated},
		}
	}

	tests := []struct {
		name    string
		fixture string
		// exit is the exit code of the sbom command.
		exit scanner.ExitCode
		// sidecar is how the other container ended.
		sidecar    corev1.ContainerStateTerminated
		wantReason string
	}{
		{
			name:       "the other container was killed for its memory",
			fixture:    "exit-code",
			exit:       scanner.ExitRegistryError,
			sidecar:    corev1.ContainerStateTerminated{ExitCode: 137, Reason: oomKilledReason},
			wantReason: "RegistryError",
		},
		{
			name:    "the other container ends with a number of the sbom command",
			fixture: "exit-code",
			exit:    scanner.ExitRegistryError,
			sidecar: corev1.ContainerStateTerminated{
				ExitCode: int32(scanner.ExitImageTooLarge),
				Message:  `{"code":17,"reason":"ImageTooLarge","message":"not the sbom command"}`,
			},
			wantReason: "RegistryError",
		},
		{
			name:       "the other container was lost, and the sbom command was killed for its memory",
			fixture:    "oom",
			sidecar:    corev1.ContainerStateTerminated{ExitCode: lostContainerExitCode},
			wantReason: ReasonOutOfMemory,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			job, pod := loadJobFixture(g, tt.fixture).objects()
			if tt.exit != 0 {
				terminated := pod.Status.ContainerStatuses[0].State.Terminated
				terminated.ExitCode = int32(tt.exit)
				terminated.Message = terminationMessage(g, tt.exit, "the sbom command")
			}
			own := pod.Status.ContainerStatuses[0]

			// The other container is before and after the one of the
			// command.
			for _, statuses := range [][]corev1.ContainerStatus{
				{sidecar(tt.sidecar), own},
				{own, sidecar(tt.sidecar)},
			} {
				pod.Status.ContainerStatuses = statuses
				failure := sbomJobFailure(job, pod)
				g.Expect(failure.Reason).To(Equal(tt.wantReason))
				g.Expect(failure.Detail).ToNot(ContainSubstring("not the sbom command"))

				cached, err := NewPodTransform("flux-system")(pod.DeepCopy())
				g.Expect(err).ToNot(HaveOccurred())
				g.Expect(sbomJobFailure(job, cached.(*corev1.Pod))).To(Equal(failure))
			}

			// A pod without the container of the command says nothing.
			pod.Status.ContainerStatuses = []corev1.ContainerStatus{sidecar(tt.sidecar)}
			g.Expect(sbomJobFailure(job, pod).Reason).To(Equal(ReasonUnknown))
		})
	}
}

// A termination message that is not the one of the sbom command, such as
// one that the kubelet cut, is replaced by the exit code.
func Test_terminationText(t *testing.T) {
	tests := []struct {
		name    string
		message string
		want    string
	}{
		{
			name:    "the message of the command",
			message: `{"code":17,"reason":"ImageTooLarge","message":"image is too large"}`,
			want:    "image is too large",
		},
		{
			name:    "no message",
			message: "",
			want:    "sbom command ended with exit code 17 (ImageTooLarge)",
		},
		{
			name:    "a message that is cut",
			message: `{"code":17,"reason":"ImageTooLarge","message":"image is t`,
			want:    "sbom command ended with exit code 17 (ImageTooLarge)",
		},
		{
			name:    "a message without a text",
			message: `{"code":17,"reason":"ImageTooLarge"}`,
			want:    "sbom command ended with exit code 17 (ImageTooLarge)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			g.Expect(terminationText(&corev1.ContainerStateTerminated{ExitCode: 17, Message: tt.message})).To(Equal(tt.want))
		})
	}
}

// The delay before the next Job of an image doubles from one minute to
// one hour, and starts at one hour for a failure that does not pass on its
// own.
func Test_retryDelay(t *testing.T) {
	tests := []struct {
		name     string
		reason   string
		failures int
		want     time.Duration
	}{
		{name: "the first failure", reason: ReasonInterrupted, failures: 1, want: time.Minute},
		{name: "the second failure", reason: ReasonInterrupted, failures: 2, want: 2 * time.Minute},
		{name: "the third failure", reason: "RegistryError", failures: 3, want: 4 * time.Minute},
		{name: "the sixth failure", reason: "RegistryError", failures: 6, want: 32 * time.Minute},
		{name: "the seventh failure reaches the longest delay", reason: "RegistryError", failures: 7, want: time.Hour},
		{name: "the delay stays there", reason: "RegistryError", failures: 500, want: time.Hour},
		{name: "an image that is too large", reason: "ImageTooLarge", failures: 1, want: time.Hour},
		{name: "an image without the platform", reason: "NoSuchPlatform", failures: 1, want: time.Hour},
		{name: "an image that the registry does not have", reason: "ImageNotFound", failures: 1, want: time.Hour},
		{name: "a Job that was made wrong", reason: "Usage", failures: 1, want: time.Hour},
		{name: "a temp directory that is too small", reason: ReasonTempDirFull, failures: 1, want: time.Hour},
		{name: "a memory limit that is too low", reason: ReasonOutOfMemory, failures: 1, want: time.Hour},
		{name: "a failure of the scanner's upload", reason: "UploadFailed", failures: 1, want: time.Minute},
		{name: "a failure that cannot be named", reason: ReasonUnknown, failures: 1, want: time.Minute},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			g.Expect(retryDelay(tt.reason, tt.failures)).To(Equal(tt.want))
		})
	}
}
