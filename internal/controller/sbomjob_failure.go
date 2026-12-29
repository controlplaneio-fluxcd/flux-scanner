// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/artifact"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// The reasons why an image is reported as failed, besides the reasons of
// the exit codes of the sbom command (scanner.ExitCode.Reason) and the
// reason of the scanner when its engine fails on an SBOM
// (scanner.ReasonScanFailed). A reason is one word that does not change
// between releases. The sentence next to it can: see failureMessages.
const (
	// ReasonImageNotIdentified says that the digest or platform of a container image is unknown.
	ReasonImageNotIdentified = "ImageNotIdentified"

	// ReasonImagePullFailed says that the node could not pull the image volume.
	ReasonImagePullFailed = "ImagePullFailed"

	// ReasonOutOfMemory says that the container of the SBOM Job was
	// killed for its memory limit.
	ReasonOutOfMemory = "OutOfMemory"

	// ReasonTempDirFull says that the pod of the SBOM Job was evicted
	// because its temp directory grew over its size limit.
	ReasonTempDirFull = "TempDirFull"

	// ReasonDeadlineExceeded says that the pod of the SBOM Job was active
	// for longer than its deadline. It is also the reason of the sbom
	// command that gives up at its own deadline, a little earlier.
	ReasonDeadlineExceeded = "DeadlineExceeded"

	// ReasonJobDeadlineExceeded says that the SBOM Job was ended at its
	// own deadline, which is longer than the one of its pod: the pod
	// started late or never, as when no node has room for it.
	ReasonJobDeadlineExceeded = "JobDeadlineExceeded"

	// ReasonInterrupted says that the SBOM Job was stopped by something
	// that has nothing to do with the image: its pod was evicted,
	// preempted or deleted, its node restarted or was lost, or the Job
	// itself is gone.
	ReasonInterrupted = "Interrupted"

	// ReasonSBOMNotUploaded says that the SBOM Job completed and that the
	// scanner has no SBOM of the image of the revision that it takes: the
	// Job uploaded none.
	ReasonSBOMNotUploaded = "SBOMNotUploaded"

	// ReasonJobExists says that the SBOM Job could not be created because
	// the namespace of the controller has a Job of its name that the
	// controller does not count as the Job of the image: one that is
	// being deleted, or one that something else made.
	ReasonJobExists = "JobExists"

	// ReasonUnknown says that the SBOM Job failed
	// in a way that the controller cannot name.
	ReasonUnknown = "Unknown"
)

// failureMessages holds the sentences used in status, events and artifacts.
// What the Job, kubelet or scanner said goes only to the log, in imageFailure.Detail.
var failureMessages = map[string]string{
	ReasonImagePullFailed:     "node could not pull the image",
	ReasonOutOfMemory:         "SBOM job was killed for using more memory than its limit",
	ReasonTempDirFull:         "SBOM job was evicted because its temp directory is full",
	ReasonDeadlineExceeded:    "SBOM job did not finish before its deadline",
	ReasonJobDeadlineExceeded: "SBOM job was ended at its deadline, as its pod started late or not at all",
	ReasonInterrupted:         "SBOM job was interrupted",
	ReasonSBOMNotUploaded:     "SBOM job completed and the scanner has no SBOM of the image",
	ReasonJobExists:           "SBOM job could not be created because a job of its name exists",
	ReasonUnknown:             "SBOM job failed in a way that the controller cannot tell",

	scanner.ExitUsage.Reason():            "SBOM job was started with a setting that its command does not accept",
	scanner.ExitImageNotMounted.Reason():  "SBOM job did not get the image mounted",
	scanner.ExitImageNotReadable.Reason(): "SBOM job cannot read the package database of the image",
	scanner.ExitSBOMFailed.Reason():       "scanner engine could not make the SBOM of the image",
	scanner.ExitJavaLookupFailed.Reason(): "lookups of the Java archives of the image got no answer",
	scanner.ExitUploadRefused.Reason():    "scanner refused the SBOM of the image",
	scanner.ExitUploadFailed.Reason():     "SBOM of the image could not be uploaded",
	scanner.ExitInternal.Reason():         "SBOM job failed in its own work",

	scanner.ReasonScanFailed: "scanner engine failed on the SBOM of the image",
}

const (
	// evictedReason is the reason of a pod that the kubelet evicted.
	evictedReason = "Evicted"

	// deadlineExceededReason is the reason of a pod, and of a condition
	// of a Job, that was active for longer than its deadline.
	deadlineExceededReason = "DeadlineExceeded"

	// tempDirEvictionPrefix is the start of the message of a pod that the
	// kubelet evicted for the size limit of an emptyDir volume. The text
	// is the kubelet's and not an API: any other eviction counts as an
	// interruption.
	tempDirEvictionPrefix = "Usage of EmptyDir volume"

	// oomKilledReason is the reason of a container
	// that was killed for its memory limit.
	oomKilledReason = "OOMKilled"

	// lostContainerExitCode is the exit code of a container whose end
	// the kubelet did not see, as when its node restarts.
	lostContainerExitCode = 255
)

// imageFailure says why an image has no SBOM or no findings.
type imageFailure struct {
	// Reason is one word that does not change between releases.
	Reason string

	// Message is the sentence of the reason, from failureMessages: one
	// sentence for a person, without a period and without the reference
	// of the image. It is what a tenant reads.
	Message string

	// Detail is what the Job, the kubelet or the scanner said about the
	// failure, or what the controller saw, as one line of text. It is
	// written to the log of the controller and nowhere else.
	Detail string
}

// newImageFailure returns a failure with the sentence of its reason. The
// detail, which is formatted, is kept for the log as one line of text of
// at most the length of the error column of the index of the artifact.
func newImageFailure(reason, format string, args ...any) *imageFailure {
	message, ok := failureMessages[reason]
	if !ok {
		message = failureMessages[ReasonUnknown]
	}
	detail := strings.Join(strings.Fields(fmt.Sprintf(format, args...)), " ")
	if runes := []rune(detail); len(runes) > artifact.MaxErrorLength {
		detail = string(runes[:artifact.MaxErrorLength])
	}
	return &imageFailure{Reason: reason, Message: message, Detail: detail}
}

// kubeletText returns a text of the kubelet or of a controller of
// Kubernetes as the end of a sentence: without the spaces around it and
// without its period.
func kubeletText(text string) string {
	return strings.TrimSuffix(strings.TrimSpace(text), ".")
}

// sbomJobFailure says why an SBOM Job that did not succeed failed, from
// its conditions and from the status of its pod. The pod is nil when it is
// gone.
func sbomJobFailure(job *batchv1.Job, pod *corev1.Pod) *imageFailure {
	var terminated *corev1.ContainerStateTerminated
	var waiting *corev1.ContainerStateWaiting
	if pod != nil {
		for i := range pod.Status.ContainerStatuses {
			if pod.Status.ContainerStatuses[i].Name != sbomContainerName {
				continue
			}
			terminated = pod.Status.ContainerStatuses[i].State.Terminated
			waiting = pod.Status.ContainerStatuses[i].State.Waiting
			break
		}
	}

	if terminated != nil && terminated.Reason == oomKilledReason {
		return newImageFailure(ReasonOutOfMemory, "the container was killed with exit code %d", terminated.ExitCode)
	}

	var code scanner.ExitCode
	if terminated != nil {
		code = scanner.ExitCode(terminated.ExitCode)
		// An eviction can follow a command failure. For a signal, the pod
		// and Job conditions below say why the command was stopped.
		reason := code.Reason()
		if _, known := failureMessages[reason]; known && reason != ReasonUnknown {
			return newImageFailure(reason, "%s", terminationText(terminated))
		}
	}

	if pod != nil {
		if pod.Status.Reason == evictedReason {
			if strings.HasPrefix(pod.Status.Message, tempDirEvictionPrefix) {
				return newImageFailure(ReasonTempDirFull, "%s", kubeletText(pod.Status.Message))
			}
			return newImageFailure(ReasonInterrupted, "%s", kubeletText(pod.Status.Message))
		}
		for i := range pod.Status.Conditions {
			c := &pod.Status.Conditions[i]
			if c.Type == corev1.DisruptionTarget && c.Status == corev1.ConditionTrue {
				return newImageFailure(ReasonInterrupted, "%s", kubeletText(c.Message))
			}
		}
		if pod.Status.Reason == deadlineExceededReason {
			if waiting != nil && waiting.Message != "" {
				return newImageFailure(ReasonDeadlineExceeded,
					"the pod passed its deadline: %s", kubeletText(waiting.Message))
			}
			return newImageFailure(ReasonDeadlineExceeded, "the pod passed its deadline")
		}
	}

	for i := range job.Status.Conditions {
		c := &job.Status.Conditions[i]
		if c.Status != corev1.ConditionTrue || c.Reason != deadlineExceededReason {
			continue
		}
		if c.Type != batchv1.JobFailed && c.Type != batchv1.JobFailureTarget {
			continue
		}
		if detail := notRunningDetail(pod, waiting); detail != "" {
			return newImageFailure(ReasonJobDeadlineExceeded, "the pod did not start: %s", detail)
		}
		return newImageFailure(ReasonJobDeadlineExceeded, "the job passed its deadline")
	}

	finished, _ := sbomJobFinished(job)
	switch {
	case code == scanner.ExitTerminated:
		return newImageFailure(ReasonInterrupted, "%s", terminationText(terminated))
	case terminated != nil && terminated.ExitCode == lostContainerExitCode:
		return newImageFailure(ReasonInterrupted, "the container was lost, as when a node restarts")
	case !finished:
		// A Job that has not ended is here because it is being deleted.
		return newImageFailure(ReasonInterrupted, "the job was deleted")
	case pod == nil:
		return newImageFailure(ReasonInterrupted, "the pod of the job is gone")
	case !pod.DeletionTimestamp.IsZero():
		return newImageFailure(ReasonInterrupted, "the pod of the job was deleted")
	case terminated != nil:
		return newImageFailure(ReasonUnknown, "the container ended with exit code %d", terminated.ExitCode)
	default:
		return newImageFailure(ReasonUnknown, "the pod of the job does not say why it failed")
	}
}

// terminationText returns what the sbom command said when it ended: the
// message of its termination message, and the reason of its exit code when
// the message cannot be read. It is the word of the Job, for the log.
func terminationText(terminated *corev1.ContainerStateTerminated) string {
	var message scanner.TerminationMessage
	if err := json.Unmarshal([]byte(terminated.Message), &message); err == nil && message.Message != "" {
		return message.Message
	}
	return fmt.Sprintf("sbom command ended with exit code %d (%s)",
		terminated.ExitCode, scanner.ExitCode(terminated.ExitCode).Reason())
}

// notRunningDetail says what keeps the pod of a Job from running, when
// the pod says so: the message of the scheduler for a pod that no node
// takes, or the message of a container that waits, as for an image that
// cannot be pulled. It is empty for a pod that runs and for one that is gone.
func notRunningDetail(pod *corev1.Pod, waiting *corev1.ContainerStateWaiting) string {
	if pod == nil {
		return ""
	}
	for i := range pod.Status.Conditions {
		c := &pod.Status.Conditions[i]
		if c.Type == corev1.PodScheduled && c.Status == corev1.ConditionFalse {
			return kubeletText(c.Message)
		}
	}
	if waiting != nil && waiting.Message != "" {
		return kubeletText(waiting.Message)
	}
	return ""
}

// The delays before an image whose SBOM Job failed gets another Job.
const (
	// minRetryDelay is the delay after the first failure.
	// It doubles with every failure that follows.
	minRetryDelay = time.Minute

	// maxRetryDelay caps the backoff for failures that can pass on their own.
	maxRetryDelay = 30 * time.Minute
)

// retryDelay returns an hour for failures the same Job would meet again.
// For other failures the delay doubles from one minute up to 30 minutes.
func retryDelay(reason string, failures int) time.Duration {
	switch reason {
	case scanner.ExitImageNotMounted.Reason(),
		scanner.ExitImageNotReadable.Reason(),
		scanner.ExitUsage.Reason(),
		ReasonTempDirFull,
		ReasonOutOfMemory:
		return time.Hour
	}
	delay := minRetryDelay
	for i := 1; i < failures && delay < maxRetryDelay; i++ {
		delay *= 2
	}
	return min(delay, maxRetryDelay)
}
