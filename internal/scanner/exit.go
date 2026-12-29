// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package scanner

// This file holds what an SBOM Job tells the controller when it ends: the
// exit codes of the sbom command and its termination message.

// ExitCode is an exit code of the sbom command. Every way the command
// gives up has a code of its own, so that the controller can tell them
// apart from the status of the pod. The codes start at 10: the ones below
// are used by the Go runtime and by shells, and a container that is killed
// ends with 137 or 255.
type ExitCode int

const (
	// ExitOK says that the SBOM was made and that the controller has
	// acknowledged its upload.
	ExitOK ExitCode = 0

	// ExitUsage says that a flag or an environment variable of the
	// command is missing or not valid. The Job was made wrong.
	ExitUsage ExitCode = 10

	// ExitSBOMFailed says that the engine failed to make the SBOM.
	ExitSBOMFailed ExitCode = 18

	// ExitJavaLookupFailed says that a lookup of Java archives got no
	// answer, so the SBOM would lack packages.
	ExitJavaLookupFailed ExitCode = 19

	// ExitUploadRefused says that the SBOM was made and that the upload
	// was refused for good: by a scanner of another engine or SBOM
	// revision, for its size, or for a full volume.
	ExitUploadRefused ExitCode = 20

	// ExitUploadFailed says that the SBOM was made and that no upload
	// was acknowledged before the deadline of the command.
	ExitUploadFailed ExitCode = 21

	// ExitDeadlineExceeded says that the deadline of the command passed
	// before the SBOM was made.
	ExitDeadlineExceeded ExitCode = 22

	// ExitTerminated says that the command got SIGTERM or SIGINT:
	// the pod is evicted, preempted or deleted.
	ExitTerminated ExitCode = 23

	// ExitInternal says that the command failed in its own work, such
	// as writing to its temp directory.
	ExitInternal ExitCode = 24

	// ExitImageNotMounted says that the mount path is missing or is not a directory.
	ExitImageNotMounted ExitCode = 25

	// ExitImageNotReadable says that the Job cannot read an OS package database in the image.
	ExitImageNotReadable ExitCode = 26
)

// Reason names the outcome of the command. An unrecognized code gets Unknown.
func (c ExitCode) Reason() string {
	switch c {
	case ExitOK:
		return "Uploaded"
	case ExitUsage:
		return "Usage"
	case ExitSBOMFailed:
		return "SBOMFailed"
	case ExitJavaLookupFailed:
		return "JavaLookupFailed"
	case ExitUploadRefused:
		return "UploadRefused"
	case ExitUploadFailed:
		return "UploadFailed"
	case ExitDeadlineExceeded:
		return "DeadlineExceeded"
	case ExitTerminated:
		return "Terminated"
	case ExitInternal:
		return "Internal"
	case ExitImageNotMounted:
		return "ImageNotMounted"
	case ExitImageNotReadable:
		return "ImageNotReadable"
	default:
		return "Unknown"
	}
}

// MaxTerminationMessageSize is the size in bytes at which the kubelet
// cuts a termination message. The message of the command is smaller.
const MaxTerminationMessageSize = 4096

// TerminationMessage is what the sbom command writes as JSON to the
// termination message path of its container when it ends, which the
// controller reads from the status of the pod.
type TerminationMessage struct {
	// Code is the exit code of the command.
	Code ExitCode `json:"code"`

	// Reason is the reason of the code.
	Reason string `json:"reason"`

	// Message says what happened, for a person. It is cut short when it
	// is long.
	Message string `json:"message"`

	// HasClosedDirs says that Message names directories the command could not open.
	HasClosedDirs bool `json:"hasClosedDirs,omitempty"`
}
