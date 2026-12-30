// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package scanner

// Flags of the sbom command, without their leading dashes.
const (
	// FlagImage names the image described by the SBOM.
	FlagImage = "image"
	// FlagImageDir names the directory where the image is mounted.
	FlagImageDir = "image-dir"
	// FlagPlatform names the platform described by the SBOM.
	FlagPlatform = "platform"
	// FlagUploadURL names the controller's upload endpoint.
	FlagUploadURL = "upload-url"
	// FlagUploadCA gives the PEM certificates trusted for uploads and Java lookups.
	FlagUploadCA = "upload-ca"
	// FlagUploadTokenFile names the file containing the pod's upload token.
	FlagUploadTokenFile = "upload-token-file"
	// FlagTempDir names the directory to work in.
	FlagTempDir = "temp-dir"
	// FlagMemoryLimit gives the memory limit of the container.
	FlagMemoryLimit = "memory-limit"
	// FlagDeadline gives the time the command has.
	FlagDeadline = "deadline"
	// FlagTerminationMessagePath names the file that receives the result.
	FlagTerminationMessagePath = "termination-message-path"
)

const (
	// SBOMEnvPrefix starts the environment variable of an sbom flag.
	SBOMEnvPrefix = "SBOM_"
	// SBOMMemoryLimitEnv carries the container's memory limit from the kubelet.
	SBOMMemoryLimitEnv = SBOMEnvPrefix + "MEMORY_LIMIT"
	// SBOMUploadCAEnv carries the upload CA from the controller.
	SBOMUploadCAEnv = SBOMEnvPrefix + "UPLOAD_CA"
	// TempDirEnv names the temp directory of the scanner process.
	TempDirEnv = "TMPDIR"
)
