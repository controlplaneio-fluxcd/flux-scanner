// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package scanner

// Flags of the sbom command, without their leading dashes.
const (
	// FlagImage names the image to pull.
	FlagImage = "image"
	// FlagPlatform selects the platform of the image.
	FlagPlatform = "platform"
	// FlagUploadURL names the controller's upload endpoint.
	FlagUploadURL = "upload-url"
	// FlagTempDir names the directory to work in.
	FlagTempDir = "temp-dir"
	// FlagTempLimit gives the size limit of that directory.
	FlagTempLimit = "temp-limit"
	// FlagMemoryLimit gives the memory limit of the container.
	FlagMemoryLimit = "memory-limit"
	// FlagDeadline gives the time the command has.
	FlagDeadline = "deadline"
	// FlagProvider selects the source of cloud credentials.
	FlagProvider = "provider"
	// FlagPullSecretsDir names the directory of the mounted pull secrets.
	FlagPullSecretsDir = "pull-secrets-dir"
	// FlagRegistryCertDir names the mounted registry certificate Secret.
	FlagRegistryCertDir = "registry-cert-dir"
	// FlagRegistryProxyDir names the mounted registry proxy Secret.
	FlagRegistryProxyDir = "registry-proxy-dir"
	// FlagTerminationMessagePath names the file that receives the result.
	FlagTerminationMessagePath = "termination-message-path"
)

const (
	// SBOMEnvPrefix starts the environment variable of an sbom flag.
	SBOMEnvPrefix = "SBOM_"
	// SBOMMemoryLimitEnv carries the container's memory limit from the kubelet.
	SBOMMemoryLimitEnv = SBOMEnvPrefix + "MEMORY_LIMIT"
	// TempDirEnv names the temp directory of the scanner process.
	TempDirEnv = "TMPDIR"
)

const (
	// ProviderGeneric uses pull secrets without a cloud identity.
	ProviderGeneric = "generic"
	// ProviderAWS uses the workload identity of AWS.
	ProviderAWS = "aws"
	// ProviderAzure uses the workload identity of Azure.
	ProviderAzure = "azure"
	// ProviderGCP uses the workload identity of Google Cloud.
	ProviderGCP = "gcp"
)
