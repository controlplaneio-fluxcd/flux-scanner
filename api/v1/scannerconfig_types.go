// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package v1

import (
	"time"

	"github.com/fluxcd/pkg/apis/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const (
	// ScannerConfigKind is the kind of the ScannerConfig API.
	ScannerConfigKind = "ScannerConfig"

	// ScannerConfigName is the only accepted name of a ScannerConfig.
	// The controller reads only the object in its own namespace.
	ScannerConfigName = "flux-scanner"

	// DatabaseReadyCondition says whether every required database is in use
	// and the vulnerability database is fresh enough to scan with.
	DatabaseReadyCondition = "DatabaseReady"

	// DatabaseFetchFailedCondition is present while the last check or download of
	// a database failed.
	DatabaseFetchFailedCondition = "DatabaseFetchFailed"

	// DiskPressureCondition is present while the scanner refuses SBOMs
	// because its volume is low on space.
	DiskPressureCondition = "DiskPressure"

	// VEXSourceReadyCondition is true while the current VEX source artifact is in force,
	// false while the source cannot be read, fetched or applied, and absent when the
	// spec has no reference. Ready does not depend on it.
	VEXSourceReadyCondition = "VEXSourceReady"

	DefaultSBOMRetention    = 30 * 24 * time.Hour
	DefaultRegistryProvider = "generic"
	DefaultSBOMConcurrency  = 4
	DefaultSBOMJobTimeout   = 15 * time.Minute
	DefaultDatabaseInterval = 2 * time.Hour
	DefaultDatabaseMaxAge   = 120 * time.Hour
)

// ScannerConfigSpec defines the cluster-wide settings of flux-scanner.
// Every field is optional; an empty spec uses the built-in defaults.
type ScannerConfigSpec struct {
	// Registry configures access to the registries that the scanned images are pulled from.
	// +optional
	Registry *RegistryConfig `json:"registry,omitempty"`

	// SBOM configures how the SBOMs of the images are built and kept.
	// +optional
	SBOM *SBOMConfig `json:"sbom,omitempty"`

	// Scan configures how the SBOMs are scanned for vulnerabilities.
	// +optional
	Scan *ScanConfig `json:"scan,omitempty"`

	// Database configures vulnerability database updates and mirrors.
	// +optional
	Database *DatabaseConfig `json:"database,omitempty"`

	// VEX configures the OpenVEX documents that apply to every namespace.
	// +optional
	VEX *VEXConfig `json:"vex,omitempty"`
}

// RegistryConfig configures access to the registries that the scanned images
// are pulled from. It does not apply to the OCI repositories of the Trivy databases.
type RegistryConfig struct {
	// Provider is the cloud provider whose workload identity is used in addition
	// to the imagePullSecrets of the flux-scanner-sbom service account.
	// Defaults to generic, which uses the imagePullSecrets only.
	// +kubebuilder:validation:Enum=generic;aws;azure;gcp
	// +optional
	Provider string `json:"provider,omitempty"`

	// CertSecretRef names a local Opaque or kubernetes.io/tls Secret mounted by the SBOM Jobs.
	// Its PEM-encoded ca.crt extends system trust; tls.crt and tls.key provide a client
	// certificate. The Secret can hold the CA, the client certificate and key, or both.
	// +optional
	// +kubebuilder:validation:XValidation:rule="self.name != ''",message="certSecretRef.name must not be empty"
	CertSecretRef *meta.LocalObjectReference `json:"certSecretRef,omitempty"`

	// ProxySecretRef names a local Secret mounted by the SBOM Jobs to reach the registries.
	// It holds the proxy URL in address, and optionally username, password and noProxy
	// (a list of hosts in NO_PROXY format).
	// +optional
	// +kubebuilder:validation:XValidation:rule="self.name != ''",message="proxySecretRef.name must not be empty"
	ProxySecretRef *meta.LocalObjectReference `json:"proxySecretRef,omitempty"`
}

// SBOMConfig configures how the SBOMs of the images are built and kept.
type SBOMConfig struct {
	// Concurrency is the maximum number of SBOM Jobs that run at once.
	// Defaults to 4.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=64
	// +optional
	Concurrency *int32 `json:"concurrency,omitempty"`

	// Retention is how long the scanner keeps the SBOM and findings of
	// an image after no scanned pod runs it. Defaults to 720h (30 days).
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Pattern="^([0-9]+(\\.[0-9]+)?(s|m|h))+$"
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('1h')",message="retention must be at least 1h"
	// +optional
	Retention *metav1.Duration `json:"retention,omitempty"`

	// Job sets the limits of each Job that pulls an image and builds its SBOM.
	// +optional
	Job *SBOMJobConfig `json:"job,omitempty"`
}

// SBOMJobConfig sets the limits of one SBOM Job.
type SBOMJobConfig struct {
	// MemoryLimit is the memory limit of the container. Defaults to 2Gi.
	// +kubebuilder:validation:XValidation:rule="quantity(string(self)).isGreaterThan(quantity('0'))",message="memoryLimit must be greater than zero"
	// +optional
	MemoryLimit *resource.Quantity `json:"memoryLimit,omitempty"`

	// TempLimit is the size limit of the emptyDir temp volume, which
	// holds the pulled image layers. Defaults to 12Gi.
	// +kubebuilder:validation:XValidation:rule="quantity(string(self)).isGreaterThan(quantity('0'))",message="tempLimit must be greater than zero"
	// +optional
	TempLimit *resource.Quantity `json:"tempLimit,omitempty"`

	// Timeout is how long the pod may run to pull the image, build its
	// SBOM and upload it. Must be between 2m and 24h. Defaults to 15m.
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Pattern="^([0-9]+(\\.[0-9]+)?(s|m|h))+$"
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('2m')",message="timeout must be at least 2m"
	// +kubebuilder:validation:XValidation:rule="duration(self) <= duration('24h')",message="timeout must be at most 24h"
	// +optional
	Timeout *metav1.Duration `json:"timeout,omitempty"`
}

// ScanConfig configures how the SBOMs are scanned for vulnerabilities.
type ScanConfig struct {
	// Concurrency is the number of SBOMs the scanner scans at once.
	// Defaults to the CPU count of the scanner container.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=64
	// +optional
	Concurrency *int32 `json:"concurrency,omitempty"`
}

// DatabaseConfig configures vulnerability database updates and mirrors.
// +kubebuilder:validation:XValidation:rule="!(has(self.grype) && has(self.trivy))",message="database.grype and database.trivy cannot both be set"
type DatabaseConfig struct {
	// Interval is the wait after a successful check for a newer
	// database build. Failed updates retry sooner. Defaults to 2h.
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Pattern="^([0-9]+(\\.[0-9]+)?(s|m|h))+$"
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('1m')",message="interval must be at least 1m"
	// +optional
	Interval *metav1.Duration `json:"interval,omitempty"`

	// MaxAge is the maximum age of the vulnerability database, counted
	// from when it was built, past which scanning stops. Defaults to 120h.
	// +kubebuilder:validation:Type=string
	// +kubebuilder:validation:Pattern="^([0-9]+(\\.[0-9]+)?(s|m|h))+$"
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('1h')",message="maxAge must be at least 1h"
	// +optional
	MaxAge *metav1.Duration `json:"maxAge,omitempty"`

	// CertSecretRef names a local Opaque or kubernetes.io/tls Secret for database connections.
	// Its PEM-encoded ca.crt extends system trust; tls.crt and tls.key provide a client
	// certificate. The Secret can hold the CA, the client certificate and key, or both.
	// +optional
	// +kubebuilder:validation:XValidation:rule="self.name != ''",message="certSecretRef.name must not be empty"
	CertSecretRef *meta.LocalObjectReference `json:"certSecretRef,omitempty"`

	// ProxySecretRef names a local Secret with the proxy for the database servers.
	// It holds the proxy URL in address, and optionally username, password and noProxy
	// (a list of hosts in NO_PROXY format).
	// +optional
	// +kubebuilder:validation:XValidation:rule="self.name != ''",message="proxySecretRef.name must not be empty"
	ProxySecretRef *meta.LocalObjectReference `json:"proxySecretRef,omitempty"`

	// Grype holds database mirror settings for the Grype engine.
	// Must not be set when running the Trivy engine.
	// +optional
	Grype *GrypeDatabaseConfig `json:"grype,omitempty"`

	// Trivy holds database mirror settings for the Trivy engine.
	// Must not be set when running the Grype engine.
	// +optional
	Trivy *TrivyDatabaseConfig `json:"trivy,omitempty"`
}

// GrypeDatabaseConfig configures the database source of the Grype engine.
type GrypeDatabaseConfig struct {
	// URL is the listing URL: either a latest.json file or the base URL holding
	// v6/latest.json. It must have a host and cannot contain whitespace,
	// a user, a password, a query or a fragment.
	// Defaults to https://grype.anchore.io/databases.
	// +kubebuilder:validation:Pattern="^https?://[^/@?#:\\s][^/@?#\\s]*(/[^?#\\s]*)?$"
	// +kubebuilder:validation:MaxLength=2048
	// +optional
	URL string `json:"url,omitempty"`
}

// TrivyDatabaseConfig configures the OCI database mirrors of Trivy.
type TrivyDatabaseConfig struct {
	// Repositories lists tagged OCI references for the vulnerability database,
	// tried in order. Defaults to mirror.gcr.io/aquasec/trivy-db:2 and
	// ghcr.io/aquasecurity/trivy-db:2.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=8
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=512
	// +optional
	Repositories []string `json:"repositories,omitempty"`

	// JavaRepositories lists tagged OCI references for the Java archive index,
	// tried in order. Defaults to mirror.gcr.io/aquasec/trivy-java-db:1 and
	// ghcr.io/aquasecurity/trivy-java-db:1.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=8
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=512
	// +optional
	JavaRepositories []string `json:"javaRepositories,omitempty"`
}

// VEXConfig configures the OpenVEX documents whose statements
// apply to the findings of every namespace.
type VEXConfig struct {
	// SourceRef points to a Flux source in the namespace of the ScannerConfig
	// whose artifact holds OpenVEX documents. Their statements are applied to
	// the findings of every VulnerabilityScan, after the ones of its .spec.vex.
	// +optional
	SourceRef *VEXSourceReference `json:"sourceRef,omitempty"`
}

// VEXSourceReference is a reference to a Flux source in the namespace
// of the ScannerConfig, whose artifact holds OpenVEX documents.
type VEXSourceReference struct {
	// Kind of the source.
	// +kubebuilder:validation:Enum=GitRepository;OCIRepository;Bucket;ExternalArtifact
	// +required
	Kind string `json:"kind"`

	// Name of the source, in the namespace of the ScannerConfig.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +required
	Name string `json:"name"`

	// Path is a directory or a file in the artifact of the source. The
	// OpenVEX documents among the .json files under it are read.
	// When omitted, the whole artifact is searched.
	// +kubebuilder:validation:MaxLength=1024
	// +kubebuilder:validation:XValidation:rule="!self.startsWith('/') && !self.split('/').exists(s, s == '..')",message="path must be relative and must not contain '..'"
	// +optional
	Path string `json:"path,omitempty"`
}

// ScannerConfigStatus defines the observed state of flux-scanner.
type ScannerConfigStatus struct {
	meta.ReconcileRequestStatus `json:",inline"`

	// Conditions contains the conditions of the configuration and of the scanner:
	// Ready, Reconciling, Stalled, DatabaseReady, DatabaseFetchFailed, DiskPressure and VEXSourceReady.
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// Engine is the running scanner engine.
	// +optional
	Engine *EngineStatus `json:"engine,omitempty"`

	// Database is the vulnerability database in use.
	// +optional
	Database *DatabaseStatus `json:"database,omitempty"`

	// VEXSource is the artifact of the VEX source in force.
	// +optional
	VEXSource *VEXSourceStatus `json:"vexSource,omitempty"`
}

// EngineStatus identifies the running scanner engine.
type EngineStatus struct {
	// Name of the engine, grype or trivy.
	// +required
	Name string `json:"name"`

	// Version of the engine.
	// +required
	Version string `json:"version"`
}

// DatabaseStatus identifies the vulnerability database in use.
type DatabaseStatus struct {
	// Build is the name of the build.
	// +required
	Build string `json:"build"`

	// BuiltAt is when the publisher built it.
	// +optional
	BuiltAt *metav1.Time `json:"builtAt,omitempty"`
}

// VEXSourceStatus reports which artifact of the VEX source is in force.
type VEXSourceStatus struct {
	// LastAppliedRevision is the revision of the source artifact
	// whose statements are applied to the findings.
	// +optional
	LastAppliedRevision string `json:"lastAppliedRevision,omitempty"`

	// LastAppliedDigest is the digest of that artifact.
	// +optional
	LastAppliedDigest string `json:"lastAppliedDigest,omitempty"`

	// LastAttemptedRevision is the revision of the last
	// source artifact the controller tried to apply.
	// +optional
	LastAttemptedRevision string `json:"lastAttemptedRevision,omitempty"`
}

// GetConditions returns the status conditions of the object.
func (in *ScannerConfig) GetConditions() []metav1.Condition {
	return in.Status.Conditions
}

// SetConditions sets the status conditions on the object.
func (in *ScannerConfig) SetConditions(conditions []metav1.Condition) {
	in.Status.Conditions = conditions
}

// SetLastHandledReconcileAt sets the last handled reconcile time in the status.
func (in *ScannerConfig) SetLastHandledReconcileAt(value string) {
	in.Status.LastHandledReconcileAt = value
}

// +kubebuilder:storageversion
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp"
// +kubebuilder:printcolumn:name="Engine",type="string",JSONPath=".status.engine.name"
// +kubebuilder:printcolumn:name="Database",type="date",JSONPath=".status.database.builtAt"
// +kubebuilder:printcolumn:name="Ready",type="string",JSONPath=".status.conditions[?(@.type==\"Ready\")].status"
// +kubebuilder:printcolumn:name="VEX",type="string",JSONPath=".status.conditions[?(@.type==\"VEXSourceReady\")].status"
// +kubebuilder:printcolumn:name="Status",type="string",JSONPath=".status.conditions[?(@.type==\"Ready\")].message"

// ScannerConfig is the Schema for the scannerconfigs API.
// +kubebuilder:validation:XValidation:rule="self.metadata.name == 'flux-scanner'",message="the only accepted name for a ScannerConfig is 'flux-scanner'"
type ScannerConfig struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   ScannerConfigSpec   `json:"spec,omitempty"`
	Status ScannerConfigStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// ScannerConfigList contains a list of ScannerConfig.
type ScannerConfigList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ScannerConfig `json:"items"`
}

func init() {
	SchemeBuilder.Register(&ScannerConfig{}, &ScannerConfigList{})
}
