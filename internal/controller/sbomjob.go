// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/client"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

const (
	// SBOMJobName is the name that the SBOM Jobs and their pods carry in
	// the app.kubernetes.io/name label, the start of the name of every
	// SBOM Job and the name of their service account. The NetworkPolicy
	// of the upload port selects the pods by the label. It is not the
	// name of the controller, whose Service selects the controller's pod.
	SBOMJobName = "flux-scanner-sbom"

	// ScannerContainerName is the name of the container of the scanner
	// in the pod of the controller. An SBOM Job runs its image.
	ScannerContainerName = "scanner"

	// nameLabel and managedByLabel are the labels of an SBOM Job and of
	// its pod. The cache of the controller holds the Jobs that have both.
	nameLabel      = "app.kubernetes.io/name"
	managedByLabel = "app.kubernetes.io/managed-by"

	// managedByValue is the value of the managedByLabel of an SBOM Job.
	managedByValue = "flux-scanner"

	// jobNameLabel is the label that the Job controller
	// sets on a pod, with the name of its Job.
	jobNameLabel = "batch.kubernetes.io/job-name"

	// sbomContainerName is the name of the container of an SBOM Job.
	sbomContainerName = "sbom"

	// azureIdentityLabel is the label by which the workload identity
	// webhook of Azure picks the pods that it gives a token to.
	azureIdentityLabel = "azure.workload.identity/use"

	// sbomTempDir is where the temp directory of an SBOM Job is mounted,
	// the only place its container can write.
	sbomTempDir = "/tmp"

	// sbomPullSecretsDir is where the pull secrets of an SBOM Job are
	// mounted, each in a directory with the name of its Secret.
	sbomPullSecretsDir = "/pull-secrets"

	// sbomCommandMargin is the time by which the deadline of the sbom
	// command comes before the deadline of its pod, so that the command
	// ends with its own exit code and message.
	sbomCommandMargin = time.Minute

	// sbomJobTTL is the time after which Kubernetes deletes a finished
	// SBOM Job. It is a safety net: the controller deletes a Job itself
	// once it has read how it ended.
	sbomJobTTL = time.Hour
)

var (
	// ImageAnnotation is the annotation of an SBOM Job and of its pod
	// with the image that the Job pulls, as <registry>/<repository>@<digest>.
	ImageAnnotation = fmt.Sprintf("%s/image", fluxcdv1.GroupVersion.Group)

	// ImageKeyAnnotation is the annotation of an SBOM Job and of its pod
	// with the key of the image that the SBOM is of, as <digest>/<os>/<arch>.
	ImageKeyAnnotation = fmt.Sprintf("%s/image-key", fluxcdv1.GroupVersion.Group)

	// sbomCPURequest and sbomMemoryRequest are the requests of the
	// container of an SBOM Job. The memory request is the limit when the
	// limit is lower.
	sbomCPURequest    = resource.MustParse("200m")
	sbomMemoryRequest = resource.MustParse("512Mi")
)

// SBOMJobOptions holds the settings of the SBOM Jobs.
type SBOMJobOptions struct {
	// Namespace is the namespace of the controller, where the Jobs run.
	Namespace string

	// ScannerImage overrides the image of the scanner container for the Jobs.
	// When it is empty, PodName is required to read the running image.
	ScannerImage string

	// PodName names the controller pod whose node scheduling settings the Jobs use.
	PodName string

	// UploadURL is the address of the upload endpoint of the controller
	// as a Job reaches it, such as http://flux-scanner.flux-system.svc:9292.
	UploadURL string

	sbomJobSettings
}

// sbomJobSettings holds the Job options supplied by ScannerConfig.
type sbomJobSettings struct {
	// Provider is where the sbom command gets registry credentials
	// besides the pull secrets: generic, aws, azure or gcp.
	Provider string

	// RegistryCertSecret and RegistryProxySecret are mounted by name when set.
	RegistryCertSecret  string
	RegistryProxySecret string

	// MemoryLimit is the memory limit of the container of a Job.
	MemoryLimit resource.Quantity

	// TempLimit is the size limit of the temp directory of a Job.
	TempLimit resource.Quantity

	// Deadline is the time the pod of a Job can be active. The sbom
	// command gets a deadline that is sbomCommandMargin earlier, and the
	// Job one that is twice as long, for a pod that never starts.
	Deadline time.Duration

	// MaxJobs is the number of Jobs that run at once.
	MaxJobs int
}

// sameJob compares the settings of one Job, excluding how many Jobs may run at once.
func (s sbomJobSettings) sameJob(other sbomJobSettings) bool {
	return s.Provider == other.Provider && s.RegistryCertSecret == other.RegistryCertSecret &&
		s.RegistryProxySecret == other.RegistryProxySecret && s.Deadline == other.Deadline &&
		s.MemoryLimit.Equal(other.MemoryLimit) && s.TempLimit.Equal(other.TempLimit)
}

// adoptedJobSettings recovers the settings of a Job started by an earlier controller.
func adoptedJobSettings(job *batchv1.Job) sbomJobSettings {
	var settings sbomJobSettings
	pod := &job.Spec.Template.Spec
	for _, c := range pod.Containers {
		if c.Name != sbomContainerName {
			continue
		}
		settings.MemoryLimit = *c.Resources.Limits.Memory()
		for _, arg := range c.Args {
			flag, value, _ := strings.Cut(arg, "=")
			switch flag {
			case "--" + scanner.FlagProvider:
				settings.Provider = value
			case "--" + scanner.FlagDeadline:
				deadline, err := time.ParseDuration(value)
				if err == nil {
					settings.Deadline = deadline + sbomCommandMargin
				}
			}
		}
	}
	for _, v := range pod.Volumes {
		switch {
		case v.Name == "temp" && v.EmptyDir != nil && v.EmptyDir.SizeLimit != nil:
			settings.TempLimit = *v.EmptyDir.SizeLimit
		case v.Name == "registry-cert" && v.Secret != nil:
			settings.RegistryCertSecret = v.Secret.SecretName
		case v.Name == "registry-proxy" && v.Secret != nil:
			settings.RegistryProxySecret = v.Secret.SecretName
		}
	}
	return settings
}

// Validate checks the settings of the SBOM Jobs.
func (o SBOMJobOptions) Validate() error {
	var errs []error
	if o.Namespace == "" {
		errs = append(errs, errors.New("the namespace of the SBOM jobs is not set"))
	}
	if o.ScannerImage == "" && o.PodName == "" {
		errs = append(errs, errors.New("neither the scanner image nor the name of the pod of the controller is set"))
	}
	if o.UploadURL == "" {
		errs = append(errs, errors.New("the upload URL is not set"))
	}
	switch o.Provider {
	case scanner.ProviderGeneric, scanner.ProviderAWS, scanner.ProviderAzure, scanner.ProviderGCP:
	default:
		errs = append(errs, fmt.Errorf("provider %q is not one of generic, aws, azure and gcp", o.Provider))
	}
	if o.MemoryLimit.Sign() <= 0 {
		errs = append(errs, errors.New("the memory limit of an SBOM job must be greater than zero"))
	}
	if o.TempLimit.Sign() <= 0 {
		errs = append(errs, errors.New("the temp directory limit of an SBOM job must be greater than zero"))
	}
	if o.Deadline < 2*sbomCommandMargin {
		errs = append(errs, fmt.Errorf("the deadline of an SBOM job must be at least %s", 2*sbomCommandMargin))
	}
	if o.Deadline > 24*time.Hour {
		errs = append(errs, errors.New("the deadline of an SBOM job must be at most 24h"))
	}
	if o.MaxJobs < 1 {
		errs = append(errs, errors.New("the number of SBOM jobs at once must be at least 1"))
	}
	if o.MaxJobs > 64 {
		errs = append(errs, errors.New("the number of SBOM jobs at once must be at most 64"))
	}
	return errors.Join(errs...)
}

// sbomJobLabels returns the labels of an SBOM Job and of its pod.
func sbomJobLabels() map[string]string {
	return map[string]string{
		nameLabel:      SBOMJobName,
		managedByLabel: managedByValue,
	}
}

// SBOMJobSelector returns the selector of the SBOM Jobs,
// by which the cache of the controller is restricted to them.
func SBOMJobSelector() labels.Selector {
	return labels.SelectorFromSet(sbomJobLabels())
}

// isSBOMJobPod says whether a pod carries the labels of the pod of an SBOM
// Job. The caller checks the namespace.
func isSBOMJobPod(pod *corev1.Pod) bool {
	return pod.Labels[nameLabel] == SBOMJobName && pod.Labels[managedByLabel] == managedByValue
}

// sbomJobName returns the name of the SBOM Job of an image. The name
// depends on the key alone, so one image never has two Jobs, whoever
// starts them. A key is too long for a name, which also names the pod and
// is a label value, so the name ends with a hash of the key. The image is
// in the annotations of the Job.
func sbomJobName(key scanner.ImageKey) string {
	sum := sha256.Sum256([]byte(key.String()))
	return SBOMJobName + "-" + hex.EncodeToString(sum[:12])
}

// sbomJobImageKey returns the key of the image of an SBOM Job,
// which is in its annotations.
func sbomJobImageKey(job *batchv1.Job) (scanner.ImageKey, error) {
	return parseImageKey(job.Annotations[ImageKeyAnnotation])
}

// parseImageKey reads the key of an image written as <digest>/<os>/<arch>.
func parseImageKey(text string) (scanner.ImageKey, error) {
	parts := strings.Split(text, "/")
	if len(parts) != 3 {
		return scanner.ImageKey{}, fmt.Errorf("image key %q is not written as digest/os/arch", text)
	}
	key := scanner.ImageKey{Digest: parts[0], Platform: scanner.Platform{OS: parts[1], Arch: parts[2]}}
	if err := key.Validate(); err != nil {
		return scanner.ImageKey{}, fmt.Errorf("image key %q is not valid: %w", text, err)
	}
	return key, nil
}

// sbomJobFinished says whether an SBOM Job has ended, and whether it
// succeeded. A Job has ended once it has the condition that says how, also
// before Kubernetes is done with its pod: a Job that failed for its
// deadline or for an eviction gets FailureTarget while its pod is still
// there, and Failed once the pod is deleted, with what it said.
func sbomJobFinished(job *batchv1.Job) (finished, succeeded bool) {
	for i := range job.Status.Conditions {
		c := &job.Status.Conditions[i]
		if c.Status != corev1.ConditionTrue {
			continue
		}
		switch c.Type {
		case batchv1.JobComplete, batchv1.JobSuccessCriteriaMet:
			return true, true
		case batchv1.JobFailed, batchv1.JobFailureTarget:
			finished = true
		}
	}
	return finished, false
}

// sbomJobPullSecrets reads the pull Secret names from the Job service account.
func sbomJobPullSecrets(ctx context.Context, reader client.Reader, namespace string) ([]string, error) {
	var account corev1.ServiceAccount
	if err := reader.Get(ctx, client.ObjectKey{Namespace: namespace, Name: SBOMJobName}, &account); err != nil {
		return nil, fmt.Errorf("failed to get the service account of the SBOM jobs: %w", err)
	}
	names := make([]string, 0, len(account.ImagePullSecrets))
	for _, secret := range account.ImagePullSecrets {
		if secret.Name != "" {
			names = append(names, secret.Name)
		}
	}
	return names, nil
}

// SBOMJobTemplate holds the scanner image and node scheduling settings for SBOM Jobs.
type SBOMJobTemplate struct {
	// Image is the image of the scanner program.
	Image string

	// PullPolicy is the pull policy of the scanner container of the pod
	// of the controller. Empty leaves the choice to Kubernetes.
	PullPolicy corev1.PullPolicy

	Tolerations  []corev1.Toleration
	NodeSelector map[string]string
	NodeAffinity *corev1.NodeAffinity
}

// newSBOMJob returns the Job that makes the SBOM of the image at reference
// and uploads it to the controller.
func newSBOMJob(opts SBOMJobOptions, key scanner.ImageKey, reference string, template SBOMJobTemplate, pullSecrets []string) *batchv1.Job {
	annotations := map[string]string{
		ImageAnnotation:    reference,
		ImageKeyAnnotation: key.String(),
	}
	podLabels := sbomJobLabels()
	if opts.Provider == scanner.ProviderAzure {
		podLabels[azureIdentityLabel] = "true"
	}

	arg := func(name, value string) string { return "--" + name + "=" + value }
	args := []string{
		"sbom",
		arg(scanner.FlagImage, reference),
		arg(scanner.FlagPlatform, key.Platform.String()),
		arg(scanner.FlagUploadURL, opts.UploadURL),
		arg(scanner.FlagTempDir, sbomTempDir),
		arg(scanner.FlagTempLimit, opts.TempLimit.String()),
		arg(scanner.FlagDeadline, (opts.Deadline - sbomCommandMargin).String()),
		arg(scanner.FlagProvider, opts.Provider),
	}

	volumes := make([]corev1.Volume, 0, 1+len(pullSecrets))
	volumes = append(volumes, corev1.Volume{
		Name: "temp",
		VolumeSource: corev1.VolumeSource{
			EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: new(opts.TempLimit.DeepCopy())},
		},
	})
	mounts := make([]corev1.VolumeMount, 0, 1+len(pullSecrets))
	mounts = append(mounts, corev1.VolumeMount{
		Name:      "temp",
		MountPath: sbomTempDir,
	})
	if len(pullSecrets) > 0 {
		args = append(args, arg(scanner.FlagPullSecretsDir, sbomPullSecretsDir))
	}
	mountSecret := func(volume, name, path string) {
		volumes = append(volumes, corev1.Volume{
			Name: volume,
			VolumeSource: corev1.VolumeSource{
				// A missing Secret must let the command start so it can report Credentials.
				Secret: &corev1.SecretVolumeSource{SecretName: name, Optional: new(true)},
			},
		})
		mounts = append(mounts, corev1.VolumeMount{
			Name:      volume,
			MountPath: path,
			ReadOnly:  true,
		})
	}
	for i, name := range pullSecrets {
		// The name of a Secret can be longer than the name of a volume.
		mountSecret(fmt.Sprintf("pull-secret-%d", i), name, sbomPullSecretsDir+"/"+name)
	}
	if opts.RegistryCertSecret != "" {
		mountSecret("registry-cert", opts.RegistryCertSecret, "/registry-cert")
		args = append(args, arg(scanner.FlagRegistryCertDir, "/registry-cert"))
	}
	if opts.RegistryProxySecret != "" {
		mountSecret("registry-proxy", opts.RegistryProxySecret, "/registry-proxy")
		args = append(args, arg(scanner.FlagRegistryProxyDir, "/registry-proxy"))
	}

	memoryRequest := sbomMemoryRequest
	if opts.MemoryLimit.Cmp(memoryRequest) < 0 {
		memoryRequest = opts.MemoryLimit
	}

	nodeSelector := make(map[string]string, len(template.NodeSelector)+1)
	maps.Copy(nodeSelector, template.NodeSelector)
	// The scanner image only runs on Linux.
	nodeSelector[corev1.LabelOSStable] = string(corev1.Linux)
	var affinity *corev1.Affinity
	if template.NodeAffinity != nil {
		affinity = &corev1.Affinity{NodeAffinity: template.NodeAffinity.DeepCopy()}
	}
	var tolerations []corev1.Toleration
	if template.Tolerations != nil {
		tolerations = make([]corev1.Toleration, len(template.Tolerations))
		for i := range template.Tolerations {
			template.Tolerations[i].DeepCopyInto(&tolerations[i])
		}
	}

	return &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   opts.Namespace,
			Name:        sbomJobName(key),
			Labels:      sbomJobLabels(),
			Annotations: annotations,
		},
		Spec: batchv1.JobSpec{
			// With RestartPolicyNever and no retries, the failed pod stays
			// so the controller can read the reason for its failure.
			BackoffLimit:            new(int32(0)),
			ActiveDeadlineSeconds:   new(int64(2 * opts.Deadline / time.Second)),
			TTLSecondsAfterFinished: new(int32(sbomJobTTL / time.Second)),
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      podLabels,
					Annotations: annotations,
				},
				Spec: corev1.PodSpec{
					RestartPolicy:                corev1.RestartPolicyNever,
					NodeSelector:                 nodeSelector,
					Affinity:                     affinity,
					Tolerations:                  tolerations,
					ActiveDeadlineSeconds:        new(int64(opts.Deadline / time.Second)),
					ServiceAccountName:           SBOMJobName,
					AutomountServiceAccountToken: new(false),
					SecurityContext: &corev1.PodSecurityContext{
						RunAsNonRoot:   new(true),
						SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
					},
					Containers: []corev1.Container{{
						Name:            sbomContainerName,
						Image:           template.Image,
						ImagePullPolicy: template.PullPolicy,
						Args:            args,
						Env: []corev1.EnvVar{{
							// The command keeps its memory under the limit
							// of its container, whatever the limit is.
							Name: scanner.SBOMMemoryLimitEnv,
							ValueFrom: &corev1.EnvVarSource{
								ResourceFieldRef: &corev1.ResourceFieldSelector{
									ContainerName: sbomContainerName,
									Resource:      "limits.memory",
									Divisor:       resource.MustParse("1"),
								},
							},
						}},
						Resources: corev1.ResourceRequirements{
							Requests: corev1.ResourceList{
								corev1.ResourceCPU:    sbomCPURequest,
								corev1.ResourceMemory: memoryRequest,
							},
							Limits: corev1.ResourceList{
								corev1.ResourceMemory: opts.MemoryLimit,
							},
						},
						SecurityContext: &corev1.SecurityContext{
							RunAsNonRoot:             new(true),
							ReadOnlyRootFilesystem:   new(true),
							AllowPrivilegeEscalation: new(false),
							Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
							SeccompProfile:           &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
						},
						VolumeMounts: mounts,
					}},
					Volumes: volumes,
				},
			},
		},
	}
}

// JobTemplate reads the node scheduling settings and, unless overridden, the
// scanner image from the controller pod. It is not ready while waiting for
// the scanner container to report its image.
func (o SBOMJobOptions) JobTemplate(ctx context.Context, reader client.Reader) (template SBOMJobTemplate, ready bool, err error) {
	template.Image = o.ScannerImage
	if o.PodName == "" {
		if template.Image == "" {
			return SBOMJobTemplate{}, false, errors.New("the name of the pod of the controller is not known")
		}
		return template, true, nil
	}
	var pod corev1.Pod
	if err := reader.Get(ctx, client.ObjectKey{Namespace: o.Namespace, Name: o.PodName}, &pod); err != nil {
		return SBOMJobTemplate{}, false, fmt.Errorf("failed to get the pod of the controller: %w", err)
	}
	template.NodeSelector = pod.Spec.NodeSelector
	template.Tolerations = pod.Spec.Tolerations
	if pod.Spec.Affinity != nil {
		template.NodeAffinity = pod.Spec.Affinity.NodeAffinity
	}
	if template.Image != "" {
		return template, true, nil
	}

	for _, c := range podContainers(&pod) {
		if c.name != ScannerContainerName {
			continue
		}
		for i := range pod.Spec.Containers {
			if pod.Spec.Containers[i].Name == c.name {
				template.PullPolicy = pod.Spec.Containers[i].ImagePullPolicy
			}
		}

		reference, reason := containerImage(c)
		switch {
		case reason == nil:
			// Pin the digest: if a tag moves to a build with a different engine
			// version or SBOM revision, the scanner refuses its uploads.
			template.Image = reference
		case errors.Is(reason, errNotStarted), errors.Is(reason, errNotPulled):
			return SBOMJobTemplate{}, false, nil
		default:
			// With no digest to pull, the scanner container's pull policy
			// keeps the Job on the image loaded onto the node.
			template.Image = c.image
		}
		return template, true, nil
	}
	return SBOMJobTemplate{}, false, fmt.Errorf("pod %s/%s has no container named %s", o.Namespace, o.PodName, ScannerContainerName)
}
