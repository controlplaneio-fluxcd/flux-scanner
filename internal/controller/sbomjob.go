// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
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

	// ScannerImage is the image of the scanner program, whose sbom
	// command a Job runs. When it is not set, the image is the one that
	// the scanner container of the pod of the controller runs, and
	// PodName must be set: see ScannerImage.
	ScannerImage string

	// PodName is the name of the pod of the controller.
	PodName string

	// UploadURL is the address of the upload endpoint of the controller
	// as a Job reaches it, such as http://flux-scanner.flux-system.svc:9292.
	UploadURL string

	// Provider is where the sbom command gets registry credentials
	// besides the pull secrets: generic, aws, azure or gcp.
	Provider string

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
	if o.MaxJobs < 1 {
		errs = append(errs, errors.New("the number of SBOM jobs at once must be at least 1"))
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

// sbomJobPullSecrets returns the names of the image pull secrets of the
// service account of the SBOM Jobs. The service account is read from the
// API server every time, as nothing watches it. The controller reads the
// names only and never a Secret.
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

// SBOMJobImage is the image that an SBOM Job runs.
type SBOMJobImage struct {
	// Image is the image of the scanner program.
	Image string

	// PullPolicy is the pull policy of the scanner container of the pod
	// of the controller. Empty leaves the choice to Kubernetes.
	PullPolicy corev1.PullPolicy
}

// newSBOMJob returns the Job that makes the SBOM of an image and uploads
// it to the controller. The reference is the image as
// <registry>/<repository>@<digest>, image is the scanner image that the
// Job runs, and pullSecrets names the Secrets of the namespace that hold
// registry credentials.
//
// The Job runs the sbom command of the scanner image once: a failed
// container is not restarted and a failed pod is not replaced, so that the
// pod stays with the reason of its failure. The pod has a deadline, and the
// Job a longer one for a pod that never starts. The container cannot write
// outside of its temp directory, runs as the user of the image, which is
// not root, and has no token of its service account. The pod runs on a
// Linux node, as the scanner image is a Linux image.
//
// Every pull secret is mounted as a volume, in a directory that the sbom
// command reads. A Secret that does not exist does not keep the pod from
// starting: the command then fails with the reason Credentials.
//
// With the azure provider the pod has the label that the workload identity
// webhook of Azure asks for: without it the pod gets no token, and the
// command no credentials.
func newSBOMJob(opts SBOMJobOptions, key scanner.ImageKey, reference string, image SBOMJobImage, pullSecrets []string) *batchv1.Job {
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
	for i, name := range pullSecrets {
		// The name of a Secret can be longer than the name of a volume.
		volume := fmt.Sprintf("pull-secret-%d", i)
		volumes = append(volumes, corev1.Volume{
			Name: volume,
			VolumeSource: corev1.VolumeSource{
				Secret: &corev1.SecretVolumeSource{SecretName: name, Optional: new(true)},
			},
		})
		mounts = append(mounts, corev1.VolumeMount{
			Name:      volume,
			MountPath: sbomPullSecretsDir + "/" + name,
			ReadOnly:  true,
		})
	}

	memoryRequest := sbomMemoryRequest
	if opts.MemoryLimit.Cmp(memoryRequest) < 0 {
		memoryRequest = opts.MemoryLimit
	}

	return &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   opts.Namespace,
			Name:        sbomJobName(key),
			Labels:      sbomJobLabels(),
			Annotations: annotations,
		},
		Spec: batchv1.JobSpec{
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
					NodeSelector:                 map[string]string{corev1.LabelOSStable: string(corev1.Linux)},
					ActiveDeadlineSeconds:        new(int64(opts.Deadline / time.Second)),
					ServiceAccountName:           SBOMJobName,
					AutomountServiceAccountToken: new(false),
					SecurityContext: &corev1.PodSecurityContext{
						RunAsNonRoot:   new(true),
						SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
					},
					Containers: []corev1.Container{{
						Name:            sbomContainerName,
						Image:           image.Image,
						ImagePullPolicy: image.PullPolicy,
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

// ScannerImage returns the image that the scanner container of the pod of
// the controller runs, which is the image that the SBOM Jobs run, with the
// pull policy of that container. The pod is read from the API server.
//
// The image is the one that runs, by its digest: the repository of the
// spec with the digest of the image ID of the container, as containerImage
// reads them. The image of the spec alone can name another build by the
// time a Job starts: with a tag that moves, a Job that pulls the tag again
// runs a newer build than the scanner next to the controller, which then
// refuses every upload for its engine version or its SBOM revision.
//
// An image that the node did not pull from a registry has no digest that
// a Job could pull, as an image that kind loads onto its nodes: the image
// of the spec is then returned as it is written, and the pull policy of
// the container keeps the Job on the image of the node.
//
// The answer is false while the container has not started, as its status
// does not say yet which image runs.
func ScannerImage(ctx context.Context, reader client.Reader, namespace, podName string) (image SBOMJobImage, started bool, err error) {
	if podName == "" {
		return SBOMJobImage{}, false, errors.New("the name of the pod of the controller is not known")
	}
	var pod corev1.Pod
	if err := reader.Get(ctx, client.ObjectKey{Namespace: namespace, Name: podName}, &pod); err != nil {
		return SBOMJobImage{}, false, fmt.Errorf("failed to get the pod of the controller: %w", err)
	}

	for _, c := range podContainers(&pod) {
		if c.name != ScannerContainerName {
			continue
		}
		var policy corev1.PullPolicy
		for i := range pod.Spec.Containers {
			if pod.Spec.Containers[i].Name == c.name {
				policy = pod.Spec.Containers[i].ImagePullPolicy
			}
		}

		reference, reason := containerImage(c)
		switch {
		case reason == nil:
			return SBOMJobImage{Image: reference, PullPolicy: policy}, true, nil
		case errors.Is(reason, errNotStarted), errors.Is(reason, errNotPulled):
			return SBOMJobImage{}, false, nil
		default:
			return SBOMJobImage{Image: c.image, PullPolicy: policy}, true, nil
		}
	}
	return SBOMJobImage{}, false, fmt.Errorf("pod %s/%s has no container named %s", namespace, podName, ScannerContainerName)
}
