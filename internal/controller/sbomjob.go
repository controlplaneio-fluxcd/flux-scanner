// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/api/validate/content"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/utils/ptr"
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

	// uploadAudience identifies tokens issued for the controller's upload endpoint.
	uploadAudience = "flux-scanner-upload"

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

	// sbomTempDir is where the temp directory of an SBOM Job is mounted,
	// the only place its container can write.
	sbomTempDir = "/tmp"

	// sbomImageDir is the read-only mount of the image to scan.
	sbomImageDir = "/image"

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
	// with the image that the Job mounts, as <registry>/<repository>@<digest>.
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

	// PodName names the controller pod that runs the scanner container.
	PodName string

	// UploadURL is the address of the upload endpoint of the controller
	// as a Job reaches it, such as http://flux-scanner.flux-system.svc:9292.
	UploadURL string

	// UploadCAPath is the CA file read for each Job when the upload endpoint uses TLS.
	UploadCAPath string

	sbomJobSettings
}

// sbomJobSettings holds the Job options supplied by ScannerConfig.
type sbomJobSettings struct {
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

	// Tolerations are the node taints a Job may tolerate, in configuration order.
	Tolerations []corev1.Toleration

	// RunAsRoot runs the image reader as UID 0 with DAC_OVERRIDE.
	RunAsRoot bool
}

// sameJob compares the settings of one Job, excluding how many Jobs may run at once.
func (s sbomJobSettings) sameJob(other sbomJobSettings) bool {
	return s.RunAsRoot == other.RunAsRoot && s.Deadline == other.Deadline &&
		s.MemoryLimit.Equal(other.MemoryLimit) && s.TempLimit.Equal(other.TempLimit) &&
		slices.EqualFunc(s.Tolerations, other.Tolerations, sameToleration)
}

// sameToleration compares two tolerations after accounting for Kubernetes defaults.
func sameToleration(a, b corev1.Toleration) bool {
	return a.Key == b.Key && a.Effect == b.Effect && a.Value == b.Value &&
		cmp.Or(a.Operator, corev1.TolerationOpEqual) == cmp.Or(b.Operator, corev1.TolerationOpEqual) &&
		ptr.Equal(a.TolerationSeconds, b.TolerationSeconds)
}

// adoptedJobSettings recovers the settings of a Job started by an earlier controller.
func adoptedJobSettings(job *batchv1.Job) sbomJobSettings {
	var settings sbomJobSettings
	pod := &job.Spec.Template.Spec
	settings.Tolerations = pod.Tolerations
	for _, c := range pod.Containers {
		if c.Name != sbomContainerName {
			continue
		}
		settings.MemoryLimit = *c.Resources.Limits.Memory()
		settings.RunAsRoot = c.SecurityContext != nil && ptr.Deref(c.SecurityContext.RunAsUser, -1) == 0
		for _, arg := range c.Args {
			if value, ok := strings.CutPrefix(arg, "--"+scanner.FlagDeadline+"="); ok {
				deadline, err := time.ParseDuration(value)
				if err == nil {
					settings.Deadline = deadline + sbomCommandMargin
				}
			}
		}
	}
	for _, v := range pod.Volumes {
		if v.Name == "temp" && v.EmptyDir != nil && v.EmptyDir.SizeLimit != nil {
			settings.TempLimit = *v.EmptyDir.SizeLimit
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
	for i, t := range o.Tolerations {
		if err := validateToleration(t); err != nil {
			errs = append(errs, fmt.Errorf("spec.sbom.job.tolerations[%d]: %w", i, err))
		}
	}
	return errors.Join(errs...)
}

// validateToleration checks the pod toleration rules that do not require feature gates.
func validateToleration(t corev1.Toleration) error {
	if t.Key == "" {
		if t.Operator != corev1.TolerationOpExists {
			return errors.New("operator must be Exists when key is empty")
		}
	} else if errs := content.IsLabelKey(t.Key); len(errs) > 0 {
		return fmt.Errorf("invalid key: %s", strings.Join(errs, "; "))
	}
	switch t.Operator {
	case "", corev1.TolerationOpEqual:
		if errs := content.IsLabelValue(t.Value); len(errs) > 0 {
			return fmt.Errorf("invalid value: %s", strings.Join(errs, "; "))
		}
	case corev1.TolerationOpExists:
		if t.Value != "" {
			return errors.New("value must be empty when operator is Exists")
		}
	default:
		return errors.New("operator must be Equal or Exists")
	}
	switch t.Effect {
	case "", corev1.TaintEffectNoExecute, corev1.TaintEffectNoSchedule, corev1.TaintEffectPreferNoSchedule:
	default:
		return errors.New("effect must be NoExecute, NoSchedule, PreferNoSchedule or empty")
	}
	if t.TolerationSeconds != nil && t.Effect != corev1.TaintEffectNoExecute {
		return errors.New("effect must be NoExecute when tolerationSeconds is set")
	}
	return nil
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
	key := scanner.ImageKey{Digest: parts[0], OS: parts[1], Arch: parts[2]}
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

// SBOMJobTemplate holds the scanner image, pull policy and upload CA for a Job.
type SBOMJobTemplate struct {
	// Image is the image of the scanner program.
	Image string

	// PullPolicy is the pull policy of the scanner container of the pod
	// of the controller. Empty leaves the choice to Kubernetes.
	PullPolicy corev1.PullPolicy

	uploadCA string
}

// ReadUploadCA reads the public PEM bundle that Jobs trust for uploads.
func ReadUploadCA(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if !x509.NewCertPool().AppendCertsFromPEM(data) {
		return "", fmt.Errorf("%s contains no PEM certificate", path)
	}
	return string(data), nil
}

// newSBOMJob returns the Job that makes the SBOM of the image at reference
// and uploads it to the controller.
func newSBOMJob(opts SBOMJobOptions, key scanner.ImageKey, reference string, template SBOMJobTemplate) *batchv1.Job {
	annotations := map[string]string{
		ImageAnnotation:    reference,
		ImageKeyAnnotation: key.String(),
	}

	arg := func(name, value string) string { return "--" + name + "=" + value }
	args := []string{
		"sbom",
		arg(scanner.FlagImage, reference),
		arg(scanner.FlagImageDir, sbomImageDir),
		arg(scanner.FlagPlatform, key.Platform.String()),
		arg(scanner.FlagUploadURL, opts.UploadURL),
		arg(scanner.FlagTempDir, sbomTempDir),
		arg(scanner.FlagDeadline, (opts.Deadline - sbomCommandMargin).String()),
	}

	memoryRequest := sbomMemoryRequest
	if opts.MemoryLimit.Cmp(memoryRequest) < 0 {
		memoryRequest = opts.MemoryLimit
	}

	tolerations := slices.Clone(opts.Tolerations)
	for i := range tolerations {
		opts.Tolerations[i].DeepCopyInto(&tolerations[i])
	}

	job := &batchv1.Job{
		Namespace:   opts.Namespace,
		Name:        sbomJobName(key),
		Labels:      sbomJobLabels(),
		Annotations: annotations,
		Spec: batchv1.JobSpec{
			// With RestartPolicyNever and no retries, the failed pod stays
			// so the controller can read the reason for its failure.
			BackoffLimit:            new(int32(0)),
			ActiveDeadlineSeconds:   new(int64(2 * opts.Deadline / time.Second)),
			TTLSecondsAfterFinished: new(int32(sbomJobTTL / time.Second)),
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels:      sbomJobLabels(),
					Annotations: annotations,
				},
				Spec: corev1.PodSpec{
					RestartPolicy: corev1.RestartPolicyNever,
					NodeSelector: map[string]string{
						corev1.LabelOSStable:   string(corev1.Linux),
						corev1.LabelArchStable: key.Arch,
					},
					Tolerations:                  tolerations,
					ActiveDeadlineSeconds:        new(int64(opts.Deadline / time.Second)),
					ServiceAccountName:           SBOMJobName,
					AutomountServiceAccountToken: new(false),
					SecurityContext: &corev1.PodSecurityContext{
						RunAsNonRoot:   new(!opts.RunAsRoot),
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
							// A pod-level group without a user prevents the sandbox from starting.
							RunAsGroup:               new(int64(0)),
							RunAsNonRoot:             new(!opts.RunAsRoot),
							ReadOnlyRootFilesystem:   new(true),
							AllowPrivilegeEscalation: new(false),
							Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
							SeccompProfile:           &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
						},
						VolumeMounts: []corev1.VolumeMount{
							{Name: "temp", MountPath: sbomTempDir},
							{Name: "image", MountPath: sbomImageDir, ReadOnly: true},
						},
					}},
					Volumes: []corev1.Volume{
						{Name: "temp",
							EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: new(opts.TempLimit.DeepCopy())}},
						{Name: "image",
							Image: &corev1.ImageVolumeSource{Reference: reference, PullPolicy: corev1.PullIfNotPresent}},
					},
				},
			},
		},
	}
	if opts.RunAsRoot {
		sc := job.Spec.Template.Spec.Containers[0].SecurityContext
		sc.RunAsUser = new(int64(0))
		sc.Capabilities.Add = []corev1.Capability{"DAC_OVERRIDE"}
	}
	if template.uploadCA != "" {
		const volume, dir = "upload-token", "/var/run/flux-scanner"
		pod := &job.Spec.Template.Spec
		container := &pod.Containers[0]
		container.Args = append(container.Args, arg(scanner.FlagUploadTokenFile, dir+"/token"))
		container.Env = append(container.Env, corev1.EnvVar{Name: scanner.SBOMUploadCAEnv, Value: template.uploadCA})
		container.VolumeMounts = append(container.VolumeMounts, corev1.VolumeMount{Name: volume, MountPath: dir, ReadOnly: true})
		pod.Volumes = append(pod.Volumes, corev1.Volume{Name: volume, Projected: &corev1.ProjectedVolumeSource{
			Sources: []corev1.VolumeProjection{{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
				Audience: uploadAudience, Path: "token",
			}}},
		}})
	}
	return job
}

// JobTemplate resolves the scanner image and pull policy. Without an override
// it waits for the scanner container to report its image.
func (o SBOMJobOptions) JobTemplate(ctx context.Context, reader client.Reader) (template SBOMJobTemplate, ready bool, err error) {
	template.Image = o.ScannerImage
	if template.Image != "" {
		return template, true, nil
	}
	if o.PodName == "" {
		return SBOMJobTemplate{}, false, errors.New("the name of the pod of the controller is not known")
	}
	var pod corev1.Pod
	if err := reader.Get(ctx, client.ObjectKey{Namespace: o.Namespace, Name: o.PodName}, &pod); err != nil {
		return SBOMJobTemplate{}, false, fmt.Errorf("failed to get the pod of the controller: %w", err)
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
			template.Image = c.image
		}
		return template, true, nil
	}
	return SBOMJobTemplate{}, false, fmt.Errorf("pod %s/%s has no container named %s", o.Namespace, o.PodName, ScannerContainerName)
}
