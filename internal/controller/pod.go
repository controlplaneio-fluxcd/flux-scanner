// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"errors"
	"regexp"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

const (
	// dockerPullablePrefix is what cri-dockerd puts
	// in front of the image ID of a pulled image.
	dockerPullablePrefix = "docker-pullable://"

	// podTemplateHashLabel is the label of a pod of a Deployment that
	// holds the hash at the end of the name of its ReplicaSet.
	podTemplateHashLabel = "pod-template-hash"

	// cutReplicaSetNameLength is the length of the name of a ReplicaSet
	// whose Deployment has a name too long to be kept whole in it.
	cutReplicaSetNameLength = 253

	// anyName stands for the name of a custom resource in a workload.
	anyName = "*"

	// reasonWaitingForImage is the one waiting reason that the cache keeps
	// for a container that waits for its image, whichever reason of
	// waitingForImage the kubelet gave.
	reasonWaitingForImage = "ErrImagePull"
)

// importedRepository matches the repository of Docker Hub under which
// containerd reports an image that was imported with a digest, as kind load
// does: docker.io/library/import-2026-12-27@sha256:... The name ends with
// the date of the import. Any other repository that starts with import- is
// one that an image can be pulled from, such as library/import-tools.
var importedRepository = regexp.MustCompile(`^library/import-[0-9]{4}-[0-9]{2}-[0-9]{2}$`)

// The reasons why the image of a container is reported as failed. They end
// up in the error column of the index of the artifact and never repeat the
// reference, which has a column of its own.
var (
	errImageNotValid    = errors.New("image reference is not valid")
	errNotPulled        = errors.New("image of the container is not pulled")
	errNotStarted       = errors.New("container has not started")
	errNoRegistryDigest = errors.New("image has no registry digest")
	errLoadedOnNode     = errors.New("image was loaded onto the node and not pulled from a registry")
	errDigestNotValid   = errors.New("image digest is not valid")
	errNoPlatform       = errors.New("node of the pod is not known")
)

// container is what is read about a container of a pod.
type container struct {
	// name is the name of the container.
	name string

	// image is the image of the container in the spec of the pod.
	image string

	// imageID is the image ID of the container in the status of the pod,
	// empty when the status has no entry for the container.
	imageID string

	// waitingForImage says that the container does not run because the
	// node does not have the image of the spec: see waitingForImage.
	waitingForImage bool
}

// podContainers returns the init containers, the containers and the
// ephemeral containers of a pod, in that order. The status of a container
// is the one with its name, among the statuses of its kind.
//
// It runs for both versions of every pod update of the cluster, so the
// statuses of a kind are indexed by name once and not walked for every
// container, which keeps the cost of a pod with hundreds of containers in
// line with its size. The statuses are not in the order of the spec.
func podContainers(pod *corev1.Pod) []container {
	spec, status := &pod.Spec, &pod.Status
	containers := make([]container, 0, len(spec.InitContainers)+len(spec.Containers)+len(spec.EphemeralContainers))

	// index maps the name of a container to its status,
	// for the kind of containers that is being read.
	index := make(map[string]*corev1.ContainerStatus,
		max(len(status.InitContainerStatuses), len(status.ContainerStatuses), len(status.EphemeralContainerStatuses)))
	read := func(statuses []corev1.ContainerStatus) {
		clear(index)
		// The first status of a name is the one that counts.
		for i := len(statuses) - 1; i >= 0; i-- {
			index[statuses[i].Name] = &statuses[i]
		}
	}
	add := func(name, image string) {
		c := container{name: name, image: image}
		if s, ok := index[name]; ok {
			c.imageID = s.ImageID
			c.waitingForImage = waitingForImage(s)
		}
		containers = append(containers, c)
	}

	read(status.InitContainerStatuses)
	for i := range spec.InitContainers {
		add(spec.InitContainers[i].Name, spec.InitContainers[i].Image)
	}
	read(status.ContainerStatuses)
	for i := range spec.Containers {
		add(spec.Containers[i].Name, spec.Containers[i].Image)
	}
	read(status.EphemeralContainerStatuses)
	for i := range spec.EphemeralContainers {
		add(spec.EphemeralContainers[i].Name, spec.EphemeralContainers[i].Image)
	}
	return containers
}

// waitingForImage says whether a container does not run because the node
// does not have the image of the spec: the kubelet could not pull it, must
// not pull it, or could not read its name. The reasons are those the
// kubelet gives when it fails to make sure that the image is on the node.
//
// The image ID of such a container says nothing about the image of the
// spec: it is empty for a container that never ran, and it is the one of
// the image that ran before when the spec of a running pod was changed to
// an image that cannot be pulled.
//
// Any other waiting container has its image: one in CrashLoopBackOff runs
// it between two waits, and is not told apart from one that runs.
func waitingForImage(status *corev1.ContainerStatus) bool {
	if status.State.Waiting == nil {
		return false
	}
	switch status.State.Waiting.Reason {
	case "ErrImagePull", "ImagePullBackOff", "ErrImageNeverPull", "InvalidImageName",
		"ImageInspectError", "RegistryUnavailable", "SignatureValidationFailed":
		return true
	default:
		return false
	}
}

// containerImage returns the image a container runs, as
// <registry>/<repository>@<digest>, from the image of the container in the
// spec of the pod and its image ID in the status of the pod.
//
// The registry and the repository are those of the spec, without its tag
// and its digest. The status is not used for them: a container runtime
// reports any repository on the node that holds the same content, such as
// the one of another tenant. The digest is what follows the at sign in the
// image ID, after the docker-pullable:// that cri-dockerd puts in front. A
// digest in the spec is not used: the spec of a running pod can be patched,
// and the status says what runs.
//
// Known limit: when the spec of a running pod is changed to another image
// that can be pulled, the result is the new repository with the digest of
// the image that still runs, until the kubelet restarts the container. The
// image of the status is no help: it is not a name the image can be told
// by, as it can be any name of the content on the node.
//
// An image that cannot be told is never guessed. It is reported as failed:
// the error is the reason, and the returned reference is the image of the
// spec, with the registry and the repository in full, and as it was written
// when it cannot be read. The reasons are:
//
//   - errImageNotValid: the image of the spec is not an image reference.
//   - errNotPulled: the container waits for the image of the spec, which
//     the node does not have. The image ID is then not the one of that
//     image, so it is not used: the two together would name an image that
//     never ran.
//   - errNotStarted: the image ID is empty, the container has not started.
//   - errNoRegistryDigest: the image ID has no at sign, as for an image
//     that was not pulled from a registry.
//   - errLoadedOnNode: the image ID names the import-<date> repository
//     of Docker Hub, which containerd makes up for an image loaded onto
//     the node, with a digest that no registry has.
//   - errDigestNotValid: what follows the at sign is not a digest.
func containerImage(c container) (string, error) {
	spec, err := scanner.ParseImageName(c.image)
	if err != nil {
		return c.image, errImageNotValid
	}

	// A failed image keeps its tag, which tells two of them apart. With a
	// digest the tag is left out, so that an image has one spelling.
	failed := spec.String()
	if spec.Digest == "" && spec.Tag != "" {
		failed = spec.Name() + ":" + spec.Tag
	}

	if c.waitingForImage {
		return failed, errNotPulled
	}
	if c.imageID == "" {
		return failed, errNotStarted
	}
	reported := strings.TrimPrefix(c.imageID, dockerPullablePrefix)
	at := strings.LastIndex(reported, "@")
	if at < 0 {
		return failed, errNoRegistryDigest
	}
	if name, err := scanner.ParseImageName(reported); err == nil && name.Registry == scanner.DockerHub &&
		importedRepository.MatchString(name.Repository) {
		return failed, errLoadedOnNode
	}

	name, err := scanner.ParseImageName(spec.Name() + "@" + reported[at+1:])
	if err != nil {
		return failed, errDigestNotValid
	}
	return name.String(), nil
}

// nodePlatform returns the operating system and the architecture of a node,
// which is the platform of the images that run on it. It returns false for
// a node that does not report them yet.
//
// Known limit: an image of another architecture that runs under emulation
// is recorded with the architecture of the node.
func nodePlatform(node *corev1.Node) (os, arch string, ok bool) {
	info := &node.Status.NodeInfo
	if info.OperatingSystem == "" || info.Architecture == "" {
		return "", "", false
	}
	return info.OperatingSystem, info.Architecture, true
}

// ownerReader returns the controller owner reference of an owner of a pod,
// which is a ReplicaSet or a Job in the namespace of the pod. It returns
// nil when that object has no controller owner.
type ownerReader func(owner metav1.OwnerReference) (*metav1.OwnerReference, error)

// podWorkload names the workload a pod belongs to, as Kind/name, from the
// controller owner reference of the pod. It reads names and owner references
// only. Where the name depends on the owner of the owner of the pod, it asks
// ownerOf for it, which is the only way it can fail.
//
//   - A pod with no controller owner, or owned by a node as a static pod is,
//     is Pod/<name of the pod>.
//   - A pod of a ReplicaSet whose name ends with the pod-template-hash label
//     of the pod is Deployment/<name without the hash>. The ReplicaSet is not
//     read: a read per ReplicaSet of every Deployment costs too much, and a
//     ReplicaSet made to look like the one of a Deployment misnames only the
//     report of its own namespace. A name of 253 characters is not trusted,
//     since Kubernetes cuts the name of the Deployment to make it fit, and is
//     handled as below.
//   - A pod of any other ReplicaSet is named after the owner of the
//     ReplicaSet, with its name: Deployment/cache, Rollout.argoproj.io/checkout.
//     A ReplicaSet with no owner is ReplicaSet/<name>.
//   - A pod of a Job is named after the owner of the Job: CronJob/backup, and
//     TaskRun.tekton.dev/* for a custom resource. A Job with no owner is
//     Job/<name>.
//   - A pod of another kind of the core, apps or batch group is Kind/<name>:
//     StatefulSet/db, DaemonSet/agent.
//   - A pod of a custom resource is Kind.group/*.
//
// A custom resource gets its API group, so that it never merges with a kind
// of Kubernetes of the same name. It gets * for a name when it owns the pod
// or its Job, since such objects are named per run, and its own name when it
// owns a ReplicaSet, which exists to keep a service running.
func podWorkload(pod *corev1.Pod, ownerOf ownerReader) (string, error) {
	owner := metav1.GetControllerOf(pod)
	if owner == nil {
		return workloadName("Pod", pod.Name), nil
	}

	group := ownerGroup(owner)
	switch {
	case group == "" && owner.Kind == "Node":
		return workloadName("Pod", pod.Name), nil
	case group == "apps" && owner.Kind == "ReplicaSet":
		if name, ok := deploymentName(owner.Name, pod.Labels[podTemplateHashLabel]); ok {
			return workloadName("Deployment", name), nil
		}
		parent, err := ownerOf(*owner)
		if err != nil {
			return "", err
		}
		if parent == nil {
			return workloadName(owner.Kind, owner.Name), nil
		}
		return ownerWorkload(parent, parent.Name), nil
	case group == "batch" && owner.Kind == "Job":
		parent, err := ownerOf(*owner)
		if err != nil {
			return "", err
		}
		if parent == nil {
			return workloadName(owner.Kind, owner.Name), nil
		}
		return ownerWorkload(parent, anyName), nil
	default:
		return ownerWorkload(owner, anyName), nil
	}
}

// ownerWorkload names the workload that an owner reference points at. A kind
// of the core, apps or batch group is written with the name of the owner. A
// custom resource is written with its API group and the given name.
func ownerWorkload(owner *metav1.OwnerReference, customName string) string {
	switch group := ownerGroup(owner); group {
	case "", "apps", "batch":
		return workloadName(owner.Kind, owner.Name)
	default:
		return workloadName(owner.Kind+"."+group, customName)
	}
}

// ownerGroup returns the API group of an owner reference,
// which is empty for the core group.
func ownerGroup(owner *metav1.OwnerReference) string {
	group, _, found := strings.Cut(owner.APIVersion, "/")
	if !found {
		return ""
	}
	return group
}

// deploymentName returns the name of the Deployment of a ReplicaSet, from
// the name of the ReplicaSet and the pod-template-hash label of one of its
// pods. It returns false when the name does not end with the hash, and when
// it has the length at which Kubernetes cuts the name of the Deployment.
func deploymentName(replicaSet, hash string) (string, bool) {
	if hash == "" || len(replicaSet) == cutReplicaSetNameLength {
		return "", false
	}
	name, ok := strings.CutSuffix(replicaSet, "-"+hash)
	return name, ok && name != ""
}

// workloadName writes a workload as Kind/name.
func workloadName(kind, name string) string {
	return kind + "/" + name
}
