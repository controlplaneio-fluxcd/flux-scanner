// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"errors"
	"strings"
	"testing"

	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// testDigest returns a sha256 digest that starts with the given hex.
func testDigest(hex string) string {
	return "sha256:" + hex + strings.Repeat("0", 64-len(hex))
}

// The cases are those measured on containerd and read for CRI-O and
// cri-dockerd, in the order of the table of the research: what the status
// of a pod holds for each way an image gets onto a node. R is a registry.
func Test_containerImage(t *testing.T) {
	const registry = "registry.example.com:5000"
	index := testDigest("a05cafd7")
	manifest := testDigest("46f2a864")
	config := testDigest("2484fc18")

	tests := []struct {
		name string
		// image is the image of the container in the spec of the pod.
		image string
		// imageID is the image ID of the container in the status of the pod.
		imageID string
		// waiting is the reason for which the container waits,
		// empty for a container that does not wait.
		waiting string
		// want is the image, or the reference of a failed image.
		want string
		// wantErr is the reason of a failed image.
		wantErr error
	}{
		{
			name:    "a tag of a multi-platform image gives the digest of the index",
			image:   registry + "/lib/tag:v1",
			imageID: registry + "/lib/tag@" + index,
			want:    registry + "/lib/tag@" + index,
		},
		{
			name:    "the digest of the index",
			image:   registry + "/lib/bydigest@" + index,
			imageID: registry + "/lib/bydigest@" + index,
			want:    registry + "/lib/bydigest@" + index,
		},
		{
			name:    "the digest of the platform manifest",
			image:   registry + "/lib/bymanifest@" + manifest,
			imageID: registry + "/lib/bymanifest@" + manifest,
			want:    registry + "/lib/bymanifest@" + manifest,
		},
		{
			name:    "a tag and a digest",
			image:   "ghcr.io/nubis-weather/nubis:v1@" + index,
			imageID: "ghcr.io/nubis-weather/nubis@" + index,
			want:    "ghcr.io/nubis-weather/nubis@" + index,
		},
		{
			name:    "a tag of a single-platform image gives the digest of the manifest",
			image:   registry + "/lib/single:v1",
			imageID: registry + "/lib/single@" + manifest,
			want:    registry + "/lib/single@" + manifest,
		},
		{
			name:    "the same content in two repositories of the node: the repository of the spec",
			image:   registry + "/other/zeta:v1",
			imageID: registry + "/other/alpha@" + testDigest("76a1cdca"),
			want:    registry + "/other/zeta@" + testDigest("76a1cdca"),
		},
		{
			name:    "the same content on a node that has one repository",
			image:   registry + "/other/zeta:v1",
			imageID: registry + "/other/zeta@" + testDigest("76a1cdca"),
			want:    registry + "/other/zeta@" + testDigest("76a1cdca"),
		},
		{
			name:    "the index and the manifest both pulled: the digest that is reported",
			image:   registry + "/lib/tag:v1",
			imageID: registry + "/lib/tag@" + manifest,
			want:    registry + "/lib/tag@" + manifest,
		},
		{
			name:    "two indexes that share a manifest: the index that is reported",
			image:   registry + "/lib/tag:v2",
			imageID: registry + "/lib/tag@" + index,
			want:    registry + "/lib/tag@" + index,
		},
		{
			name:    "a tag that moved since the pull: the digest that runs",
			image:   "ghcr.io/nubis-weather/nubis:latest",
			imageID: "ghcr.io/nubis-weather/nubis@" + testDigest("1679b085"),
			want:    "ghcr.io/nubis-weather/nubis@" + testDigest("1679b085"),
		},
		{
			name:    "pulled through a mirror: the name that was asked for",
			image:   "quay.io/prometheus/node-exporter:v1.9.0",
			imageID: "quay.io/prometheus/node-exporter@" + index,
			want:    "quay.io/prometheus/node-exporter@" + index,
		},
		{
			name:    "an official image of Docker Hub by its short name",
			image:   "busybox",
			imageID: "docker.io/library/busybox@" + testDigest("88a0bd7f"),
			want:    "docker.io/library/busybox@" + testDigest("88a0bd7f"),
		},
		{
			name:    "an official image of Docker Hub by its short name and a tag",
			image:   "busybox:1.36",
			imageID: "docker.io/library/busybox@" + testDigest("88a0bd7f"),
			want:    "docker.io/library/busybox@" + testDigest("88a0bd7f"),
		},
		{
			name:    "loaded onto the node by kind load",
			image:   "git-signer:trial",
			imageID: "docker.io/library/import-2026-12-27@" + testDigest("fd069388"),
			want:    "docker.io/library/git-signer:trial",
			wantErr: errLoadedOnNode,
		},
		{
			name:    "imported onto the node without a digest",
			image:   "git-signer:trial",
			imageID: config,
			want:    "docker.io/library/git-signer:trial",
			wantErr: errNoRegistryDigest,
		},
		{
			name:    "pulled, then also imported",
			image:   "ghcr.io/nubis-weather/nubis:v1",
			imageID: "docker.io/library/import-2026-12-27@" + testDigest("fd069388"),
			want:    "ghcr.io/nubis-weather/nubis:v1",
			wantErr: errLoadedOnNode,
		},
		{
			name:    "the digest reference removed from the node",
			image:   "ghcr.io/nubis-weather/nubis:v1",
			imageID: config,
			want:    "ghcr.io/nubis-weather/nubis:v1",
			wantErr: errNoRegistryDigest,
		},
		{
			name:    "never started, the image cannot be pulled",
			image:   "ghcr.io/nubis-weather/nubis:v9",
			imageID: "",
			waiting: "ImagePullBackOff",
			want:    "ghcr.io/nubis-weather/nubis:v9",
			wantErr: errNotPulled,
		},
		{
			name:    "never started, the image is not on the node and is never pulled",
			image:   "git-signer:trial",
			imageID: "",
			waiting: "ErrImageNeverPull",
			want:    "docker.io/library/git-signer:trial",
			wantErr: errNotPulled,
		},
		{
			name:    "never started, the name of the image is not valid",
			image:   "ghcr.io/Nubis-Weather/nubis:v1",
			imageID: "",
			waiting: "InvalidImageName",
			want:    "ghcr.io/Nubis-Weather/nubis:v1",
			wantErr: errImageNotValid,
		},
		{
			name:    "never started, the configuration of the container is not valid",
			image:   "valkey/valkey:9.2.2",
			imageID: "",
			waiting: "CreateContainerConfigError",
			want:    "docker.io/valkey/valkey:9.2.2",
			wantErr: errNotStarted,
		},
		{
			name:    "the image is on the node and its command is not found",
			image:   "valkey/valkey:9.2.2",
			imageID: "docker.io/valkey/valkey@" + testDigest("1789cb99"),
			waiting: "RunContainerError",
			want:    "docker.io/valkey/valkey@" + testDigest("1789cb99"),
		},
		{
			// The status keeps the image ID of the image that ran before.
			// With the repository of the spec it would name an image that
			// never ran.
			name:    "the spec patched on a running pod to an image that cannot be pulled",
			image:   "ghcr.io/nubis-weather/missing:v2",
			imageID: "ghcr.io/nubis-weather/nubis@" + testDigest("1679b085"),
			waiting: "ErrImagePull",
			want:    "ghcr.io/nubis-weather/missing:v2",
			wantErr: errNotPulled,
		},
		{
			name:    "the spec patched on a running pod to a digest that cannot be pulled",
			image:   registry + "/lib/private-secret@" + index,
			imageID: registry + "/lib/ephem@" + testDigest("afc65250"),
			waiting: "ImagePullBackOff",
			want:    registry + "/lib/private-secret@" + index,
			wantErr: errNotPulled,
		},
		{
			name:    "a manifest of another architecture that runs under emulation",
			image:   registry + "/lib/amd64only:v1",
			imageID: registry + "/lib/amd64only@" + manifest,
			want:    registry + "/lib/amd64only@" + manifest,
		},
		{
			name:    "an index with no manifest for the platform of the node",
			image:   registry + "/lib/amd64index:v1",
			imageID: "",
			waiting: "ErrImagePull",
			want:    registry + "/lib/amd64index:v1",
			wantErr: errNotPulled,
		},
		{
			name:    "CRI-O reports another repository and another digest of the image",
			image:   "quay.io/nubis-weather/nubis:v1",
			imageID: "quay.io/another-tenant/copy@" + manifest,
			want:    "quay.io/nubis-weather/nubis@" + manifest,
		},
		{
			name:    "cri-dockerd reports a pulled image",
			image:   "nginx:1.29",
			imageID: "docker-pullable://nginx@" + testDigest("5047a864"),
			want:    "docker.io/library/nginx@" + testDigest("5047a864"),
		},
		{
			name:    "cri-dockerd reports an image that was not pulled",
			image:   "nginx:1.29",
			imageID: "docker://" + testDigest("5047a864")[len("sha256:"):],
			want:    "docker.io/library/nginx:1.29",
			wantErr: errNoRegistryDigest,
		},

		// What the rule adds to the measured cases.
		{
			name:    "a container that is being created",
			image:   "valkey/valkey:9.2.2",
			imageID: "",
			waiting: "ContainerCreating",
			want:    "docker.io/valkey/valkey:9.2.2",
			wantErr: errNotStarted,
		},
		{
			name:    "a container that crashes runs its image between two waits",
			image:   "valkey/valkey:9.2.2",
			imageID: "docker.io/valkey/valkey@" + testDigest("1789cb99"),
			waiting: "CrashLoopBackOff",
			want:    "docker.io/valkey/valkey@" + testDigest("1789cb99"),
		},
		{
			name:    "an image that the kubelet refuses and that can be read",
			image:   "valkey/valkey:9.2.2",
			imageID: "",
			waiting: "InvalidImageName",
			want:    "docker.io/valkey/valkey:9.2.2",
			wantErr: errNotPulled,
		},
		{
			name:    "a digest in the spec is not used",
			image:   "ghcr.io/nubis-weather/nubis@" + index,
			imageID: "ghcr.io/nubis-weather/nubis@" + manifest,
			want:    "ghcr.io/nubis-weather/nubis@" + manifest,
		},
		{
			name:    "the spelling of the spec is brought to one name",
			image:   "Registry-1.Docker.IO/valkey:9.2.2",
			imageID: "docker.io/library/valkey@" + testDigest("1789cb99"),
			want:    "docker.io/library/valkey@" + testDigest("1789cb99"),
		},
		{
			name:    "a failed image without a tag",
			image:   "busybox",
			imageID: "",
			want:    "docker.io/library/busybox",
			wantErr: errNotStarted,
		},
		{
			name:    "a failed image with a digest in the spec loses its tag",
			image:   "ghcr.io/nubis-weather/nubis:v1@" + index,
			imageID: "",
			want:    "ghcr.io/nubis-weather/nubis@" + index,
			wantErr: errNotStarted,
		},
		{
			name:    "loaded onto the node on another day",
			image:   "registry.k8s.io/kube-proxy-arm64:v1.36.1",
			imageID: "docker.io/library/import-2026-06-02@" + testDigest("83e4c9a1"),
			want:    "registry.k8s.io/kube-proxy-arm64:v1.36.1",
			wantErr: errLoadedOnNode,
		},
		{
			name:    "loaded onto the node, as cri-dockerd would report it",
			image:   "git-signer:trial",
			imageID: "docker-pullable://import-2024-12-13@" + testDigest("0bab014a"),
			want:    "docker.io/library/git-signer:trial",
			wantErr: errLoadedOnNode,
		},
		{
			name:    "an official image of Docker Hub whose name starts with import",
			image:   "import-tools:v1",
			imageID: "docker.io/library/import-tools@" + index,
			want:    "docker.io/library/import-tools@" + index,
		},
		{
			name:    "an official image whose name starts as the name of an import",
			image:   "import-2026-12-27-tools:v1",
			imageID: "docker.io/library/import-2026-12-27-tools@" + index,
			want:    "docker.io/library/import-2026-12-27-tools@" + index,
		},
		{
			name:    "an official image whose name ends as the name of an import",
			image:   "data-import-2026-12-27:v1",
			imageID: "docker.io/library/data-import-2026-12-27@" + index,
			want:    "docker.io/library/data-import-2026-12-27@" + index,
		},
		{
			name:    "an official image named after a month",
			image:   "import-2026-12:v1",
			imageID: "docker.io/library/import-2026-12@" + index,
			want:    "docker.io/library/import-2026-12@" + index,
		},
		{
			name:    "the name of an import under a repository of its own",
			image:   "import-2026-12-27/tools:v1",
			imageID: "docker.io/import-2026-12-27/tools@" + index,
			want:    "docker.io/import-2026-12-27/tools@" + index,
		},
		{
			name:    "the name of an import in another registry",
			image:   "ghcr.io/library/import-2026-12-27:v1",
			imageID: "ghcr.io/library/import-2026-12-27@" + index,
			want:    "ghcr.io/library/import-2026-12-27@" + index,
		},
		{
			name:    "an import repository of another registry is an image like any other",
			image:   "ghcr.io/library/import-tools:v1",
			imageID: "ghcr.io/library/import-tools@" + index,
			want:    "ghcr.io/library/import-tools@" + index,
		},
		{
			name:    "an import repository of Docker Hub that is not an official image",
			image:   "team/import-tools:v1",
			imageID: "docker.io/team/import-tools@" + index,
			want:    "docker.io/team/import-tools@" + index,
		},
		{
			name:    "a reported repository that cannot be read does not matter",
			image:   "ghcr.io/nubis-weather/nubis:v1",
			imageID: "Not A Repository@" + index,
			want:    "ghcr.io/nubis-weather/nubis@" + index,
		},
		{
			name:    "what follows the at sign is not a digest",
			image:   "ghcr.io/nubis-weather/nubis:v1",
			imageID: "ghcr.io/nubis-weather/nubis@sha256:1679b085",
			want:    "ghcr.io/nubis-weather/nubis:v1",
			wantErr: errDigestNotValid,
		},
		{
			name:    "nothing follows the at sign",
			image:   "ghcr.io/nubis-weather/nubis:v1",
			imageID: "ghcr.io/nubis-weather/nubis@",
			want:    "ghcr.io/nubis-weather/nubis:v1",
			wantErr: errDigestNotValid,
		},
		{
			name:    "no image in the spec",
			image:   "",
			imageID: "ghcr.io/nubis-weather/nubis@" + index,
			want:    "",
			wantErr: errImageNotValid,
		},
		{
			name:    "a digest on its own in the spec",
			image:   config,
			imageID: "ghcr.io/nubis-weather/nubis@" + index,
			want:    config,
			wantErr: errImageNotValid,
		},
		{
			name:    "a registry by its upper-case letter only in the spec",
			image:   "Team/app:v1",
			imageID: "Team/app@" + index,
			want:    "Team/app:v1",
			wantErr: errImageNotValid,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			// The container is read from a pod, as the kubelet reports it.
			status := corev1.ContainerStatus{Name: "app", ImageID: tt.imageID}
			if tt.waiting != "" {
				status.State.Waiting = &corev1.ContainerStateWaiting{Reason: tt.waiting}
			}
			containers := podContainers(&corev1.Pod{
				Spec:   corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: tt.image}}},
				Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{status}},
			})
			g.Expect(containers).To(HaveLen(1))

			got, err := containerImage(containers[0])
			g.Expect(got).To(Equal(tt.want))
			if tt.wantErr != nil {
				g.Expect(err).To(MatchError(tt.wantErr))
				return
			}
			g.Expect(err).ToNot(HaveOccurred())
		})
	}
}

// The init containers and the ephemeral containers follow the rules of the
// containers, and a status is matched to its container by name.
func Test_podContainers(t *testing.T) {
	tests := []struct {
		name string
		pod  *corev1.Pod
		want []container
	}{
		{
			name: "no container",
			pod:  &corev1.Pod{},
			want: []container{},
		},
		{
			name: "a container that has no status yet",
			pod: &corev1.Pod{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "app", Image: "app:v1"}},
				},
			},
			want: []container{{name: "app", image: "app:v1"}},
		},
		{
			name: "init containers, containers and ephemeral containers, in that order",
			pod: &corev1.Pod{
				Spec: corev1.PodSpec{
					InitContainers: []corev1.Container{{Name: "migrate", Image: "migrate:v1"}},
					Containers: []corev1.Container{
						{Name: "app", Image: "app:v1"},
						{Name: "proxy", Image: "proxy:v1"},
					},
					EphemeralContainers: []corev1.EphemeralContainer{
						{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "debug", Image: "busybox"}},
					},
				},
				Status: corev1.PodStatus{
					InitContainerStatuses: []corev1.ContainerStatus{{Name: "migrate", ImageID: "migrate@sha256:1"}},
					// The statuses are not in the order of the spec.
					ContainerStatuses: []corev1.ContainerStatus{
						{Name: "proxy", ImageID: "proxy@sha256:3"},
						{Name: "app", ImageID: "app@sha256:2"},
					},
					EphemeralContainerStatuses: []corev1.ContainerStatus{{Name: "debug", ImageID: "busybox@sha256:4"}},
				},
			},
			want: []container{
				{name: "migrate", image: "migrate:v1", imageID: "migrate@sha256:1"},
				{name: "app", image: "app:v1", imageID: "app@sha256:2"},
				{name: "proxy", image: "proxy:v1", imageID: "proxy@sha256:3"},
				{name: "debug", image: "busybox", imageID: "busybox@sha256:4"},
			},
		},
		{
			name: "a container that waits for its image, and others that wait or do not run",
			pod: &corev1.Pod{
				Spec: corev1.PodSpec{
					InitContainers: []corev1.Container{{Name: "migrate", Image: "migrate:v1"}},
					Containers: []corev1.Container{
						{Name: "app", Image: "app:v2"},
						{Name: "proxy", Image: "proxy:v1"},
						{Name: "worker", Image: "worker:v1"},
					},
					EphemeralContainers: []corev1.EphemeralContainer{
						{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "debug", Image: "busybox"}},
					},
				},
				Status: corev1.PodStatus{
					InitContainerStatuses: []corev1.ContainerStatus{{
						Name:    "migrate",
						ImageID: "migrate@sha256:1",
						State:   corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "Completed"}},
					}},
					ContainerStatuses: []corev1.ContainerStatus{
						{
							Name:    "app",
							ImageID: "app@sha256:2",
							State:   corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff"}},
						},
						{
							Name:    "proxy",
							ImageID: "proxy@sha256:3",
							State:   corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
						},
						{
							Name:    "worker",
							ImageID: "worker@sha256:5",
							State:   corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
						},
					},
					EphemeralContainerStatuses: []corev1.ContainerStatus{{
						Name:  "debug",
						State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ErrImagePull"}},
					}},
				},
			},
			want: []container{
				{name: "migrate", image: "migrate:v1", imageID: "migrate@sha256:1"},
				{name: "app", image: "app:v2", imageID: "app@sha256:2", waitingForImage: true},
				{name: "proxy", image: "proxy:v1", imageID: "proxy@sha256:3"},
				{name: "worker", image: "worker:v1", imageID: "worker@sha256:5"},
				{name: "debug", image: "busybox", waitingForImage: true},
			},
		},
		{
			name: "the first status of a name is the one of the container",
			pod: &corev1.Pod{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "app", Image: "app:v1"}},
				},
				Status: corev1.PodStatus{
					ContainerStatuses: []corev1.ContainerStatus{
						{Name: "app", ImageID: "app@sha256:2"},
						{Name: "app", ImageID: "app@sha256:3"},
					},
				},
			},
			want: []container{{name: "app", image: "app:v1", imageID: "app@sha256:2"}},
		},
		{
			name: "a status is not taken from the containers of another kind",
			pod: &corev1.Pod{
				Spec: corev1.PodSpec{
					InitContainers: []corev1.Container{{Name: "app", Image: "init:v1"}},
					Containers:     []corev1.Container{{Name: "proxy", Image: "proxy:v1"}},
				},
				Status: corev1.PodStatus{
					ContainerStatuses: []corev1.ContainerStatus{
						{Name: "app", ImageID: "app@sha256:2"},
						{Name: "proxy", ImageID: "proxy@sha256:3"},
					},
				},
			},
			want: []container{
				{name: "app", image: "init:v1"},
				{name: "proxy", image: "proxy:v1", imageID: "proxy@sha256:3"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			g.Expect(podContainers(tt.pod)).To(Equal(tt.want))
		})
	}
}

// A container waits for its image when the kubelet could not make sure that
// the image of the spec is on the node. The reasons are those of the kubelet
// of Kubernetes v1.37, in pkg/kubelet/images and in the errors of the CRI.
func Test_waitingForImage(t *testing.T) {
	waiting := func(reason string) corev1.ContainerState {
		return corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: reason, Message: "Back-off"}}
	}

	tests := []struct {
		name  string
		state corev1.ContainerState
		want  bool
	}{
		{name: "the pull failed", state: waiting("ErrImagePull"), want: true},
		{name: "the pull is retried later", state: waiting("ImagePullBackOff"), want: true},
		{name: "the image is not on the node and is never pulled", state: waiting("ErrImageNeverPull"), want: true},
		{name: "the name of the image is not valid", state: waiting("InvalidImageName"), want: true},
		{name: "the image cannot be inspected", state: waiting("ImageInspectError"), want: true},
		{name: "the registry cannot be reached", state: waiting("RegistryUnavailable"), want: true},
		{name: "the signature of the image is refused", state: waiting("SignatureValidationFailed"), want: true},
		{name: "what the cache keeps", state: waiting(reasonWaitingForImage), want: true},

		{name: "no state"},
		{name: "a container that is being created", state: waiting("ContainerCreating")},
		{name: "a container that waits for the init containers", state: waiting("PodInitializing")},
		{name: "a container that crashes", state: waiting("CrashLoopBackOff")},
		{name: "a configuration that is not valid", state: waiting("CreateContainerConfigError")},
		{name: "a command that is not found", state: waiting("RunContainerError")},
		{name: "a waiting container with no reason", state: waiting("")},
		{name: "a running container", state: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
		{
			name:  "a container that ended",
			state: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "ErrImagePull"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			g.Expect(waitingForImage(&corev1.ContainerStatus{Name: "app", State: tt.state})).To(Equal(tt.want))
		})
	}
}

func Test_nodePlatform(t *testing.T) {
	tests := []struct {
		name     string
		info     corev1.NodeSystemInfo
		wantOS   string
		wantArch string
		wantOK   bool
	}{
		{
			name:     "a node that reports its platform",
			info:     corev1.NodeSystemInfo{OperatingSystem: "linux", Architecture: "arm64"},
			wantOS:   "linux",
			wantArch: "arm64",
			wantOK:   true,
		},
		{
			name: "a node that has not reported yet",
		},
		{
			name: "no architecture",
			info: corev1.NodeSystemInfo{OperatingSystem: "linux"},
		},
		{
			name: "no operating system",
			info: corev1.NodeSystemInfo{Architecture: "amd64"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			os, arch, ok := nodePlatform(&corev1.Node{Status: corev1.NodeStatus{NodeInfo: tt.info}})
			g.Expect(os).To(Equal(tt.wantOS))
			g.Expect(arch).To(Equal(tt.wantArch))
			g.Expect(ok).To(Equal(tt.wantOK))
		})
	}
}

// The first rows are those of the table "How a workload is named" of the
// API, in its order.
func Test_podWorkload(t *testing.T) {
	controller := func(apiVersion, kind, name string) metav1.OwnerReference {
		return metav1.OwnerReference{APIVersion: apiVersion, Kind: kind, Name: name, Controller: new(true)}
	}
	cutName := strings.Repeat("a", 242) + "-5d4f8c7b9c"

	tests := []struct {
		name string
		// podName is the name of the pod, web-0 when not set.
		podName string
		labels  map[string]string
		owners  []metav1.OwnerReference
		// parent is the controller owner of the owner of the pod. When it
		// is not set, the name must be told without asking for it.
		parent *metav1.OwnerReference
		// noParent says that the owner of the pod has no controller owner.
		noParent bool
		want     string
	}{
		{
			name:   "a ReplicaSet named after the pod-template-hash label of the pod",
			labels: map[string]string{podTemplateHashLabel: "5d4f8c7b9c"},
			owners: []metav1.OwnerReference{controller("apps/v1", "ReplicaSet", "cache-5d4f8c7b9c")},
			want:   "Deployment/cache",
		},
		{
			name:   "a StatefulSet",
			owners: []metav1.OwnerReference{controller("apps/v1", "StatefulSet", "db")},
			want:   "StatefulSet/db",
		},
		{
			name:   "a DaemonSet",
			owners: []metav1.OwnerReference{controller("apps/v1", "DaemonSet", "agent")},
			want:   "DaemonSet/agent",
		},
		{
			name:   "a Job owned by a CronJob",
			owners: []metav1.OwnerReference{controller("batch/v1", "Job", "backup-29012345")},
			parent: new(controller("batch/v1", "CronJob", "backup")),
			want:   "CronJob/backup",
		},
		{
			name:     "a Job with no owner",
			owners:   []metav1.OwnerReference{controller("batch/v1", "Job", "migrate")},
			noParent: true,
			want:     "Job/migrate",
		},
		{
			name:   "a ReplicaSet owned by a custom resource",
			labels: map[string]string{"rollouts-pod-template-hash": "7c9d5b6f4"},
			owners: []metav1.OwnerReference{controller("apps/v1", "ReplicaSet", "checkout-7c9d5b6f4")},
			parent: new(controller("argoproj.io/v1alpha1", "Rollout", "checkout")),
			want:   "Rollout.argoproj.io/checkout",
		},
		{
			name:     "a ReplicaSet with no owner",
			owners:   []metav1.OwnerReference{controller("apps/v1", "ReplicaSet", "standalone")},
			noParent: true,
			want:     "ReplicaSet/standalone",
		},
		{
			name:    "no owner",
			podName: "debug",
			want:    "Pod/debug",
		},
		{
			name:    "a node, as for a static pod",
			podName: "etcd-control-plane",
			owners:  []metav1.OwnerReference{controller("v1", "Node", "control-plane")},
			want:    "Pod/etcd-control-plane",
		},
		{
			name:   "a custom resource, directly",
			owners: []metav1.OwnerReference{controller("tekton.dev/v1", "TaskRun", "build-run-x7k2p")},
			want:   "TaskRun.tekton.dev/*",
		},
		{
			name:   "a custom resource, through a Job",
			owners: []metav1.OwnerReference{controller("batch/v1", "Job", "build-run-x7k2p")},
			parent: new(controller("tekton.dev/v1", "TaskRun", "build-run-x7k2p")),
			want:   "TaskRun.tekton.dev/*",
		},

		// The notes under the table.
		{
			name:   "a custom kind carries its API group",
			owners: []metav1.OwnerReference{controller("batch.volcano.sh/v1alpha1", "Job", "train-42")},
			want:   "Job.batch.volcano.sh/*",
		},
		{
			name:   "a custom resource that is called CronJob",
			owners: []metav1.OwnerReference{controller("batch/v1", "Job", "sync-29012345")},
			parent: new(controller("example.com/v1", "CronJob", "sync")),
			want:   "CronJob.example.com/*",
		},
		{
			name:   "a custom resource that is called StatefulSet",
			owners: []metav1.OwnerReference{controller("apps.kruise.io/v1beta1", "StatefulSet", "db")},
			want:   "StatefulSet.apps.kruise.io/*",
		},
		{
			name:   "a custom resource that is called ReplicaSet is not read",
			labels: map[string]string{podTemplateHashLabel: "5d4f8c7b9c"},
			owners: []metav1.OwnerReference{controller("example.com/v1", "ReplicaSet", "cache-5d4f8c7b9c")},
			want:   "ReplicaSet.example.com/*",
		},
		{
			name:   "a ReplicaSet with a name of the length at which Kubernetes cuts it",
			labels: map[string]string{podTemplateHashLabel: "5d4f8c7b9c"},
			owners: []metav1.OwnerReference{controller("apps/v1", "ReplicaSet", cutName)},
			parent: new(controller("apps/v1", "Deployment", strings.Repeat("a", 250))),
			want:   "Deployment/" + strings.Repeat("a", 250),
		},
		{
			name:   "a ReplicaSet of a Deployment whose pod has no pod-template-hash label",
			owners: []metav1.OwnerReference{controller("apps/v1", "ReplicaSet", "cache-5d4f8c7b9c")},
			parent: new(controller("apps/v1", "Deployment", "cache")),
			want:   "Deployment/cache",
		},
		{
			name:   "a ReplicaSet whose name does not end with the label",
			labels: map[string]string{podTemplateHashLabel: "66b6c48dd5"},
			owners: []metav1.OwnerReference{controller("apps/v1", "ReplicaSet", "cache-5d4f8c7b9c")},
			parent: new(controller("apps/v1", "Deployment", "cache")),
			want:   "Deployment/cache",
		},
		{
			name:     "a ReplicaSet whose name is the label and nothing else",
			labels:   map[string]string{podTemplateHashLabel: "5d4f8c7b9c"},
			owners:   []metav1.OwnerReference{controller("apps/v1", "ReplicaSet", "-5d4f8c7b9c")},
			noParent: true,
			want:     "ReplicaSet/-5d4f8c7b9c",
		},
		{
			name:   "a Job owned by a kind of Kubernetes that is not a CronJob",
			owners: []metav1.OwnerReference{controller("batch/v1", "Job", "step-1")},
			parent: new(controller("apps/v1", "StatefulSet", "pipeline")),
			want:   "StatefulSet/pipeline",
		},
		{
			name:   "a kind of the core group",
			owners: []metav1.OwnerReference{controller("v1", "ReplicationController", "legacy")},
			want:   "ReplicationController/legacy",
		},
		{
			name:    "an owner that is not the controller",
			podName: "debug",
			owners: []metav1.OwnerReference{
				{APIVersion: "apps/v1", Kind: "StatefulSet", Name: "db"},
			},
			want: "Pod/debug",
		},
		{
			name: "the controller among several owners",
			owners: []metav1.OwnerReference{
				{APIVersion: "example.com/v1", Kind: "Tenant", Name: "nubis"},
				controller("apps/v1", "DaemonSet", "agent"),
			},
			want: "DaemonSet/agent",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			if tt.podName == "" {
				tt.podName = "web-0"
			}
			pod := &corev1.Pod{Name: tt.podName, Labels: tt.labels, OwnerReferences: tt.owners}

			asked := 0
			got, err := podWorkload(pod, func(owner metav1.OwnerReference) (*metav1.OwnerReference, error) {
				asked++
				g.Expect(owner).To(Equal(tt.owners[0]))
				return tt.parent, nil
			})
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(got).To(Equal(tt.want))

			// The owner of the owner is asked for once, and only when
			// the pod does not say enough.
			if tt.parent != nil || tt.noParent {
				g.Expect(asked).To(Equal(1))
			} else {
				g.Expect(asked).To(BeZero())
			}
		})
	}

	// The name is not guessed when the owner of the owner cannot be read.
	t.Run("the owner of the owner cannot be read", func(t *testing.T) {
		g := NewWithT(t)

		errRead := errors.New("forbidden")
		for _, owner := range []metav1.OwnerReference{
			controller("batch/v1", "Job", "backup-29012345"),
			controller("apps/v1", "ReplicaSet", "checkout-7c9d5b6f4"),
		} {
			pod := &corev1.Pod{Name: "web-0", OwnerReferences: []metav1.OwnerReference{owner}}
			got, err := podWorkload(pod, func(metav1.OwnerReference) (*metav1.OwnerReference, error) {
				return nil, errRead
			})
			g.Expect(err).To(MatchError(errRead))
			g.Expect(got).To(BeEmpty())
		}
	})
}
