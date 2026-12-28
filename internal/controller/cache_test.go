// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"testing"
	"time"

	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// fullPod returns a pod as the API server sends it, with fields
// of every part that the controller reads and that it does not.
func fullPod() *corev1.Pod {
	return &corev1.Pod{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "nubis",
			Name:              "cache-5d4f8c7b9c-x7k2p",
			GenerateName:      "cache-5d4f8c7b9c-",
			UID:               "0a4d0b8e-6a3a-4a57-9a44-5a1b4b6a1c11",
			ResourceVersion:   "1042",
			Generation:        1,
			CreationTimestamp: metav1.Date(2026, 12, 27, 14, 2, 11, 0, time.UTC),
			Labels: map[string]string{
				"app.kubernetes.io/name": "valkey",
				podTemplateHashLabel:     "5d4f8c7b9c",
			},
			Annotations: map[string]string{"kubectl.kubernetes.io/restartedAt": "2026-12-27T14:02:11Z"},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "ReplicaSet",
				Name:       "cache-5d4f8c7b9c",
				UID:        "6c1f4a52-0d6e-4d0b-9b1e-2f6a7c3e9d10",
				Controller: new(true),
			}, {
				APIVersion: "example.com/v1",
				Kind:       "Tenant",
				Name:       "nubis",
				UID:        "9d2b7e61-3c4f-4f0a-8a5d-7b1c2e3f4a55",
			}},
			Finalizers: []string{"example.com/finalizer"},
			ManagedFields: []metav1.ManagedFieldsEntry{{
				Manager:   "kubelet",
				Operation: metav1.ManagedFieldsOperationUpdate,
				FieldsV1:  metav1.NewFieldsV1(`{"f:status":{}}`),
			}},
		},
		Spec: corev1.PodSpec{
			NodeName:           "node-1",
			HostNetwork:        true,
			ServiceAccountName: "cache",
			RestartPolicy:      corev1.RestartPolicyAlways,
			Volumes:            []corev1.Volume{{Name: "data"}},
			InitContainers: []corev1.Container{{
				Name:    "init",
				Image:   "busybox:1.37",
				Command: []string{"sh", "-c", "true"},
			}},
			Containers: []corev1.Container{{
				Name:  "valkey",
				Image: "docker.io/valkey/valkey:9.2.2",
				Args:  []string{"--save", ""},
				Env:   []corev1.EnvVar{{Name: "TOKEN", Value: "secret"}},
				Resources: corev1.ResourceRequirements{
					Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("64Mi")},
				},
				VolumeMounts: []corev1.VolumeMount{{Name: "data", MountPath: "/data"}},
			}},
			EphemeralContainers: []corev1.EphemeralContainer{{
				EphemeralContainerCommon: corev1.EphemeralContainerCommon{
					Name:    "debug",
					Image:   "busybox:1.37",
					Command: []string{"sh"},
					Stdin:   true,
				},
				TargetContainerName: "valkey",
			}},
		},
		Status: corev1.PodStatus{
			Phase:  corev1.PodRunning,
			PodIP:  "10.244.1.7",
			PodIPs: []corev1.PodIP{{IP: "10.244.1.7"}, {IP: "fd00:10:244:1::7"}},
			HostIP: "172.18.0.3",
			Conditions: []corev1.PodCondition{{
				Type:   corev1.PodReady,
				Status: corev1.ConditionTrue,
			}},
			InitContainerStatuses: []corev1.ContainerStatus{{
				Name:        "init",
				Image:       "docker.io/library/busybox:1.37",
				ImageID:     "docker.io/library/busybox@" + testDigest("88a0bd7f"),
				ContainerID: "containerd://1",
				State: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{ExitCode: 0, Reason: "Completed"},
				},
			}},
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:         "valkey",
				Image:        "docker.io/valkey/valkey:9.2.2",
				ImageID:      "docker.io/valkey/valkey@" + testDigest("1789cb99"),
				ContainerID:  "containerd://2",
				Ready:        true,
				RestartCount: 3,
				Started:      new(true),
				State:        corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
			}},
			EphemeralContainerStatuses: []corev1.ContainerStatus{{
				Name:        "debug",
				Image:       "docker.io/library/busybox:1.37",
				ImageID:     "docker.io/library/busybox@" + testDigest("88a0bd7f"),
				ContainerID: "containerd://3",
				State:       corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
			}},
		},
	}
}

func TestTransformPod(t *testing.T) {
	g := NewWithT(t)

	pod := fullPod()
	got, err := TransformPod(pod)
	g.Expect(err).ToNot(HaveOccurred())

	// The whole trimmed pod is compared, so that
	// a field that is kept by mistake fails the test.
	want := &corev1.Pod{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       "nubis",
			Name:            "cache-5d4f8c7b9c-x7k2p",
			UID:             "0a4d0b8e-6a3a-4a57-9a44-5a1b4b6a1c11",
			ResourceVersion: "1042",
			Labels: map[string]string{
				"app.kubernetes.io/name": "valkey",
				podTemplateHashLabel:     "5d4f8c7b9c",
			},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "ReplicaSet",
				Name:       "cache-5d4f8c7b9c",
				UID:        "6c1f4a52-0d6e-4d0b-9b1e-2f6a7c3e9d10",
				Controller: new(true),
			}},
		},
		Spec: corev1.PodSpec{
			NodeName:       "node-1",
			InitContainers: []corev1.Container{{Name: "init", Image: "busybox:1.37"}},
			Containers:     []corev1.Container{{Name: "valkey", Image: "docker.io/valkey/valkey:9.2.2"}},
			EphemeralContainers: []corev1.EphemeralContainer{{
				EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "debug", Image: "busybox:1.37"},
			}},
		},
		Status: corev1.PodStatus{
			InitContainerStatuses: []corev1.ContainerStatus{{
				Name:    "init",
				ImageID: "docker.io/library/busybox@" + testDigest("88a0bd7f"),
			}},
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:    "valkey",
				ImageID: "docker.io/valkey/valkey@" + testDigest("1789cb99"),
			}},
			EphemeralContainerStatuses: []corev1.ContainerStatus{{
				Name:    "debug",
				ImageID: "docker.io/library/busybox@" + testDigest("88a0bd7f"),
			}},
		},
	}
	g.Expect(got).To(Equal(want))

	// The pod that was given is not changed.
	g.Expect(pod).To(Equal(fullPod()))

	// The trimmed pod says the same as the full one to the code that reads it.
	trimmed := got.(*corev1.Pod)
	g.Expect(podContainers(trimmed)).To(Equal(podContainers(pod)))
	g.Expect(podChanged(pod, trimmed)).To(BeFalse())
	ownerOf := func(metav1.OwnerReference) (*metav1.OwnerReference, error) { return nil, nil }
	wantWorkload, err := podWorkload(pod, ownerOf)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(podWorkload(trimmed, ownerOf)).To(Equal(wantWorkload))

	// The cache can transform an object more than once.
	again, err := TransformPod(got)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(again).To(Equal(want))
}

// Of the state of a container the cache keeps one fact, whether the
// container waits for its image, always written the same way.
func TestTransformPod_ContainerState(t *testing.T) {
	waiting := func(reason, message string) corev1.ContainerState {
		return corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: reason, Message: message}}
	}
	kept := waiting(reasonWaitingForImage, "")

	tests := []struct {
		name  string
		state corev1.ContainerState
		want  corev1.ContainerState
	}{
		{name: "a pull that failed", state: waiting("ErrImagePull", "rpc error: code = NotFound"), want: kept},
		{name: "a pull that is retried later", state: waiting("ImagePullBackOff", "Back-off pulling image"), want: kept},
		{name: "an image that is never pulled", state: waiting("ErrImageNeverPull", "not present"), want: kept},
		{name: "a container that crashes", state: waiting("CrashLoopBackOff", "back-off 5m0s restarting")},
		{name: "a container that is being created", state: waiting("ContainerCreating", "")},
		{
			name:  "a running container",
			state: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: metav1.Date(2026, 12, 27, 14, 2, 11, 0, time.UTC)}},
		},
		{
			name:  "a container that ended",
			state: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{ExitCode: 1, Reason: "Error"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			// Every kind of container has the state.
			pod := fullPod()
			pod.Status.InitContainerStatuses[0].State = tt.state
			pod.Status.ContainerStatuses[0].State = tt.state
			pod.Status.ContainerStatuses[0].LastTerminationState = tt.state
			pod.Status.EphemeralContainerStatuses[0].State = tt.state

			got, err := TransformPod(pod)
			g.Expect(err).ToNot(HaveOccurred())
			trimmed := got.(*corev1.Pod)
			for _, statuses := range [][]corev1.ContainerStatus{
				trimmed.Status.InitContainerStatuses,
				trimmed.Status.ContainerStatuses,
				trimmed.Status.EphemeralContainerStatuses,
			} {
				g.Expect(statuses).To(HaveLen(1))
				g.Expect(statuses[0].State).To(Equal(tt.want))
				g.Expect(statuses[0].LastTerminationState).To(Equal(corev1.ContainerState{}))
			}

			// The trimmed pod says the same as the full one, and the
			// cache can transform an object more than once.
			g.Expect(podContainers(trimmed)).To(Equal(podContainers(pod)))
			g.Expect(podChanged(pod, trimmed)).To(BeFalse())
			again, err := TransformPod(trimmed)
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(again).To(Equal(trimmed))
		})
	}
}

func TestTransformPod_Empty(t *testing.T) {
	g := NewWithT(t)

	// A pod without containers and statuses keeps nil lists.
	got, err := TransformPod(&corev1.Pod{Namespace: "nubis", Name: "empty"})
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(got).To(Equal(&corev1.Pod{Namespace: "nubis", Name: "empty"}))
}

func TestTransformNode(t *testing.T) {
	g := NewWithT(t)

	node := &corev1.Node{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Node"},
		ObjectMeta: metav1.ObjectMeta{
			Name:            "node-1",
			UID:             "3b2f8a0c-1d0e-4a6e-8f7b-9f5c2d1e0a33",
			ResourceVersion: "77",
			Labels:          map[string]string{"kubernetes.io/arch": "arm64"},
			Annotations:     map[string]string{"node.alpha.kubernetes.io/ttl": "0"},
			ManagedFields:   []metav1.ManagedFieldsEntry{{Manager: "kubelet"}},
		},
		Spec: corev1.NodeSpec{
			PodCIDR: "10.244.1.0/24",
			Taints:  []corev1.Taint{{Key: "dedicated", Effect: corev1.TaintEffectNoSchedule}},
		},
		Status: corev1.NodeStatus{
			Capacity:   corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("8")},
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "172.18.0.3"}},
			NodeInfo: corev1.NodeSystemInfo{
				MachineID:               "f2c7b0a1",
				KernelVersion:           "6.12.0",
				OSImage:                 "Debian GNU/Linux 13 (trixie)",
				ContainerRuntimeVersion: "containerd://2.3.1",
				KubeletVersion:          "v1.36.1",
				OperatingSystem:         "linux",
				Architecture:            "arm64",
			},
			Images: []corev1.ContainerImage{{
				Names:     []string{"docker.io/valkey/valkey:9.2.2"},
				SizeBytes: 48211344,
			}},
		},
	}

	got, err := TransformNode(node)
	g.Expect(err).ToNot(HaveOccurred())

	want := &corev1.Node{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Node"},
		ObjectMeta: metav1.ObjectMeta{
			Name:            "node-1",
			UID:             "3b2f8a0c-1d0e-4a6e-8f7b-9f5c2d1e0a33",
			ResourceVersion: "77",
		},
		Status: corev1.NodeStatus{
			NodeInfo: corev1.NodeSystemInfo{OperatingSystem: "linux", Architecture: "arm64"},
		},
	}
	g.Expect(got).To(Equal(want))

	// The trimmed node has the platform of the full one.
	os, arch, ok := nodePlatform(got.(*corev1.Node))
	g.Expect(ok).To(BeTrue())
	g.Expect(os).To(Equal("linux"))
	g.Expect(arch).To(Equal("arm64"))

	// The cache can transform an object more than once.
	again, err := TransformNode(got)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(again).To(Equal(want))
}

// What is not the object of the transform goes through as it is, such as
// the marker that the cache puts in place of an object whose deletion it
// did not see.
func TestTransform_OtherObjects(t *testing.T) {
	type tombstone struct{ Key string }

	tests := []struct {
		name      string
		transform func(any) (any, error)
		obj       any
	}{
		{name: "a node given to the transform of pods", transform: TransformPod, obj: &corev1.Node{Name: "node-1"}},
		{name: "a marker given to the transform of pods", transform: TransformPod, obj: tombstone{Key: "nubis/cache"}},
		{name: "a pod given to the transform of nodes", transform: TransformNode, obj: fullPod()},
		{name: "a marker given to the transform of nodes", transform: TransformNode, obj: tombstone{Key: "node-1"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)

			got, err := tt.transform(tt.obj)
			g.Expect(err).ToNot(HaveOccurred())
			g.Expect(got).To(BeIdenticalTo(tt.obj))
		})
	}
}

// The cache of the program keeps, of the pod of an SBOM Job of the
// controller, what says why the Job failed, and of every other pod what
// TransformPod keeps.
func TestNewPodTransform(t *testing.T) {
	g := NewWithT(t)
	const namespace = "flux-system"

	// jobPod returns the pod of an SBOM Job that was evicted, as the API
	// server sends it.
	jobPod := func() *corev1.Pod {
		pod := fullPod()
		pod.Namespace = namespace
		pod.Labels = sbomJobLabels()
		pod.Labels[jobNameLabel] = "flux-scanner-sbom-e889da6e05dd6999c81bf5c3"
		pod.DeletionTimestamp = new(metav1.Date(2026, 12, 27, 14, 5, 0, 0, time.UTC))
		pod.Status.Phase = corev1.PodFailed
		pod.Status.Reason = "Evicted"
		pod.Status.Message = `Usage of EmptyDir volume "temp" exceeds the limit "12Gi". `
		pod.Status.PodIP = "10.244.1.59"
		pod.Status.PodIPs = []corev1.PodIP{{IP: "10.244.1.59"}}
		pod.Status.HostIP = "172.18.0.6"
		pod.Status.StartTime = new(metav1.Date(2026, 12, 27, 14, 2, 11, 0, time.UTC))
		pod.Status.Conditions = []corev1.PodCondition{{
			Type:               corev1.DisruptionTarget,
			Status:             corev1.ConditionTrue,
			Reason:             "TerminationByKubelet",
			Message:            "The node was low on resource: ephemeral-storage.",
			LastTransitionTime: metav1.Date(2026, 12, 27, 14, 4, 0, 0, time.UTC),
		}}
		pod.Status.ContainerStatuses[0].State = corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
			ExitCode:    23,
			Reason:      "Error",
			Message:     `{"code":23,"reason":"Terminated","message":"terminated by a signal"}`,
			ContainerID: "containerd://753ac434b2ce",
			StartedAt:   metav1.Date(2026, 12, 27, 14, 2, 12, 0, time.UTC),
			FinishedAt:  metav1.Date(2026, 12, 27, 14, 4, 30, 0, time.UTC),
		}}
		return pod
	}

	transform := NewPodTransform(namespace)
	got, err := transform(jobPod())
	g.Expect(err).ToNot(HaveOccurred())

	// The whole pod is compared, so that a field that is kept by mistake
	// fails the test: what is more than TransformPod keeps is listed.
	base, err := TransformPod(jobPod())
	g.Expect(err).ToNot(HaveOccurred())
	want := base.(*corev1.Pod)
	want.Status.Phase = corev1.PodFailed
	want.DeletionTimestamp = new(metav1.Date(2026, 12, 27, 14, 5, 0, 0, time.UTC))
	want.Status.Reason = "Evicted"
	want.Status.Message = `Usage of EmptyDir volume "temp" exceeds the limit "12Gi". `
	want.Status.Conditions = []corev1.PodCondition{{
		Type:    corev1.DisruptionTarget,
		Status:  corev1.ConditionTrue,
		Reason:  "TerminationByKubelet",
		Message: "The node was low on resource: ephemeral-storage.",
	}}
	want.Status.ContainerStatuses[0].State = corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
		ExitCode: 23,
		Reason:   "Error",
		Message:  `{"code":23,"reason":"Terminated","message":"terminated by a signal"}`,
	}}
	g.Expect(got).To(Equal(want))
	g.Expect(got.(*corev1.Pod).ManagedFields).To(BeEmpty())

	// The cache can transform an object more than once.
	again, err := transform(got)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(again).To(Equal(want))

	// The states of a container that waits and of one that runs.
	pod := jobPod()
	pod.Status.ContainerStatuses[0].State = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{
		Reason:  "ImagePullBackOff",
		Message: "Back-off pulling image",
	}}
	got, err = transform(pod)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(got.(*corev1.Pod).Status.ContainerStatuses[0].State).To(Equal(corev1.ContainerState{
		Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff", Message: "Back-off pulling image"},
	}))
	pod = jobPod()
	pod.Status.ContainerStatuses[0].State = corev1.ContainerState{Running: &corev1.ContainerStateRunning{
		StartedAt: metav1.Date(2026, 12, 27, 14, 2, 12, 0, time.UTC),
	}}
	got, err = transform(pod)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(got.(*corev1.Pod).Status.ContainerStatuses[0].State).To(Equal(corev1.ContainerState{
		Running: &corev1.ContainerStateRunning{},
	}))

	// Every other pod is trimmed as TransformPod trims it: a pod of
	// another namespace with the labels of an SBOM Job, a pod of the
	// namespace of the controller without them, and any pod of a workload.
	elsewhere := jobPod()
	elsewhere.Namespace = "apps"
	neighbour := jobPod()
	neighbour.Labels = map[string]string{"app.kubernetes.io/name": "source-controller"}
	for _, pod := range []*corev1.Pod{elsewhere, neighbour, fullPod()} {
		got, err := transform(pod.DeepCopy())
		g.Expect(err).ToNot(HaveOccurred())
		want, err := TransformPod(pod.DeepCopy())
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(got).To(Equal(want))
		g.Expect(got.(*corev1.Pod).DeletionTimestamp).To(BeNil())
		g.Expect(got.(*corev1.Pod).Status.Reason).To(BeEmpty())
		g.Expect(got.(*corev1.Pod).Status.Conditions).To(BeEmpty())
	}

	// What is not a pod is returned as it is.
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-1"}}
	other, err := transform(node)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(other).To(BeIdenticalTo(node))
}
