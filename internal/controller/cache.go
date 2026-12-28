// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	toolscache "k8s.io/client-go/tools/cache"
)

// NewPodTransform returns the transform of the pods of the cache, for a
// controller that runs its SBOM Jobs in the given namespace. It trims a pod
// as TransformPod does, and keeps more of the pods of the SBOM Jobs: see
// keepJobPodStatus. No other pod of the cluster keeps anything more.
func NewPodTransform(jobNamespace string) toolscache.TransformFunc {
	return func(obj any) (any, error) {
		pod, ok := obj.(*corev1.Pod)
		if !ok {
			return obj, nil
		}
		trimmed := trimPod(pod)
		if pod.Namespace == jobNamespace && isSBOMJobPod(pod) {
			keepJobPodStatus(trimmed, pod)
		}
		return trimmed, nil
	}
}

// keepJobPodStatus copies to the trimmed pod of an SBOM Job what the
// controller reads of it and of no other pod: whether and how it ended.
//
// It keeps the deletion timestamp, phase, reason and message of the pod,
// the type, the status, the reason and the message of its conditions, and
// the state of its containers: the reason and the message of one that
// waits, and the exit code, the reason and the message of one that ended.
// The message of a container that ended is the termination message of the
// sbom command.
func keepJobPodStatus(trimmed, pod *corev1.Pod) {
	trimmed.DeletionTimestamp = pod.DeletionTimestamp
	trimmed.Status.Phase = pod.Status.Phase
	trimmed.Status.Reason = pod.Status.Reason
	trimmed.Status.Message = pod.Status.Message

	if n := len(pod.Status.Conditions); n > 0 {
		trimmed.Status.Conditions = make([]corev1.PodCondition, n)
		for i := range pod.Status.Conditions {
			trimmed.Status.Conditions[i] = corev1.PodCondition{
				Type:    pod.Status.Conditions[i].Type,
				Status:  pod.Status.Conditions[i].Status,
				Reason:  pod.Status.Conditions[i].Reason,
				Message: pod.Status.Conditions[i].Message,
			}
		}
	}

	for i := range pod.Status.ContainerStatuses {
		state := &pod.Status.ContainerStatuses[i].State
		kept := &trimmed.Status.ContainerStatuses[i].State
		switch {
		case state.Terminated != nil:
			*kept = corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
				ExitCode: state.Terminated.ExitCode,
				Reason:   state.Terminated.Reason,
				Message:  state.Terminated.Message,
			}}
		case state.Waiting != nil:
			*kept = corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{
				Reason:  state.Waiting.Reason,
				Message: state.Waiting.Message,
			}}
		case state.Running != nil:
			*kept = corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}
		}
	}
}

// TransformPod trims a pod to what the controller reads, before the pod is
// committed to the cache. The pods of the whole cluster are cached, so what
// is kept decides the memory the controller needs.
//
// It keeps the namespace, the name, the labels, the owner reference of the
// controller of the pod, the name of the node, the name and the image of
// every container of the spec, and the name and the image ID of every
// container status. Of the state of a container it keeps one fact, whether
// the container waits for its image. Everything else is dropped: the managed
// fields, the other owner references and the image of a container status,
// which is not a name the image can be told by. The UID and the resource
// version are kept for the cache itself.
//
// Code that reads another field of a pod from the cache gets it empty: the
// field has to be added here first. What is not a pod is returned as it is.
//
// The program uses NewPodTransform, which keeps more of the pods of the SBOM
// Jobs of the controller.
func TransformPod(obj any) (any, error) {
	pod, ok := obj.(*corev1.Pod)
	if !ok {
		return obj, nil
	}
	return trimPod(pod), nil
}

// trimPod returns a pod with what TransformPod keeps of it.
func trimPod(pod *corev1.Pod) *corev1.Pod {
	trimmed := &corev1.Pod{
		TypeMeta: pod.TypeMeta,
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       pod.Namespace,
			Name:            pod.Name,
			UID:             pod.UID,
			ResourceVersion: pod.ResourceVersion,
			Labels:          pod.Labels,
		},
		Spec: corev1.PodSpec{
			NodeName: pod.Spec.NodeName,
		},
		Status: corev1.PodStatus{
			InitContainerStatuses:      trimContainerStatuses(pod.Status.InitContainerStatuses),
			ContainerStatuses:          trimContainerStatuses(pod.Status.ContainerStatuses),
			EphemeralContainerStatuses: trimContainerStatuses(pod.Status.EphemeralContainerStatuses),
		},
	}

	if owner := metav1.GetControllerOf(pod); owner != nil {
		trimmed.OwnerReferences = []metav1.OwnerReference{*owner}
	}

	if n := len(pod.Spec.InitContainers); n > 0 {
		trimmed.Spec.InitContainers = make([]corev1.Container, n)
		for i := range pod.Spec.InitContainers {
			trimmed.Spec.InitContainers[i].Name = pod.Spec.InitContainers[i].Name
			trimmed.Spec.InitContainers[i].Image = pod.Spec.InitContainers[i].Image
		}
	}
	if n := len(pod.Spec.Containers); n > 0 {
		trimmed.Spec.Containers = make([]corev1.Container, n)
		for i := range pod.Spec.Containers {
			trimmed.Spec.Containers[i].Name = pod.Spec.Containers[i].Name
			trimmed.Spec.Containers[i].Image = pod.Spec.Containers[i].Image
		}
	}
	if n := len(pod.Spec.EphemeralContainers); n > 0 {
		trimmed.Spec.EphemeralContainers = make([]corev1.EphemeralContainer, n)
		for i := range pod.Spec.EphemeralContainers {
			trimmed.Spec.EphemeralContainers[i].Name = pod.Spec.EphemeralContainers[i].Name
			trimmed.Spec.EphemeralContainers[i].Image = pod.Spec.EphemeralContainers[i].Image
		}
	}
	return trimmed
}

// trimContainerStatuses keeps the name and the image ID of the
// statuses of containers, and whether each container waits for its image.
//
// That fact is kept as a waiting state with one fixed reason, whichever
// reason the kubelet gave, and no state at all is kept for any other
// container. The reason and the message of a waiting container change all
// the time, between ErrImagePull and ImagePullBackOff for one, and a
// container in CrashLoopBackOff goes from running to waiting and back: none
// of that is in the cache, so none of it can be read or compared.
func trimContainerStatuses(statuses []corev1.ContainerStatus) []corev1.ContainerStatus {
	if len(statuses) == 0 {
		return nil
	}
	trimmed := make([]corev1.ContainerStatus, len(statuses))
	for i := range statuses {
		trimmed[i].Name = statuses[i].Name
		trimmed[i].ImageID = statuses[i].ImageID
		if waitingForImage(&statuses[i]) {
			trimmed[i].State.Waiting = &corev1.ContainerStateWaiting{Reason: reasonWaitingForImage}
		}
	}
	return trimmed
}

// TransformNode trims a node to what the controller reads, before the node
// is committed to the cache: its name, and the operating system and the
// architecture it reports. Everything else is dropped, the managed fields
// and the list of images included. The UID and the resource version are kept
// for the cache itself. What is not a node is returned as it is.
func TransformNode(obj any) (any, error) {
	node, ok := obj.(*corev1.Node)
	if !ok {
		return obj, nil
	}

	return &corev1.Node{
		TypeMeta: node.TypeMeta,
		ObjectMeta: metav1.ObjectMeta{
			Name:            node.Name,
			UID:             node.UID,
			ResourceVersion: node.ResourceVersion,
		},
		Status: corev1.NodeStatus{
			NodeInfo: corev1.NodeSystemInfo{
				OperatingSystem: node.Status.NodeInfo.OperatingSystem,
				Architecture:    node.Status.NodeInfo.Architecture,
			},
		},
	}, nil
}
