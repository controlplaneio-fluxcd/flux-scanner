// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apimachinery/pkg/util/version"
	"k8s.io/client-go/discovery"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

var (
	minKubernetes = version.MajorMinor(1, 35)
	minContainerd = version.MajorMinor(2, 1)
	minCRIO       = version.MajorMinor(1, 31)
)

// canMountImages checks the kubelet and runtime of a Linux node.
func canMountImages(info corev1.NodeSystemInfo) bool {
	kubelet, err := version.ParseGeneric(info.KubeletVersion)
	if info.OperatingSystem != "linux" || err != nil || kubelet.LessThan(minKubernetes) {
		return false
	}
	runtime, raw, _ := strings.Cut(info.ContainerRuntimeVersion, "://")
	v, err := version.ParseGeneric(raw)
	return err == nil && (runtime == "containerd" && v.AtLeast(minContainerd) ||
		runtime == "cri-o" && v.AtLeast(minCRIO))
}

// imageVolumeNodes groups Linux nodes by architecture and whether they can mount images.
type imageVolumeNodes struct {
	byArch   map[string]sets.Set[string]
	excluded map[string][]string
}

// readImageVolumeNodes reads the current nodes from the cache, independently of the periodic check.
func readImageVolumeNodes(ctx context.Context, reader client.Reader) (imageVolumeNodes, error) {
	var list corev1.NodeList
	if err := reader.List(ctx, &list, client.UnsafeDisableDeepCopy); err != nil {
		return imageVolumeNodes{}, fmt.Errorf("failed to list nodes for image volumes: %w", err)
	}
	nodes := imageVolumeNodes{byArch: make(map[string]sets.Set[string]), excluded: make(map[string][]string)}
	for i := range list.Items {
		node := &list.Items[i]
		info := node.Status.NodeInfo
		if info.OperatingSystem != "linux" {
			continue
		}
		if canMountImages(info) {
			if nodes.byArch[info.Architecture] == nil {
				nodes.byArch[info.Architecture] = sets.New[string]()
			}
			nodes.byArch[info.Architecture].Insert(node.Name)
		} else {
			nodes.excluded[info.Architecture] = append(nodes.excluded[info.Architecture], node.Name)
		}
	}
	for _, names := range nodes.excluded {
		slices.Sort(names)
	}
	return nodes, nil
}

// supports reports whether a released scanner image can run on a capable node of this platform.
func (n imageVolumeNodes) supports(p scanner.Platform) bool {
	return p.OS == "linux" && (p.Arch == "amd64" || p.Arch == "arm64") && len(n.byArch[p.Arch]) > 0
}

// readImageNodes indexes the nodes of scheduled pods by the repository and digest of each container.
func readImageNodes(ctx context.Context, reader client.Reader) (map[string]sets.Set[string], error) {
	var pods corev1.PodList
	if err := reader.List(ctx, &pods, client.UnsafeDisableDeepCopy); err != nil {
		return nil, fmt.Errorf("failed to list pods for SBOM Job placement: %w", err)
	}
	nodes := make(map[string]sets.Set[string])
	for i := range pods.Items {
		pod := &pods.Items[i]
		if pod.Spec.NodeName == "" {
			continue
		}
		for _, c := range podContainers(pod) {
			ref, err := containerImage(c)
			if err != nil {
				continue
			}
			if nodes[ref] == nil {
				nodes[ref] = sets.New[string]()
			}
			nodes[ref].Insert(pod.Spec.NodeName)
		}
	}
	return nodes, nil
}

// preferredNodes chooses up to ten eligible nodes by image-specific rank and returns them by name.
func preferredNodes(reference string, eligible sets.Set[string]) []string {
	const limit = 10
	if len(eligible) <= limit {
		return sets.List(eligible)
	}
	type rankedNode struct {
		name string
		hash [sha256.Size]byte
	}
	ranked := make([]rankedNode, 0, len(eligible))
	for name := range eligible {
		ranked = append(ranked, rankedNode{name: name, hash: sha256.Sum256([]byte(reference + "\x00" + name))})
	}
	slices.SortFunc(ranked, func(a, b rankedNode) int {
		if order := bytes.Compare(b.hash[:], a.hash[:]); order != 0 {
			return order
		}
		return strings.Compare(a.name, b.name)
	})
	names := make([]string, limit)
	for i := range names {
		names[i] = ranked[i].name
	}
	slices.Sort(names)
	return names
}

// affinity excludes incapable nodes of the target architecture and prefers those running the mounted image.
func (n imageVolumeNodes) affinity(arch, reference string, running sets.Set[string]) *corev1.Affinity {
	excluded := n.excluded[arch]
	preferred := preferredNodes(reference, n.byArch[arch].Intersection(running))
	if len(excluded)+len(preferred) == 0 {
		return nil
	}
	matchName := func(op corev1.NodeSelectorOperator, name string) corev1.NodeSelectorRequirement {
		return corev1.NodeSelectorRequirement{Key: "metadata.name", Operator: op, Values: []string{name}}
	}
	affinity := &corev1.NodeAffinity{}
	if len(excluded) > 0 {
		// A field requirement takes one value; only requirements in the same term are ANDed.
		var term corev1.NodeSelectorTerm
		for _, name := range excluded {
			term.MatchFields = append(term.MatchFields, matchName(corev1.NodeSelectorOpNotIn, name))
		}
		affinity.RequiredDuringSchedulingIgnoredDuringExecution = &corev1.NodeSelector{NodeSelectorTerms: []corev1.NodeSelectorTerm{term}}
	}
	for _, name := range preferred {
		affinity.PreferredDuringSchedulingIgnoredDuringExecution = append(affinity.PreferredDuringSchedulingIgnoredDuringExecution,
			corev1.PreferredSchedulingTerm{Weight: 100, Preference: corev1.NodeSelectorTerm{
				MatchFields: []corev1.NodeSelectorRequirement{matchName(corev1.NodeSelectorOpIn, name)},
			}})
	}
	return &corev1.Affinity{NodeAffinity: affinity}
}

// clusterSupport is the last completed requirements check. A nil result means unknown.
type clusterSupport struct {
	problem       string
	architectures sets.Set[string]
}

func (c *clusterSupport) supported() bool {
	return c != nil && c.problem == ""
}

// clusterSupport returns an immutable snapshot for a scan or Job dispatch.
func (s *SBOMJobs) clusterSupport() *clusterSupport {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cluster
}

// checkCluster updates the requirements and wakes scans only after both reads succeed.
func (s *SBOMJobs) checkCluster(ctx context.Context, discoveryClient discovery.ServerVersionInterfaceWithContext) error {
	server, err := discoveryClient.ServerVersionWithContext(ctx)
	if err != nil {
		return fmt.Errorf("failed to discover the API server version: %w", err)
	}
	v, err := version.ParseGeneric(server.GitVersion)
	if err != nil {
		return fmt.Errorf("failed to parse the API server version: %w", err)
	}
	nodes, err := readImageVolumeNodes(ctx, s.Client)
	if err != nil {
		return err
	}
	next := &clusterSupport{architectures: sets.KeySet(nodes.byArch)}
	switch {
	case v.LessThan(minKubernetes):
		next.problem = fmt.Sprintf("API server version %s is too old for image volumes; Kubernetes %s or later is required", server.GitVersion, minKubernetes)
	case len(nodes.byArch) == 0:
		next.problem = fmt.Sprintf("no Linux node can mount images; kubelet %s or later and either containerd %s or later or CRI-O %s or later are required", minKubernetes, minContainerd, minCRIO)
	}
	var excluded []string
	for _, names := range nodes.excluded {
		excluded = append(excluded, names...)
	}
	slices.Sort(excluded)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Equal(s.excludedNodes, excluded) {
		ctrl.LoggerFrom(ctx).Info("Linux nodes excluded from SBOM Jobs", "nodes", excluded)
		s.excludedNodes = excluded
	}
	prev := s.cluster
	s.cluster = next
	if prev == nil || prev.problem != next.problem || !prev.architectures.Equal(next.architectures) {
		select {
		case s.clusterChanges <- event.TypedGenericEvent[struct{}]{}:
		default:
		}
	}
	return nil
}
