// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apimachinery/pkg/version"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
)

func TestCanMountImages(t *testing.T) {
	tests := []struct {
		os, kubelet, runtime string
		want                 bool
	}{
		{"linux", "v1.34.11", "containerd://2.1", false},
		{"linux", "v1.35", "containerd://1.7", false},
		{"linux", "v1.35", "containerd://2.0", false},
		{"linux", "v1.35", "containerd://2.1", true},
		{"linux", "v1.35.8", "containerd://2.3.4", true},
		{"linux", "v1.35.3-gke.100", "containerd://2.1.4-k3s1", true},
		{"linux", "v1.35", "cri-o://1.30", false},
		{"linux", "v1.35", "cri-o://1.31", true},
		{"linux", "v1.36", "cri-o://1.31.2-2.rhaos4.18", true},
		{"linux", "v1.36", "docker://27.2", false},
		{"linux", "", "containerd://2.1", false},
		{"linux", "unknown", "containerd://2.1", false},
		{"linux", "v1.35", "", false},
		{"linux", "v1.35", "cri-o://unknown", false},
		{"windows", "v1.35", "containerd://2.1", false},
	}
	for _, tt := range tests {
		t.Run(tt.os+"/"+tt.kubelet+"/"+tt.runtime, func(t *testing.T) {
			info := corev1.NodeSystemInfo{OperatingSystem: tt.os, KubeletVersion: tt.kubelet, ContainerRuntimeVersion: tt.runtime}
			NewWithT(t).Expect(canMountImages(info)).To(Equal(tt.want))
		})
	}
}

func TestSBOMJobs_Placement(t *testing.T) {
	ctx, g := t.Context(), NewWithT(t)
	tc := newTestController(t)
	images := newTestImages(2)
	images[1].key.Arch = "amd64"
	workload := func(node *corev1.Node, c testContainer) {
		createPod(ctx, g, tc.namespace, testPod{name: node.Name, node: node.Name, containers: []testContainer{c}})
	}
	oldNode := func(os, arch string) *corev1.Node {
		node := createNode(ctx, t, g, os, arch)
		node.Status.NodeInfo.ContainerRuntimeVersion = "containerd://2.0"
		g.Expect(testClient.Status().Update(ctx, node)).To(Succeed())
		return node
	}
	app := imageContainer(images[0])
	workload(tc.node, app)
	workload(createNode(ctx, t, g, "linux", "amd64"), app)
	workload(oldNode("windows", "arm64"), app)
	mirror := app
	mirror.image = "mirror.example.com/app:1"
	workload(createNode(ctx, t, g, "linux", "arm64"), mirror)
	oldArm := make([]string, 2)
	for i := range oldArm {
		node := oldNode("linux", "arm64")
		oldArm[i] = node.Name
		workload(node, app)
	}
	slices.Sort(oldArm)
	oldAMD := oldNode("linux", "amd64")

	c, err := client.NewWithWatch(testEnv.Config, client.Options{Scheme: tc.Scheme})
	g.Expect(err).NotTo(HaveOccurred())
	var nodeLists, podLists int
	tc.Jobs.Client = interceptor.NewClient(c, interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			g.Expect(tc.Jobs.mu.TryLock()).To(BeTrue(), "placement reads the cache without the Jobs lock")
			tc.Jobs.mu.Unlock()
			switch list.(type) {
			case *corev1.NodeList:
				nodeLists++
			case *corev1.PodList:
				podLists++
			}
			return c.List(ctx, list, opts...)
		},
	})
	status, err := tc.ScannerMonitor.Status()
	g.Expect(err).NotTo(HaveOccurred())
	_, err = tc.scanImages(ctx, []Image{
		{Reference: images[0].reference, OS: "linux", Arch: "arm64"},
		{Reference: images[1].reference, OS: "linux", Arch: "amd64"},
	}, status)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(nodeLists).To(Equal(2), "one support check for the scan and one node list for dispatch")
	g.Expect(podLists).To(Equal(1))
	for i, img := range images {
		pod := getSBOMJob(ctx, g, tc.namespace, img.key).Spec.Template.Spec
		g.Expect(pod.NodeSelector).To(Equal(map[string]string{corev1.LabelArchStable: img.key.Arch, corev1.LabelOSStable: "linux"}))
		excluded := oldArm
		if i == 1 {
			excluded = []string{oldAMD.Name}
		}
		var required corev1.NodeSelectorTerm
		for _, name := range excluded {
			required.MatchFields = append(required.MatchFields, corev1.NodeSelectorRequirement{
				Key: "metadata.name", Operator: corev1.NodeSelectorOpNotIn, Values: []string{name},
			})
		}
		g.Expect(pod.Affinity).NotTo(BeNil())
		affinity := pod.Affinity.NodeAffinity
		g.Expect(affinity.RequiredDuringSchedulingIgnoredDuringExecution).To(Equal(&corev1.NodeSelector{
			NodeSelectorTerms: []corev1.NodeSelectorTerm{required},
		}))
		if i == 1 {
			g.Expect(affinity.PreferredDuringSchedulingIgnoredDuringExecution).To(BeEmpty())
		} else {
			g.Expect(affinity.PreferredDuringSchedulingIgnoredDuringExecution).To(Equal([]corev1.PreferredSchedulingTerm{{
				Weight: 100, Preference: corev1.NodeSelectorTerm{MatchFields: []corev1.NodeSelectorRequirement{{
					Key: "metadata.name", Operator: corev1.NodeSelectorOpIn, Values: []string{tc.node.Name},
				}}},
			}}))
		}
	}
}

func TestPreferredNodes(t *testing.T) {
	g := NewWithT(t)
	running := sets.New[string]()
	for i := range 40 {
		running.Insert(fmt.Sprintf("node-%02d", i))
	}
	preferred := func(reference string) []string {
		nodes := imageVolumeNodes{byArch: map[string]sets.Set[string]{"arm64": running.Clone()}}
		affinity := nodes.affinity("arm64", reference, running)
		g.Expect(affinity).NotTo(BeNil())
		g.Expect(affinity.NodeAffinity.RequiredDuringSchedulingIgnoredDuringExecution).To(BeNil())
		terms := affinity.NodeAffinity.PreferredDuringSchedulingIgnoredDuringExecution
		names := make([]string, len(terms))
		for i, term := range terms {
			g.Expect(term.Weight).To(Equal(int32(100)))
			g.Expect(term.Preference.MatchFields).To(HaveLen(1))
			field := term.Preference.MatchFields[0]
			g.Expect(field.Key).To(Equal("metadata.name"))
			g.Expect(field.Operator).To(Equal(corev1.NodeSelectorOpIn))
			g.Expect(field.Values).To(HaveLen(1))
			names[i] = field.Values[0]
		}
		return names
	}
	want := []string{"node-00", "node-10", "node-12", "node-14", "node-19", "node-21", "node-24", "node-26", "node-33", "node-37"}
	for range 3 {
		g.Expect(preferred(valkeyName + "@" + valkeyDigest)).To(Equal(want))
	}
	other := preferred(nubisName + "@" + nubisDigest)
	g.Expect(other).To(HaveLen(10))
	g.Expect(other).NotTo(Equal(want))
	g.Expect(slices.IsSorted(other)).To(BeTrue())
}

// serverVersion replaces the discovery call for clusters envtest cannot run.
type serverVersion struct {
	version string
	err     error
	calls   int
}

func (v *serverVersion) ServerVersionWithContext(context.Context) (*version.Info, error) {
	v.calls++
	return &version.Info{GitVersion: v.version}, v.err
}

func TestSBOMJobs_CheckCluster(t *testing.T) {
	g := NewWithT(t)
	var log bytes.Buffer
	ctx := ctrl.LoggerInto(t.Context(), zap.New(zap.WriteTo(&log)))
	tc := newTestController(t)
	jobs := tc.Jobs
	g.Expect(jobs.clusterChanges).To(Receive())
	server := &serverVersion{version: "v1.35.3-gke.100"}
	check := func() {
		t.Helper()
		g.Expect(jobs.checkCluster(ctx, server)).To(Succeed())
	}

	createNode(ctx, t, g, "windows", "amd64")
	check()
	g.Expect(jobs.clusterSupport().supported()).To(BeTrue())
	g.Expect(jobs.clusterSupport().architectures).To(Equal(sets.New("arm64")))
	g.Expect(jobs.clusterChanges).NotTo(Receive())
	g.Expect(log.String()).To(BeEmpty())

	node := createNode(ctx, t, g, "linux", "amd64")
	check()
	g.Expect(jobs.clusterSupport().architectures).To(Equal(sets.New("arm64", "amd64")))
	g.Expect(jobs.clusterChanges).To(Receive())
	node.Status.NodeInfo.ContainerRuntimeVersion = "containerd://1.7"
	g.Expect(testClient.Status().Update(ctx, node)).To(Succeed())
	check()
	g.Expect(jobs.clusterSupport().supported()).To(BeTrue())
	g.Expect(jobs.clusterSupport().architectures).To(Equal(sets.New("arm64")))
	g.Expect(jobs.clusterChanges).To(Receive())
	g.Expect(log.String()).To(ContainSubstring(node.Name))
	log.Reset()
	check()
	g.Expect(jobs.clusterChanges).NotTo(Receive())
	g.Expect(log.String()).To(BeEmpty())

	server.version = "v1.34.11"
	check()
	g.Expect(jobs.clusterSupport().problem).To(And(ContainSubstring("v1.34.11"), ContainSubstring("1.35")))
	g.Expect(jobs.clusterChanges).To(Receive())
	last := jobs.clusterSupport()
	server.err = errors.New("discovery unavailable")
	g.Expect(jobs.checkCluster(ctx, server)).To(MatchError(ContainSubstring(server.err.Error())))
	g.Expect(jobs.clusterSupport()).To(BeIdenticalTo(last))
	server.err, server.version = nil, "v1.36.2"
	cache := &failingLister{Client: jobs.Client}
	jobs.Client = cache
	cache.fail.Store(true)
	g.Expect(jobs.checkCluster(ctx, server)).To(MatchError(ContainSubstring("failed to list nodes")))
	g.Expect(jobs.clusterSupport()).To(BeIdenticalTo(last))
	g.Expect(jobs.clusterChanges).NotTo(Receive())
	cache.fail.Store(false)
	check()
	g.Expect(jobs.clusterSupport().supported()).To(BeTrue())
	g.Expect(jobs.clusterChanges).To(Receive())
}
