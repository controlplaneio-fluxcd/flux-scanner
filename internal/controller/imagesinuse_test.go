// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	scannerclient "github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/server"
)

// scopedClient is a client that sees the VulnerabilityScans of some
// namespaces only, as a cluster that has no other: the API server of the
// tests keeps the objects of every test.
type scopedClient struct {
	client.Client

	// namespaces holds the namespaces whose VulnerabilityScans are seen.
	namespaces []string
}

// List lists the objects, and of the VulnerabilityScans the ones that are
// in the namespaces of the client.
func (c *scopedClient) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if err := c.Client.List(ctx, list, opts...); err != nil {
		return err
	}
	if scans, ok := list.(*fluxcdv1.VulnerabilityScanList); ok {
		scans.Items = slices.DeleteFunc(scans.Items, func(obj fluxcdv1.VulnerabilityScan) bool {
			return !slices.Contains(c.namespaces, obj.Namespace)
		})
	}
	return nil
}

// imageContainer returns a container that runs an image: its spec
// names the repository of the image with a tag, and its status the digest.
func imageContainer(image testImage) testContainer {
	repository, _, _ := strings.Cut(image.reference, "@")
	return testContainer{name: "app", image: repository + ":1.0.0", imageID: image.reference}
}

// imagesInUseTest is a cluster with three VulnerabilityScans, for the
// list of the images in use.
type imagesInUseTest struct {
	*testController

	// images are the images that the pods run.
	images []testImage

	// selected is the VulnerabilityScan of the namespace whose pods are
	// all selected.
	selected *fluxcdv1.VulnerabilityScan

	// arm64 is the node of most pods.
	arm64 *corev1.Node

	// want is the list of the images in use.
	want []scanner.ImageKey
}

// newImagesInUseTest creates the VulnerabilityScans and their pods:
//
//   - one that selects every pod of its namespace: two pods run the first
//     image, one runs the second image on another platform, and one has a
//     container that has not started;
//   - a suspended one with a selector: the pod it selects runs the third
//     image, and the pod it does not select runs the fourth one;
//   - one with a selector that cannot be read, whose pod runs the fifth
//     image;
//   - a namespace without a VulnerabilityScan, whose pod runs the sixth
//     image.
func newImagesInUseTest(ctx context.Context, t *testing.T, g *WithT) *imagesInUseTest {
	t.Helper()
	s := &imagesInUseTest{testController: newTestController(t), images: newTestImages(7)}
	s.arm64 = createNode(ctx, t, g, "linux", "arm64")
	amd64 := createNode(ctx, t, g, "linux", "amd64")

	run := func(namespace, name, node string, labels map[string]string, image testImage) {
		createPod(ctx, g, namespace, testPod{
			name:       name,
			node:       node,
			labels:     labels,
			containers: []testContainer{imageContainer(image)},
		})
	}

	s.selected = createScan(ctx, g, nil)
	run(s.selected.Namespace, "first", s.arm64.Name, nil, s.images[0])
	run(s.selected.Namespace, "first-again", s.arm64.Name, nil, s.images[0])
	run(s.selected.Namespace, "second", amd64.Name, nil, s.images[1])
	createPod(ctx, g, s.selected.Namespace, testPod{
		name:       "starting",
		node:       s.arm64.Name,
		containers: []testContainer{{name: "app", image: "app:1.0.0", waiting: "ContainerCreating"}},
	})

	cacheLabels := map[string]string{"app": "cache"}
	suspended := createScanWithSelector(ctx, g, &metav1.LabelSelector{MatchLabels: cacheLabels})
	suspended.SetAnnotations(map[string]string{fluxcdv1.ReconcileAnnotation: fluxcdv1.DisabledValue})
	g.Expect(testClient.Update(ctx, suspended)).To(Succeed())
	run(suspended.Namespace, "third", s.arm64.Name, cacheLabels, s.images[2])
	run(suspended.Namespace, "fourth", s.arm64.Name, nil, s.images[3])

	stalled := createScanWithSelector(ctx, g, &metav1.LabelSelector{
		MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "app", Operator: "Matches", Values: []string{"cache"}}},
	})
	run(stalled.Namespace, "fifth", s.arm64.Name, nil, s.images[4])

	ns, err := testEnv.CreateNamespace(ctx, "test")
	g.Expect(err).ToNot(HaveOccurred())
	run(ns.Name, "sixth", s.arm64.Name, nil, s.images[5])

	s.Client = &scopedClient{
		Client:     testClient,
		namespaces: []string{s.selected.Namespace, suspended.Namespace, stalled.Namespace},
	}
	s.want = []scanner.ImageKey{
		s.images[0].key,
		{Digest: s.images[1].key.Digest, OS: "linux", Arch: "amd64"},
		s.images[2].key,
		s.images[4].key,
	}
	return s
}

// The list holds the images of the pods that every VulnerabilityScan
// selects, a suspended one included, once each, and no image without a
// digest.
func TestVulnerabilityScanReconciler_imagesInUse(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	s := newImagesInUseTest(ctx, t, g)
	images, err := s.imagesInUse(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(images).To(Equal(s.want))

	// A cluster without a VulnerabilityScan has an empty list, which is
	// a list: it is not nil.
	s.Client = &scopedClient{Client: testClient}
	images, err = s.imagesInUse(ctx)
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(images).ToNot(BeNil())
	g.Expect(images).To(BeEmpty())
}

// The scanner applies its retention with the list: it keeps the SBOMs of
// the images of the list. A list that cannot be computed in full is never
// sent, as the scanner would remove the SBOM of an image that runs.
func TestVulnerabilityScanReconciler_sendImagesInUse(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	s := newImagesInUseTest(ctx, t, g)
	inUse, unknownNode, unused := s.images[0], s.images[6], s.images[5]
	for _, image := range []testImage{inUse, unknownNode, unused} {
		s.scanner.Upload(image.reference, testPlatform)
	}
	stored := func(image testImage) bool {
		_, err := s.scanner.Client.Findings(ctx, image.key)
		if err != nil {
			g.Expect(scannerclient.Reason(err)).To(Equal(scanner.ReasonSBOMNotFound))
		}
		return err == nil
	}

	// A pod runs an image on a node that is not known: the platform of
	// the image cannot be told, so its key cannot be either.
	pod := createPod(ctx, g, s.selected.Namespace, testPod{
		name:       "unknown-node",
		node:       "node-that-is-not-known",
		containers: []testContainer{imageContainer(unknownNode)},
	})

	// The retention period passes without a list: nothing is sent, and
	// the scanner removes nothing.
	s.scanner.Clock.Advance(server.DefaultRetention + time.Hour)
	_, err := s.imagesInUse(ctx)
	g.Expect(err).To(MatchError(ContainSubstring("the platform of " + unknownNode.reference + " is not known")))
	g.Expect(s.sendImagesInUse(ctx)).To(MatchError(ContainSubstring("the list of the images in use is not sent")))
	g.Expect(stored(inUse)).To(BeTrue())
	g.Expect(stored(unknownNode)).To(BeTrue())
	g.Expect(stored(unused)).To(BeTrue())

	// The VulnerabilityScans cannot be listed: nothing is sent either.
	lister := &failingLister{Client: s.Client}
	s.Client = lister
	lister.fail.Store(true)
	g.Expect(s.sendImagesInUse(ctx)).To(MatchError(ContainSubstring("failed to list the VulnerabilityScans")))
	g.Expect(stored(unused)).To(BeTrue())
	lister.fail.Store(false)

	// The pod moves to a node that is known. The list is sent: the
	// scanner keeps the images of the list and removes the one that no
	// pod of a VulnerabilityScan runs.
	g.Expect(testClient.Delete(ctx, pod, client.GracePeriodSeconds(0))).To(Succeed())
	createPod(ctx, g, s.selected.Namespace, testPod{
		name:       "known-node",
		node:       s.arm64.Name,
		containers: []testContainer{imageContainer(unknownNode)},
	})
	var log bytes.Buffer
	g.Expect(s.sendImagesInUse(ctrl.LoggerInto(ctx, debugLogger(&log)))).To(Succeed())
	g.Expect(readLog(t, &log)).To(ContainElement(SatisfyAll(
		HaveKeyWithValue("msg", "Sent the list of the images in use to the scanner"), HaveKeyWithValue("level", "debug"))))
	g.Expect(stored(inUse)).To(BeTrue())
	g.Expect(stored(unknownNode)).To(BeTrue())
	g.Expect(stored(unused)).To(BeFalse())
}

// failingLister is a client that cannot list while it is told to fail.
type failingLister struct {
	client.Client

	// fail makes List fail.
	fail atomic.Bool

	// failed gets a value for every list that failed, when it is set.
	failed chan struct{}
}

// List fails while the client is told to fail.
func (c *failingLister) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	if c.fail.Load() {
		if c.failed != nil {
			c.failed <- struct{}{}
		}
		return context.DeadlineExceeded
	}
	return c.Client.List(ctx, list, opts...)
}

// The first list waits for filled caches and scanner settings, but not for a database.
func Test_imagesInUseSender(t *testing.T) {
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	s := newImagesInUseTest(ctx, t, g)

	// A scanner that says what it is sent.
	lists := make(chan scanner.ImagesInUse)
	var configured atomic.Bool
	recorder := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/status" {
			_ = json.NewEncoder(w).Encode(scanner.Status{Engine: "fake", Configured: configured.Load()})
			return
		}
		g.Expect(r.Method + " " + r.URL.Path).To(Equal("PUT /v1/images"))
		body, err := io.ReadAll(r.Body)
		g.Expect(err).ToNot(HaveOccurred())
		var list scanner.ImagesInUse
		g.Expect(json.Unmarshal(body, &list)).To(Succeed())
		lists <- list
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"removed":0}`))
	}))
	defer recorder.Close()
	var err error
	s.Scanner, err = scannerclient.New(recorder.URL, nil)
	g.Expect(err).ToNot(HaveOccurred())
	s.ScannerMonitor = NewScannerMonitor(unreachableScanner(g), 0)
	s.ScannerMonitor.Poll(ctx)

	lister := &failingLister{Client: s.Client, failed: make(chan struct{}, 1)}
	s.Client = lister

	ticks := make(chan time.Time)
	sender := &imagesInUseSender{
		reconciler: s.VulnerabilityScanReconciler,
		synced:     func(context.Context) bool { return true },
		ticks:      ticks,
	}
	g.Expect(sender.NeedLeaderElection()).To(BeTrue())

	// Stop after cache sync but before the scanner answers. The sender
	// must exit without even trying to compute the list.
	lister.fail.Store(true)
	waitCtx, cancelWait := context.WithCancel(ctx)
	synced := make(chan struct{})
	sender.synced = func(context.Context) bool { close(synced); return true }
	stopped := make(chan error, 1)
	go func() { stopped <- sender.Start(waitCtx) }()
	<-synced
	cancelWait()
	g.Expect(<-stopped).To(Succeed())
	g.Expect(lister.failed).To(BeEmpty())
	lister.fail.Store(false)

	sender.synced = func(context.Context) bool { return true }
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	go func() { stopped <- sender.Start(runCtx) }()

	s.ScannerMonitor.Scanner = s.Scanner
	s.ScannerMonitor.Poll(ctx)
	g.Consistently(lists, 100*time.Millisecond).ShouldNot(Receive())
	configured.Store(true)
	s.ScannerMonitor.Poll(ctx)
	g.Expect(s.ScannerMonitor.Ready()).To(BeFalse())
	select {
	case list := <-lists:
		g.Expect(list.Images).To(Equal(s.want))
	case <-ctx.Done():
		t.Fatal("the first scanner settings did not release the list")
	}
	ticks <- time.Now()
	g.Expect((<-lists).Images).To(Equal(s.want))

	// A list that cannot be computed is not sent, and the sender goes on.
	lister.fail.Store(true)
	ticks <- time.Now()
	<-lister.failed
	lister.fail.Store(false)
	ticks <- time.Now()
	g.Expect((<-lists).Images).To(Equal(s.want))

	stop()
	g.Expect(<-stopped).ToNot(HaveOccurred())

	// Without filled caches no list is made.
	sender.synced = func(context.Context) bool { return false }
	g.Expect(sender.Start(ctx)).To(MatchError(ContainSubstring("the caches are not filled")))
	g.Expect(sender.Start(runCtx)).To(Succeed())
}
