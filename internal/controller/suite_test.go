// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fluxcd/pkg/apis/meta"
	"github.com/fluxcd/pkg/artifact/config"
	"github.com/fluxcd/pkg/artifact/storage"
	"github.com/fluxcd/pkg/runtime/testenv"
	"github.com/fluxcd/pkg/testserver"
	sourcev1 "github.com/fluxcd/source-controller/api/v1"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	authv1 "k8s.io/api/authentication/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/discovery"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	// +kubebuilder:scaffold:imports

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/fake"
)

var (
	controllerName = "flux-scanner"
	timeout        = 30 * time.Second
	testEnv        *testenv.Environment
	testClient     client.Client
	testDiscovery  *discovery.DiscoveryClient
	artifactServer *testserver.ArtifactServer
	testCtx        = ctrl.SetupSignalHandler()
)

// NewTestScheme returns a scheme with the kinds the tests work with.
func NewTestScheme() *runtime.Scheme {
	s := runtime.NewScheme()
	utilruntime.Must(corev1.AddToScheme(s))
	utilruntime.Must(appsv1.AddToScheme(s))
	utilruntime.Must(authv1.AddToScheme(s))
	utilruntime.Must(batchv1.AddToScheme(s))
	utilruntime.Must(apiextensionsv1.AddToScheme(s))
	utilruntime.Must(sourcev1.AddToScheme(s))
	utilruntime.Must(fluxcdv1.AddToScheme(s))
	return s
}

func TestMain(m *testing.M) {
	// The directory holds the CRD generated from the API types and the
	// source-controller CRDs downloaded by 'make download-crd-deps'.
	testEnv = testenv.New(
		testenv.WithCRDPath(
			filepath.Join("..", "..", "config", "crd", "bases"),
		),
		testenv.WithScheme(NewTestScheme()),
	)

	var err error
	testDiscovery = discovery.NewDiscoveryClientForConfigOrDie(testEnv.Config)
	testClient, err = client.New(testEnv.Config, client.Options{Scheme: NewTestScheme(), Cache: nil})
	if err != nil {
		panic(fmt.Sprintf("Failed to create test environment client: %v", err))
	}

	go func() {
		fmt.Println("Starting the test environment")
		if err := testEnv.Start(testCtx); err != nil {
			panic(fmt.Sprintf("Failed to start the test environment manager: %v", err))
		}
	}()
	<-testEnv.Manager.Elected()

	artifactServer, err = testserver.NewTempArtifactServer()
	if err != nil {
		panic(err)
	}
	artifactServer.Start()
	code := m.Run()
	artifactServer.Stop()
	if err := os.RemoveAll(artifactServer.Root()); err != nil {
		panic(err)
	}

	fmt.Println("Stopping the test environment")
	if err := testEnv.Stop(); err != nil {
		panic(fmt.Sprintf("Failed to stop the test environment: %v", err))
	}

	os.Exit(code)
}

// applySource publishes an artifact and sets the status of its source as source-controller would.
func applySource(t *testing.T, kind string, key client.ObjectKey, revision string, files ...testserver.File) *meta.Artifact {
	t.Helper()
	ctx, g := t.Context(), NewWithT(t)
	name, err := artifactServer.ArtifactFromFiles(files)
	g.Expect(err).NotTo(HaveOccurred())
	data, err := os.ReadFile(filepath.Join(artifactServer.Root(), name))
	g.Expect(err).NotTo(HaveOccurred())
	url, err := artifactServer.URLForFile(name)
	g.Expect(err).NotTo(HaveOccurred())
	artifact := &meta.Artifact{URL: url, Path: name, Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(data)),
		Revision: revision, LastUpdateTime: metav1.Now()}
	obj := &unstructured.Unstructured{}
	obj.SetGroupVersionKind(sourcev1.GroupVersion.WithKind(kind))
	obj.SetNamespace(key.Namespace)
	obj.SetName(key.Name)
	switch kind {
	case sourcev1.GitRepositoryKind:
		obj.Object["spec"] = map[string]any{"interval": "1h", "url": "https://example.org/test.git"}
	case sourcev1.OCIRepositoryKind:
		obj.Object["spec"] = map[string]any{"interval": "1h", "url": "oci://example.org/test"}
	case sourcev1.BucketKind:
		obj.Object["spec"] = map[string]any{"interval": "1h", "endpoint": "example.org", "bucketName": "test"}
	}
	g.Expect(testClient.Apply(ctx, client.ApplyConfigurationFromUnstructured(obj), client.FieldOwner("test"))).To(Succeed())
	status, err := runtime.DefaultUnstructuredConverter.ToUnstructured(artifact)
	g.Expect(err).NotTo(HaveOccurred())
	patch := &unstructured.Unstructured{}
	patch.SetGroupVersionKind(sourcev1.GroupVersion.WithKind(kind))
	patch.SetNamespace(key.Namespace)
	patch.SetName(key.Name)
	patch.Object["status"] = map[string]any{"artifact": status}
	g.Expect(testClient.Status().Apply(ctx, client.ApplyConfigurationFromUnstructured(patch),
		client.FieldOwner("source-controller"), client.ForceOwnership)).To(Succeed())
	return artifact
}

// testJobOptions returns the settings of the SBOM Jobs of the tests,
// which are the defaults of the program, for Jobs in the given namespace.
func testJobOptions(namespace string) SBOMJobOptions {
	return SBOMJobOptions{
		Namespace:    namespace,
		ScannerImage: "ghcr.io/controlplaneio-fluxcd/flux-scanner-fake:v1.0.0",
		UploadURL:    "http://flux-scanner." + namespace + ".svc:9292",
		MemoryLimit:  resource.MustParse("2Gi"), TempLimit: resource.MustParse("1Gi"),
		Deadline: 15 * time.Minute, MaxJobs: 4,
	}
}

// testController is a reconciler with what it works with in a test: a
// running scanner with the made-up engine, and a namespace of its own for
// the SBOM Jobs, which stands for the namespace of the controller.
type testController struct {
	*VulnerabilityScanReconciler

	// scanner is the scanner that the reconciler talks to.
	scanner *fake.Scanner

	// namespace is the namespace of the SBOM Jobs.
	namespace string

	// node can run SBOM Jobs for the test images.
	node *corev1.Node

	// clock controls scanner outages and Job retry delays.
	clock *fake.Clock
}

// newTestController gives a reconciler its own scanner, Job namespace and capable Linux node.
func newTestController(t *testing.T, opts ...fake.Option) *testController {
	t.Helper()
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	ns, err := testEnv.CreateNamespace(ctx, "flux-scanner")
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(testClient.Create(ctx, &corev1.ServiceAccount{
		Namespace: ns.Name, Name: SBOMJobName,
	})).To(Succeed())

	sc := fake.Start(t, opts...)
	clock := fake.NewClock()
	monitor := newScannerMonitor(sc.Client, 0, clock.Now)
	monitor.Poll(ctx)

	jobs := NewSBOMJobs(testClient, testClient, sc.Client, monitor, testJobOptions(ns.Name))
	jobs.now = clock.Now
	node := createNode(ctx, t, g, testPlatform.OS, testPlatform.Arch)
	g.Expect(jobs.checkCluster(ctx, testDiscovery)).To(Succeed())

	statePath := t.TempDir()
	return &testController{
		VulnerabilityScanReconciler: &VulnerabilityScanReconciler{
			Client:         testClient,
			APIReader:      testClient,
			Scheme:         NewTestScheme(),
			Storage:        testStorage(t),
			StatePath:      statePath,
			Now:            clock.Now,
			VEX:            NewVEXStore(statePath),
			AcceptedRisks:  NewAcceptedRisksStore(statePath),
			StatusManager:  controllerName,
			EventRecorder:  testEnv.GetEventRecorderFor(controllerName), //nolint:staticcheck // Flux reads core/v1 events
			Scanner:        sc.Client,
			ScannerMonitor: monitor,
			Jobs:           jobs,
		},
		scanner:   sc,
		namespace: ns.Name,
		node:      node,
		clock:     clock,
	}
}

// testStorage returns Flux artifact storage backed by a directory of the test.
func testStorage(t *testing.T) *storage.Storage {
	t.Helper()
	s, err := storage.New(&config.Options{StoragePath: t.TempDir(), StorageAdvAddress: "localhost",
		ArtifactRetentionTTL: time.Minute, ArtifactRetentionRecords: 2})
	NewWithT(t).Expect(err).NotTo(HaveOccurred())
	return s
}

// getVulnerabilityScanReconciler returns a reconciler that talks to the API
// server of the test environment and to a scanner that is ready.
func getVulnerabilityScanReconciler(t *testing.T) *VulnerabilityScanReconciler {
	t.Helper()
	return newTestController(t).VulnerabilityScanReconciler
}
