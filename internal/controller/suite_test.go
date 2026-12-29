// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fluxcd/pkg/artifact/config"
	"github.com/fluxcd/pkg/artifact/storage"
	"github.com/fluxcd/pkg/runtime/testenv"
	sourcev1 "github.com/fluxcd/source-controller/api/v1"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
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
	testCtx        = ctrl.SetupSignalHandler()
)

// NewTestScheme returns a scheme with the kinds the tests work with.
func NewTestScheme() *runtime.Scheme {
	s := runtime.NewScheme()
	utilruntime.Must(corev1.AddToScheme(s))
	utilruntime.Must(appsv1.AddToScheme(s))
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

	code := m.Run()

	fmt.Println("Stopping the test environment")
	if err := testEnv.Stop(); err != nil {
		panic(fmt.Sprintf("Failed to stop the test environment: %v", err))
	}

	os.Exit(code)
}

// testJobOptions returns the settings of the SBOM Jobs of the tests,
// which are the defaults of the program, for Jobs in the given namespace.
func testJobOptions(namespace string) SBOMJobOptions {
	return SBOMJobOptions{
		Namespace:    namespace,
		ScannerImage: "ghcr.io/controlplaneio-fluxcd/flux-scanner-fake:v1.0.0",
		UploadURL:    "http://flux-scanner." + namespace + ".svc:9292",
		sbomJobSettings: sbomJobSettings{
			Provider: "generic", MemoryLimit: resource.MustParse("2Gi"), TempLimit: resource.MustParse("12Gi"),
			Deadline: 15 * time.Minute, MaxJobs: 4,
		},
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

	// clock is the clock of the SBOM Jobs: moving it lets the delay
	// after a failed Job pass.
	clock *fake.Clock
}

// newTestController returns a reconciler that talks to the API server of
// the test environment and to a scanner of its own, started with the given
// options. The scanner was asked for its status once. The SBOM Jobs run in
// a new namespace, which has their service account. Artifacts have their own directory.
func newTestController(t *testing.T, opts ...fake.Option) *testController {
	t.Helper()
	g := NewWithT(t)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	ns, err := testEnv.CreateNamespace(ctx, "flux-scanner")
	g.Expect(err).ToNot(HaveOccurred())
	g.Expect(testClient.Create(ctx, &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns.Name, Name: SBOMJobName},
	})).To(Succeed())

	sc := fake.Start(t, opts...)
	monitor := NewScannerMonitor(sc.Client, 0)
	monitor.Poll(ctx)

	clock := fake.NewClock()
	jobs := NewSBOMJobs(testClient, testClient, sc.Client, monitor, testJobOptions(ns.Name))
	jobs.now = clock.Now

	return &testController{
		VulnerabilityScanReconciler: &VulnerabilityScanReconciler{
			Client:         testClient,
			APIReader:      testClient,
			Scheme:         NewTestScheme(),
			Storage:        testStorage(t),
			StatusManager:  controllerName,
			EventRecorder:  testEnv.GetEventRecorderFor(controllerName), //nolint:staticcheck // Flux reads core/v1 events
			Scanner:        sc.Client,
			ScannerMonitor: monitor,
			Jobs:           jobs,
		},
		scanner:   sc,
		namespace: ns.Name,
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
