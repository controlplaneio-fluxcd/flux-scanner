// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"cmp"
	"crypto/fips140"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"

	artifactconfig "github.com/fluxcd/pkg/artifact/config"
	"github.com/fluxcd/pkg/artifact/storage"
	runtimeCtrl "github.com/fluxcd/pkg/runtime/controller"
	"github.com/fluxcd/pkg/runtime/jitter"
	"github.com/fluxcd/pkg/runtime/leaderelection"
	"github.com/fluxcd/pkg/runtime/logger"
	"github.com/fluxcd/pkg/runtime/pprof"
	"github.com/fluxcd/pkg/runtime/probes"
	sourcev1 "github.com/fluxcd/source-controller/api/v1"
	flag "github.com/spf13/pflag"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/discovery"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	_ "k8s.io/client-go/plugin/pkg/client/auth"
	ctrl "sigs.k8s.io/controller-runtime"
	ctrlcache "sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/certwatcher"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
	ctrlcfg "sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/controller"
	scannerclient "github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
	// +kubebuilder:scaffold:imports
)

var (
	VERSION  = "0.0.0-dev.0"
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))

	utilruntime.Must(fluxcdv1.AddToScheme(scheme))
	utilruntime.Must(sourcev1.AddToScheme(scheme))
	// +kubebuilder:scaffold:scheme
}

func main() {
	const controllerName = "flux-scanner"

	var (
		concurrent    int
		metricsAddr   string
		healthAddr    string
		scannerURL    string
		scannerImage  string
		uploadAddr    string
		uploadAdvAddr string
		uploadTLSDir  string
		statePath     string
	)

	artifactOptions := artifactconfig.Options{
		ArtifactDigestAlgo:       "sha256",
		ArtifactRetentionRecords: 2,
		ArtifactRetentionTTL:     time.Minute,
	}
	leaderElectionOptions := leaderelection.Options{
		LeaseDuration:   35 * time.Second,
		RenewDeadline:   30 * time.Second,
		RetryPeriod:     5 * time.Second,
		ReleaseOnCancel: true,
	}
	logOptions := logger.Options{LogEncoding: "json"}
	intervalJitterOptions := jitter.IntervalOptions{Percentage: 5}

	flag.IntVar(&concurrent, "concurrent", 10,
		"The number of concurrent resource reconciles.")
	flag.BoolVar(&leaderElectionOptions.Enable, "enable-leader-election", true,
		"Enable leader election for the controller manager.")
	flag.StringVar(&logOptions.LogLevel, "log-level", "info",
		"Log verbosity level. Can be one of 'trace', 'debug', 'info', 'error'.")
	flag.StringVar(&metricsAddr, "metrics-addr", ":8080",
		"The address the metric endpoint binds to.")
	flag.StringVar(&healthAddr, "health-addr", ":8081",
		"The address the health endpoint binds to.")
	flag.StringVar(&scannerURL, "scanner-url", "http://"+scannerclient.DefaultAddr,
		"The address of the API of the scanner, which runs in the pod of the controller.")
	flag.StringVar(&scannerImage, "scanner-image", "",
		"The image that the SBOM Jobs run. "+
			"When not set, it is the image that the scanner container of the pod of the controller runs, by its digest.")
	flag.StringVar(&artifactOptions.StorageAddress, "storage-addr", cmp.Or(os.Getenv("STORAGE_ADDRESS"), ":9091"),
		"The address the artifact server will bind to.")
	flag.StringVar(&artifactOptions.StorageAdvAddress, "storage-adv-addr", os.Getenv("STORAGE_ADV_ADDR"),
		"The in-cluster address the artifact server will advertise to clients.")
	flag.StringVar(&artifactOptions.StoragePath, "storage-path", cmp.Or(os.Getenv("STORAGE_PATH"), "/data"),
		"The path to the directory where artifacts will be stored.")
	flag.StringVar(&statePath, "state-path", "/state",
		"The directory where the controller stores OpenVEX and accepted-risk documents and findings history, separate from archive storage.")
	flag.StringVar(&uploadAddr, "upload-addr", ":9292",
		"The address the SBOM upload endpoint binds to.")
	flag.StringVar(&uploadTLSDir, "upload-tls-dir", "",
		"The directory containing tls.crt, tls.key and ca.crt for authenticated HTTPS uploads.")
	flag.StringVar(&uploadAdvAddr, "upload-adv-addr", "",
		"The address of the upload endpoint as the SBOM Jobs reach it. "+
			"When not set, it is the flux-scanner service of the namespace of the controller, on the port of --upload-addr.")

	flag.Parse()

	logger.SetLogger(logger.NewLogger(logOptions))

	artifactStorage, err := storage.New(&artifactOptions)
	if err != nil {
		setupLog.Error(err, "unable to configure artifact storage")
		os.Exit(1)
	}

	// Perform FIPS 140-3 check, will panic if integrity check fails.
	if fips140.Enabled() {
		setupLog.Info("Operating in FIPS 140-3 mode, integrity check passed")
	} else {
		setupLog.Error(errors.New("FIPS 140-3 mode disabled"), "Operating in non-FIPS mode is not supported")
		os.Exit(1)
	}

	if err := intervalJitterOptions.SetGlobalJitter(nil); err != nil {
		setupLog.Error(err, "unable to set global jitter")
		os.Exit(1)
	}

	// The SBOM Jobs run in the namespace of the controller,
	// which the Deployment gives with the downward API.
	runtimeNamespace := os.Getenv("RUNTIME_NAMESPACE")
	if runtimeNamespace == "" {
		runtimeNamespace = "flux-system"
	}

	scannerAddr, err := url.Parse(scannerURL)
	if err != nil || scannerAddr.Host == "" {
		setupLog.Error(err, "the scanner URL is not valid", "scanner-url", scannerURL)
		os.Exit(1)
	}
	scannerClient, err := scannerclient.New(scannerURL, nil)
	if err != nil {
		setupLog.Error(err, "unable to create the client of the scanner")
		os.Exit(1)
	}

	jobOptions := controller.SBOMJobOptions{
		Namespace:    runtimeNamespace,
		PodName:      os.Getenv("POD_NAME"),
		ScannerImage: scannerImage,
	}
	if uploadAdvAddr == "" {
		_, port, err := net.SplitHostPort(uploadAddr)
		if err != nil {
			setupLog.Error(err, "the upload address is not valid", "upload-addr", uploadAddr)
			os.Exit(1)
		}
		uploadAdvAddr = net.JoinHostPort(fmt.Sprintf("%s.%s.svc", controllerName, runtimeNamespace), port)
	}
	watcher, err := configureUpload(&jobOptions, uploadAdvAddr, uploadTLSDir)
	if err != nil {
		setupLog.Error(err, "unable to configure upload TLS")
		os.Exit(1)
	}

	ctx := ctrl.SetupSignalHandler()

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme: scheme,
		Metrics: metricsserver.Options{
			BindAddress:   metricsAddr,
			ExtraHandlers: pprof.GetHandlers(),
		},
		HealthProbeBindAddress:        healthAddr,
		LeaderElection:                leaderElectionOptions.Enable,
		LeaderElectionID:              controllerName,
		LeaderElectionReleaseOnCancel: leaderElectionOptions.ReleaseOnCancel,
		LeaseDuration:                 &leaderElectionOptions.LeaseDuration,
		RenewDeadline:                 &leaderElectionOptions.RenewDeadline,
		RetryPeriod:                   &leaderElectionOptions.RetryPeriod,
		Controller: ctrlcfg.Controller{
			MaxConcurrentReconciles: concurrent,
			RecoverPanic:            new(true),
		},
		Cache: ctrlcache.Options{
			ByObject: map[ctrlclient.Object]ctrlcache.ByObject{
				&fluxcdv1.ScannerConfig{}: {
					Namespaces: map[string]ctrlcache.Config{runtimeNamespace: {}},
				},
				// The pods and the nodes of the whole cluster are watched,
				// to know the images that run in the scanned namespaces and
				// their platform. They are trimmed to what the controller
				// reads of them, which is more for the pods of the SBOM Jobs.
				&corev1.Pod{}: {
					Transform: controller.NewPodTransform(runtimeNamespace),
				},
				&corev1.Node{}: {
					Transform: controller.TransformNode,
				},
				// Of the Jobs, only the SBOM Jobs of the controller are
				// watched, in its own namespace.
				&batchv1.Job{}: {
					Namespaces: map[string]ctrlcache.Config{runtimeNamespace: {}},
					Label:      controller.SBOMJobSelector(),
				},
			},
		},
	})
	if err != nil {
		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}

	// Without an image override the pod must have a scanner container, but
	// it need not have started yet. Jobs read its image when they start.
	if _, _, err := jobOptions.JobTemplate(ctx, mgr.GetAPIReader()); err != nil {
		setupLog.Error(err, "unable to read the scanner image from the pod of the controller, set --scanner-image")
		os.Exit(1)
	}

	scannerMonitor := controller.NewScannerMonitor(scannerClient, controller.DefaultScannerPollInterval)
	vexStore := controller.NewVEXStore(statePath)
	acceptedRisks := controller.NewAcceptedRisksStore(statePath)

	// The upload endpoint tells the SBOM Jobs which of them uploaded.
	jobs := controller.NewSBOMJobs(mgr.GetClient(), mgr.GetAPIReader(),
		scannerClient, scannerMonitor, jobOptions)
	controller.MustRegisterMetrics(metrics.Registry, jobs)

	discoveryClient, err := discovery.NewDiscoveryClientForConfigAndClient(mgr.GetConfig(), mgr.GetHTTPClient())
	if err != nil {
		setupLog.Error(err, "unable to create discovery client")
		os.Exit(1)
	}
	if err = (&controller.ScannerConfigReconciler{
		Client:         mgr.GetClient(),
		Discovery:      discoveryClient,
		APIReader:      mgr.GetAPIReader(),
		EventRecorder:  mgr.GetEventRecorderFor(controllerName), //nolint:staticcheck // Flux reads core/v1 events
		Namespace:      runtimeNamespace,
		VEX:            vexStore,
		AcceptedRisks:  acceptedRisks,
		ScannerMonitor: scannerMonitor,
		Jobs:           jobs,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", fluxcdv1.ScannerConfigKind)
		os.Exit(1)
	}
	if err = (&controller.VulnerabilityScanReconciler{
		Client:         mgr.GetClient(),
		APIReader:      mgr.GetAPIReader(),
		Scheme:         mgr.GetScheme(),
		Storage:        artifactStorage,
		StatePath:      statePath,
		Now:            time.Now,
		VEX:            vexStore,
		AcceptedRisks:  acceptedRisks,
		StatusManager:  controllerName,
		EventRecorder:  mgr.GetEventRecorderFor(controllerName), //nolint:staticcheck // Flux reads core/v1 events
		Scanner:        scannerClient,
		ScannerMonitor: scannerMonitor,
		Jobs:           jobs,
	}).SetupWithManager(ctx, mgr,
		controller.VulnerabilityScanReconcilerOptions{
			RateLimiter:    runtimeCtrl.GetDefaultRateLimiter(),
			ArtifactServer: artifactOptions,
		}); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", fluxcdv1.VulnerabilityScanKind)
		os.Exit(1)
	}
	// +kubebuilder:scaffold:builder

	// The SBOM Jobs upload to the controller, which passes the uploads
	// to the scanner.
	if watcher != nil {
		if err := mgr.Add(watcher); err != nil {
			setupLog.Error(err, "unable to add the upload certificate watcher")
			os.Exit(1)
		}
	}
	if err = mgr.Add(&controller.UploadServer{
		Addr:        uploadAddr,
		CertWatcher: watcher,
		ScannerURL:  scannerAddr,
		Jobs:        jobs,
		Elected:     mgr.Elected(),
	}); err != nil {
		setupLog.Error(err, "unable to add the upload endpoint")
		os.Exit(1)
	}

	probes.SetupChecks(mgr, setupLog)

	// The scanner listens on the loopback address, where the kubelet
	// probes it with a command of its container and not with a request.
	// The controller is not ready either while the scanner does not
	// answer it.
	if err = mgr.AddReadyzCheck("scanner", controller.ScannerCheck(scannerClient)); err != nil {
		setupLog.Error(err, "unable to create the ready check of the scanner")
		os.Exit(1)
	}

	setupLog.Info("starting manager", "version", VERSION)
	if err := mgr.Start(ctx); err != nil {
		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}
}

// configureUpload sets the Jobs' upload address and validates the mounted TLS files when enabled.
func configureUpload(opts *controller.SBOMJobOptions, advAddr, dir string) (*certwatcher.CertWatcher, error) {
	if dir == "" {
		opts.UploadURL = "http://" + advAddr
		return nil, nil
	}
	opts.UploadURL = "https://" + advAddr
	opts.UploadCAPath = filepath.Join(dir, "ca.crt")
	ca, err := controller.ReadUploadCA(opts.UploadCAPath)
	if err != nil {
		return nil, err
	}
	addr, err := url.Parse(opts.UploadURL)
	if err != nil || addr.Hostname() == "" || addr.Host != advAddr {
		return nil, fmt.Errorf("invalid advertised upload address %q", advAddr)
	}
	certPath, keyPath := filepath.Join(dir, corev1.TLSCertKey), filepath.Join(dir, corev1.TLSPrivateKeyKey)
	watcher, err := certwatcher.New(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("loading %s and %s: %w", certPath, keyPath, err)
	}
	pair, err := watcher.GetCertificate(nil)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", certPath, err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(ca))
	intermediates := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("%s is not valid for %s: %w", certPath, addr.Hostname(), err)
		}
		intermediates.AddCert(cert)
	}
	if _, err := pair.Leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		DNSName:       addr.Hostname(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return nil, fmt.Errorf("%s is not valid for %s: %w", certPath, addr.Hostname(), err)
	}
	return watcher, nil
}
