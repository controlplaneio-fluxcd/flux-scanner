// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"cmp"
	"crypto/fips140"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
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
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	_ "k8s.io/client-go/plugin/pkg/client/auth"
	ctrl "sigs.k8s.io/controller-runtime"
	ctrlcache "sigs.k8s.io/controller-runtime/pkg/cache"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"
	ctrlcfg "sigs.k8s.io/controller-runtime/pkg/config"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	fluxcdv1 "github.com/controlplaneio-fluxcd/flux-scanner/api/v1"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/controller"
	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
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
		concurrent            int
		metricsAddr           string
		healthAddr            string
		scannerURL            string
		scannerImage          string
		uploadAddr            string
		uploadAdvAddr         string
		provider              string
		sbomJobs              int
		sbomMemoryLimit       string
		sbomTempLimit         string
		sbomDeadline          time.Duration
		artifactOptions       artifactconfig.Options
		leaderElectionOptions leaderelection.Options
		logOptions            logger.Options
		rateLimiterOptions    runtimeCtrl.RateLimiterOptions
		intervalJitterOptions jitter.IntervalOptions
	)

	flag.IntVar(&concurrent, "concurrent", 10,
		"The number of concurrent resource reconciles.")
	flag.StringVar(&metricsAddr, "metrics-addr", ":8080",
		"The address the metric endpoint binds to.")
	flag.StringVar(&healthAddr, "health-addr", ":8081",
		"The address the health endpoint binds to.")
	flag.StringVar(&scannerURL, "scanner-url", "http://"+scannerclient.DefaultAddr,
		"The address of the API of the scanner, which runs in the pod of the controller.")
	flag.StringVar(&scannerImage, "scanner-image", "",
		"The image that the SBOM Jobs run. "+
			"When not set, it is the image that the scanner container of the pod of the controller runs, by its digest.")
	flag.StringVar(&uploadAddr, "upload-addr", ":9292",
		"The address the unauthenticated SBOM upload endpoint binds to.")
	flag.StringVar(&uploadAdvAddr, "upload-adv-addr", "",
		"The address of the upload endpoint as the SBOM Jobs reach it. "+
			"When not set, it is the flux-scanner service of the namespace of the controller, on the port of --upload-addr.")
	flag.StringVar(&provider, "provider", scanner.ProviderGeneric,
		"Where the SBOM Jobs get registry credentials besides the image pull secrets: generic, aws, azure or gcp.")
	flag.IntVar(&sbomJobs, "sbom-jobs", 4,
		"The number of SBOM Jobs that run at once.")
	flag.StringVar(&sbomMemoryLimit, "sbom-memory-limit", "2Gi",
		"The memory limit of an SBOM Job.")
	flag.StringVar(&sbomTempLimit, "sbom-temp-limit", "12Gi",
		"The size limit of the temp directory of an SBOM Job, which holds the image it pulls.")
	flag.DurationVar(&sbomDeadline, "sbom-deadline", 15*time.Minute,
		"The time an SBOM Job has to make and upload the SBOM of an image.")

	artifactOptions.BindFlags(flag.CommandLine)
	// The library's default port, 9090, belongs to the scanner in this pod.
	if os.Getenv("STORAGE_ADDRESS") == "" {
		artifactOptions.StorageAddress = ":9091"
		flag.Lookup("storage-addr").DefValue = artifactOptions.StorageAddress
	}
	logOptions.BindFlags(flag.CommandLine)
	rateLimiterOptions.BindFlags(flag.CommandLine)
	intervalJitterOptions.BindFlags(flag.CommandLine)
	leaderElectionOptions.BindFlags(flag.CommandLine)

	flag.Parse()

	// Enable leader election by default.
	if !flag.CommandLine.Changed("enable-leader-election") {
		leaderElectionOptions.Enable = true
	}

	logger.SetLogger(logger.NewLogger(logOptions))

	if artifactOptions.ArtifactDigestAlgo != "sha256" {
		setupLog.Error(errors.New("scan archives require sha256"), "invalid --artifact-digest-algo")
		os.Exit(1)
	}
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
		ScannerImage: scannerImage,
		Provider:     provider,
		Deadline:     sbomDeadline,
		MaxJobs:      sbomJobs,
	}
	if jobOptions.MemoryLimit, err = resource.ParseQuantity(sbomMemoryLimit); err != nil {
		setupLog.Error(err, "the memory limit of an SBOM Job is not a quantity", "sbom-memory-limit", sbomMemoryLimit)
		os.Exit(1)
	}
	if jobOptions.TempLimit, err = resource.ParseQuantity(sbomTempLimit); err != nil {
		setupLog.Error(err, "the temp directory limit of an SBOM Job is not a quantity", "sbom-temp-limit", sbomTempLimit)
		os.Exit(1)
	}
	if uploadAdvAddr == "" {
		_, port, err := net.SplitHostPort(uploadAddr)
		if err != nil {
			setupLog.Error(err, "the upload address is not valid", "upload-addr", uploadAddr)
			os.Exit(1)
		}
		uploadAdvAddr = net.JoinHostPort(fmt.Sprintf("%s.%s.svc", controllerName, runtimeNamespace), port)
	}
	jobOptions.UploadURL = "http://" + uploadAdvAddr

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

	// The SBOM Jobs run the image that the scanner next to the controller
	// runs. It is read from the pod of the controller when a Job is
	// started, as the container may not have started yet: here the pod is
	// only checked to have that container.
	if jobOptions.ScannerImage == "" {
		jobOptions.PodName = os.Getenv("POD_NAME")
		if _, _, err := controller.ScannerImage(ctx, mgr.GetAPIReader(), runtimeNamespace, jobOptions.PodName); err != nil {
			setupLog.Error(err, "unable to read the scanner image from the pod of the controller, set --scanner-image")
			os.Exit(1)
		}
	}
	if err := jobOptions.Validate(); err != nil {
		setupLog.Error(err, "the settings of the SBOM Jobs are not valid")
		os.Exit(1)
	}
	setupLog.Info("SBOM Jobs configured",
		"namespace", jobOptions.Namespace,
		"image", cmp.Or(jobOptions.ScannerImage, "the image of the scanner container"),
		"uploadURL", jobOptions.UploadURL,
		"provider", jobOptions.Provider,
		"jobs", jobOptions.MaxJobs)

	scannerMonitor := controller.NewScannerMonitor(scannerClient, controller.DefaultScannerPollInterval)

	// The upload endpoint tells the SBOM Jobs which of them uploaded.
	jobs := controller.NewSBOMJobs(mgr.GetClient(), mgr.GetAPIReader(),
		scannerClient, scannerMonitor, jobOptions)

	if err = (&controller.VulnerabilityScanReconciler{
		Client:         mgr.GetClient(),
		APIReader:      mgr.GetAPIReader(),
		Scheme:         mgr.GetScheme(),
		Storage:        artifactStorage,
		StatusManager:  controllerName,
		EventRecorder:  mgr.GetEventRecorderFor(controllerName), //nolint:staticcheck // Flux reads core/v1 events
		Scanner:        scannerClient,
		ScannerMonitor: scannerMonitor,
		Jobs:           jobs,
	}).SetupWithManager(ctx, mgr,
		controller.VulnerabilityScanReconcilerOptions{
			RateLimiter:    runtimeCtrl.GetRateLimiter(rateLimiterOptions),
			ArtifactServer: artifactOptions,
		}); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", fluxcdv1.VulnerabilityScanKind)
		os.Exit(1)
	}
	// +kubebuilder:scaffold:builder

	// The SBOM Jobs upload to the controller, which passes the uploads
	// to the scanner.
	if err = mgr.Add(&controller.UploadServer{
		Addr:       uploadAddr,
		ScannerURL: scannerAddr,
		Jobs:       jobs,
		Elected:    mgr.Elected(),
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

	// Start the manager. This will block until the manager stops,
	// which happens when ctx is done.
	setupLog.Info("starting manager", "version", VERSION)
	if err := mgr.Start(ctx); err != nil {
		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}
}
