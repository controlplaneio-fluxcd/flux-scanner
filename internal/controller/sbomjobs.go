// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-logr/logr"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/clock"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	scannerclient "github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
)

const (
	// schedulingTimeout is how long a Job can wait for a node.
	schedulingTimeout = time.Minute

	// uploadedDelay is the time for which an image whose SBOM Job
	// completed gets no other Job. The scanner serves the findings of the
	// SBOM it had before until the new one is scanned, so an image keeps
	// asking for an SBOM for a moment after its Job uploaded one.
	uploadedDelay = time.Hour

	// podGoneGrace is the time after which a pod that is being deleted
	// counts as gone, from the time its deletion was due. A kubelet that
	// answers has stopped the pod by then, and one that does not, as on a
	// node that is lost, cannot be waited for: its pods stay until someone
	// removes the node.
	podGoneGrace = time.Minute
)

// SBOMJobs shares one Job per image and platform across VulnerabilityScans.
// It starts Jobs on supported platforms under the concurrency limit and tracks uploads and retries.
type SBOMJobs struct {
	// Client reads Jobs, pods and nodes from the cache, and creates and deletes Jobs.
	client.Client

	// APIReader reads the controller pod and checks Jobs and pods when
	// the cache may be behind the API server.
	APIReader client.Reader

	// Scanner is the client of the API of the scanner. It is asked
	// whether the SBOM of a Job that completed is there, when the upload
	// of the Job was not seen.
	Scanner *scannerclient.Client

	// Monitor says whether the scanner can scan.
	Monitor *ScannerMonitor

	log logr.Logger

	// options holds the fixed pod wiring and, under mu, the current settings.
	options        SBOMJobOptions
	cluster        *clusterSupport
	excludedNodes  []string
	clusterChanges chan event.TypedGenericEvent[struct{}]

	// now controls retry delays in tests. Scheduling follows API server creation timestamps.
	now             func() time.Time
	schedulingClock clock.WithDelayedExecution

	// scannerTimeout is the time a call to the scanner has,
	// which is scannerTimeout when it is not set. It is for tests.
	scannerTimeout time.Duration

	// observeMu keeps cache snapshots in order without locking the Job entries during reads.
	observeMu sync.Mutex

	mu sync.Mutex

	// These scans need another round for a change or a scheduling timeout of their Jobs.
	jobChanges   chan event.TypedGenericEvent[struct{}]
	changedScans map[types.NamespacedName]struct{}

	// images holds what is known of every image that a VulnerabilityScan
	// runs, that has a Job, or that waits for the delay after a failure.
	images map[scanner.ImageKey]*sbomImage

	// jobs holds the Jobs that hold a place, by name: the ones that are
	// being created, the ones that run, and the ones that ended and
	// whose pod has not.
	jobs map[string]*sbomJob

	// queue holds the images that wait for a Job, in dispatch order.
	queue []scanner.ImageKey

	// recorded keeps ended Jobs from being adopted again while the cache
	// catches up with their creation and deletion.
	recorded map[types.UID]struct{}

	// uploads holds the UIDs of the Jobs whose SBOM the scanner stored,
	// as the upload endpoint saw it, until the cache stops showing them.
	uploads map[types.UID]struct{}

	// objects holds the images of every VulnerabilityScan.
	objects map[types.NamespacedName]map[imageRequest]struct{}
}

// imageRequest is an image that a VulnerabilityScan runs: the key of its
// SBOM, and the reference to mount. Several repositories can hold the same image.
type imageRequest struct {
	// Key is the digest and the platform of the image.
	Key scanner.ImageKey

	// Reference is the image as <registry>/<repository>@<digest>.
	Reference string
}

// sbomImage is what is known of the SBOM Jobs of one image.
type sbomImage struct {
	// references holds the references under which the image runs, each
	// with the VulnerabilityScans that run it under that reference.
	references map[string]map[types.NamespacedName]struct{}

	// queued says that the image waits in the queue.
	queued bool

	// createErrorCode is the last HTTP status logged for this queued Job, or -1 for no response.
	createErrorCode int32

	// rootOnly is set when the queue entry is only to replace a non-root SBOM.
	rootOnly bool

	// job is the name of its Job that has not ended, when it has one.
	job string

	// failure says why its last Job failed, except for a failed pull.
	failure *imageFailure

	// failures is the number of such failures in a row.
	failures int

	// retryAt is the time before which the image gets no Job.
	retryAt time.Time

	// uploadedAsRoot says the last successful Job ran as root.
	uploadedAsRoot bool

	// endedAt is the time at which the end of its last Job was recorded,
	// when that Job failed.
	endedAt time.Time

	// pulls holds failed image pulls by reference while a VulnerabilityScan uses it.
	pulls map[string]*pullFailure
}

// pullFailure is what is known of the failed pulls of one reference.
type pullFailure struct {
	// failure says why the last pull failed.
	failure *imageFailure

	// failures is the number of pulls that failed in a row.
	failures int

	// retryAt is the time before which the reference is not pulled again.
	retryAt time.Time

	// endedAt is the time at which the end of the Job of the last pull
	// was recorded.
	endedAt time.Time
}

// wanted says whether a VulnerabilityScan runs the image.
func (i *sbomImage) wanted() bool {
	for _, objects := range i.references {
		if len(objects) > 0 {
			return true
		}
	}
	return false
}

// nextReference returns the eligible reference with the fewest failed pulls,
// breaking ties by name. It is empty while every reference waits for its delay.
func (i *sbomImage) nextReference(now time.Time) string {
	next, least := "", 0
	for _, reference := range slices.Sorted(maps.Keys(i.references)) {
		failures := 0
		if pull, ok := i.pulls[reference]; ok {
			if now.Before(pull.retryAt) {
				continue
			}
			failures = pull.failures
		}
		if next == "" || failures < least {
			next, least = reference, failures
		}
	}
	return next
}

// sbomJob is a Job that holds a place.
type sbomJob struct {
	// key is the image of the Job.
	key scanner.ImageKey

	// reference is the image that the Job mounts.
	reference string

	// settings are the options this Job started with.
	settings sbomJobSettings

	// uid is the UID of the Job, once it is known: a Job of the same
	// name with another UID is another Job.
	uid types.UID

	// timer wakes scans at the scheduling deadline.
	timer clock.Timer

	// creating says that the Job is being created.
	creating bool

	// seen says that the cache has shown the Job.
	seen bool

	// ended says that the end of the Job was recorded. The Job keeps its
	// place until its pod has ended or is gone.
	ended bool

	// endedEarly keeps the slot until pod deletion takes effect or passes podGoneGrace.
	endedEarly    bool
	deletePending bool
}

// sbomState says where the SBOM of an image stands after it was asked for.
type sbomState struct {
	// Failure explains the retry delay for the image or the requested reference.
	// A failed pull can delay one reference while a Job runs for another.
	Failure *imageFailure

	// RetryAfter is the remaining delay for the failure.
	RetryAfter time.Duration
}

// NewSBOMJobs returns what starts the SBOM Jobs with the given settings.
// The client reads from the cache and apiReader from the API server.
func NewSBOMJobs(c client.Client,
	apiReader client.Reader,
	scannerClient *scannerclient.Client,
	monitor *ScannerMonitor,
	opts SBOMJobOptions) *SBOMJobs {
	return &SBOMJobs{
		Client:          c,
		APIReader:       apiReader,
		Scanner:         scannerClient,
		Monitor:         monitor,
		log:             ctrl.Log.WithName("sbom-jobs"),
		options:         opts,
		schedulingClock: clock.RealClock{},
		images:          make(map[scanner.ImageKey]*sbomImage),
		jobs:            make(map[string]*sbomJob),
		recorded:        make(map[types.UID]struct{}),
		uploads:         make(map[types.UID]struct{}),
		objects:         make(map[types.NamespacedName]map[imageRequest]struct{}),
		jobChanges:      make(chan event.TypedGenericEvent[struct{}], 1),
		clusterChanges:  make(chan event.TypedGenericEvent[struct{}], 1),
		changedScans:    make(map[types.NamespacedName]struct{}),
	}
}

// clock returns the time of the clock.
func (s *SBOMJobs) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// image returns what is known of an image, which is nothing for one that
// is seen for the first time. The caller holds the lock.
func (s *SBOMJobs) image(key scanner.ImageKey) *sbomImage {
	img, ok := s.images[key]
	if !ok {
		img = &sbomImage{
			references: make(map[string]map[types.NamespacedName]struct{}),
			pulls:      make(map[string]*pullFailure),
		}
		s.images[key] = img
	}
	return img
}

// SetImages records the images that a VulnerabilityScan runs, in place
// of the ones it ran before. It is what tells which VulnerabilityScans the
// event of a Job is for, and from which repositories an image can be
// pulled. An image that no VulnerabilityScan runs any more leaves the
// queue, and a Job of it that runs is left to end. The failed pulls of a
// reference are forgotten with the last VulnerabilityScan that ran the
// image under it.
func (s *SBOMJobs) SetImages(obj types.NamespacedName, images []imageRequest) {
	s.mu.Lock()
	defer s.mu.Unlock()

	next := make(map[imageRequest]struct{}, len(images))
	for _, image := range images {
		next[image] = struct{}{}
		img := s.image(image.Key)
		objects, ok := img.references[image.Reference]
		if !ok {
			objects = make(map[types.NamespacedName]struct{})
			img.references[image.Reference] = objects
		}
		objects[obj] = struct{}{}
	}

	// The images that left the queue are taken out of it in one pass.
	unqueued := make(map[scanner.ImageKey]struct{})
	for image := range s.objects[obj] {
		if _, ok := next[image]; ok {
			continue
		}
		img, ok := s.images[image.Key]
		if !ok {
			continue
		}
		if objects, ok := img.references[image.Reference]; ok {
			delete(objects, obj)
			if len(objects) == 0 {
				// Nothing pulls from that repository any more: what is
				// known of its pulls goes with it, or the image would
				// keep a failure for every name it was ever run under.
				delete(img.references, image.Reference)
				delete(img.pulls, image.Reference)
			}
		}
		if img.queued && !img.wanted() {
			img.queued = false
			unqueued[image.Key] = struct{}{}
		}
	}
	if len(unqueued) > 0 {
		s.queue = slices.DeleteFunc(s.queue, func(key scanner.ImageKey) bool {
			_, ok := unqueued[key]
			return ok
		})
	}

	if len(next) == 0 {
		delete(s.objects, obj)
		delete(s.changedScans, obj)
		return
	}
	s.objects[obj] = next
}

// Objects returns the VulnerabilityScans that run an image, sorted.
func (s *SBOMJobs) Objects(key scanner.ImageKey) []types.NamespacedName {
	s.mu.Lock()
	defer s.mu.Unlock()

	set := make(map[types.NamespacedName]struct{})
	s.addObjects(set, key)
	return sortedObjects(set)
}

// addObjects adds every scan of the image to set. The caller holds the lock.
func (s *SBOMJobs) addObjects(set map[types.NamespacedName]struct{}, key scanner.ImageKey) {
	if img := s.images[key]; img != nil {
		for _, objects := range img.references {
			maps.Copy(set, objects)
		}
	}
}

func sortedObjects(set map[types.NamespacedName]struct{}) []types.NamespacedName {
	objects := slices.Collect(maps.Keys(set))
	slices.SortFunc(objects, func(a, b types.NamespacedName) int {
		return cmp.Or(strings.Compare(a.Namespace, b.Namespace), strings.Compare(a.Name, b.Name))
	})
	return objects
}

// Retry shortens the delays that the failed images of a VulnerabilityScan
// wait for, and returns how many images it did so for. The images are the
// ones that SetImages recorded for the object. A delay is cut down to
// minRetryDelay from the end of the Job that failed, and never below: each
// image gets its next Job when it is asked for after that, as soon as a
// place is free. However often it is called, Retry starts the Jobs of an
// image no faster than the first delay after a failure does.
//
// The number of failures of an image is kept, so one that fails again waits
// for as long as it would have without the retry. An image that other
// VulnerabilityScans run is retried for them too, as the image has one Job:
// the delay of a failure of the image is cut for all, and of a pull that
// failed, the delay of the references that this object runs. An image
// whose last Job uploaded its SBOM is not failed, and keeps its hour.
func (s *SBOMJobs) Retry(obj types.NamespacedName) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	retried := make(map[scanner.ImageKey]struct{})
	for image := range s.objects[obj] {
		img, ok := s.images[image.Key]
		if !ok {
			continue
		}
		if img.failure != nil && shortenRetry(now, &img.retryAt, img.endedAt) {
			retried[image.Key] = struct{}{}
		}
		if pull, ok := img.pulls[image.Reference]; ok && shortenRetry(now, &pull.retryAt, pull.endedAt) {
			retried[image.Key] = struct{}{}
		}
	}
	return len(retried)
}

// shortenRetry cuts a pending delay to the minimum from the end of the failed Job.
func shortenRetry(now time.Time, retryAt *time.Time, endedAt time.Time) bool {
	earliest := endedAt.Add(minRetryDelay)
	if !now.Before(*retryAt) || !earliest.Before(*retryAt) {
		return false
	}
	*retryAt = earliest
	return true
}

// setJobSettings applies settings to future Jobs and shortens retries after a change.
func (s *SBOMJobs) setJobSettings(settings sbomJobSettings) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.options.sbomJobSettings
	s.options.sbomJobSettings = settings
	s.Monitor.setControllerReady(settings.MaxJobs > 0 && s.cluster != nil)
	if old.RunAsRoot != settings.RunAsRoot {
		// Even scans with current findings may need new SBOMs.
		select {
		case s.clusterChanges <- event.TypedGenericEvent[struct{}]{}:
		default:
		}
	}
	if !old.sameJob(settings) {
		now := s.clock()
		for _, img := range s.images {
			if img.failure != nil && shortenRetry(now, &img.retryAt, img.endedAt) {
				for _, objects := range img.references {
					maps.Copy(s.changedScans, objects)
				}
			}
			for ref, pull := range img.pulls {
				if shortenRetry(now, &pull.retryAt, pull.endedAt) {
					maps.Copy(s.changedScans, img.references[ref])
				}
			}
		}
	}
	s.wakeChangedScans()
}

// wakeChangedScans signals scans registered for a new round. The caller holds the lock.
func (s *SBOMJobs) wakeChangedScans() {
	if len(s.changedScans) > 0 {
		select {
		case s.jobChanges <- event.TypedGenericEvent[struct{}]{}:
		default:
		}
	}
}

// counts returns the current queue length, held slots and concurrency limit for a scrape.
func (s *SBOMJobs) counts() (queued, running, limit int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.queue), len(s.jobs), s.options.MaxJobs
}

// currentOptions returns the Job settings in effect at the time of the call.
func (s *SBOMJobs) currentOptions() SBOMJobOptions {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.options
}

// waitForSettings registers a scan for the first settings if they have not arrived.
func (s *SBOMJobs) waitForSettings(obj types.NamespacedName) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.options.MaxJobs != 0 {
		return false
	}
	s.changedScans[obj] = struct{}{}
	return true
}

// requestsForJobChanges drains the scans woken by Job changes and scheduling timers.
func (s *SBOMJobs) requestsForJobChanges(context.Context, struct{}) []reconcile.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	requests := make([]reconcile.Request, 0, len(s.changedScans))
	for name := range s.changedScans {
		requests = append(requests, reconcile.Request{NamespacedName: name})
	}
	clear(s.changedScans)
	return requests
}

// Uploaded records that the scanner acknowledged an upload for the Job
// that was active when the endpoint accepted the request.
func (s *SBOMJobs) Uploaded(job types.UID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.uploads[job] = struct{}{}
}

// objectsForJobPod returns the scans of the pod's Job and of the image waiting for the next slot.
func (s *SBOMJobs) objectsForJobPod(owner *metav1.OwnerReference) []types.NamespacedName {
	s.mu.Lock()
	defer s.mu.Unlock()
	set := make(map[types.NamespacedName]struct{})
	if owner != nil && owner.Kind == "Job" && owner.APIVersion == batchv1.SchemeGroupVersion.String() {
		if job := s.jobs[owner.Name]; job != nil && job.uid == owner.UID {
			s.addObjects(set, job.key)
		}
	}
	if len(s.queue) > 0 {
		s.addObjects(set, s.queue[0])
	}
	return sortedObjects(set)
}

// Scanned clears Job failures and delays for an image whose findings need no new SBOM.
func (s *SBOMJobs) Scanned(key scanner.ImageKey) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if img, ok := s.images[key]; ok {
		img.failure = nil
		img.failures = 0
		img.retryAt = time.Time{}
		clear(img.pulls)
	}
}

// Request asks for a missing or outdated SBOM. It queues the image if due
// and returns any failure and retry delay for the requested reference.
func (s *SBOMJobs) Request(ctx context.Context, key scanner.ImageKey, reference string) (sbomState, error) {
	state, queued := s.request(key, reference, false)
	if !queued {
		return state, nil
	}
	return state, s.dispatch(ctx)
}

// request answers Request from what is in memory,
// and says whether the image joined the queue.
func (s *SBOMJobs) request(key scanner.ImageKey, reference string, rootOnly bool) (state sbomState, queued bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if rootOnly && !s.options.RunAsRoot {
		return sbomState{}, false
	}
	img := s.image(key)
	if _, ok := img.references[reference]; !ok {
		img.references[reference] = make(map[types.NamespacedName]struct{})
	}
	now := s.clock()

	if pull, ok := img.pulls[reference]; ok {
		if wait := pull.retryAt.Sub(now); wait > 0 {
			return sbomState{Failure: pull.failure, RetryAfter: wait}, false
		}
	}
	if img.queued && !rootOnly {
		img.rootOnly = false
	}
	if img.job != "" || img.queued {
		return sbomState{}, false
	}
	if wait := img.retryAt.Sub(now); wait > 0 {
		if img.failure != nil {
			return sbomState{Failure: img.failure, RetryAfter: wait}, false
		}
		if !rootOnly || img.uploadedAsRoot {
			return sbomState{}, false
		}
	}

	img.queued = true
	img.rootOnly = rootOnly
	img.createErrorCode = 0
	s.queue = append(s.queue, key)
	return sbomState{}, true
}

// Sync adopts Jobs, records their outcomes and checks unfinished Jobs for early failure.
// It releases slots as pods stop and dispatches the queue.
func (s *SBOMJobs) Sync(ctx context.Context) error {
	seen, err := s.observe(ctx)
	if err != nil {
		return err
	}

	for _, job := range seen.ended {
		if err := s.readEnd(ctx, job); err != nil {
			return err
		}
	}
	for _, job := range seen.active {
		if err := s.checkActive(ctx, job); err != nil {
			return err
		}
	}
	// The end of these Jobs was read, and the cache still shows them.
	for _, job := range seen.recorded {
		if err := s.delete(ctx, job); err != nil {
			return err
		}
	}
	for _, job := range seen.missing {
		if err := s.readGone(ctx, job); err != nil {
			return err
		}
	}
	if err := s.release(ctx); err != nil {
		return err
	}
	return s.dispatch(ctx)
}

// observed is what one look at the cache found to do.
type observed struct {
	active []*batchv1.Job

	// ended holds the Jobs whose end is to be read.
	ended []*batchv1.Job

	// recorded holds the Jobs whose end was read
	// and that the cache still shows.
	recorded []*batchv1.Job

	// missing holds the Jobs that hold a place
	// and that the cache does not show.
	missing []missingJob
}

// missingJob is a Job that holds a place and that the cache does not show.
type missingJob struct {
	name string
	job  *sbomJob

	// seen says whether the cache had shown the Job before.
	seen bool
}

// observe applies cache snapshots in order, adopts Jobs and returns the Jobs to check.
func (s *SBOMJobs) observe(ctx context.Context) (observed, error) {
	var seen observed

	s.observeMu.Lock()
	defer s.observeMu.Unlock()

	var list batchv1.JobList
	if err := s.List(ctx, &list,
		client.InNamespace(s.options.Namespace),
		client.MatchingLabelsSelector{Selector: SBOMJobSelector()},
	); err != nil {
		return seen, fmt.Errorf("failed to list the SBOM jobs: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	listed := make(map[string]struct{}, len(list.Items))
	uids := make(map[types.UID]struct{}, len(list.Items))
	var adopted map[scanner.ImageKey]struct{}
	for i := range list.Items {
		job := &list.Items[i]
		uids[job.UID] = struct{}{}

		key, err := sbomJobImageKey(job)
		if err == nil && job.Name != sbomJobName(key) {
			err = errors.New("job name does not match its image key")
		}
		if err != nil {
			// The Job has the labels of an SBOM Job and was not made by
			// the controller. It is left alone and takes no place.
			s.log.Error(err, "Ignoring a job that is not an SBOM job", "job", job.Name)
			continue
		}
		listed[job.Name] = struct{}{}
		entry := s.jobs[job.Name]
		if _, ok := s.recorded[job.UID]; ok {
			if entry != nil && entry.uid == job.UID {
				entry.seen = true
			}
			seen.recorded = append(seen.recorded, job)
			continue
		}

		if entry == nil || (entry.uid != "" && entry.uid != job.UID) {
			entry = &sbomJob{key: key, reference: job.Annotations[ImageAnnotation]}
			s.jobs[job.Name] = entry
		}
		if entry.uid != job.UID {
			entry.settings = adoptedJobSettings(job)
			s.track(entry, job)
		}
		entry.seen = true
		if entry.ended {
			continue
		}

		if finished, _ := sbomJobFinished(job); finished || !job.DeletionTimestamp.IsZero() {
			seen.ended = append(seen.ended, job)
			continue
		}
		seen.active = append(seen.active, job)
		img := s.image(key)
		img.job = job.Name
		if img.queued {
			img.queued = false
			if adopted == nil {
				adopted = make(map[scanner.ImageKey]struct{})
			}
			adopted[key] = struct{}{}
		}
	}
	if len(adopted) > 0 {
		s.queue = slices.DeleteFunc(s.queue, func(key scanner.ImageKey) bool {
			_, ok := adopted[key]
			return ok
		})
	}

	// A Job that the cache does not show was just created, or is gone.
	for name, job := range s.jobs {
		_, found := uids[job.uid]
		if job.deletePending && !found {
			// The timer can find the Job before its creation reaches the cache.
			seen.recorded = append(seen.recorded, &batchv1.Job{
				Namespace: s.options.Namespace, Name: name, UID: job.uid})
		}
		if _, ok := listed[name]; !ok && !job.creating && !job.ended {
			seen.missing = append(seen.missing, missingJob{name: name, job: job, seen: job.seen})
		}
		if !job.seen || job.deletePending {
			// An upload or a recorded end can precede the first cache observation.
			uids[job.uid] = struct{}{}
		}
	}

	for uid := range s.recorded {
		if _, ok := uids[uid]; !ok {
			delete(s.recorded, uid)
		}
	}
	for uid := range s.uploads {
		if _, ok := uids[uid]; !ok {
			delete(s.uploads, uid)
		}
	}

	s.pruneImages()
	return seen, nil
}

// pruneImages drops unused images once their retry delays have passed. The caller holds the lock.
func (s *SBOMJobs) pruneImages() {
	now := s.clock()
	for key, img := range s.images {
		if img.wanted() || img.job != "" || img.queued || now.Before(img.retryAt) {
			continue
		}
		waiting := false
		for _, pull := range img.pulls {
			waiting = waiting || now.Before(pull.retryAt)
		}
		if !waiting {
			delete(s.images, key)
		}
	}
}

// track sets the UID and schedules one wakeup for a created or adopted Job. The caller holds the lock.
func (s *SBOMJobs) track(entry *sbomJob, job *batchv1.Job) {
	if entry.uid == job.UID {
		return
	}
	entry.uid = job.UID
	s.image(entry.key).createErrorCode = 0
	if finished, _ := sbomJobFinished(job); finished || !job.DeletionTimestamp.IsZero() {
		return
	}
	name := job.Name
	wait := job.CreationTimestamp.Add(schedulingTimeout).Sub(s.schedulingClock.Now())
	entry.timer = s.schedulingClock.AfterFunc(wait, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.jobs[name] != entry || entry.ended {
			return
		}
		if img := s.images[entry.key]; img != nil && img.wanted() {
			s.addObjects(s.changedScans, entry.key)
		} else if len(s.queue) > 0 {
			// A scan can drop the image while another scan still needs its slot.
			s.addObjects(s.changedScans, s.queue[0])
		}
		s.wakeChangedScans()
	})
}

// checkActive confirms a possible early failure against the current pod and Job before deleting by UID.
func (s *SBOMJobs) checkActive(ctx context.Context, job *batchv1.Job) error {
	pod, err := readJobPod(ctx, s.Client, job)
	if err != nil {
		return err
	}
	if reason, _ := earlyFailure(job, pod, s.schedulingClock.Now()); reason == "" {
		return nil
	}
	pod, err = readJobPod(ctx, s.APIReader, job)
	if err != nil {
		return err
	}
	var fresh batchv1.Job
	if err := s.APIReader.Get(ctx, client.ObjectKeyFromObject(job), &fresh); err != nil {
		return client.IgnoreNotFound(err)
	}
	if fresh.UID != job.UID {
		return nil
	}
	if finished, _ := sbomJobFinished(&fresh); finished || !fresh.DeletionTimestamp.IsZero() {
		return s.readEnd(ctx, &fresh)
	}
	reason, detail := earlyFailure(&fresh, pod, s.schedulingClock.Now())
	if reason == "" {
		return nil
	}
	if s.recordEnd(&fresh, newImageFailure(reason, "%s", detail), true) == nil {
		return nil
	}
	return s.delete(ctx, &fresh)
}

// readJobPod returns a live pod of the Job, or the pod whose deletion is due last
// when all its pods are terminating.
func readJobPod(ctx context.Context, reader client.Reader, job *batchv1.Job) (*corev1.Pod, error) {
	var pods corev1.PodList
	if err := reader.List(ctx, &pods, client.InNamespace(job.Namespace),
		client.MatchingLabels{jobNameLabel: job.Name}); err != nil {
		return nil, fmt.Errorf("failed to read the pods of SBOM job %s: %w", job.Name, err)
	}
	var deleting *corev1.Pod
	for i := range pods.Items {
		pod := &pods.Items[i]
		if !metav1.IsControlledBy(pod, job) {
			continue
		}
		if pod.DeletionTimestamp.IsZero() {
			return pod, nil
		}
		if deleting == nil || deleting.DeletionTimestamp.Before(pod.DeletionTimestamp) {
			deleting = pod
		}
	}
	return deleting, nil
}

// readEnd resolves a terminal or deleting Job's outcome, records it once and deletes the Job.
// A pod that is still running keeps its slot.
func (s *SBOMJobs) readEnd(ctx context.Context, job *batchv1.Job) error {
	key, err := sbomJobImageKey(job)
	if err != nil {
		return nil
	}

	var failure *imageFailure
	var closedDirs string
	stopped := true
	_, succeeded := sbomJobFinished(job)
	pod, err := s.jobPod(ctx, job, succeeded)
	if err != nil {
		return err
	}
	if succeeded {
		uploaded, err := s.sbomUploaded(ctx, job, key)
		if err != nil {
			s.log.V(1).Info("Failed to ask the scanner for the SBOM of a completed job", "job", job.Name, "error", err)
			return nil
		}
		if !uploaded {
			failure = newImageFailure(ReasonSBOMNotUploaded, "the job completed")
		} else if terminated := sbomContainerState(pod).Terminated; terminated != nil && terminated.ExitCode == 0 {
			if message := commandMessage(terminated); message.Code == scanner.ExitOK && message.HasClosedDirs {
				closedDirs = message.Message
			}
		}
	} else {
		failure = sbomJobFailure(job, pod)
		stopped = pod == nil || podStopped(pod, s.clock())
	}

	entry := s.recordEnd(job, failure, false)
	if entry == nil {
		return nil
	}
	if closedDirs != "" {
		s.log.V(1).Info("SBOM job could not open image directories", "job", job.Name, "detail", closedDirs)
	}

	// The Job keeps its place until it is deleted, so that the next Job
	// of the image, which has its name, is not created over it.
	if err := s.delete(ctx, job); err != nil {
		return err
	}
	if stopped {
		s.free(job.Name, entry)
	}
	return nil
}

// recordEnd records a Job's outcome if its slot is still current and unfinished.
// An acknowledged upload takes precedence over a proposed early failure.
func (s *SBOMJobs) recordEnd(job *batchv1.Job, failure *imageFailure, early bool) *sbomJob {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := s.jobs[job.Name]
	_, uploaded := s.uploads[job.UID]
	if entry == nil || entry.uid != job.UID || entry.ended || (early && uploaded) {
		return nil
	}
	reference := job.Annotations[ImageAnnotation]
	if early && failure.Reason == ReasonImagePullFailed {
		reference = imageVolumeReference(job)
	}
	entry.endedEarly = early
	entry.deletePending = true
	s.recorded[job.UID] = struct{}{}
	s.record(job.Name, entry, entry.key, reference, failure)
	return entry
}

// sbomUploaded checks the acknowledgment of a completed Job, or the scanner's
// findings after a controller restart. A root Job needs a root SBOM.
func (s *SBOMJobs) sbomUploaded(ctx context.Context, job *batchv1.Job, key scanner.ImageKey) (bool, error) {
	s.mu.Lock()
	_, uploaded := s.uploads[job.UID]
	s.mu.Unlock()
	if uploaded {
		return true, nil
	}

	status, err := s.Monitor.Status()
	if err != nil {
		return false, err
	}
	if status == nil {
		return false, errors.New("the status of the scanner is not known yet")
	}
	result, err := s.findings(ctx, key)
	if err == nil {
		return result.SBOMRevision >= status.SBOMRevision && (result.SBOMRoot || !adoptedJobSettings(job).RunAsRoot), nil
	}
	apiErr, ok := errors.AsType[*scannerclient.Error](err)
	if !ok {
		return false, err
	}
	switch apiErr.Reason {
	case scanner.ReasonSBOMNotFound:
		return false, nil
	case scanner.ReasonScanFailed:
		return !adoptedJobSettings(job).RunAsRoot || (apiErr.SBOMRoot != nil && *apiErr.SBOMRoot), nil
	case scanner.ReasonScanPending:
		return true, nil
	default:
		return false, err
	}
}

// readGone checks a Job missing from the cache and records its interruption only if it is gone.
func (s *SBOMJobs) readGone(ctx context.Context, missing missingJob) error {
	if !missing.seen {
		var job batchv1.Job
		err := s.APIReader.Get(ctx, client.ObjectKey{Namespace: s.options.Namespace, Name: missing.name}, &job)
		if err == nil && job.UID == missing.job.uid {
			if finished, _ := sbomJobFinished(&job); finished || !job.DeletionTimestamp.IsZero() {
				return s.readEnd(ctx, &job)
			}
			return s.checkActive(ctx, &job)
		}
		if err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("failed to get SBOM job %s: %w", missing.name, err)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.jobs[missing.name] == missing.job && !missing.job.ended {
		s.record(missing.name, missing.job, missing.job.key, missing.job.reference,
			newImageFailure(ReasonInterrupted, "the job is gone"))
	}
	return nil
}

// record records an upload or a failed Job and its retry time. A failed pull
// delays only the reference the node could not pull. The caller holds the lock.
func (s *SBOMJobs) record(name string,
	entry *sbomJob,
	key scanner.ImageKey,
	reference string,
	failure *imageFailure) {
	log := s.log.WithValues("job", name, "image", reference, "key", key.String())

	entry.ended = true
	if entry.timer != nil {
		entry.timer.Stop()
	}
	img := s.image(key)
	if img.job == name {
		img.job = ""
	}
	now := s.clock()
	delayAfter := func(failures int) time.Duration {
		if !entry.settings.sameJob(s.options.sbomJobSettings) {
			return minRetryDelay
		}
		return retryDelay(failure.Reason, failures)
	}

	switch {
	case failure == nil:
		img.failure = nil
		img.failures = 0
		img.retryAt = now.Add(uploadedDelay)
		img.uploadedAsRoot = entry.settings.RunAsRoot
		clear(img.pulls)
		log.Info("SBOM job completed")
	case failure.Reason == ReasonImagePullFailed && reference != "":
		pull, ok := img.pulls[reference]
		if !ok {
			pull = &pullFailure{}
			img.pulls[reference] = pull
		}
		pull.failure = failure
		pull.failures++
		delay := delayAfter(pull.failures)
		pull.retryAt, pull.endedAt = now.Add(delay), now

		next := img.nextReference(now)
		if next != "" && !img.queued && !now.Before(img.retryAt) {
			img.queued = true
			s.queue = append(s.queue, key)
		}
		log.Info("SBOM job failed", "reason", failure.Reason, "message", failure.Message, "detail", failure.Detail,
			"failures", pull.failures, "retryAfter", delay.String(), "nextImage", next)
	default:
		img.failure = failure
		img.failures++
		delay := delayAfter(img.failures)
		img.retryAt, img.endedAt = now.Add(delay), now
		log.Info("SBOM job failed", "reason", failure.Reason, "message", failure.Message, "detail", failure.Detail,
			"failures", img.failures, "retryAfter", delay.String())
	}
}

// free gives back the place of a Job, when the place is still the one of
// that Job.
func (s *SBOMJobs) free(name string, job *sbomJob) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.jobs[name] == job {
		delete(s.jobs, name)
	}
}

// release returns slots after deletion is accepted and the pods no longer hold them.
func (s *SBOMJobs) release(ctx context.Context) error {
	s.mu.Lock()
	ended := make(map[string]*sbomJob)
	for name, job := range s.jobs {
		if job.ended && !job.deletePending {
			ended[name] = job
		}
	}
	s.mu.Unlock()

	for name, job := range ended {
		runs, err := s.podHoldsSlot(ctx, name, job)
		if err != nil {
			return err
		}
		if !runs {
			s.free(name, job)
		}
	}
	return nil
}

// podHoldsSlot checks whether any pod still holds the Job's slot.
// After an early failure, a pod holds it until gone or past its deletion grace.
func (s *SBOMJobs) podHoldsSlot(ctx context.Context, name string, job *sbomJob) (bool, error) {
	if job.endedEarly {
		owner := &batchv1.Job{Namespace: s.options.Namespace, Name: name, UID: job.uid}
		pod, err := readJobPod(ctx, s.APIReader, owner)
		return pod != nil && !podDeletionOverdue(pod, s.clock()), err
	}
	selector := []client.ListOption{
		client.InNamespace(s.options.Namespace),
		client.MatchingLabels{jobNameLabel: name},
	}
	var pods corev1.PodList
	if err := s.List(ctx, &pods, selector...); err != nil {
		return false, fmt.Errorf("failed to list the pods of SBOM job %s: %w", name, err)
	}
	if len(pods.Items) == 0 {
		if err := s.APIReader.List(ctx, &pods, selector...); err != nil {
			return false, fmt.Errorf("failed to list the pods of SBOM job %s: %w", name, err)
		}
	}

	now := s.clock()
	for i := range pods.Items {
		if !podStopped(&pods.Items[i], now) {
			return true, nil
		}
	}
	return false, nil
}

// findings asks the scanner for the findings of an image, within the time
// that a call to the scanner has. Both a scan round and a completed Job
// use this deadline.
func (s *SBOMJobs) findings(ctx context.Context, key scanner.ImageKey) (*scanner.ScanResult, error) {
	ctx, cancel := context.WithTimeout(ctx, cmp.Or(s.scannerTimeout, scannerTimeout))
	defer cancel()
	return s.Scanner.Findings(ctx, key)
}

// dispatch starts queued Jobs using one snapshot of the nodes and running images for the batch.
func (s *SBOMJobs) dispatch(ctx context.Context) error {
	s.mu.Lock()
	waiting := s.cluster.supported() && len(s.queue) > 0 && len(s.jobs) < s.options.MaxJobs
	opts := s.options
	s.mu.Unlock()
	if !waiting || !s.Monitor.Ready() {
		return nil
	}
	template, ready, err := opts.JobTemplate(ctx, s.APIReader)
	if err != nil {
		return err
	}
	if !ready {
		s.log.Info("The scanner container has not reported its image yet, no SBOM job is started")
		return nil
	}
	imageNodes, err := readImageNodes(ctx, s.Client)
	if err != nil {
		return err
	}
	nodes, err := readImageVolumeNodes(ctx, s.Client)
	if err != nil {
		return err
	}
	for s.Monitor.Ready() {
		start, opts := s.reserve(nodes)
		if start == nil {
			return nil
		}
		if opts.UploadCAPath != "" {
			template.uploadCA, err = ReadUploadCA(opts.UploadCAPath)
			if err != nil {
				s.unreserve(start, nil)
				return err
			}
		}
		job := newSBOMJob(opts, start.key, start.reference, template)
		job.Spec.Template.Spec.Affinity = nodes.affinity(start.key.Arch, start.reference, imageNodes[start.reference])
		err = s.Create(ctx, job)
		switch {
		case err == nil:
			s.mu.Lock()
			s.track(start, job)
			start.creating = false
			s.mu.Unlock()
			s.log.V(1).Info("SBOM job started", "job", job.Name, "image", start.reference, "key", start.key.String())
		case apierrors.IsAlreadyExists(err):
			existing, getErr := readSBOMJob(ctx, s.APIReader, opts.Namespace, job.Name, &start.key)
			switch {
			case getErr != nil:
				s.unreserve(start, nil)
				return getErr
			case existing != nil:
				// The Job is the one of the image, which the cache does
				// not show yet: it has the place that was taken for it.
				s.mu.Lock()
				s.track(start, existing)
				start.settings = adoptedJobSettings(existing)
				start.reference = existing.Annotations[ImageAnnotation]
				start.creating = false
				s.mu.Unlock()
				s.log.Info("SBOM job runs already", "job", job.Name, "image", start.reference, "key", start.key.String())
			default:
				// The Job of that name is not the one of the image: it
				// is being deleted, or something else made it.
				s.recordCreateFailure(job.Name, start, ReasonJobExists, err)
			}
		case jobRefused(err):
			s.recordCreateFailure(job.Name, start, ReasonJobRefused, err)
		default:
			s.unreserve(start, err)
			return nil
		}
	}
	return nil
}

// jobRefused distinguishes refusals to create the Job from errors that call for another try.
func jobRefused(err error) bool {
	switch code := createErrorCode(err); code {
	case http.StatusRequestTimeout, http.StatusConflict, http.StatusTooManyRequests:
		return false
	default:
		return code >= 400 && code < 500
	}
}

func createErrorCode(err error) int32 {
	var status apierrors.APIStatus
	if errors.As(err, &status) {
		return cmp.Or(status.Status().Code, -1)
	}
	return -1
}

// recordCreateFailure releases the reservation and wakes the scans that need the failed image.
func (s *SBOMJobs) recordCreateFailure(name string, start *sbomJob, reason string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.jobs[name] != start {
		return
	}
	if start.seen {
		start.creating = false
		return
	}
	s.record(name, start, start.key, start.reference, newImageFailure(reason, "%s", err))
	delete(s.jobs, name)
	// No Job was created, so there will be no Job event for these scans.
	s.addObjects(s.changedScans, start.key)
	s.wakeChangedScans()
}

// readSBOMJob reads a named SBOM Job, excluding deleting Jobs and checking
// its image against key when the caller expects a particular image.
func readSBOMJob(ctx context.Context, reader client.Reader, namespace, name string, key *scanner.ImageKey) (*batchv1.Job, error) {
	job := &batchv1.Job{}
	if err := reader.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, job); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to read SBOM job %s: %w", name, err)
	}
	if !job.DeletionTimestamp.IsZero() || !SBOMJobSelector().Matches(labels.Set(job.Labels)) {
		return nil, nil
	}
	if jobKey, err := sbomJobImageKey(job); err != nil || sbomJobName(jobKey) != name || (key != nil && jobKey != *key) {
		return nil, nil
	}
	return job, nil
}

// reserve takes a place for the next eligible image and its current settings.
// Images that lost their platform leave the queue and are reconsidered by their scans.
func (s *SBOMJobs) reserve(nodes imageVolumeNodes) (*sbomJob, SBOMJobOptions) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.cluster.supported() || len(s.jobs) >= s.options.MaxJobs {
		return nil, s.options
	}
	now := s.clock()
	var start *sbomJob
	var waiting []scanner.ImageKey
	for len(s.queue) > 0 {
		key := s.queue[0]
		s.queue = s.queue[1:]
		img, ok := s.images[key]
		if !ok || !img.queued {
			continue
		}
		name := sbomJobName(key)
		if _, ok := s.jobs[name]; ok {
			waiting = append(waiting, key)
			continue
		}
		if !nodes.supports(key.Platform) || (img.rootOnly && !s.options.RunAsRoot) {
			img.queued = false
			s.addObjects(s.changedScans, key)
			s.wakeChangedScans()
			continue
		}
		reference := img.nextReference(now)
		if reference == "" {
			// Every reference waits for its delay: the image asks again.
			img.queued = false
			continue
		}

		start = &sbomJob{key: key, reference: reference, settings: s.options.sbomJobSettings, creating: true}
		s.jobs[name] = start
		img.queued = false
		img.job = name
		break
	}
	if len(waiting) > 0 {
		s.queue = append(waiting, s.queue...)
	}
	return start, s.options
}

// unreserve returns the image to the queue. A transient create error gives other images the next turn.
func (s *SBOMJobs) unreserve(start *sbomJob, createErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	name := sbomJobName(start.key)
	if s.jobs[name] != start {
		return
	}
	img := s.image(start.key)
	if createErr != nil {
		if code := createErrorCode(createErr); code != img.createErrorCode {
			s.log.Error(createErr, "Failed to create the SBOM job", "job", name, "image", start.reference, "key", start.key.String())
			img.createErrorCode = code
		}
	}
	if start.seen {
		start.creating = false
		return
	}
	delete(s.jobs, name)
	img.job = ""
	img.queued = true
	if createErr != nil {
		s.queue = append(s.queue, start.key)
	} else {
		s.queue = append([]scanner.ImageKey{start.key}, s.queue...)
	}
}

// jobPod reads the pod of a finished or deleting Job, checking the API server
// when the cache has not yet seen the pod's end.
func (s *SBOMJobs) jobPod(ctx context.Context, job *batchv1.Job, succeeded bool) (*corev1.Pod, error) {
	pod, err := readJobPod(ctx, s.Client, job)
	if err != nil {
		return nil, err
	}
	if pod != nil && (podEnded(pod) || jobPassedDeadline(job)) {
		// A cached deletion timestamp can precede the successful container's termination message.
		if !succeeded || pod.Status.Phase == corev1.PodSucceeded {
			return pod, nil
		}
	}
	return readJobPod(ctx, s.APIReader, job)
}

// podEnded says whether the status of a pod says how the pod ended:
// it failed or succeeded, it is being deleted or it is being disrupted.
func podEnded(pod *corev1.Pod) bool {
	if pod.Status.Phase == corev1.PodFailed || pod.Status.Phase == corev1.PodSucceeded || !pod.DeletionTimestamp.IsZero() {
		return true
	}
	for i := range pod.Status.Conditions {
		c := &pod.Status.Conditions[i]
		if c.Type == corev1.DisruptionTarget && c.Status == corev1.ConditionTrue {
			return true
		}
	}
	return false
}

// podStopped says whether a pod runs no container any more: it failed or
// succeeded, or its deletion was due more than podGoneGrace ago. A pod
// that is being deleted runs until its kubelet has stopped it.
func podStopped(pod *corev1.Pod, now time.Time) bool {
	if pod.Status.Phase == corev1.PodFailed || pod.Status.Phase == corev1.PodSucceeded {
		return true
	}
	return podDeletionOverdue(pod, now)
}

// podDeletionOverdue reports whether the pod's deletion is more than podGoneGrace past due.
func podDeletionOverdue(pod *corev1.Pod, now time.Time) bool {
	return !pod.DeletionTimestamp.IsZero() && now.After(pod.DeletionTimestamp.Add(podGoneGrace))
}

// jobPassedDeadline says whether a Job failed for its own deadline.
func jobPassedDeadline(job *batchv1.Job) bool {
	for i := range job.Status.Conditions {
		c := &job.Status.Conditions[i]
		if c.Status == corev1.ConditionTrue && c.Reason == deadlineExceededReason {
			return true
		}
	}
	return false
}

// delete requests deletion by UID and lets release check the slot once deletion is underway.
func (s *SBOMJobs) delete(ctx context.Context, job *batchv1.Job) error {
	if job.DeletionTimestamp.IsZero() {
		err := s.Delete(ctx, job,
			client.PropagationPolicy(metav1.DeletePropagationBackground),
			client.Preconditions{UID: &job.UID},
		)
		if err != nil && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
			return fmt.Errorf("failed to delete SBOM job %s: %w", job.Name, err)
		}
	}
	s.mu.Lock()
	if entry := s.jobs[job.Name]; entry != nil && entry.uid == job.UID {
		entry.deletePending = false
	}
	s.mu.Unlock()
	return nil
}
