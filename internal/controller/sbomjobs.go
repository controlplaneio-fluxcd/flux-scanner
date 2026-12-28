// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package controller

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
	scannerclient "github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner/client"
)

const (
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

// SBOMJobs starts the SBOM Jobs of the images that the scanner has no
// SBOM of, in the namespace of the controller, and reads how they end.
//
// One image, which is a digest on a platform, has one Job at a time,
// whatever number of VulnerabilityScans run it. At most Options.MaxJobs
// Jobs hold a place at any time: the images over that number wait in a
// queue, first come first served. A Job holds its place from the moment
// the controller decides to create it until its pod has ended or is gone,
// which can be after the Job itself has failed or was deleted, so that no
// more pods run than Jobs can. No Job is started while the scanner cannot
// scan.
//
// A Job that ended is read once, with its pod, and deleted. An image whose
// Job failed gets another one after a delay that grows with every failure:
// see retryDelay. A pull that failed at the registry is a failure of the
// repository that was pulled from, and not of the image: an image that
// runs under several repositories is pulled from the next one, and is
// failed only for the VulnerabilityScans that run it from the repository
// that failed. The failures and the delays are kept in memory: a
// controller that starts finds the Jobs that exist, by their labels and
// their annotations, and every image that failed before is tried again at
// once.
//
// The Jobs and their pods are read from the cache, which can be behind: a
// Job that was just created counts before the cache shows it, a Job that
// the cache still shows after its end was read is not read twice, and a
// pod that the cache does not show, or not as ended, is read from the API
// server before anything is concluded from it.
//
// Its methods can be called from several goroutines. Sync calls wait for
// the startup check. The lock of the Jobs is held for what is in memory
// and for reads of the cache, never for a call to the API server or to
// the scanner. Every call to the scanner has a time limit.
type SBOMJobs struct {
	// Client reads the Jobs and their pods from the cache, and creates and
	// deletes the Jobs.
	client.Client

	// APIReader reads from the API server and never from the cache: the
	// service account of the Jobs, the pod of the controller, a Job that
	// the cache does not show yet, and a pod that the cache does not
	// show, or not as ended.
	APIReader client.Reader

	// Scanner is the client of the API of the scanner. It is asked
	// whether the SBOM of a Job that completed is there, when the upload
	// of the Job was not seen.
	Scanner *scannerclient.Client

	// Monitor says whether the scanner can scan.
	Monitor *ScannerMonitor

	// Options holds the settings of the Jobs.
	Options SBOMJobOptions

	// now is the clock, which is time.Now when it is not set.
	now func() time.Time

	// scannerTimeout is the time a call to the scanner has,
	// which is scannerTimeout when it is not set. It is for tests.
	scannerTimeout time.Duration

	startupMu sync.Mutex
	// checkedUnscheduled says the startup check of the earlier controller's Jobs succeeded.
	checkedUnscheduled bool

	mu sync.Mutex

	// images holds what is known of every image that a VulnerabilityScan
	// runs, that has a Job, or that waits for the delay after a failure.
	images map[scanner.ImageKey]*sbomImage

	// jobs holds the Jobs that hold a place, by name: the ones that are
	// being created, the ones that run, and the ones that ended and
	// whose pod has not.
	jobs map[string]*sbomJob

	// queue holds the images that wait for a Job, in the order they
	// asked for one.
	queue []scanner.ImageKey

	// recorded holds the UIDs of the Jobs whose end was read, until the
	// cache stops showing them.
	recorded map[types.UID]struct{}

	// uploads holds the UIDs of the Jobs whose SBOM the scanner stored,
	// as the upload endpoint saw it, until the cache stops showing them.
	uploads map[types.UID]struct{}

	// objects holds the images of every VulnerabilityScan.
	objects map[types.NamespacedName]map[imageRequest]struct{}
}

// imageRequest is an image that a VulnerabilityScan runs: the key of its
// SBOM, and the reference under which its pods run it, which is what a
// Job pulls. One key can run under the references of several repositories.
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

	// job is the name of its Job that has not ended, when it has one.
	job string

	// failure says why its last Job failed, for a failure that is not
	// one of a registry. It is nil when the image never had such a
	// failure and when its last Job completed.
	failure *imageFailure

	// failures is the number of such failures in a row.
	failures int

	// retryAt is the time before which the image gets no Job.
	retryAt time.Time

	// endedAt is the time at which the end of its last Job was recorded,
	// when that Job failed.
	endedAt time.Time

	// pulls holds the pulls that failed at the registry, by the reference
	// that was pulled. A reference that no VulnerabilityScan runs any more
	// has no entry.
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

// nextReference returns the reference that the next Job of the image
// pulls: of the references whose last pull did not fail, or failed long
// enough ago, the one that failed the least, and the first by name among
// those. It is empty when every reference waits for its delay.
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

	// reference is the image that the Job pulls.
	reference string

	// uid is the UID of the Job, once it is known: a Job of the same
	// name with another UID is another Job.
	uid types.UID

	// creating says that the Job is being created.
	creating bool

	// seen says that the cache has shown the Job.
	seen bool

	// ended says that the end of the Job was recorded. The Job keeps its
	// place until its pod has ended or is gone.
	ended bool
}

// sbomState says where the SBOM of an image stands after it was asked for.
type sbomState struct {
	// Failure says why the last SBOM Job of the image failed, when the
	// image waits for the delay before its next Job. It is nil when a Job
	// of the image runs or waits for its turn, and when a Job has just
	// uploaded the SBOM.
	Failure *imageFailure

	// RetryAfter is the time until the image gets its next Job. It is
	// set with Failure.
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
		Client:    c,
		APIReader: apiReader,
		Scanner:   scannerClient,
		Monitor:   monitor,
		Options:   opts,
		images:    make(map[scanner.ImageKey]*sbomImage),
		jobs:      make(map[string]*sbomJob),
		recorded:  make(map[types.UID]struct{}),
		uploads:   make(map[types.UID]struct{}),
		objects:   make(map[types.NamespacedName]map[imageRequest]struct{}),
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
		return
	}
	s.objects[obj] = next
}

// Objects returns the VulnerabilityScans that run an image, sorted.
func (s *SBOMJobs) Objects(key scanner.ImageKey) []types.NamespacedName {
	s.mu.Lock()
	defer s.mu.Unlock()

	img, ok := s.images[key]
	if !ok {
		return nil
	}
	set := make(map[types.NamespacedName]struct{})
	for _, objects := range img.references {
		maps.Copy(set, objects)
	}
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

	// cut moves the end of a delay that has not passed to the earliest
	// time a retry can bring it to, and says whether that is earlier.
	now := s.clock()
	cut := func(retryAt *time.Time, endedAt time.Time) bool {
		earliest := endedAt.Add(minRetryDelay)
		if !now.Before(*retryAt) || !earliest.Before(*retryAt) {
			return false
		}
		*retryAt = earliest
		return true
	}

	retried := make(map[scanner.ImageKey]struct{})
	for image := range s.objects[obj] {
		img, ok := s.images[image.Key]
		if !ok {
			continue
		}
		if img.failure != nil && cut(&img.retryAt, img.endedAt) {
			retried[image.Key] = struct{}{}
		}
		if pull, ok := img.pulls[image.Reference]; ok && cut(&pull.retryAt, pull.endedAt) {
			retried[image.Key] = struct{}{}
		}
	}
	return len(retried)
}

// Uploaded records that the scanner acknowledged an upload for the Job
// that was active when the endpoint accepted the request.
func (s *SBOMJobs) Uploaded(job types.UID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.uploads[job] = struct{}{}
}

// Next returns the VulnerabilityScans that run the image that gets the
// next Job, sorted: the first image of the queue. It is empty when no
// image waits. One of them is reconciled when a place may have come free,
// which gives the image its Job.
func (s *SBOMJobs) Next() []types.NamespacedName {
	s.mu.Lock()
	if len(s.queue) == 0 {
		s.mu.Unlock()
		return nil
	}
	key := s.queue[0]
	s.mu.Unlock()
	return s.Objects(key)
}

// Scanned records that the scanner has the findings of an image from an
// SBOM of its own revision: the failures of the Jobs of the image are
// forgotten, so the next one that fails starts the delays again.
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

// Request asks for the SBOM of an image that the scanner has none of, or
// an old one. The reference is the image as the VulnerabilityScan that
// asks runs it, and as a Job pulls it. The answer says what the image
// waits for:
//
//   - the last pull of that reference failed at the registry and its
//     delay has not passed: the failure, and the time that is left,
//     whatever happens with the other references of the image;
//   - a Job of the image runs, or the image is in the queue: nothing
//     changes;
//   - the last Job of the image failed for another reason and the delay
//     has not passed: the failure, and the time that is left;
//   - the last Job of the image completed within the last hour: nothing
//     is started, and the scanner is left to scan what was uploaded;
//   - otherwise the image joins the queue, and gets its Job at once when
//     fewer Jobs hold a place than can.
//
// Request does not read the Jobs: what it knows of them is what Sync read
// at the start of the reconciliation. A Job that uploads between the
// question to the scanner and this call is therefore not taken for a Job
// that left no SBOM.
func (s *SBOMJobs) Request(ctx context.Context, key scanner.ImageKey, reference string) (sbomState, error) {
	state, queued := s.request(key, reference)
	if !queued {
		return state, nil
	}
	return state, s.dispatch(ctx)
}

// request answers Request from what is in memory,
// and says whether the image joined the queue.
func (s *SBOMJobs) request(key scanner.ImageKey, reference string) (state sbomState, queued bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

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
	if img.job != "" || img.queued {
		return sbomState{}, false
	}
	if wait := img.retryAt.Sub(now); wait > 0 {
		if img.failure == nil {
			return sbomState{}, false
		}
		return sbomState{Failure: img.failure, RetryAfter: wait}, false
	}

	img.queued = true
	s.queue = append(s.queue, key)
	return sbomState{}, true
}

// Sync reads the Jobs of the cache and brings what is known up to date:
//
//   - a Job that has not ended holds a place, also one that an earlier
//     run of the controller started;
//   - a Job that ended is read with its pod, the failure or the upload is
//     recorded for its image, and the Job is deleted, with its pod;
//   - a Job that is gone before it ended is an interruption;
//   - a Job that ended gives its place back once its pod has ended or is
//     gone.
//
// Then the images of the queue get their Jobs, as many as can run.
//
// A Job that completed must have left its SBOM, or it failed: see
// sbomUploaded. When that takes the scanner and the scanner does not
// answer in its time, the Job is left for the next call.
func (s *SBOMJobs) Sync(ctx context.Context) error {
	if err := s.deleteUnscheduled(ctx); err != nil {
		return err
	}
	seen, err := s.observe(ctx)
	if err != nil {
		return err
	}

	for _, job := range seen.ended {
		if err := s.readEnd(ctx, job); err != nil {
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

// deleteUnscheduled deletes Jobs left waiting for a node at startup. Such a Job
// has done no work and would keep its place until its deadline with the settings
// of the earlier controller.
func (s *SBOMJobs) deleteUnscheduled(ctx context.Context) error {
	s.startupMu.Lock()
	defer s.startupMu.Unlock()
	if s.checkedUnscheduled {
		return nil
	}
	var list batchv1.JobList
	if err := s.APIReader.List(ctx, &list, client.InNamespace(s.Options.Namespace),
		client.MatchingLabelsSelector{Selector: SBOMJobSelector()}); err != nil {
		return fmt.Errorf("failed to list the SBOM jobs: %w", err)
	}
jobs:
	for i := range list.Items {
		job := &list.Items[i]
		if finished, _ := sbomJobFinished(job); finished || !job.DeletionTimestamp.IsZero() {
			continue
		}
		if key, err := sbomJobImageKey(job); err != nil || job.Name != sbomJobName(key) {
			continue
		}
		var pods corev1.PodList
		if err := s.APIReader.List(ctx, &pods, client.InNamespace(job.Namespace),
			client.MatchingLabels{jobNameLabel: job.Name}); err != nil {
			return fmt.Errorf("failed to read the pods of SBOM job %s: %w", job.Name, err)
		}
		for i := range pods.Items {
			pod := &pods.Items[i]
			if pod.Spec.NodeName != "" && metav1.IsControlledBy(pod, job) {
				continue jobs
			}
		}

		// Request can start a Job before the first Sync.
		s.mu.Lock()
		_, known := s.jobs[job.Name]
		s.mu.Unlock()
		if known {
			continue
		}
		if err := s.delete(ctx, job); err != nil {
			return err
		}
		ctrl.LoggerFrom(ctx).Info("Replacing an unscheduled SBOM job", "job", job.Name, "image", job.Annotations[ImageAnnotation])
	}
	s.checkedUnscheduled = true
	return nil
}

// observed is what one look at the cache found to do.
type observed struct {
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

// observe lists the Jobs of the cache and updates what is in memory from
// those whose names match their annotated image keys. It drops upload
// acknowledgments for UIDs no longer in the list.
// Work that needs the API server or the scanner is returned, to be done
// without the lock.
//
// The cache is read with the lock held, so that two calls see the Jobs in
// the order in which they read them: a Job whose end one call recorded is
// never taken for a new Job by another call that read the cache earlier.
func (s *SBOMJobs) observe(ctx context.Context) (observed, error) {
	log := ctrl.LoggerFrom(ctx)
	var seen observed

	s.mu.Lock()
	defer s.mu.Unlock()

	var list batchv1.JobList
	if err := s.List(ctx, &list,
		client.InNamespace(s.Options.Namespace),
		client.MatchingLabelsSelector{Selector: SBOMJobSelector()},
	); err != nil {
		return seen, fmt.Errorf("failed to list the SBOM jobs: %w", err)
	}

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
			log.Error(err, "Ignoring a job that is not an SBOM job", "job", job.Name)
			continue
		}
		listed[job.Name] = struct{}{}
		if _, ok := s.recorded[job.UID]; ok {
			seen.recorded = append(seen.recorded, job)
			continue
		}

		// The Job holds a place, also while its end is read.
		entry, ok := s.jobs[job.Name]
		if !ok || (entry.uid != "" && entry.uid != job.UID) {
			entry = &sbomJob{key: key, reference: job.Annotations[ImageAnnotation]}
			s.jobs[job.Name] = entry
		}
		entry.uid = job.UID
		entry.seen = true

		if finished, _ := sbomJobFinished(job); finished || !job.DeletionTimestamp.IsZero() {
			seen.ended = append(seen.ended, job)
			continue
		}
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
		if _, ok := listed[name]; !ok && !job.creating && !job.ended {
			seen.missing = append(seen.missing, missingJob{name: name, job: job, seen: job.seen})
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

	// What is known of an image that nothing asks for is dropped
	// once the delays after its last Jobs have passed.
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
	return seen, nil
}

// readEnd reads how a Job ended, records it for its image, once, and
// deletes the Job. The Job gives its place back at once when its pod has
// ended or is gone, and keeps it otherwise: see release.
//
// A Job that completed is checked with the scanner, and a Job that did
// not is read with its pod: neither is done with the lock held.
func (s *SBOMJobs) readEnd(ctx context.Context, job *batchv1.Job) error {
	log := ctrl.LoggerFrom(ctx)

	key, err := sbomJobImageKey(job)
	if err != nil {
		return nil
	}

	var failure *imageFailure
	stopped := true
	if _, succeeded := sbomJobFinished(job); succeeded {
		uploaded, err := s.sbomUploaded(ctx, job, key)
		if err != nil {
			log.Error(err, "Failed to ask the scanner for the SBOM of a completed job", "job", job.Name)
			return nil
		}
		if !uploaded {
			failure = newImageFailure(ReasonSBOMNotUploaded, "the job completed")
		}
	} else {
		pod, err := s.jobPod(ctx, job)
		if err != nil {
			return err
		}
		failure = sbomJobFailure(job, pod)
		stopped = pod == nil || podStopped(pod, s.clock())
	}

	s.mu.Lock()
	// The place of the name can be the one of a newer Job by now, when
	// another call read the end of this one first.
	entry := s.jobs[job.Name]
	if entry != nil && entry.uid != job.UID {
		entry = nil
	}
	if _, ok := s.recorded[job.UID]; !ok {
		s.recorded[job.UID] = struct{}{}
		s.record(ctx, job.Name, entry, key, job.Annotations[ImageAnnotation], failure)
	}
	s.mu.Unlock()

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

// sbomUploaded says whether a Job that completed left the SBOM that it
// was started for: an SBOM of the revision that the scanner takes.
//
// The proof is the upload itself, which the upload endpoint saw the
// scanner acknowledge. A controller that started since has not seen it,
// and asks the scanner what it has of the image, as a scan round does: the
// Job did its work when the image no longer needs a Job. Findings of an
// SBOM of a lower revision prove nothing, as the scanner had them before
// the Job: they are served until the new SBOM is scanned, and for good when
// there is no new SBOM.
//
// An error is returned when the scanner does not answer in its time, or
// its status is not known.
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
	switch reason := scannerclient.Reason(err); {
	case err == nil:
		return result.SBOMRevision >= status.SBOMRevision, nil
	case reason == scanner.ReasonSBOMNotFound:
		return false, nil
	case reason == scanner.ReasonScanPending || reason == scanner.ReasonScanFailed:
		return true, nil
	default:
		return false, err
	}
}

// readGone records the interruption of a Job that holds a place and that
// the cache does not show. A Job that the cache never showed is looked for
// on the API server first: it may have just been created.
func (s *SBOMJobs) readGone(ctx context.Context, missing missingJob) error {
	if !missing.seen {
		meta := &metav1.PartialObjectMetadata{}
		meta.SetGroupVersionKind(batchv1.SchemeGroupVersion.WithKind("Job"))
		err := s.APIReader.Get(ctx, client.ObjectKey{Namespace: s.Options.Namespace, Name: missing.name}, meta)
		if err == nil {
			return nil
		}
		if !apierrors.IsNotFound(err) {
			return fmt.Errorf("failed to get SBOM job %s: %w", missing.name, err)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.jobs[missing.name] == missing.job && !missing.job.ended {
		s.record(ctx, missing.name, missing.job, missing.job.key, missing.job.reference,
			newImageFailure(ReasonInterrupted, "the job is gone"))
	}
	return nil
}

// record records how a Job ended for its image: the upload, or a failure
// with the delay before the next Job. The Job, whose place is given when
// it still has one, keeps it. The caller holds the lock.
//
// A pull that failed at the registry is recorded for the reference that
// was pulled, and the image joins the queue again at once when it runs
// under another reference that can be pulled. Any other failure is one of
// the image, wherever it is pulled from.
func (s *SBOMJobs) record(ctx context.Context,
	name string,
	entry *sbomJob,
	key scanner.ImageKey,
	reference string,
	failure *imageFailure) {
	log := ctrl.LoggerFrom(ctx).WithValues("job", name, "image", reference, "key", key.String())

	if entry != nil {
		entry.ended = true
	}
	img := s.image(key)
	if img.job == name {
		img.job = ""
	}
	now := s.clock()

	switch {
	case failure == nil:
		img.failure = nil
		img.failures = 0
		img.retryAt = now.Add(uploadedDelay)
		clear(img.pulls)
		log.Info("SBOM job completed")
	case registryFailure(failure.Reason) && reference != "":
		pull, ok := img.pulls[reference]
		if !ok {
			pull = &pullFailure{}
			img.pulls[reference] = pull
		}
		pull.failure = failure
		pull.failures++
		delay := retryDelay(failure.Reason, pull.failures)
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
		delay := retryDelay(failure.Reason, img.failures)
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
	if job != nil && s.jobs[name] == job {
		delete(s.jobs, name)
	}
}

// release gives back the place of every Job that ended and whose pod has
// ended or is gone. Until then the pod uses the memory and the disk that
// the limit on the number of Jobs is there to bound.
func (s *SBOMJobs) release(ctx context.Context) error {
	s.mu.Lock()
	ended := make(map[string]*sbomJob)
	for name, job := range s.jobs {
		if job.ended {
			ended[name] = job
		}
	}
	s.mu.Unlock()

	for name, job := range ended {
		runs, err := s.podRuns(ctx, name)
		if err != nil {
			return err
		}
		if !runs {
			s.free(name, job)
		}
	}
	return nil
}

// podRuns says whether a pod of the Job of the given name has not ended.
// The pods are read from the cache, and from the API server when the cache
// shows none: a pod that was just created may not be in the cache yet.
func (s *SBOMJobs) podRuns(ctx context.Context, name string) (bool, error) {
	selector := []client.ListOption{
		client.InNamespace(s.Options.Namespace),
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

// dispatch starts the Jobs of the images of the queue, in their order,
// while fewer Jobs hold a place than can and the scanner can scan.
//
// The places are taken with the lock held and the Jobs are created
// without it. A Job that cannot be created because a Job of its name
// exists is read from the API server: when it is the Job of the image,
// which the cache does not show yet, it is taken as the Job that was to be
// created, with its place. Any other Job of that name is a failure of the
// image, and the images behind it get their Jobs. Any other error gives the
// places back, puts the images at the head of the queue again and is
// returned.
func (s *SBOMJobs) dispatch(ctx context.Context) error {
	log := ctrl.LoggerFrom(ctx)

	if !s.Monitor.Ready() {
		return nil
	}
	starts := s.reserve()
	if len(starts) == 0 {
		return nil
	}

	// One read of the service account and controller pod serves all these Jobs.
	pullSecrets, err := sbomJobPullSecrets(ctx, s.APIReader, s.Options.Namespace)
	if err != nil {
		s.unreserve(starts)
		return err
	}
	template, ready, err := s.Options.JobTemplate(ctx, s.APIReader)
	if err != nil {
		s.unreserve(starts)
		return err
	}
	if !ready {
		// The images wait in the queue: the round that asked for them
		// comes back for them.
		s.unreserve(starts)
		log.Info("The scanner container has not reported its image yet, no SBOM job is started")
		return nil
	}

	for i, start := range starts {
		job := newSBOMJob(s.Options, start.key, start.reference, template, pullSecrets)
		err := s.Create(ctx, job)
		switch {
		case err == nil:
			s.mu.Lock()
			start.uid = job.UID
			start.creating = false
			s.mu.Unlock()
			log.Info("SBOM job started", "job", job.Name, "image", start.reference, "key", start.key.String())
		case apierrors.IsAlreadyExists(err):
			existing, getErr := readSBOMJob(ctx, s.APIReader, s.Options.Namespace, start.key)
			switch {
			case getErr != nil:
				s.unreserve(starts[i:])
				return getErr
			case existing != nil:
				// The Job is the one of the image, which the cache does
				// not show yet: it has the place that was taken for it.
				s.mu.Lock()
				start.uid = existing.UID
				start.reference = existing.Annotations[ImageAnnotation]
				start.creating = false
				s.mu.Unlock()
				log.Info("SBOM job runs already", "job", job.Name, "image", start.reference, "key", start.key.String())
			default:
				// The Job of that name is not the one of the image: it
				// is being deleted, or something else made it.
				s.mu.Lock()
				s.record(ctx, job.Name, start, start.key, start.reference,
					newImageFailure(ReasonJobExists, "%s", err.Error()))
				s.mu.Unlock()
				s.free(job.Name, start)
			}
		default:
			s.unreserve(starts[i:])
			return fmt.Errorf("failed to create the SBOM job of %s: %w", start.reference, err)
		}
	}
	return nil
}

// readSBOMJob returns the Job for key unless it is missing, belongs to
// another image or controller, or is being deleted. Admission reads from
// the cache; adoption after AlreadyExists reads from the API server.
func readSBOMJob(ctx context.Context, reader client.Reader, namespace string, key scanner.ImageKey) (*batchv1.Job, error) {
	name := sbomJobName(key)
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
	if jobKey, err := sbomJobImageKey(job); err != nil || jobKey != key {
		return nil, nil
	}
	return job, nil
}

// reserve takes a place for every image of the queue that can get its Job
// now, in the order of the queue, and returns their reserved Jobs.
//
// An image whose last Job still holds its place, because its pod has not
// ended, waits in the queue without keeping the images behind it: its next
// Job has the name of that one.
func (s *SBOMJobs) reserve() []*sbomJob {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.clock()
	var starts []*sbomJob
	waiting := s.queue[:0]
	for i, key := range s.queue {
		img, ok := s.images[key]
		if !ok || !img.queued {
			continue
		}
		if len(s.jobs) >= s.Options.MaxJobs {
			waiting = append(waiting, s.queue[i:]...)
			break
		}
		name := sbomJobName(key)
		if _, ok := s.jobs[name]; ok {
			waiting = append(waiting, key)
			continue
		}
		reference := img.nextReference(now)
		if reference == "" {
			// Every reference waits for its delay: the image asks again.
			img.queued = false
			continue
		}

		job := &sbomJob{key: key, reference: reference, creating: true}
		s.jobs[name] = job
		img.queued = false
		img.job = name
		starts = append(starts, job)
	}
	s.queue = waiting
	return starts
}

// unreserve gives back the places of Jobs that were not created, and puts
// their images at the head of the queue again, in their order.
func (s *SBOMJobs) unreserve(starts []*sbomJob) {
	s.mu.Lock()
	defer s.mu.Unlock()

	keys := make([]scanner.ImageKey, 0, len(starts)+len(s.queue))
	for _, start := range starts {
		name := sbomJobName(start.key)
		if s.jobs[name] == start {
			delete(s.jobs, name)
		}
		img := s.image(start.key)
		if img.job == name {
			img.job = ""
		}
		img.queued = true
		keys = append(keys, start.key)
	}
	s.queue = append(keys, s.queue...)
}

// jobPod returns the pod of a Job that did not succeed, and nil when it
// is gone.
//
// The pod is read from the cache. The events of a Job and of its pod do
// not come in order, so the cache can show the Job as failed for its pod
// and the pod as still running, or not show the pod at all: the pod is
// then read from the API server, and it is gone only when the API server
// says so. A Job that failed for its own deadline has a pod that never
// ended, which is taken as the cache shows it.
func (s *SBOMJobs) jobPod(ctx context.Context, job *batchv1.Job) (*corev1.Pod, error) {
	selector := []client.ListOption{
		client.InNamespace(job.Namespace),
		client.MatchingLabels{jobNameLabel: job.Name},
	}
	// podOf returns the pod of the Job among the pods of its name. A pod
	// of an earlier Job of the same name is not the pod.
	podOf := func(pods *corev1.PodList) *corev1.Pod {
		for i := range pods.Items {
			if owner := metav1.GetControllerOf(&pods.Items[i]); owner != nil && owner.UID == job.UID {
				return &pods.Items[i]
			}
		}
		return nil
	}

	var cached corev1.PodList
	if err := s.List(ctx, &cached, selector...); err != nil {
		return nil, fmt.Errorf("failed to list the pods of SBOM job %s: %w", job.Name, err)
	}
	if pod := podOf(&cached); pod != nil && (podEnded(pod) || jobPassedDeadline(job)) {
		return pod, nil
	}

	var fresh corev1.PodList
	if err := s.APIReader.List(ctx, &fresh, selector...); err != nil {
		return nil, fmt.Errorf("failed to read the pods of SBOM job %s: %w", job.Name, err)
	}
	return podOf(&fresh), nil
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

// delete deletes a Job that ended, with its pod. A Job that is being
// deleted or that is gone is left alone. The Job is deleted by its UID, so
// that a newer Job of the same name is never the one that goes.
func (s *SBOMJobs) delete(ctx context.Context, job *batchv1.Job) error {
	if !job.DeletionTimestamp.IsZero() {
		return nil
	}
	err := s.Delete(ctx, job,
		client.PropagationPolicy(metav1.DeletePropagationBackground),
		client.Preconditions{UID: &job.UID},
	)
	if err != nil && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
		return fmt.Errorf("failed to delete SBOM job %s: %w", job.Name, err)
	}
	return nil
}
