package notify

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const (
	defaultHelperTimeout = 5 * time.Second
	maxQueuedHelpers     = 16
)

type helperJob struct {
	build func(ctx context.Context) *exec.Cmd
}

// helperRunner owns a bounded background worker that executes short-lived OS
// notification helpers with a hard timeout and synchronous Wait() so child
// processes are always reaped and never block callers (MG-060).
type helperRunner struct {
	timeout time.Duration
	jobs    chan helperJob
	once    sync.Once
	wg      sync.WaitGroup

	mu         sync.Mutex
	completed  int
	failed     int
	lastErr    error
	afterRunFn func(err error)
}

var defaultHelperRunner = newHelperRunner(defaultHelperTimeout, maxQueuedHelpers)

func newHelperRunner(timeout time.Duration, queueSize int) *helperRunner {
	if timeout <= 0 {
		timeout = defaultHelperTimeout
	}
	if queueSize <= 0 {
		queueSize = maxQueuedHelpers
	}
	return &helperRunner{
		timeout: timeout,
		jobs:    make(chan helperJob, queueSize),
	}
}

func (r *helperRunner) ensureStarted() {
	r.once.Do(func() {
		go r.loop()
	})
}

func (r *helperRunner) loop() {
	for job := range r.jobs {
		r.execOne(job)
		r.wg.Done()
	}
}

func (r *helperRunner) execOne(job helperJob) {
	ctx, cancel := context.WithTimeout(context.Background(), r.timeout)
	defer cancel()

	cmd := job.build(ctx)
	var err error
	if cmd != nil {
		err = cmd.Run()
	}
	r.mu.Lock()
	r.completed++
	if err != nil {
		r.failed++
		r.lastErr = err
	}
	cb := r.afterRunFn
	r.mu.Unlock()
	if cb != nil {
		cb(err)
	}
}

// Enqueue schedules a bounded OS notification helper command.
func (r *helperRunner) Enqueue(build func(ctx context.Context) *exec.Cmd) error {
	r.ensureStarted()
	r.wg.Add(1)
	select {
	case r.jobs <- helperJob{build: build}:
		return nil
	default:
		r.wg.Done()
		return errors.New("notification helper queue saturated")
	}
}

// WaitIdle waits until all currently queued helper invocations have finished and been reaped.
func (r *helperRunner) WaitIdle() {
	r.wg.Wait()
}

func sanitizeNotifyText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == 0 || (r < 0x20 && r != '\n' && r != '\t') || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
