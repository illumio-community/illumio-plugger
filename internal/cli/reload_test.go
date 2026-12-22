package cli

import (
	"context"
	"testing"

	"github.com/illumio/plugger/internal/scheduler"
)

// recordingScheduler remembers the context it was last started with.
type recordingScheduler struct {
	name    string
	stopped bool
	started context.Context
}

func (r *recordingScheduler) Name() string { return r.name }

func (r *recordingScheduler) Stop(context.Context) error {
	r.stopped = true
	return nil
}

func (r *recordingScheduler) Start(ctx context.Context) error {
	r.started = ctx
	return nil
}

// A scheduler keeps the context it is started with for crash restarts, cron
// runs and event runs. After a reload that context must still be alive, and
// must end only when the daemon's does.
func TestRestartSchedulersStartsOnTheDaemonContext(t *testing.T) {
	daemonCtx, shutdown := context.WithCancel(context.Background())
	defer shutdown()

	a, b := &recordingScheduler{name: "a"}, &recordingScheduler{name: "b"}
	restarted := restartSchedulers(daemonCtx, map[string]scheduler.Scheduler{"a": a, "b": b})

	if restarted != 2 {
		t.Fatalf("restarted %d schedulers, want 2", restarted)
	}
	for _, s := range []*recordingScheduler{a, b} {
		if !s.stopped || s.started == nil {
			t.Fatalf("scheduler %s: stopped=%v started=%v", s.name, s.stopped, s.started != nil)
		}
		if err := s.started.Err(); err != nil {
			t.Fatalf("scheduler %s runs on a context that ended with the reload: %v", s.name, err)
		}
	}

	shutdown()
	for _, s := range []*recordingScheduler{a, b} {
		if s.started.Err() == nil {
			t.Fatalf("scheduler %s does not stop when the daemon shuts down", s.name)
		}
	}
}
