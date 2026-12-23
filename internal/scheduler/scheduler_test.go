package scheduler

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/illumio/plugger/internal/config"
	ct "github.com/illumio/plugger/internal/container"
	"github.com/illumio/plugger/internal/lifecycle"
	"github.com/illumio/plugger/internal/plugin"
)

// fakeRuntime keeps containers in memory. A container "runs" until it is
// stopped, or until the test makes it exit.
type fakeRuntime struct {
	mu      sync.Mutex
	nextID  int
	created []ct.CreateOpts
	exits   map[string]chan ct.WaitResult
	byName  map[string]string // container name -> the container that holds it
	ended   map[string]bool
	onStop  func() // called when a running container is about to be stopped
}

// containerID is as long as a real one: the lifecycle code logs a 12-character prefix.
func containerID(n int) string { return fmt.Sprintf("container-%06d", n) }

func newFakeRuntime() *fakeRuntime {
	return &fakeRuntime{
		exits:  make(map[string]chan ct.WaitResult),
		byName: make(map[string]string),
		ended:  make(map[string]bool),
	}
}

func (f *fakeRuntime) Create(_ context.Context, opts ct.CreateOpts) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	id := containerID(f.nextID)
	f.created = append(f.created, opts)
	f.exits[id] = make(chan ct.WaitResult, 1)
	f.byName[opts.Name] = id
	return id, nil
}

func (f *fakeRuntime) Wait(ctx context.Context, id string) (<-chan ct.WaitResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	ch, ok := f.exits[id]
	if !ok {
		return nil, fmt.Errorf("no such container %s", id)
	}
	if f.ended[id] && len(ch) == 0 {
		// Its exit was already collected: like Docker, answer at once.
		ch = make(chan ct.WaitResult, 1)
		ch <- ct.WaitResult{StatusCode: 137}
	}
	return ch, nil
}

// Stop ends a running container, given by ID or by name, as docker stop does.
func (f *fakeRuntime) Stop(_ context.Context, ref string, _ time.Duration) error {
	f.mu.Lock()
	id := ref
	if named, ok := f.byName[ref]; ok {
		id = named
	}
	ch, ok := f.exits[id]
	running := ok && !f.ended[id]
	hook := f.onStop
	f.mu.Unlock()
	if !running {
		return nil
	}
	if hook != nil {
		hook()
	}
	f.mu.Lock()
	f.ended[id] = true
	f.mu.Unlock()
	ch <- ct.WaitResult{StatusCode: 137}
	return nil
}

// exit makes the newest container exit, as a crash would.
func (f *fakeRuntime) exit(code int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := containerID(f.nextID)
	f.ended[id] = true
	f.exits[id] <- ct.WaitResult{StatusCode: code}
}

func (f *fakeRuntime) starts() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.created)
}

// lastEnv returns the value of one variable in the newest container.
func (f *fakeRuntime) lastEnv(name string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.created) == 0 {
		return ""
	}
	value := ""
	for _, kv := range f.created[len(f.created)-1].Env {
		if v, ok := strings.CutPrefix(kv, name+"="); ok {
			value = v // later entries win, as in a container
		}
	}
	return value
}

func (f *fakeRuntime) Pull(context.Context, string) error                { return nil }
func (f *fakeRuntime) Start(ctx context.Context, _ string) error         { return ctx.Err() }
func (f *fakeRuntime) Remove(context.Context, string) error              { return nil }
func (f *fakeRuntime) EnsureNetwork(ctx context.Context, _ string) error { return ctx.Err() }
func (f *fakeRuntime) Inspect(_ context.Context, id string) (*ct.ContainerInfo, error) {
	return &ct.ContainerInfo{ID: id, Running: true}, nil
}
func (f *fakeRuntime) Logs(context.Context, string, ct.LogOpts) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader("")), nil
}
func (f *fakeRuntime) ListManaged(context.Context) ([]ct.ContainerInfo, error) { return nil, nil }
func (f *fakeRuntime) CopyFromImage(context.Context, string, string) ([]byte, error) {
	return nil, nil
}
func (f *fakeRuntime) ImageDigest(context.Context, string) (string, error) { return "", nil }
func (f *fakeRuntime) Stats(context.Context, string) (*ct.ContainerStats, error) {
	return &ct.ContainerStats{}, nil
}

// newDeps returns deps on a temporary data dir with one installed plugin.
func newDeps(t *testing.T, mode, cronExpr string) (*lifecycle.Deps, *fakeRuntime, *plugin.Plugin) {
	t.Helper()
	dir := t.TempDir()
	cfg := &config.Config{}
	cfg.Plugger.DataDir = dir
	cfg.Plugger.Network = "test-net"
	rt := newFakeRuntime()
	deps := &lifecycle.Deps{Store: plugin.NewStore(dir), Runtime: rt, Config: cfg}

	p := &plugin.Plugin{Name: "demo", Enabled: true, State: plugin.StateInstalled}
	p.Manifest.Name = "demo"
	p.Manifest.Image = "demo:latest"
	p.Manifest.Schedule.Mode = mode
	p.Manifest.Schedule.Cron = cronExpr
	if err := deps.Store.Put(p); err != nil {
		t.Fatal(err)
	}
	return deps, rt, p
}

// saveSetting stores one setting the way the dashboard does: on a copy read
// from the store, while the scheduler holds its own, older copy.
func saveSetting(t *testing.T, deps *lifecycle.Deps, key, value string) {
	t.Helper()
	p, err := deps.Store.Get("demo")
	if err != nil {
		t.Fatal(err)
	}
	if p.EnvOverrides == nil {
		p.EnvOverrides = make(map[string]string)
	}
	p.EnvOverrides[key] = value
	if err := deps.Store.Put(p); err != nil {
		t.Fatal(err)
	}
}

func storedSetting(t *testing.T, deps *lifecycle.Deps, key string) string {
	t.Helper()
	p, err := deps.Store.Get("demo")
	if err != nil {
		t.Fatal(err)
	}
	return p.EnvOverrides[key]
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A reload is Stop followed by Start. Settings saved from the dashboard since
// the scheduler started must survive it and reach the new container.
func TestDaemonStopKeepsSettingsSavedSinceStart(t *testing.T) {
	deps, rt, p := newDeps(t, "daemon", "")
	ds := NewDaemonScheduler(deps, p)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ds.Start(ctx); err != nil {
		t.Fatal(err)
	}

	saveSetting(t, deps, "SCOPE_LABELS", "*")

	if err := ds.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := storedSetting(t, deps, "SCOPE_LABELS"); got != "*" {
		t.Fatalf("after Stop the stored setting is %q, want %q", got, "*")
	}

	if err := ds.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer ds.Stop(context.Background())
	if got := rt.lastEnv("SCOPE_LABELS"); got != "*" {
		t.Fatalf("restarted container has SCOPE_LABELS=%q, want %q", got, "*")
	}
}

// The scheduler keeps supervising after the context of whoever stopped it for a
// reload has ended: a crash still leads to a restart.
func TestDaemonRestartsCrashedContainerAfterReload(t *testing.T) {
	deps, rt, p := newDeps(t, "daemon", "")
	ds := NewDaemonScheduler(deps, p)
	ds.backoffBase = time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ds.Start(ctx); err != nil {
		t.Fatal(err)
	}

	stopCtx, stopCancel := context.WithCancel(context.Background())
	if err := ds.Stop(stopCtx); err != nil {
		t.Fatal(err)
	}
	if err := ds.Start(ctx); err != nil {
		t.Fatal(err)
	}
	stopCancel()
	defer ds.Stop(context.Background())

	before := rt.starts()
	rt.exit(1)
	waitFor(t, "the crashed container to be restarted", func() bool { return rt.starts() > before })
}

// A cron run uses the settings as they are stored when it fires, and writing its
// outcome back does not undo them.
func TestCronRunUsesAndKeepsSavedSettings(t *testing.T) {
	deps, rt, p := newDeps(t, "cron", "0 0 1 1 *")
	cs := NewCronScheduler(deps, p)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := cs.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer cs.Stop(context.Background())

	saveSetting(t, deps, "WARN_DAYS", "45")

	done := make(chan struct{})
	go func() {
		cs.executeRun(ctx)
		close(done)
	}()
	waitFor(t, "the cron container to start", func() bool { return rt.starts() == 1 })
	saveSetting(t, deps, "SAVED_DURING_RUN", "yes")
	rt.exit(0)
	<-done

	if got := rt.lastEnv("WARN_DAYS"); got != "45" {
		t.Fatalf("cron container has WARN_DAYS=%q, want %q", got, "45")
	}
	for key, want := range map[string]string{"WARN_DAYS": "45", "SAVED_DURING_RUN": "yes"} {
		if got := storedSetting(t, deps, key); got != want {
			t.Fatalf("after the run the stored %s is %q, want %q", key, got, want)
		}
	}
	stored, _ := deps.Store.Get("demo")
	if stored.State != plugin.StateInstalled || stored.LastExitCode == nil || *stored.LastExitCode != 0 {
		t.Fatalf("run outcome not recorded: state=%s exit=%v", stored.State, stored.LastExitCode)
	}
}

// An event run uses the settings as they are stored when the event arrives.
func TestEventRunUsesSavedSettings(t *testing.T) {
	deps, rt, p := newDeps(t, "event", "")
	es := NewEventScheduler(deps, p)
	if err := es.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer es.Stop(context.Background())

	saveSetting(t, deps, "TARGET", "after-start")

	if err := es.Trigger([]byte(`{"event_type":"test"}`)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the event container to start", func() bool { return rt.starts() == 1 })
	if got := rt.lastEnv("TARGET"); got != "after-start" {
		t.Fatalf("event container has TARGET=%q, want %q", got, "after-start")
	}
	rt.exit(0)
}
