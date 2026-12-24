package scheduler

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/illumio/plugger/internal/lifecycle"
	"github.com/illumio/plugger/internal/plugin"
)

// These tests cover what an operator does from the CLI or the dashboard while
// the daemon supervises a plugin. Both work on a copy read from the store.

// quiet is long enough for a scheduler that is going to (re)start a container to
// have done so: the test schedulers back off and poll within a few milliseconds.
const quiet = 200 * time.Millisecond

// startDaemon returns a running, fast-paced daemon scheduler for the demo plugin.
// tune changes its pacing before it starts.
func startDaemon(t *testing.T, tune ...func(*DaemonScheduler)) (*DaemonScheduler, *lifecycle.Deps, *fakeRuntime) {
	t.Helper()
	deps, rt, p := newDeps(t, "daemon", "")
	ds := NewDaemonScheduler(deps, p)
	ds.backoffBase = time.Millisecond
	ds.pollInterval = 2 * time.Millisecond
	for _, fn := range tune {
		fn(ds)
	}
	ctx, cancel := context.WithCancel(context.Background())
	// Wait for the watch loop to end: it writes to the store, and the store's
	// directory is removed right after this cleanup.
	t.Cleanup(func() {
		cancel()
		ds.mu.Lock()
		done := ds.done
		ds.mu.Unlock()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("the watch loop did not end")
		}
	})
	if err := ds.Start(ctx); err != nil {
		t.Fatal(err)
	}
	return ds, deps, rt
}

func stored(t *testing.T, deps *lifecycle.Deps) *plugin.Plugin {
	t.Helper()
	p, err := deps.Store.Get("demo")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// stayAt fails if the number of started containers moves away from want.
func stayAt(t *testing.T, rt *fakeRuntime, want int, when string) {
	t.Helper()
	time.Sleep(quiet)
	if got := rt.starts(); got != want {
		t.Fatalf("%s: %d containers were started, want %d", when, got, want)
	}
}

// crashIsHandled proves the newest container is supervised: when it dies, the
// scheduler starts another.
func crashIsHandled(t *testing.T, rt *fakeRuntime) {
	t.Helper()
	before := rt.starts()
	rt.exit(1)
	waitFor(t, "the crashed container to be restarted", func() bool { return rt.starts() == before+1 })
}

func TestStoppedPluginStaysStopped(t *testing.T) {
	_, deps, rt := startDaemon(t)

	if err := lifecycle.StopPlugin(context.Background(), deps, stored(t, deps)); err != nil {
		t.Fatal(err)
	}
	stayAt(t, rt, 1, "after a stop")
	if got := stored(t, deps).State; got != plugin.StateStopped {
		t.Fatalf("stored state = %s, want stopped", got)
	}

	// Started again by hand, it is supervised again.
	if err := lifecycle.StartPlugin(context.Background(), deps, stored(t, deps)); err != nil {
		t.Fatal(err)
	}
	stayAt(t, rt, 2, "after a manual start")
	crashIsHandled(t, rt)
}

func TestManualRestartStartsThePluginOnce(t *testing.T) {
	_, deps, rt := startDaemon(t)

	if err := lifecycle.RestartPlugin(context.Background(), deps, stored(t, deps)); err != nil {
		t.Fatal(err)
	}
	stayAt(t, rt, 2, "after a manual restart")
	if p := stored(t, deps); p.State != plugin.StateRunning || p.ContainerID != containerID(2) {
		t.Fatalf("stored plugin = %s %s, want running %s", p.State, p.ContainerID, containerID(2))
	}
	crashIsHandled(t, rt)
}

// The plugin is crash-looping and the scheduler is waiting to try again when the
// operator restarts it: the scheduler must not start it a second time.
func TestManualRestartDuringBackoff(t *testing.T) {
	_, deps, rt := startDaemon(t, func(ds *DaemonScheduler) { ds.backoffBase = quiet / 2 })

	rt.exit(1)
	time.Sleep(quiet / 8) // the scheduler is in its backoff now
	if err := lifecycle.RestartPlugin(context.Background(), deps, stored(t, deps)); err != nil {
		t.Fatal(err)
	}
	stayAt(t, rt, 2, "after a manual restart during the backoff")
}

func TestUninstalledPluginIsNotBroughtBack(t *testing.T) {
	ds, deps, rt := startDaemon(t)

	// Uninstall: out of the store, then the container goes.
	if err := deps.Store.Delete("demo"); err != nil {
		t.Fatal(err)
	}
	_ = rt.Stop(context.Background(), containerID(1), 0)
	stayAt(t, rt, 1, "after an uninstall")

	// Neither a daemon shutdown nor a reload writes the plugin back.
	if err := ds.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := ds.Start(context.Background()); !errors.Is(err, plugin.ErrNotFound) {
		t.Fatalf("Start of an uninstalled plugin: error = %v, want ErrNotFound", err)
	}
	if _, err := deps.Store.Get("demo"); !errors.Is(err, plugin.ErrNotFound) {
		t.Fatalf("the uninstalled plugin is back in the store (err = %v)", err)
	}
	if got := rt.starts(); got != 1 {
		t.Fatalf("%d containers were started, want 1", got)
	}
}

// A restart from outside that never delivers a container (the CLI was killed
// half-way) must not leave the plugin down for good.
func TestSchedulerTakesOverAnUnfinishedRestart(t *testing.T) {
	_, deps, rt := startDaemon(t, func(ds *DaemonScheduler) { ds.handoverTimeout = 20 * time.Millisecond })

	p := stored(t, deps)
	p.State = plugin.StateStarting
	if err := deps.Store.Put(p); err != nil {
		t.Fatal(err)
	}
	_ = rt.Stop(context.Background(), containerID(1), 0)

	waitFor(t, "the scheduler to start the plugin itself", func() bool { return rt.starts() == 2 })
	stayAt(t, rt, 2, "after the takeover")
	if got := stored(t, deps).State; got != plugin.StateRunning {
		t.Fatalf("stored state = %s, want running", got)
	}
}

// After too many failed restarts the scheduler gives up, but a plugin the
// operator then starts by hand is supervised again.
func TestManualStartAfterGivingUpIsSupervised(t *testing.T) {
	_, deps, rt := startDaemon(t, func(ds *DaemonScheduler) { ds.maxFails = 1 })

	rt.exit(1)
	waitFor(t, "the first restart", func() bool { return rt.starts() == 2 })
	rt.exit(1)
	waitFor(t, "the scheduler to give up", func() bool { return stored(t, deps).State == plugin.StateErrored })
	stayAt(t, rt, 2, "after giving up")

	if err := lifecycle.StartPlugin(context.Background(), deps, stored(t, deps)); err != nil {
		t.Fatal(err)
	}
	stayAt(t, rt, 3, "after a manual start")
	crashIsHandled(t, rt)
}

// The scheduler reads the store the moment its container ends, so whoever ends
// the container on purpose has to say so in the store first.
func TestStopAndRestartAreRecordedBeforeTheContainerEnds(t *testing.T) {
	deps, rt, p := newDeps(t, "daemon", "")
	ctx := context.Background()
	if err := lifecycle.StartPlugin(ctx, deps, p); err != nil {
		t.Fatal(err)
	}

	var atStop plugin.State
	rt.onStop = func() { atStop = stored(t, deps).State }

	if err := lifecycle.RestartPlugin(ctx, deps, stored(t, deps)); err != nil {
		t.Fatal(err)
	}
	if atStop != plugin.StateStarting {
		t.Fatalf("during a restart the store said %q when the container was stopped, want starting", atStop)
	}

	if err := lifecycle.StopPlugin(ctx, deps, stored(t, deps)); err != nil {
		t.Fatal(err)
	}
	if atStop != plugin.StateStopped {
		t.Fatalf("during a stop the store said %q when the container was stopped, want stopped", atStop)
	}
}

func TestCronSkipsAnUninstalledPlugin(t *testing.T) {
	deps, rt, p := newDeps(t, "cron", "0 0 1 1 *")
	cs := NewCronScheduler(deps, p)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := cs.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer cs.Stop(context.Background())

	if err := deps.Store.Delete("demo"); err != nil {
		t.Fatal(err)
	}
	cs.executeRun(ctx)

	if got := rt.starts(); got != 0 {
		t.Fatalf("%d containers were started for an uninstalled plugin", got)
	}
	if _, err := deps.Store.Get("demo"); !errors.Is(err, plugin.ErrNotFound) {
		t.Fatalf("the uninstalled plugin is back in the store (err = %v)", err)
	}
}

func TestEventSkipsAnUninstalledPlugin(t *testing.T) {
	deps, rt, p := newDeps(t, "event", "")
	es := NewEventScheduler(deps, p)
	if err := es.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer es.Stop(context.Background())

	if err := deps.Store.Delete("demo"); err != nil {
		t.Fatal(err)
	}
	if err := es.Trigger([]byte(`{"event_type":"test"}`)); err != nil {
		t.Fatal(err)
	}
	stayAt(t, rt, 0, "after an event for an uninstalled plugin")
}

// A container that starts and dies at once is a failed restart, however much
// time the backoffs before it took. (A timer that cleared the count 30 seconds
// after every restart once made a crash loop go on for ever.)
func TestCrashLoopGivesUp(t *testing.T) {
	_, deps, rt := startDaemon(t, func(ds *DaemonScheduler) {
		ds.maxFails = 2
		ds.backoffBase = 20 * time.Millisecond
		ds.stableAfter = time.Minute // no container in this test lives that long
	})

	for want := 2; want <= 3; want++ {
		rt.exit(1)
		waitFor(t, "a restart", func() bool { return rt.starts() == want })
	}
	rt.exit(1)
	waitFor(t, "the scheduler to give up", func() bool { return stored(t, deps).State == plugin.StateErrored })
	stayAt(t, rt, 3, "after giving up")
}

// A container that ran for the stable window was a good start: its later exit
// begins a new count.
func TestExitAfterTheStableWindowStartsANewCount(t *testing.T) {
	const stable = 30 * time.Millisecond
	_, deps, rt := startDaemon(t, func(ds *DaemonScheduler) {
		ds.maxFails = 1
		ds.stableAfter = stable
	})

	for want := 2; want <= 4; want++ {
		time.Sleep(4 * stable)
		rt.exit(1)
		waitFor(t, "a restart", func() bool { return rt.starts() == want })
	}
	if got := stored(t, deps).State; got != plugin.StateRunning {
		t.Fatalf("stored state = %s, want running: each container ran longer than the stable window", got)
	}
}

// A container that had to be restarted because its health check failed was
// not a good start just because it stayed up: an unhealthy plugin stays up.
// Restarts forced by the health check keep counting until one of them leads to
// a container that stays healthy for much longer.
func TestRepeatedHealthRestartsGiveUp(t *testing.T) {
	const stable = 20 * time.Millisecond
	ds, deps, rt := startDaemon(t, func(ds *DaemonScheduler) {
		ds.maxFails = 1
		ds.stableAfter = stable
		ds.healthStableAfter = time.Hour
	})

	time.Sleep(3 * stable) // up longer than the stable window for a crash
	ds.TriggerRestart()
	waitFor(t, "the first health restart", func() bool { return rt.starts() == 2 })
	time.Sleep(3 * stable)
	ds.TriggerRestart()
	waitFor(t, "the scheduler to give up", func() bool { return stored(t, deps).State == plugin.StateErrored })
	stayAt(t, rt, 2, "after giving up")
}

// A health restart after a long healthy stretch begins a new count.
func TestHealthRestartAfterALongHealthyStretchStartsANewCount(t *testing.T) {
	const stable = 20 * time.Millisecond
	ds, deps, rt := startDaemon(t, func(ds *DaemonScheduler) {
		ds.maxFails = 1
		ds.stableAfter = stable
		ds.healthStableAfter = 2 * stable
	})

	for want := 2; want <= 4; want++ {
		time.Sleep(6 * stable)
		ds.TriggerRestart()
		waitFor(t, "a health restart", func() bool { return rt.starts() == want })
	}
	if got := stored(t, deps).State; got != plugin.StateRunning {
		t.Fatalf("stored state = %s, want running", got)
	}
}
