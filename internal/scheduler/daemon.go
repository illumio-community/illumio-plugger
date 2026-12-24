package scheduler

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/illumio/plugger/internal/lifecycle"
	"github.com/illumio/plugger/internal/plugin"
)

// DaemonScheduler runs a plugin continuously and auto-restarts on crash
// with exponential backoff.
type DaemonScheduler struct {
	deps   *lifecycle.Deps
	plugin *plugin.Plugin

	mu                sync.Mutex
	cancel            context.CancelFunc
	done              chan struct{}
	consecutiveFails  int
	totalRestarts     int // lifetime count of (re)starts after the first, for metrics
	maxFails          int
	backoffBase       time.Duration
	backoffCap        time.Duration
	restartCh         chan struct{} // signals a forced restart (from health check)
	pollInterval      time.Duration // how often the store is read while someone else has the plugin
	handoverTimeout   time.Duration // how long a restart from outside may take before the scheduler takes over
	stableAfter       time.Duration // a container that ran this long was a good start: its exit begins a new count
	healthStableAfter time.Duration // the same for a restart forced by the health check, where staying up proves little
	startedAt         time.Time     // when the container being watched was started
}

// NewDaemonScheduler creates a scheduler for a daemon-mode plugin.
func NewDaemonScheduler(deps *lifecycle.Deps, p *plugin.Plugin) *DaemonScheduler {
	return &DaemonScheduler{
		deps:        deps,
		plugin:      p,
		done:        make(chan struct{}),
		restartCh:   make(chan struct{}, 1),
		maxFails:    5,
		backoffBase: 1 * time.Second,
		backoffCap:  5 * time.Minute,

		pollInterval:    time.Second,
		handoverTimeout: 3 * time.Minute,
		stableAfter:     30 * time.Second,

		healthStableAfter: 10 * time.Minute,
	}
}

func (d *DaemonScheduler) Name() string { return d.plugin.Name }

// RestartCount returns how many times the daemon has (re)started the container
// after its initial launch — i.e. crash/health restarts. Safe for concurrent
// reads from the dashboard metrics collector.
func (d *DaemonScheduler) RestartCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.totalRestarts
}

// Plugin returns the plugin the scheduler currently manages. reloadFromStore
// swaps in a fresh copy, so callers must not hold on to an earlier pointer.
func (d *DaemonScheduler) Plugin() *plugin.Plugin {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.plugin
}

// reloadFromStore refreshes the scheduler's plugin snapshot from the store so
// that external changes (CLI upgrade, dashboard reinstall) are picked up on the
// next (re)start. Runtime fields like ContainerID are re-derived by StartPlugin.
// It reports false when the plugin has been uninstalled: the snapshot must then
// not be started or written back, which would install the plugin again.
func (d *DaemonScheduler) reloadFromStore() bool {
	fresh, err := d.deps.Store.Get(d.plugin.Name)
	if errors.Is(err, plugin.ErrNotFound) {
		return false
	}
	if err == nil && fresh != nil {
		d.mu.Lock()
		d.plugin = fresh
		d.mu.Unlock()
	}
	return true
}

// Start launches the plugin and watches for crashes.
func (d *DaemonScheduler) Start(ctx context.Context) error {
	ctx, d.cancel = context.WithCancel(ctx)

	// Fresh done channel per Start. A reload is Stop (which closes done) followed
	// by Start, so reusing the constructor's channel would make this run's
	// watchLoop close an already-closed channel on exit ("close of closed
	// channel" panic). Each Start/watchLoop lifecycle owns its own channel.
	d.mu.Lock()
	d.done = make(chan struct{})
	d.mu.Unlock()

	// A restart requested before this start is served by the start itself.
	select {
	case <-d.restartCh:
	default:
	}

	// Pick up any manifest changes made while the daemon was down.
	if !d.reloadFromStore() {
		d.cancel()
		close(d.done) // no watch loop runs for this start
		return fmt.Errorf("plugin %q: %w", d.plugin.Name, plugin.ErrNotFound)
	}

	// Initial start
	if err := lifecycle.StartPlugin(ctx, d.deps, d.plugin); err != nil {
		slog.Error("failed to start daemon plugin", "plugin", d.plugin.Name, "error", err)
		d.plugin.State = plugin.StateErrored
		d.plugin.LastError = err.Error()
		d.deps.Store.Put(d.plugin)
		// Don't return error — let the watch loop retry
	} else {
		d.markStarted()
	}

	go d.watchLoop(ctx)
	return nil
}

// Stop gracefully stops the daemon.
func (d *DaemonScheduler) Stop(ctx context.Context) error {
	if d.cancel != nil {
		d.cancel()
	}
	d.mu.Lock()
	done := d.done
	d.mu.Unlock()
	// Wait for watch loop to exit (with timeout)
	select {
	case <-done:
	case <-time.After(35 * time.Second):
		slog.Warn("daemon scheduler stop timed out", "plugin", d.plugin.Name)
	}
	// StopPlugin writes the plugin back: take the stored copy first, or settings
	// saved from the dashboard since the last (re)start would be lost.
	if !d.reloadFromStore() {
		return nil // uninstalled: its container is gone, and nothing is written back
	}
	return lifecycle.StopPlugin(ctx, d.deps, d.plugin)
}

// TriggerRestart forces a restart (called by health checker on failure).
func (d *DaemonScheduler) TriggerRestart() {
	select {
	case d.restartCh <- struct{}{}:
	default:
	}
}

func (d *DaemonScheduler) watchLoop(ctx context.Context) {
	d.mu.Lock()
	done := d.done
	d.mu.Unlock()
	defer close(done)

	for {
		// Wait for container exit or forced restart
		watched := d.plugin.ContainerID
		forced := false
		var exitCode *int
		if watched != "" {
			waitCh, err := d.deps.Runtime.Wait(ctx, watched)
			if err == nil {
				select {
				case <-ctx.Done():
					return
				case result := <-waitCh:
					if ctx.Err() != nil {
						return
					}
					code := int(result.StatusCode)
					exitCode = &code
					if result.Err != nil {
						slog.Warn("container wait error", "plugin", d.plugin.Name, "error", result.Err)
					}
				case <-d.restartCh:
					forced = true
					slog.Info("forced restart requested", "plugin", d.plugin.Name)
					// Reload first so StopPlugin persists the current manifest
					// (e.g. after a reinstall) instead of our stale snapshot.
					if !d.reloadFromStore() {
						return
					}
					_ = lifecycle.StopPlugin(ctx, d.deps, d.plugin)
				}
			}
		}

		if ctx.Err() != nil {
			return
		}

		if !forced {
			// The container ended. Somebody may have meant it to.
			switch d.afterExit(ctx, watched, false) {
			case exitAdopted:
				continue
			case exitDone:
				return
			}
			if exitCode != nil {
				d.plugin.LastExitCode = exitCode
				slog.Warn("daemon container exited", "plugin", d.plugin.Name, "exitCode", *exitCode)
			}
		}

		d.mu.Lock()
		// An unhealthy plugin stays up, so for a restart the health check
		// forced, running for a while says less: ask for a longer stretch.
		stableAfter := d.stableAfter
		if forced {
			stableAfter = d.healthStableAfter
		}
		if !d.startedAt.IsZero() && time.Since(d.startedAt) >= stableAfter && d.consecutiveFails > 0 {
			slog.Info("daemon was stable, reset backoff", "plugin", d.plugin.Name)
			d.consecutiveFails = 0
		}
		d.consecutiveFails++
		fails := d.consecutiveFails
		d.mu.Unlock()

		if fails > d.maxFails {
			slog.Error("daemon exceeded max restart attempts", "plugin", d.plugin.Name, "attempts", fails)
			if !d.reloadFromStore() {
				return
			}
			d.plugin.State = plugin.StateErrored
			d.plugin.LastError = "exceeded max restart attempts"
			d.deps.Store.Put(d.plugin)
			// No more attempts, but stay around: a plugin that someone starts
			// by hand later is supervised again.
			if d.afterExit(ctx, watched, true) == exitDone {
				return
			}
			continue
		}

		// Exponential backoff
		backoff := d.backoffBase
		for i := 1; i < fails; i++ {
			backoff *= 2
			if backoff > d.backoffCap {
				backoff = d.backoffCap
				break
			}
		}

		slog.Info("restarting daemon", "plugin", d.plugin.Name, "attempt", fails, "backoff", backoff)

		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}

		if !forced {
			// The backoff can be minutes: the plugin may have been stopped,
			// restarted or uninstalled by hand in the meantime.
			switch d.afterExit(ctx, watched, false) {
			case exitAdopted:
				continue
			case exitDone:
				return
			}
		}

		// Pick up any manifest/image changes (e.g. a reinstall) before restart.
		if !d.reloadFromStore() {
			slog.Info("plugin was uninstalled, supervision ends", "plugin", d.plugin.Name)
			return
		}

		if err := lifecycle.StartPlugin(ctx, d.deps, d.plugin); err != nil {
			slog.Error("restart failed", "plugin", d.plugin.Name, "error", err)
			d.plugin.LastError = err.Error()
			d.deps.Store.Put(d.plugin)
			continue
		}

		d.mu.Lock()
		d.totalRestarts++
		d.mu.Unlock()
		d.markStarted()
	}
}

// markStarted notes when the watched container came up. Whether a restart was
// a good one is judged when that container ends: only one that ran for
// stableAfter clears the failure count. A timer would clear it for a container
// that died long before, and a crash loop would never be given up on.
func (d *DaemonScheduler) markStarted() {
	d.mu.Lock()
	d.startedAt = time.Now()
	d.mu.Unlock()
}

// exitVerdict is what the end of the watched container turned out to be.
type exitVerdict int

const (
	exitCrashed exitVerdict = iota // nobody meant it: restart with backoff
	exitAdopted                    // someone started a new container, and the scheduler now watches that one
	exitDone                       // nothing left to supervise: uninstalled, or the daemon is stopping
)

// afterExit tells a crash from something done on purpose. The CLI and the
// dashboard stop, restart and uninstall plugins without going through the
// scheduler (the CLI is another process), but they record it in the store
// before they touch the container. So when the container ends, the store says
// why:
//
//   - stopped: leave it down until someone starts it, then watch that container
//   - starting: someone is restarting it, wait for their container
//   - no longer in the store: uninstalled
//   - anything else: a crash
//
// watched is the container that ended. gaveUp is set after too many failed
// restarts: then only a start from outside brings the scheduler back.
func (d *DaemonScheduler) afterExit(ctx context.Context, watched string, gaveUp bool) exitVerdict {
	name := d.plugin.Name
	waiting := gaveUp
	var restartSeen time.Time

	for {
		fresh, err := d.deps.Store.Get(name)
		switch {
		case errors.Is(err, plugin.ErrNotFound):
			slog.Info("plugin was uninstalled, supervision ends", "plugin", name)
			return exitDone

		case err != nil:
			if !waiting {
				return exitCrashed
			}

		case fresh.State == plugin.StateRunning && fresh.ContainerID != "" && fresh.ContainerID != watched:
			d.mu.Lock()
			d.plugin = fresh
			d.consecutiveFails = 0
			d.startedAt = time.Now()
			d.mu.Unlock()
			slog.Info("watching the container started from the CLI or dashboard", "plugin", name)
			return exitAdopted

		case fresh.State == plugin.StateStopped:
			if !waiting {
				slog.Info("plugin was stopped on purpose, leaving it stopped", "plugin", name)
				waiting = true
			}
			restartSeen = time.Time{}
			// The health check asks for this copy: it has no container to check.
			d.mu.Lock()
			d.plugin = fresh
			d.mu.Unlock()

		case fresh.State == plugin.StateStarting:
			if restartSeen.IsZero() {
				restartSeen = time.Now()
				slog.Info("plugin is being restarted from the CLI or dashboard, waiting for its container", "plugin", name)
			} else if time.Since(restartSeen) > d.handoverTimeout {
				// Whoever began the restart is gone. Say so in the store, or
				// the next look at it would wait for them again.
				slog.Warn("restart from the CLI or dashboard did not finish, taking over", "plugin", name)
				fresh.State = plugin.StateErrored
				fresh.LastError = "restart did not finish"
				d.deps.Store.Put(fresh)
				d.mu.Lock()
				d.consecutiveFails = 0
				d.mu.Unlock()
				return exitCrashed
			}

		case !waiting:
			return exitCrashed
		}

		select {
		case <-ctx.Done():
			return exitDone
		case <-d.restartCh:
			// A health-check restart means nothing while the plugin is down on purpose.
		case <-time.After(d.pollInterval):
		}
	}
}
