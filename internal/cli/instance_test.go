package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/illumio/plugger/internal/config"
	"github.com/illumio/plugger/internal/container"
	"github.com/illumio/plugger/internal/lifecycle"
	"github.com/illumio/plugger/internal/plugin"
)

// A second orchestrator on the same data directory must not start: it would
// take over the PID file and write its own view of every plugin to the store.
func TestSecondInstanceIsRefusedAndLeavesThePIDFileAlone(t *testing.T) {
	dir := t.TempDir()
	release, err := claimInstance(dir)
	if err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(dir, "plugger.pid")
	if got, _ := os.ReadFile(pidFile); string(got) != strconv.Itoa(os.Getpid()) {
		t.Fatalf("PID file holds %q, want this process", got)
	}

	if _, err := claimInstance(dir); err == nil {
		t.Fatal("a second claim on the same data directory succeeded")
	} else if !strings.Contains(err.Error(), "already running") {
		t.Fatalf("error %q does not say that plugger is already running", err)
	}
	if got, _ := os.ReadFile(pidFile); string(got) != strconv.Itoa(os.Getpid()) {
		t.Fatalf("the refused claim changed the PID file to %q", got)
	}

	release()
	if _, err := os.Stat(pidFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("PID file still there after release (err=%v)", err)
	}
	release2, err := claimInstance(dir)
	if err != nil {
		t.Fatalf("claim after release: %v", err)
	}
	release2()
}

// A PID file left behind by a process that died does not block a start.
func TestStalePIDFileDoesNotBlockAStart(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "plugger.pid"), []byte("1"), 0644); err != nil {
		t.Fatal(err)
	}
	release, err := claimInstance(dir)
	if err != nil {
		t.Fatalf("claim with a leftover PID file: %v", err)
	}
	release()
}

type listRuntime struct {
	container.Runtime
	list []container.ContainerInfo
}

func (l listRuntime) ListManaged(context.Context) ([]container.ContainerInfo, error) {
	return l.list, nil
}
func (l listRuntime) Inspect(context.Context, string) (*container.ContainerInfo, error) {
	return nil, errors.New("not needed")
}

// A container that runs while the store says stopped (the store was written by
// something that could not see the container) is recorded as running.
func TestReconcileRecordsARunningContainer(t *testing.T) {
	store := plugin.NewStore(t.TempDir())
	p := &plugin.Plugin{Name: "demo", State: plugin.StateStopped, LastError: "exceeded max restart attempts"}
	p.Manifest.Name = "demo"
	if err := store.Put(p); err != nil {
		t.Fatal(err)
	}
	deps := &lifecycle.Deps{
		Store:   store,
		Config:  &config.Config{},
		Runtime: listRuntime{list: []container.ContainerInfo{{ID: "abc123", Name: p.ContainerName(), Running: true}}},
	}

	if err := reconcileState(context.Background(), deps); err != nil {
		t.Fatal(err)
	}
	got, err := store.Get("demo")
	if err != nil {
		t.Fatal(err)
	}
	if got.State != plugin.StateRunning || got.ContainerID != "abc123" || got.LastError != "" {
		t.Fatalf("after reconcile: state=%s container=%q lastError=%q, want running/abc123/empty",
			got.State, got.ContainerID, got.LastError)
	}
}
