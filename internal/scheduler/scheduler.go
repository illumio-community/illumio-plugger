// Package scheduler manages plugin container lifecycles according to their scheduling mode.
package scheduler

import (
	"context"

	"github.com/illumio/plugger/internal/plugin"
)

// freshPlugin returns the stored copy of p, or p itself if the store has none.
// A scheduler lives as long as the daemon, and the dashboard and the CLI change
// the stored plugin in the meantime (settings, reinstall). Schedulers therefore
// take a fresh copy before they start a container or write the plugin back:
// writing an old snapshot would undo what was saved since.
func freshPlugin(store *plugin.Store, p *plugin.Plugin) *plugin.Plugin {
	if fresh, err := store.Get(p.Name); err == nil && fresh != nil {
		return fresh
	}
	return p
}

// Scheduler manages the lifecycle of a single plugin.
type Scheduler interface {
	// Start begins scheduling the plugin.
	Start(ctx context.Context) error
	// Stop gracefully stops the scheduler and its managed container.
	Stop(ctx context.Context) error
	// Name returns the plugin name.
	Name() string
}
