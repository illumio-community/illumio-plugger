package cli

import (
	"context"
	"fmt"
	"io"
	"maps"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/illumio/plugger/internal/lifecycle"
	"github.com/illumio/plugger/internal/plugin"
	"github.com/spf13/cobra"
)

func newConfigCmd() *cobra.Command {
	var unset []string
	var restart bool

	cmd := &cobra.Command{
		Use:   "config <plugin> [KEY=VALUE ...]",
		Short: "Show or change the settings of an installed plugin",
		Long: `Show the settings of an installed plugin, or change them.

  plugger config pqc-scout                          # list the settings
  plugger config pqc-scout SCOPE_LABELS='env=prod'  # change one or more
  plugger config pqc-scout --unset SCOPE_LABELS     # back to the default
  plugger config pqc-scout PROBE_RATE=5 --restart   # change and apply now

A running plugin keeps its old settings until it is restarted: pass --restart,
or run "plugger restart <plugin>" later. Cron and event plugins use the new
settings on their next run.

A value given on the command line ends up in your shell history. For a secret,
read it from a file or a variable, for example TOKEN="$(cat token.txt)".`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			out := cmd.OutOrStdout()

			p, err := app.Store.Get(name)
			if err != nil {
				return err
			}

			if len(args) == 1 && len(unset) == 0 {
				if restart {
					return fmt.Errorf("--restart needs a setting to change (to only restart, use: plugger restart %s)", name)
				}
				return printSettings(out, p)
			}

			set, err := parseSettingArgs(args[1:])
			if err != nil {
				return err
			}
			before := maps.Clone(p.EnvOverrides)
			changes, err := p.ChangeSettings(set, unset)
			if err != nil {
				return err
			}
			modified := !maps.Equal(before, p.EnvOverrides)
			if modified {
				if err := app.Store.Put(p); err != nil {
					return fmt.Errorf("saving settings: %w", err)
				}
			}
			for _, c := range changes {
				fmt.Fprintln(out, describeChange(c))
			}

			daemon := p.Manifest.Schedule.Mode == "daemon"
			running := p.State == plugin.StateRunning
			switch {
			case !modified && !restart:
				// Nothing new to apply.
			case !daemon:
				fmt.Fprintf(out, "%s uses the settings on its next run.\n", name)
			case !running:
				fmt.Fprintf(out, "%s is not running; it uses the settings when it starts.\n", name)
			case !restart:
				fmt.Fprintf(out, "%s is running with its old settings. To apply: plugger restart %s\n", name, name)
			default:
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
				defer cancel()
				deps := &lifecycle.Deps{Store: app.Store, Runtime: app.Runtime, Config: app.Config}
				if err := lifecycle.RestartPlugin(ctx, deps, p); err != nil {
					return fmt.Errorf("settings saved, but the restart failed: %w", err)
				}
				fmt.Fprintf(out, "Restarted %s with the new settings.\n", name)
			}
			return nil
		},
	}

	cmd.Flags().StringArrayVar(&unset, "unset", nil, "put a setting back to its default (repeatable)")
	cmd.Flags().BoolVar(&restart, "restart", false, "restart the plugin afterwards if it is running")
	return cmd
}

// parseSettingArgs turns KEY=VALUE arguments into a map. Unlike the install
// flag it refuses what it cannot read: a typo must not pass silently.
func parseSettingArgs(args []string) (map[string]string, error) {
	set := make(map[string]string, len(args))
	for _, arg := range args {
		key, value, ok := strings.Cut(arg, "=")
		if !ok || key == "" {
			return nil, fmt.Errorf("expected KEY=VALUE, got %q", arg)
		}
		if _, twice := set[key]; twice {
			return nil, fmt.Errorf("%s is given twice", key)
		}
		set[key] = value
	}
	return set, nil
}

func printSettings(out io.Writer, p *plugin.Plugin) error {
	settings := p.Settings()
	declared := make(map[string]bool, len(settings))
	for _, s := range settings {
		declared[s.Name] = true
	}
	var extra []string
	for k := range p.EnvOverrides {
		if !declared[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(extra)

	if len(settings) == 0 && len(extra) == 0 {
		fmt.Fprintf(out, "%s has no settings.\n", p.Name)
		return nil
	}

	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tVALUE\tSOURCE")
	for _, s := range settings {
		value, overridden := p.SettingValue(s)
		source := "default"
		if overridden {
			source = "set"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", s.Name, displayValue(value, s.Secret()), source)
	}
	for _, k := range extra {
		// Not declared by the plugin, so nothing says whether it is a secret.
		fmt.Fprintf(w, "%s\t%s\t%s\n", k, displayValue(p.EnvOverrides[k], true), "set (extra variable)")
	}
	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(out, "\nChange: plugger config %s NAME=VALUE [--restart]    Descriptions: plugger status %s\n", p.Name, p.Name)
	return nil
}

func describeChange(c plugin.SettingChange) string {
	// A name the plugin does not declare may hold anything: do not echo it.
	secret := c.Secret || !c.Declared
	line := fmt.Sprintf("%s: %s -> %s", c.Name, displayValue(c.Old, secret), displayValue(c.New, secret))
	if c.Old == c.New {
		line = fmt.Sprintf("%s: already %s", c.Name, displayValue(c.New, secret))
	}
	if c.Default {
		line += " (default)"
	}
	if !c.Declared && !c.Default {
		line += " (not a setting of this plugin; passed to the container as an extra variable)"
	}
	return line
}

func displayValue(value string, secret bool) string {
	switch {
	case value == "":
		return "(empty)"
	case secret:
		return "***"
	}
	return value
}
