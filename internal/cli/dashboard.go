package cli

import (
	"fmt"
	"log/slog"
	"net/http"

	"github.com/illumio/plugger/internal/config"
	"github.com/illumio/plugger/internal/dashboard"
	"github.com/spf13/cobra"
)

func newDashboardCmd() *cobra.Command {
	var addr string

	cmd := &cobra.Command{
		Use:   "dashboard",
		Short: "Start the web dashboard for managing plugins",
		RunE: func(cmd *cobra.Command, args []string) error {
			handler := dashboard.NewHandler(app.Store, app.Runtime, app.Config, app.Logger)
			handler.SetConfigPath(config.Path(cfgFile))
			mux := handler.WrappedRoutes()

			certFile, keyFile := resolveTLSCerts(app.Config)
			if certFile != "" && keyFile != "" {
				slog.Info("starting dashboard with TLS", "addr", addr)
				fmt.Printf("Plugger Dashboard: https://%s\n", addr)
				return serveDashboardTLS(addr, certFile, keyFile, mux)
			}

			slog.Warn("starting dashboard WITHOUT TLS", "addr", addr)
			fmt.Printf("Plugger Dashboard: http://%s (no TLS)\n", addr)
			return http.ListenAndServe(addr, mux)
		},
	}

	cmd.Flags().StringVar(&addr, "addr", "localhost:8800", "listen address (host:port)")
	return cmd
}
