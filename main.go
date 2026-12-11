// Command unifi-os-password-reset is a self-service password reset page for local UniFi OS users.
package main

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck())
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cfg, err := loadConfig()
	if err != nil {
		log.Error("config", "event", "config_error", "err", err.Error())
		os.Exit(2)
	}
	uc, err := NewUnifi(cfg)
	if err != nil {
		log.Error("config", "event", "unifi_client_error", "err", err.Error())
		os.Exit(2)
	}
	srv, err := NewServer(cfg, uc, NewSMTPSender(cfg), log)
	if err != nil {
		log.Error("config", "event", "server_error", "err", err.Error())
		os.Exit(2)
	}
	if len(cfg.TrustedProxies) == 0 {
		log.Warn("config", "event", "no_trusted_proxies", "hint", "X-Forwarded-For is ignored; behind a reverse proxy every client shares the proxy's rate limit")
	}
	if len(cfg.AllowedRoles) == 0 {
		log.Warn("config", "event", "no_allowed_roles", "hint", "any custom role qualifies, and custom roles can carry admin rights; set ALLOWED_ROLES")
	}
	if cfg.UnifiInsecure {
		log.Warn("config", "event", "unifi_tls_verification_disabled", "hint", "prefer UNIFI_CA_FILE")
	}
	hs := &http.Server{Addr: cfg.Listen, Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	serveErr := make(chan error, 1)
	go func() { serveErr <- hs.ListenAndServe() }()
	log.Info("start", "event", "listening", "addr", cfg.Listen)
	select {
	case err := <-serveErr:
		log.Error("server", "event", "listen_error", "err", err.Error())
		os.Exit(1)
	case <-ctx.Done():
	}
	// Order: stop accepting requests and wait for the handlers, then let the jobs finish.
	sc, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	if err := hs.Shutdown(sc); err != nil {
		log.Warn("server", "event", "shutdown_incomplete")
	}
	cancel()
	srv.Drain(10 * time.Second)
	log.Info("stop", "event", "stopped")
}

// healthcheck is for container health probes (the image has no shell or curl).
func healthcheck() int {
	_, port, err := net.SplitHostPort(getenv("LISTEN", ":8080"))
	if err != nil {
		return 1
	}
	c := http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return 1
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		return 1
	}
	return 0
}
