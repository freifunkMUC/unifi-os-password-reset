// Command unifi-os-password-reset is a self-service password reset page for local UniFi OS users.
package main

import (
	"context"
	"errors"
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
	hs := &http.Server{Addr: cfg.Listen, Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		sc, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		hs.Shutdown(sc)
	}()
	log.Info("start", "event", "listening", "addr", cfg.Listen)
	if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("server", "event", "listen_error", "err", err.Error())
		os.Exit(1)
	}
	srv.Wait()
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
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return 1
	}
	return 0
}
