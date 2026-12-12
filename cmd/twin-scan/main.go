package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"twin-scan/internal/config"
	"twin-scan/internal/jobs"
	"twin-scan/internal/server"
)

func main() {
	cfg := config.Load()
	addr := net.JoinHostPort(cfg.Bind, strconv.Itoa(cfg.Port))
	key := "missing"
	if cfg.APIKey != "" {
		key = "present"
	}
	log.Printf("twin-scan listening on %s mock=%v quality_model=%s vuln_model=%s api_key=%s rust_bin=%s",
		addr, cfg.Mock, cfg.QualityModel, cfg.VulnModel, key, cfg.RustBin)

	store := jobs.New(cfg.JobDir)
	srv := &http.Server{
		Addr:              addr,
		Handler:           server.New(cfg, store).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe()
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	case <-sig:
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			log.Printf("shutdown: %v", err)
		}
	}
}
