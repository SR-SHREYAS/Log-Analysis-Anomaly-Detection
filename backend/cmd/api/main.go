package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/config"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/database"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/handler"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/repository"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/router"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/service"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/webmorph"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context) error {
	cfg, err := config.LoadAPI()
	if err != nil {
		return err
	}
	frontend, err := os.OpenRoot(cfg.FrontendDir)
	if err != nil && !os.IsNotExist(err) {
		return errors.New("could not open the dashboard frontend directory")
	}
	if frontend != nil {
		defer frontend.Close()
	}
	db, err := database.OpenOracle(ctx, cfg.Oracle)
	if err != nil {
		return err
	}
	defer db.Close()

	checkReady := func(ctx context.Context) error { return database.CheckReady(ctx, db) }
	dashboard := service.NewDashboard(repository.NewDashboard(db), checkReady, cfg.Oracle.QueryTimeout)
	hasher, err := auth.NewPasswordHasher(cfg.Auth.HashMaxConcurrency)
	if err != nil {
		return err
	}
	authentication := service.NewAuth(repository.NewAuth(db), hasher, cfg.Oracle.QueryTimeout,
		cfg.Auth.SessionTTL, cfg.Auth.SessionTouchInterval)
	organizations := service.NewOrganizations(repository.NewOrganizations(db), cfg.Oracle.QueryTimeout)
	telemetry := service.NewTelemetry(repository.NewTelemetry(db), cfg.Oracle.QueryTimeout, os.Getenv("LOG_CURSOR_SECRET"))
	webCfg, err := config.LoadWebmorph()
	if err != nil {
		return err
	}
	var provider *webmorph.Ollama
	if webCfg.OllamaEnabled {
		provider = webmorph.NewOllama(webCfg.OllamaHost, webCfg.IntentModel, webCfg.IntentTimeout)
	}
	interpreter := webmorph.NewInterpreter(provider)
	registry, err := webmorph.NewRegistry()
	if err != nil {
		return err
	}
	server := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           router.NewDashboard(handler.NewDashboard(dashboard), frontend, authentication, cfg.Auth, organizations, router.TelemetryRoutes(handler.NewTelemetry(telemetry)), router.WebmorphRoutes(handler.NewWebmorph(interpreter, telemetry, registry, webmorph.NewComposer(registry, webCfg.TabletColumns), organizations))),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		return fmt.Errorf("listen for dashboard requests: %w", err)
	}
	log.Printf("dashboard listening on %s", listener.Addr())
	return serve(ctx, server, listener)
}

func serve(ctx context.Context, server *http.Server, listener net.Listener) error {
	done := make(chan error, 1)
	go func() {
		done <- server.Serve(listener)
	}()

	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			server.Close()
			return fmt.Errorf("shut down dashboard server: %w", err)
		}
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}
