package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/config"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/handler"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/kafka"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/observability"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/router"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/service"
)

func main() {
	cfg := config.Load()
	metrics := observability.New(prometheus.DefaultRegisterer, prometheus.DefaultGatherer)
	publisher := kafka.NewPublisher(kafka.NewLogWriter(cfg.KafkaBroker), kafka.NewDLQWriter(cfg.KafkaBroker), metrics)
	ingestion := service.New(publisher, cfg.QueueCapacity, cfg.WorkerCount)
	srv := &http.Server{
		Addr:    cfg.ListenAddr,
		Handler: router.New(handler.New(ingestion, config.MaxBodySize), metrics.Handler()),
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("starting server on %s", srv.Addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("shutting down...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	shutdownErr := srv.Shutdown(shutdownCtx)
	if err := ingestion.Shutdown(shutdownCtx); shutdownErr == nil {
		shutdownErr = err
	}
	if shutdownErr != nil {
		log.Printf("forced shutdown: %v", shutdownErr)
	}

	publisher.Close()
	log.Println("shutdown complete")
}
