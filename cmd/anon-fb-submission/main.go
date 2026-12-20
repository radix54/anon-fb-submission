// Command anon-fb-submission takes anonymous feedback without credentials
// (server steps 1 to 7). It reads k_M, then serves HTTP on ADDR. It owns no
// schema: tally-worker creates the submissions tables and grants it INSERT on
// staging. It logs only its start and a fatal error, never a request.
package main

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/radix54/anon-fb-service/db"
	"github.com/radix54/anon-fb-service/httpx"
	"github.com/radix54/anon-fb-service/logx"
	"github.com/radix54/anon-fb-service/secret"
	"github.com/radix54/anon-fb-submission/internal/api"
	"github.com/radix54/anon-fb-submission/internal/config"
	"github.com/radix54/anon-fb-submission/internal/store"
	"github.com/radix54/crypto-envelope/wrap"
)

func main() {
	slog.SetDefault(logx.New(os.Stdout, "addr", "err"))
	if err := run(); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

// run starts the service and returns when it stops.
func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	kM, err := secret.ReadKey(cfg.KMFile, wrap.KeySize)
	if err != nil {
		return err
	}
	defer clear(kM)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pool, err := db.Open(ctx, cfg.DB)
	if err != nil {
		return err
	}
	defer pool.Close()

	mux := http.NewServeMux()
	api.Register(mux, store.New(pool), kM, cfg.SubmitMaxBytes)
	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return err
	}
	slog.Info("listening", "addr", cfg.Addr)
	// No error log: net/http's own messages name the client's address.
	return httpx.Serve(ctx, ln, mux, nil)
}
