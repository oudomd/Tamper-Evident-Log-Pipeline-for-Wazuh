// Command receiver accepts signed batches and stores them in a durable JSONL
// archive. Wazuh Logcollector can monitor this archive on the SIEM host.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sherlocked/tamper-evident-log-pipeline/internal/receiver"
)

func main() {
	listen := flag.String("listen", ":8080", "HTTP listen address")
	archivePath := flag.String("archive-file", "/var/log/tamperlog/batches.jsonl", "Durable batch archive")
	token := flag.String("token", "", "Optional bearer token (or RECEIVER_TOKEN)")
	tlsCert := flag.String("tls-cert", "", "TLS certificate file")
	tlsKey := flag.String("tls-key", "", "TLS private key file")
	flag.Parse()

	if *token == "" {
		*token = os.Getenv("RECEIVER_TOKEN")
	}
	if *archivePath == "" {
		log.Fatal("archive-file must not be empty")
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		log.Fatal("tls-cert and tls-key must be provided together")
	}

	archive, err := receiver.OpenArchive(*archivePath)
	if err != nil {
		log.Fatalf("Open archive: %v", err)
	}
	defer archive.Close()

	handler := receiver.NewServer(archive, *token, 8<<20)
	server := &http.Server{
		Addr:              *listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			log.Printf("HTTP shutdown: %v", err)
		}
	}()

	log.Printf("Receiver listening on %s archive=%s tls=%t", *listen, *archivePath, *tlsCert != "")
	if *tlsCert != "" {
		err = server.ListenAndServeTLS(*tlsCert, *tlsKey)
	} else {
		err = server.ListenAndServe()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("Receiver failed: %v", err)
	}
}
