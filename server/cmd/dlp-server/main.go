// dlp-server is the University DLP server: the API for the console and the agents, and the console itself.
//
//	dlp-server                 migrate the database if needed and serve
//	dlp-server migrate         only bring the database schema up to date
//	dlp-server inspect-worker  internal: parse one document from standard input
//	dlp-server healthcheck     exit code 0 when the server on DLP_LISTEN answers (container health probe)
//	dlp-server version
package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"universitydlp/internal/console"
	"universitydlp/internal/core"
	"universitydlp/internal/inspect"
)

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "dlp-server:", err)
	os.Exit(1)
}

func listenAddress() string {
	if address := os.Getenv("DLP_LISTEN"); address != "" {
		return address
	}
	return "127.0.0.1:8000"
}

// localAddress is where a process on the same host reaches the server.
func localAddress() string {
	host, port, err := net.SplitHostPort(listenAddress())
	if err != nil {
		return listenAddress()
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

func main() {
	command := "serve"
	if len(os.Args) > 1 {
		command = os.Args[1]
	}
	switch command {
	case "version":
		fmt.Println(core.Version)
		return
	case "inspect-worker":
		inspect.Worker(os.Stdin, os.Stdout)
		return
	case "healthcheck":
		client := http.Client{Timeout: 5 * time.Second}
		response, err := client.Get("http://" + localAddress() + "/api/v1/health")
		if err != nil {
			fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusOK {
			fatal(fmt.Errorf("health: %s", response.Status))
		}
		return
	}
	cfg, mfaMode, err := core.LoadConfig()
	if err != nil {
		fatal(err)
	}
	db, err := core.Open(cfg.DatabaseURL)
	if err != nil {
		fatal(err)
	}
	applied, err := db.Migrate()
	if err != nil {
		fatal(err)
	}
	for _, name := range applied {
		fmt.Println("Схема базы данных:", name)
	}
	if command == "migrate" {
		return
	}
	app := core.NewApp(db, cfg, mfaMode)
	if err := core.Bootstrap(app); err != nil {
		fatal(err)
	}
	if handled, err := runCommand(command, app); handled {
		if err != nil {
			fatal(err)
		}
		return
	}
	if command != "serve" {
		fatal(fmt.Errorf("неизвестная команда %q", command))
	}
	console.Register(app)
	registerModules(app)

	address := listenAddress()
	server := &http.Server{Addr: address, Handler: app, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 5 * time.Minute, IdleTimeout: 2 * time.Minute}
	stop, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	startBackground(stop, app)
	go func() {
		<-stop.Done()
		shutdown, done := context.WithTimeout(context.Background(), 10*time.Second)
		defer done()
		_ = server.Shutdown(shutdown)
	}()
	fmt.Printf("University DLP %s: http://%s\n", core.Version, address)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fatal(err)
	}
}
