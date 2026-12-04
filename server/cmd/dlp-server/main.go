// dlp-server is the University DLP server: the API for the console and the agents, and the console itself.
//
//	dlp-server                 migrate the database if needed and serve
//	dlp-server migrate         only bring the database schema up to date
//	dlp-server inspect-worker  internal: parse one document from standard input
//	dlp-server inspect-serve SOCKET  parse the documents handed to the socket, each in a process of its own (the parser
//	                                 container of Docker, CI-10; DLP_INSPECT_CONCURRENCY at a time, by default 4)
//	dlp-server healthcheck     exit code 0 when the server on DLP_LISTEN answers (container health probe)
//	dlp-server tls-init DIR NAME...  make the certificate authority of the installation and a server certificate
//	dlp-server agent-ca              print the certificate of the authority of the agents (mutual TLS)
//	                                 for the given names and addresses (DLP_TLS_CERT_FILE, DLP_TLS_KEY_FILE)
//	dlp-server recordings-check      verify the recording files referenced by a restored database
//	dlp-server version
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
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
	case "inspect-serve":
		if len(os.Args) != 3 {
			fatal(fmt.Errorf("usage: dlp-server inspect-serve <socket>"))
		}
		if err := serveParsers(os.Args[2]); err != nil {
			fatal(err)
		}
		return
	case "tls-init":
		if len(os.Args) < 4 {
			fatal(fmt.Errorf("usage: dlp-server tls-init <folder> <name or address>..."))
		}
		if err := initTLS(os.Args[2], os.Args[3:]); err != nil {
			fatal(err)
		}
		return
	case "vault-import":
		// SC-05: the keys of an installation move from their files into the vault, so that what they encrypted stays
		// readable. Values the vault has already are kept. Then the files and their variables are removed.
		files := map[string]string{}
		for name, variable := range map[string]string{"mfa_key": "DLP_KEY_FILE", "evidence_key": "DLP_EVIDENCE_KEY_FILE", "audit_key": "DLP_AUDIT_KEY_FILE"} {
			path := os.Getenv(variable)
			if path == "" {
				path = filepath.Join("data", map[string]string{"mfa_key": "mfa.key", "evidence_key": "evidence.key", "audit_key": "audit.key"}[name])
			}
			files[name] = path
		}
		written, err := core.VaultImport(files)
		if err != nil {
			fatal(err)
		}
		fmt.Println("Записано в хранилище секретов:", strings.Join(written, ", "))
		fmt.Println("Проверьте: dlp-server vault-check. Затем удалите файлы ключей и переменные DLP_*_KEY_FILE.")
		return
	case "vault-check":
		description, err := json.MarshalIndent(core.SecretsDescription(), "", "  ")
		if err != nil {
			fatal(err)
		}
		fmt.Println(string(description))
		if err := core.CheckVault(); err != nil {
			fatal(err)
		}
		return
	case "recordings-check":
		if len(os.Args) != 2 {
			fatal(errors.New("usage: dlp-server recordings-check"))
		}
		address, directory := os.Getenv("DATABASE_URL"), os.Getenv("DLP_RECORDINGS_DIR")
		if strings.TrimSpace(address) == "" || strings.TrimSpace(directory) == "" {
			fatal(errors.New("recordings-check requires DATABASE_URL and DLP_RECORDINGS_DIR"))
		}
		if err := core.SelectCryptoProvider(); err != nil {
			fatal(err)
		}
		report, err := core.CheckRestoredRecordings(context.Background(), address, directory)
		if outputErr := json.NewEncoder(os.Stdout).Encode(report); outputErr != nil {
			fatal(outputErr)
		}
		if err != nil {
			fatal(err)
		}
		if !report.Valid {
			fatal(errors.New("проверка записей завершилась с ошибками"))
		}
		return
	case "healthcheck":
		client, scheme := http.Client{Timeout: 5 * time.Second}, "http"
		if certificate, _ := tlsFiles(); certificate != "" && os.Getenv("DLP_TLS_LISTEN") == "" {
			// A probe of this very host: the certificate names the addresses agents use, not the loopback.
			scheme, client.Transport = "https", &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
		}
		response, err := client.Get(scheme + "://" + localAddress() + "/api/v1/health")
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
	certificate, key := tlsFiles()
	if (certificate == "") != (key == "") {
		fatal(fmt.Errorf("задайте и DLP_TLS_CERT_FILE, и DLP_TLS_KEY_FILE"))
	}
	// DLP_TLS_LISTEN adds a second, encrypted address beside DLP_LISTEN: the console and the agent of this host
	// keep the plain loopback address, other computers of the network get HTTPS. Without it the certificate
	// applies to DLP_LISTEN itself.
	secureAddress := os.Getenv("DLP_TLS_LISTEN")
	if secureAddress != "" && certificate == "" {
		fatal(fmt.Errorf("DLP_TLS_LISTEN требует DLP_TLS_CERT_FILE и DLP_TLS_KEY_FILE"))
	}
	// AR-04: the store of events (DLP_EVENT_STORE, by default the database of the server).
	if err := core.SelectEventStore(); err != nil {
		fatal(err)
	}
	// SC-07: the cryptographic module (DLP_CRYPTO_PROVIDER, by default the one built into the server).
	if err := core.SelectCryptoProvider(); err != nil {
		fatal(err)
	}
	// SC-05: a vault that cannot be reached stops the start, not the first request that needs a key.
	if err := core.CheckVault(); err != nil {
		fatal(err)
	}
	app := core.NewApp(db, cfg, mfaMode)
	if err := core.Bootstrap(app); err != nil {
		fatal(err)
	}
	// "dlp-server agent-ca" prints the certificate of the authority of the agents, for a gateway that checks their
	// client certificates (nginx: ssl_client_certificate).
	if command == "agent-ca" {
		if err := app.DB.InTx(func(t *core.Tx) error {
			authority, err := core.AgentCA(t)
			if err == nil {
				fmt.Print(authority.PEM)
			}
			return err
		}); err != nil {
			fatal(err)
		}
		return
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
	// Mutual TLS of the agents (AG-03): the encrypted address asks for a client certificate of the authority of the
	// agents. TLS itself does not insist; the mode «agent_mtls» decides per request (core.Agent).
	var clients *x509.CertPool
	if certificate != "" {
		if err := app.DB.InTx(func(t *core.Tx) (err error) { clients, err = core.AgentCAPool(t); return err }); err != nil {
			fatal(err)
		}
	}
	listener := func(at string) *http.Server {
		config := tlsConfig()
		if clients != nil {
			config.ClientAuth, config.ClientCAs = tls.VerifyClientCertIfGiven, clients
			// A resumed session keeps the certificates of the session it resumes: an agent that got its certificate
			// after its first connection would go on without one. Every connection makes a full handshake.
			config.SessionTicketsDisabled = true
		}
		return &http.Server{Addr: at, Handler: app, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 5 * time.Minute, IdleTimeout: 2 * time.Minute, TLSConfig: config}
	}
	server := listener(address)
	servers := []*http.Server{server}
	stop, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	startBackground(stop, app)
	if secureAddress != "" {
		secure := listener(secureAddress)
		if strings.EqualFold(strings.TrimSpace(os.Getenv("DLP_TLS_AGENT_ONLY")), "true") {
			secure.Handler = app.AgentHTTPHandler()
		}
		servers = append(servers, secure)
		go func() {
			fmt.Printf("University DLP %s: https://%s (для компьютеров сети)\n", core.Version, secureAddress)
			if err := secure.ListenAndServeTLS(certificate, key); err != nil && err != http.ErrServerClosed {
				fatal(err)
			}
		}()
	}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-stop.Done()
		cancel() // a second signal ends the process at once
		drain(app, servers)
	}()
	serve := server.ListenAndServe
	if certificate != "" && secureAddress == "" {
		fmt.Printf("University DLP %s: https://%s\n", core.Version, address)
		serve = func() error { return server.ListenAndServeTLS(certificate, key) }
	} else {
		fmt.Printf("University DLP %s: http://%s\n", core.Version, address)
	}
	if err := serve(); err != nil && err != http.ErrServerClosed {
		fatal(err)
	}
	// ListenAndServe returns as soon as the listeners close; the process ends only after drain.
	<-stopped
}

// drain stops the server gracefully on SIGTERM or Ctrl+C (systemd waits TimeoutStopSec, 30 s, before it kills): no
// new connections, the requests in progress finish, then the periodic work of the modules and the letters still
// queued in memory (incident warnings, PV-06 notices to the head of information security). Every wait is bounded,
// so a hung client or mail server does not keep the process past its stop timeout.
func drain(app *core.App, servers []*http.Server) {
	shutdown, done := context.WithTimeout(context.Background(), 10*time.Second)
	defer done()
	var closing sync.WaitGroup
	for _, each := range servers {
		closing.Add(1)
		go func() {
			defer closing.Done()
			if err := each.Shutdown(shutdown); err != nil {
				fmt.Fprintln(os.Stderr, "dlp-server: requests still running at exit on", each.Addr)
			}
		}()
	}
	closing.Wait()
	if !app.WaitBackground(5 * time.Second) {
		fmt.Fprintln(os.Stderr, "dlp-server: periodic work still running at exit")
	}
	if !core.MailIdle(10 * time.Second) {
		fmt.Fprintln(os.Stderr, "dlp-server: letters still queued at exit were not sent")
	}
}

// serveParsers listens on the socket shared with the server container: only the account of the server opens it.
func serveParsers(path string) error {
	_ = os.Remove(path) // left by the previous run of the container
	listener, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	limit, err := strconv.Atoi(os.Getenv("DLP_INSPECT_CONCURRENCY"))
	if err != nil || limit < 1 {
		limit = 4
	}
	go func() {
		signals := make(chan os.Signal, 1)
		signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
		<-signals
		listener.Close()
	}()
	fmt.Println("Разбор документов:", path)
	if err := inspect.Serve(listener, limit, inspect.ChildWorker); err != nil && !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}
