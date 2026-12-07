package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/nikvpn-iran/nikvpn-war/internal/assets"
	"github.com/nikvpn-iran/nikvpn-war/internal/engine"
	"github.com/nikvpn-iran/nikvpn-war/internal/gateway"
	"github.com/nikvpn-iran/nikvpn-war/internal/server"
	"github.com/nikvpn-iran/nikvpn-war/internal/store"
)

var version = "0.1.1"
var commit = "development"

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Printf("nikvpn-war: %v", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "version", "--version", "-version":
			fmt.Printf("nikvpn-war %s (%s)\n", version, commit)
			return nil
		case "serve":
			args = args[1:]
		case "doctor":
			return doctor(args[1:])
		case "help", "--help", "-h":
			printHelp()
			return nil
		}
	}
	flags := flag.NewFlagSet("nikvpn-war serve", flag.ContinueOnError)
	listen := flags.String("listen", env("NIKVPN_LISTEN", "127.0.0.1:8787"), "HTTP listen address")
	proxyListen := flags.String("proxy-listen", env("NIKVPN_PROXY_LISTEN", "127.0.0.1:10870"), "loopback app proxy address (empty disables)")
	dataDir := flags.String("data", env("NIKVPN_DATA", "data"), "private application data directory")
	passwordFile := flags.String("admin-password-file", "", "file containing remote admin password (or NIKVPN_ADMIN_PASSWORD)")
	certFile := flags.String("tls-cert", "", "TLS certificate for LAN/server hosting")
	keyFile := flags.String("tls-key", "", "TLS private key for LAN/server hosting")
	publicOrigin := flags.String("public-origin", env("NIKVPN_PUBLIC_ORIGIN", ""), "exact HTTPS origin of a trusted reverse proxy")
	open := flags.Bool("open", false, "open the local panel in the default browser")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}
	password := os.Getenv("NIKVPN_ADMIN_PASSWORD")
	if *passwordFile != "" {
		body, err := os.ReadFile(*passwordFile)
		if err != nil {
			return fmt.Errorf("read password file: %w", err)
		}
		password = strings.TrimSpace(string(body))
	}
	if (*certFile == "") != (*keyFile == "") {
		return errors.New("tls-cert and tls-key must be provided together")
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil {
		return fmt.Errorf("invalid listen address: %w", err)
	}
	local := host == "localhost" || (net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback())
	if (!local || *publicOrigin != "") && len(password) < 12 {
		return errors.New("LAN/public binding requires NIKVPN_ADMIN_PASSWORD of at least 12 characters")
	}
	absDir, err := filepath.Abs(*dataDir)
	if err != nil {
		return err
	}
	db, err := store.Open(absDir)
	if err != nil {
		return fmt.Errorf("open private data: %w", err)
	}
	manager := engine.NewManager(absDir)
	defer manager.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	proxyAddress := ""
	if *proxyListen != "" {
		appProxy, err := gateway.Listen(ctx, *proxyListen, func() (string, error) {
			state := db.Snapshot()
			for _, profile := range state.Profiles {
				if profile.ID == state.Settings.ActiveProfileID && profile.Enabled && profile.Role == "client" {
					return engine.ProfileProxyURL(profile)
				}
			}
			return "", errors.New("select an enabled connection profile first")
		})
		if err != nil {
			return fmt.Errorf("application proxy: %w", err)
		}
		defer appProxy.Close()
		proxyAddress = "socks5h://" + appProxy.Address()
		log.Printf("Application proxy: %s (also supports HTTP CONNECT)", proxyAddress)
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return fmt.Errorf("panel listener: %w", err)
	}
	defer listener.Close()
	address := listener.Addr().String()
	handler := server.New(db, manager, assets.FS(), server.Options{Version: version, ListenAddr: address, AdminPassword: password, ProxyAddress: proxyAddress, PublicOrigin: *publicOrigin})
	srv := &http.Server{Addr: *listen, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
	go func() {
		<-ctx.Done()
		shutdown, stop := context.WithTimeout(context.Background(), 8*time.Second)
		defer stop()
		_ = srv.Shutdown(shutdown)
	}()
	scheme := "http"
	if *certFile != "" {
		scheme = "https"
	}
	log.Printf("nikvpn-war %s | %s://%s | data: %s", version, scheme, address, absDir)
	if *open && local {
		go openBrowser(scheme + "://" + address)
	}
	if !local && *certFile == "" {
		log.Print("Server mode: terminate HTTPS at your private reverse proxy before remote login.")
	}
	if *certFile != "" {
		err = srv.ServeTLS(listener, *certFile, *keyFile)
	} else {
		err = srv.Serve(listener)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func openBrowser(address string) {
	var command *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		command = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", address)
	case "darwin":
		command = exec.Command("open", address)
	default:
		command = exec.Command("xdg-open", address)
	}
	if err := command.Run(); err != nil {
		log.Print("Open the panel address above in your browser.")
	}
}

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func doctor(args []string) error {
	f := flag.NewFlagSet("doctor", flag.ContinueOnError)
	dir := f.String("data", env("NIKVPN_DATA", "data"), "application data directory")
	if err := f.Parse(args); err != nil {
		return err
	}
	m := engine.NewManager(*dir)
	defer m.Close()
	fmt.Println("nikvpn-war local engine inventory (this is not an Internet connectivity test)")
	for _, item := range m.Catalog() {
		fmt.Printf("%-22s installed=%-5t support=%s\n", item.ID, item.Installed, item.Support)
	}
	return nil
}

func printHelp() {
	fmt.Printf("nikvpn-war %s\n\n", version)
	fmt.Println("Usage: nikvpn-war [serve] [--listen 127.0.0.1:8787] [--data ./data]")
	fmt.Println("       nikvpn-war doctor [--data ./data]")
	fmt.Println("       nikvpn-war version")
	fmt.Println("\nLAN/server: set NIKVPN_ADMIN_PASSWORD (12+ characters), then use --listen 0.0.0.0:8787")
	fmt.Println("Use --tls-cert and --tls-key, or an HTTPS reverse proxy, for remote access.")
	fmt.Println("Reverse proxy: set --public-origin https://panel.example and preserve Host.")
}
