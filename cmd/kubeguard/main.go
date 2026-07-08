// Package main is the entry point for KubeGuard.
package main

import (
	"flag"
	"os"
	"os/signal"
	"syscall"

	"github.com/kubeguard/kubeguard/pkg/core"
	"github.com/kubeguard/kubeguard/pkg/log"
)

var (
	// Flags
	kubeconfig string
	debug      bool
)

func init() {
	flag.StringVar(&kubeconfig, "kubeconfig", "", "Path to kubeconfig file (optional, uses in-cluster config if not set)")
	flag.BoolVar(&debug, "debug", false, "Enable debug logging")
}

func main() {
	flag.Parse()

	// Check root privileges
	if os.Geteuid() != 0 {
		log.Error("KubeGuard requires root privileges to run (needed for eBPF)")
		os.Exit(1)
	}

	if debug {
		log.SetLevel(log.LevelDebug)
	}

	log.Info("KubeGuard starting...")

	// Create daemon
	daemon, err := core.NewDaemon(core.DaemonConfig{
		Kubeconfig: kubeconfig,
		Debug:      debug,
	})
	if err != nil {
		log.Error("Failed to create daemon: " + err.Error())
		os.Exit(1)
	}

	// Start daemon
	if err := daemon.Start(); err != nil {
		log.Error("Failed to start daemon: " + err.Error())
		os.Exit(1)
	}
	log.Info("KubeGuard started successfully")

	// Wait for shutdown signal
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	sig := <-sigCh
	log.Info("Received signal: " + sig.String())

	// Graceful shutdown
	if err := daemon.Stop(); err != nil {
		log.Error("Error during shutdown: " + err.Error())
	}
	log.Info("KubeGuard stopped")
}
