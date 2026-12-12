// Command p2p-accounts runs the universal account service of ADR-030 (phase A1): one account for
// every participating gateway, the IDE and TandemForge. It is meant to run beside a federation hub.
// See docs/features/account-service.md and docs/commands/p2p-accounts.md.
//
// Inputs: ACCOUNTS_* environment variables (internal/accounts/config.go); the data directory.
// Outputs: an HTTPS listener; JSON audit records on standard output.
// Security controls:
//   - Refuses to start on any bad setting, a loose data directory or loose key files (fail closed,
//     CWE-636, CWE-732).
//   - TLS 1.2 minimum (NIST SC-8, SP 800-52 Rev. 2); plain HTTP only on loopback with
//     ACCOUNTS_ALLOW_INSECURE_HTTP=on (INSECURE — DEV ONLY).
//   - Header, read, write and idle timeouts and a 16 KiB header cap against slow clients (CWE-400).
//   - Runs as any unprivileged user; needs no root and no capabilities (NIST AC-6).
//
// Dependencies: the accounts package (Go standard library only).
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/p2p-network-gpu/p2p-ai-gateway/internal/accounts"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "p2p-accounts:", err)
		os.Exit(2)
	}
}

func run() error {
	cfg, err := accounts.ConfigFromEnv(os.Getenv)
	if err != nil {
		return fmt.Errorf("configuration error: %w", err)
	}
	adminKey, err := accounts.LoadAdminKey(cfg.AdminKeyFile)
	if err != nil {
		return fmt.Errorf("ACCOUNTS_ADMIN_KEY_FILE: %w", err)
	}
	st, err := accounts.OpenStore(cfg.DataDir)
	if err != nil {
		return err
	}
	keys, err := accounts.LoadOrCreateKeys(cfg.DataDir)
	if err != nil {
		return err
	}
	audit := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	svc := accounts.NewService(cfg, st, keys, audit)
	handler := accounts.NewServer(svc, adminKey)
	if cfg.HubKeyFile != "" {
		// Phase A2b: the federation hub lists its gateways and reads revocations (internal/accounts/hub.go).
		// SECURITY: a weak, shared or world-readable hub key stops start-up (fail closed, CWE-636).
		hubKey, err := accounts.LoadHubKey(cfg.HubKeyFile, adminKey)
		if err != nil {
			return fmt.Errorf("ACCOUNTS_HUB_KEY_FILE: %w", err)
		}
		handler.EnableHub(hubKey)
	}
	if cfg.FeedKeysFile != "" {
		// PRC-B-39: revocation feed for gateways that pin this service without a hub (internal/accounts/feed.go).
		// SECURITY: a bad, shared or world-readable key file stops start-up (fail closed, CWE-636).
		hubKey := ""
		if cfg.HubKeyFile != "" {
			hubKey, _ = accounts.LoadHubKey(cfg.HubKeyFile, adminKey)
		}
		fk, err := accounts.LoadFeedKeys(cfg.FeedKeysFile, cfg.Issuer, adminKey, hubKey)
		if err != nil {
			return fmt.Errorf("ACCOUNTS_GATEWAY_FEED_KEYS_FILE: %w", err)
		}
		handler.EnableFeed(fk)
	}
	if cfg.EmailVerify != "off" {
		// Email verification (internal/accounts/email.go): one transport, validated by ConfigFromEnv.
		var m accounts.Mailer
		if cfg.MailDir != "" {
			m = &accounts.DirMailer{Dir: cfg.MailDir, From: cfg.MailFrom, Now: time.Now}
		} else {
			pw := ""
			if cfg.SMTPPasswordFile != "" {
				// SECURITY: owner-only password file, never an environment value (CWE-256, CWE-732).
				if pw, err = accounts.LoadSMTPPassword(cfg.SMTPPasswordFile); err != nil {
					return fmt.Errorf("ACCOUNTS_SMTP_PASSWORD_FILE: %w", err)
				}
			}
			m = accounts.NewSMTPMailer(cfg.SMTPAddr, cfg.SMTPUser, pw, cfg.MailFrom, nil)
		}
		svc.EnableEmail(m)
	}
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
		// SECURITY: TLS 1.2 minimum; Go's default cipher suites are AEAD-only for TLS 1.3 and
		// forward-secret for 1.2 (NIST SP 800-52 Rev. 2).
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	audit.Info("service_started", "event", "service_started", "issuer", cfg.Issuer, "listen", cfg.Listen, "key_id", keys.KeyID,
		"signup", map[bool]string{true: "open", false: "closed"}[cfg.SignupOpen], "accounts", st.Count(), "hub_api", cfg.HubKeyFile != "", "audiences", map[bool]string{true: "hub", false: "any"}[cfg.AudiencesHub], "email_verify", cfg.EmailVerify)
	done := make(chan struct{})
	go func() {
		c := make(chan os.Signal, 1)
		signal.Notify(c, os.Interrupt, syscall.SIGTERM)
		<-c
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		close(done)
	}()
	if cfg.TLSCert != "" {
		err = srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
	} else {
		// SECURITY-WARNING: plain HTTP, allowed by Validate only on loopback with the dev switch.
		fmt.Fprintln(os.Stderr, "p2p-accounts: INSECURE — DEV ONLY: plain HTTP on", cfg.Listen)
		err = srv.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		<-done
		return nil
	}
	return err
}
