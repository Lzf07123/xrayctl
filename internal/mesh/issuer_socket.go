package mesh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// IssuerHTTPHandler exposes RootIssuer over a root-owned local Unix socket.
func IssuerHTTPHandler(issuer *RootIssuer) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /issuer/certificate", issuer.handleSigning)
	mux.HandleFunc("POST /issuer/handshake", issuer.handleSigning)
	mux.HandleFunc("POST /issuer/targets", issuer.handleSigning)
	mux.HandleFunc("POST /issuer/static", issuer.handleSigning)
	mux.HandleFunc("/issuer/has-active", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		active, err := issuer.HasActiveTokens(r.Context())
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"active": active})
	})
	mux.HandleFunc("/issuer/peek", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Token         string `json:"token"`
			RequestedRole string `json:"requested_role"`
		}
		if code, err := decodeJSONBody(w, r, maxIssuerBodyBytes, &req); err != nil {
			writeJSONError(w, code, err.Error())
			return
		}
		res, err := issuer.PeekToken(r.Context(), req.Token, req.RequestedRole)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("/issuer/bootstrap", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req IssuerBootstrapRequest
		if code, err := decodeJSONBody(w, r, MaxMeshStateFileSize, &req); err != nil {
			writeJSONError(w, code, err.Error())
			return
		}
		res, err := issuer.IssueBootstrap(r.Context(), req)
		if err != nil {
			writeJSONError(w, http.StatusForbidden, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("/issuer/renew", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req IssuerRenewRequest
		if code, err := decodeJSONBody(w, r, maxIssuerBodyBytes, &req); err != nil {
			writeJSONError(w, code, err.Error())
			return
		}
		res, err := issuer.IssueRenew(r.Context(), req)
		if err != nil {
			writeJSONError(w, http.StatusForbidden, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	return mux
}

type peerCredListener struct {
	net.Listener
	allowedUser string
}

func (l *peerCredListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if err := CheckUnixPeerCred(conn, l.allowedUser); err != nil {
			_ = conn.Close()
			continue
		}
		return conn, nil
	}
}

// ServeIssuerUnixSocket listens on sockPath (or provided listener) and serves
// RootIssuer until ctx is cancelled or idleTimeout elapses.
func ServeIssuerUnixSocket(ctx context.Context, sockPath string, ln net.Listener, issuer *RootIssuer, idleTimeout time.Duration) error {
	systemdManaged := ln != nil
	if ln == nil {
		if err := os.MkdirAll(filepath.Dir(sockPath), 0750); err != nil {
			return err
		}
		_ = os.Remove(sockPath)
		var err error
		ln, err = net.Listen("unix", sockPath)
		if err != nil {
			return err
		}
		if err := os.Chmod(sockPath, 0660); err != nil {
			_ = ln.Close()
			return err
		}
	}
	if systemdManaged {
		// Never unlink a systemd-activated socket path when exiting on idle timeout!
		if ul, ok := ln.(*net.UnixListener); ok {
			ul.SetUnlinkOnClose(false)
		}
	}
	ln = &peerCredListener{Listener: ln, allowedUser: meshServiceUser}
	defer ln.Close()

	lastActive := time.Now()
	var activeMu sync.Mutex
	baseHandler := IssuerHTTPHandler(issuer)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		activeMu.Lock()
		lastActive = time.Now()
		activeMu.Unlock()
		baseHandler.ServeHTTP(w, r)
	})

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    32 << 10,
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()

	var ticker *time.Ticker
	var tickCh <-chan time.Time
	if idleTimeout > 0 {
		ticker = time.NewTicker(time.Second)
		defer ticker.Stop()
		tickCh = ticker.C
	}

	for {
		select {
		case <-ctx.Done():
			_ = srv.Close()
			return nil
		case err := <-errCh:
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		case <-tickCh:
			activeMu.Lock()
			idle := time.Since(lastActive)
			activeMu.Unlock()
			if idle >= idleTimeout {
				_ = srv.Close()
				return nil
			}
		}
	}
}

// UnixSocketIssuerClient communicates with the on-demand root issuer over Unix socket.
type UnixSocketIssuerClient struct {
	SocketPath string
	HTTPClient *http.Client
}

func NewUnixSocketIssuerClient(sockPath string) *UnixSocketIssuerClient {
	return &UnixSocketIssuerClient{
		SocketPath: sockPath,
		HTTPClient: &http.Client{
			Timeout:       10 * time.Second,
			CheckRedirect: disableRedirects,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", sockPath)
				},
				ResponseHeaderTimeout: 10 * time.Second,
				IdleConnTimeout:       30 * time.Second,
			},
		},
	}
}

func (c *UnixSocketIssuerClient) doJSON(ctx context.Context, method, path string, reqBody, respBody any) error {
	var body io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://issuer.local"+path, body)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("连接按需根签发器失败，%w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (256<<10)+1))
	if err != nil {
		return err
	}
	if len(raw) > 256<<10 {
		return errors.New("签发器响应超过大小上限")
	}
	if resp.StatusCode >= 300 {
		var errObj struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &errObj) == nil && errObj.Error != "" {
			return errors.New(errObj.Error)
		}
		return fmt.Errorf("签发器返回 HTTP %d", resp.StatusCode)
	}
	if respBody != nil {
		return json.Unmarshal(raw, respBody)
	}
	return nil
}

func (c *UnixSocketIssuerClient) HasActiveTokens(ctx context.Context) (bool, error) {
	var resp struct {
		Active bool `json:"active"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/issuer/has-active", nil, &resp); err != nil {
		return false, err
	}
	return resp.Active, nil
}

func (c *UnixSocketIssuerClient) PeekToken(ctx context.Context, token, requestedRole string) (IssuerTokenPeekResult, error) {
	var resp IssuerTokenPeekResult
	err := c.doJSON(ctx, http.MethodPost, "/issuer/peek", map[string]string{
		"token": token, "requested_role": requestedRole,
	}, &resp)
	return resp, err
}

func (c *UnixSocketIssuerClient) IssueBootstrap(ctx context.Context, req IssuerBootstrapRequest) (IssuerBootstrapResult, error) {
	var resp IssuerBootstrapResult
	err := c.doJSON(ctx, http.MethodPost, "/issuer/bootstrap", req, &resp)
	return resp, err
}

func (c *UnixSocketIssuerClient) IssueRenew(ctx context.Context, req IssuerRenewRequest) (RenewResponse, error) {
	var resp RenewResponse
	err := c.doJSON(ctx, http.MethodPost, "/issuer/renew", req, &resp)
	return resp, err
}
