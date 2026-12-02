package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

var mockWAFRe = regexp.MustCompile(`(?i)(<script|onerror\s*=|onload\s*=|union\s+(all\s+)?select|\.\./|\.\.\\|/etc/passwd|;cat\s|\$\(|jndi:|<!entity)`)

func main() {
	host := flag.String("host", "127.0.0.1", "Bind host")
	port := flag.Int("port", 8080, "Bind port")
	mockWAF := flag.Bool("mock-waf", false, "Enable toy regex 403 blocker for self-testing")
	flag.Parse()

	var totalReqs atomic.Int64
	var blockedReqs atomic.Int64
	startedAt := time.Now()

	okResp := []byte("OK\n")
	blkResp := []byte("Blocked\n")

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_stats" && r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"requests":    totalReqs.Load(),
				"blocked":     blockedReqs.Load(),
				"uptime_sec":  time.Since(startedAt).Seconds(),
				"mock_waf":    *mockWAF,
			})
			return
		}

		totalReqs.Add(1)
		var body []byte
		if r.Body != nil {
			if *mockWAF {
				body, _ = io.ReadAll(io.LimitReader(r.Body, 2<<20))
			} else {
				_, _ = io.Copy(io.Discard, r.Body)
			}
			_ = r.Body.Close()
		}

		if *mockWAF {
			var blob bytes.Buffer
			blob.WriteString(r.RequestURI)
			blob.WriteByte('\n')
			blob.Write(body)
			for k, vals := range r.Header {
				kl := strings.ToLower(k)
				if kl == "host" || kl == "content-length" || kl == "connection" {
					continue
				}
				for _, v := range vals {
					blob.WriteByte('\n')
					blob.WriteString(k)
					blob.WriteString(": ")
					blob.WriteString(v)
				}
			}
			if mockWAFRe.Match(blob.Bytes()) {
				blockedReqs.Add(1)
				w.Header().Set("Content-Type", "text/plain")
				w.Header().Set("X-WAF-Block", "mock")
				w.WriteHeader(http.StatusForbidden)
				if r.Method != http.MethodHead {
					_, _ = w.Write(blkResp)
				}
				return
			}
		}

		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(okResp)
		}
	})

	addr := fmt.Sprintf("%s:%d", *host, *port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("listen %s: %v", addr, err)
	}
	tcpLn := &noDelayListener{TCPListener: ln.(*net.TCPListener)}

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	mode := "200 OK upstream"
	if *mockWAF {
		mode = "MOCK-WAF (403 on naive regex)"
	}
	fmt.Printf("Dummy backend (Go) listening on http://%s [%s] (stats: /_stats)\n", addr, mode)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		_ = srv.Close()
	}()

	if err := srv.Serve(tcpLn); err != nil && err != http.ErrServerClosed {
		log.Fatalf("serve error: %v", err)
	}
}

type noDelayListener struct {
	*net.TCPListener
}

func (l *noDelayListener) Accept() (net.Conn, error) {
	c, err := l.TCPListener.AcceptTCP()
	if err != nil {
		return nil, err
	}
	_ = c.SetNoDelay(true)
	return c, nil
}
