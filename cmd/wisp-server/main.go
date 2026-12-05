// wisp-server serves Wisp v1 over WebSocket, for v86's network adapter and
// other Wisp clients.
//
//	wisp-server -listen :8080 -origin onctl.sh
//
// By default it opens connections to public addresses on ports 80 and 443
// only, at most 2 MiB/s per connection and 4 connections per client IP.
// WISP_TOKEN set makes it require the token as the URL's path:
// wss://host/<token>/.
package main

import (
	"crypto/subtle"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	wisp "github.com/cdalar/go-wisp"
)

func main() {
	var (
		listen       = flag.String("listen", ":8080", "address to listen on")
		ports        = flag.String("ports", "80,443", "destination ports clients may connect to, comma-separated; * for any")
		allowPrivate = flag.Bool("allow-private", false, "let clients reach private and loopback addresses (only for a server no one else can use)")
		origins      = flag.String("origin", "", "hosts of the pages that may connect, comma-separated (onctl.sh,localhost:3000); * for any; empty: none but this server's own")
		rateLimit    = flag.Int("rate", 2<<20, "bytes per second per connection, both directions; 0 for no limit")
		maxStreams   = flag.Int("max-streams", wisp.DefaultMaxStreams, "open streams per connection")
		perIP        = flag.Int("max-conns-per-ip", 4, "connections per client IP; 0 for no limit")
		ipHeader     = flag.String("ip-header", "", "header with the client's IP when behind a proxy (CF-Connecting-IP, X-Real-IP)")
	)
	flag.Parse()

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	s := &wisp.Server{
		AllowPrivate:   *allowPrivate,
		BytesPerSecond: *rateLimit,
		MaxStreams:     *maxStreams,
		Logger:         log,
	}
	if *ports != "*" {
		for _, p := range strings.Split(*ports, ",") {
			n, err := strconv.ParseUint(strings.TrimSpace(p), 10, 16)
			if err != nil || n == 0 {
				fmt.Fprintf(os.Stderr, "wisp-server: -ports: %q isn't a port\n", p)
				os.Exit(2)
			}
			s.Ports = append(s.Ports, uint16(n))
		}
	}
	if *origins != "" {
		s.CheckOrigin = checkOrigin(strings.Split(*origins, ","))
	}
	if token := os.Getenv("WISP_TOKEN"); token != "" {
		s.Authorize = func(r *http.Request) bool {
			got := strings.Trim(r.URL.Path, "/")
			return subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
		}
	}

	var h http.Handler = s
	if *perIP > 0 {
		h = limitPerIP(h, *perIP, *ipHeader)
	}
	srv := &http.Server{Addr: *listen, Handler: h, ReadHeaderTimeout: 10 * time.Second}
	log.Info("wisp-server: listening", "addr", *listen, "ports", *ports, "origin", *origins, "token", os.Getenv("WISP_TOKEN") != "")
	if err := srv.ListenAndServe(); err != nil {
		log.Error("wisp-server", "err", err)
		os.Exit(1)
	}
}

// checkOrigin allows requests without an Origin (not from a browser) and
// from pages on the given hosts.
func checkOrigin(hosts []string) func(*http.Request) bool {
	for i := range hosts {
		hosts[i] = strings.ToLower(strings.TrimSpace(hosts[i]))
	}
	return func(r *http.Request) bool {
		o := r.Header.Get("Origin")
		if o == "" || slices.Contains(hosts, "*") {
			return true
		}
		u, err := url.Parse(o)
		return err == nil && slices.Contains(hosts, strings.ToLower(u.Host))
	}
}

// limitPerIP answers 429 to a client IP that already has max connections.
func limitPerIP(next http.Handler, max int, header string) http.Handler {
	var mu sync.Mutex
	open := map[string]int{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r, header)
		mu.Lock()
		if open[ip] >= max {
			mu.Unlock()
			http.Error(w, "too many connections", http.StatusTooManyRequests)
			return
		}
		open[ip]++
		mu.Unlock()
		defer func() {
			mu.Lock()
			if open[ip]--; open[ip] == 0 {
				delete(open, ip)
			}
			mu.Unlock()
		}()
		next.ServeHTTP(w, r)
	})
}

func clientIP(r *http.Request, header string) string {
	if header != "" {
		if v := r.Header.Get(header); v != "" {
			ip, _, _ := strings.Cut(v, ",") // X-Forwarded-For: the first is the client
			return strings.TrimSpace(ip)
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
