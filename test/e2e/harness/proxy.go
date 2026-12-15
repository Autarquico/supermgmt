//go:build e2e

package harness

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Real reverse proxies, pinned by digest. They share the server's network namespace (as a sidecar
// would) and terminate TLS on :8443 in front of `sm server` on 127.0.0.1:8787.
const (
	// NginxImage is nginx 1.28 on Alpine.
	NginxImage = "nginx:1.28-alpine@sha256:a8b39bd9cf0f83869a2162827a0caf6137ddf759d50a171451b335cecc87d236"
	// CaddyImage is Caddy 2.10 on Alpine.
	CaddyImage = "caddy:2.10.2-alpine@sha256:4c6e91c6ed0e2fa03efd5b44747b625fec79bc9cd06ac5235a779726618e530d"
)

const (
	// ProxyNginx is nginx in front of a proxy-mode server.
	ProxyNginx TLSMode = "proxy-nginx"
	// ProxyCaddy is Caddy in front of a proxy-mode server.
	ProxyCaddy TLSMode = "proxy-caddy"
)

// nginxConfig terminates TLS on 8443 and sets the forwarding headers from what nginx knows
// (never from what the client sent). Port 8444 is the same listener with the proxy's
// X-Forwarded-Proto removed (m2 handoff 6.2). Buffering is off for the event stream.
const nginxConfig = `worker_processes 1;
pid /tmp/nginx.pid;
events {}
http {
    access_log off;
    server {
        listen 8443 ssl;
        ssl_certificate /proxy.crt;
        ssl_certificate_key /proxy.key;
        location / {
            proxy_pass http://127.0.0.1:8787;
            proxy_http_version 1.1;
            proxy_set_header Host $http_host;
            proxy_set_header Connection "";
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Forwarded-Proto $scheme;
            proxy_buffering off;
            proxy_read_timeout 1h;
        }
    }
    server {
        listen 8444 ssl;
        ssl_certificate /proxy.crt;
        ssl_certificate_key /proxy.key;
        location / {
            proxy_pass http://127.0.0.1:8787;
            proxy_set_header Host $http_host;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Forwarded-Proto "";
        }
    }
}
`

// caddyConfig terminates TLS on 8443; Caddy sets X-Forwarded-For and -Proto itself and
// overwrites what an untrusted client sent. Port 8080 is plain HTTP, so the proxy states
// X-Forwarded-Proto: http (m2 handoff 6.2).
const caddyConfig = `{
	auto_https off
	admin off
}
https://:8443 {
	tls /proxy.crt /proxy.key
	reverse_proxy 127.0.0.1:8787 {
		flush_interval -1
	}
}
http://:8080 {
	reverse_proxy 127.0.0.1:8787 {
		flush_interval -1
	}
}
`

// startRealProxy starts nginx or Caddy in the server's network namespace and waits until the
// proxied readiness answers through TLS.
func (s *Server) startRealProxy(ctx context.Context, t testing.TB, dir, certPath, keyPath string) {
	t.Helper()
	conf := filepath.Join(dir, "proxy.conf")
	opts := RunOptions{Network: "container:" + s.C.Name, Files: map[string]string{"/proxy.crt": certPath, "/proxy.key": keyPath}}
	switch s.Mode {
	case ProxyNginx:
		writeConf(t, conf, nginxConfig)
		opts.Image, opts.Cmd = NginxImage, []string{"nginx", "-c", "/etc/proxy.conf", "-g", "daemon off;"}
		s.notHTTPSURL = "https://localhost:8444"
	case ProxyCaddy:
		writeConf(t, conf, caddyConfig)
		opts.Image, opts.Cmd = CaddyImage, []string{"caddy", "run", "--config", "/etc/proxy.conf", "--adapter", "caddyfile"}
		s.notHTTPSURL = "http://localhost:8080"
	case Direct, Proxy:
		t.Fatalf("%q is not a real proxy mode", s.Mode)
	}
	opts.Files["/etc/proxy.conf"] = conf
	s.Proxy = Start(t, opts)
	s.waitProxy(ctx, t)
}

func writeConf(t testing.TB, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (s *Server) waitProxy(ctx context.Context, t testing.TB) {
	t.Helper()
	deadline := Now().Add(time.Minute)
	for Now().Before(deadline) {
		if s.C.Exec(ctx, "", "curl", "-fsSk", "--max-time", "3", "https://localhost:8443/health/ready").Code == 0 {
			return
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("the %s proxy did not answer\n%s", s.Mode, tail(s.Proxy.Logs(), 2000))
}

// NotHTTPSStatus asks the real proxy for a path through its listener that does not tell the
// server the request came over HTTPS (nginx: the header removed; Caddy: plain HTTP), from inside
// the server's namespace, and returns the HTTP status.
func (s *Server) NotHTTPSStatus(ctx context.Context, path string) string {
	s.t.Helper()
	if s.notHTTPSURL == "" {
		s.t.Fatalf("mode %q has no listener without X-Forwarded-Proto: https", s.Mode)
	}
	return s.C.Exec(ctx, "", "curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "5", s.notHTTPSURL+path).Stdout
}
