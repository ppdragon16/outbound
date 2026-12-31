package ws

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/daeuniverse/outbound/internal/wstest"
)

func TestWSConnConcurrentWritesSafe(t *testing.T) {
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := wstest.Upgrade(w, r)
		if err != nil {
			return
		}
		defer c.Close()
		defer close(done)
		for {
			if _, _, err := c.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	cfg := &WsConfig{Scheme: "ws", Host: host, Path: "/", Hostname: host}
	d, err := cfg.Dialer(nil, stdTCPDialer{})
	if err != nil {
		t.Fatalf("Dialer: %v", err)
	}
	c, err := d.DialContext(t.Context(), "tcp", host)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 25 {
				if _, err := c.Write([]byte("hello-ws")); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	_ = c.Close()
	<-done
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent Write failed: %v", err)
	}
}
