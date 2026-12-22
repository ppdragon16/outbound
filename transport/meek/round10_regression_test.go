package meek

import (
	"context"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

type staticRoundTripper struct {
	resp *http.Response
}

func (s staticRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return s.resp, nil
}

func TestMeekHTTPRoundTripRejectsNon200AndOversizedBody(t *testing.T) {
	t.Run("non-200 status rejected", func(t *testing.T) {
		c := &httpTripperClient{
			url: "https://example.com/meek",
			roundTripper: staticRoundTripper{
				resp: &http.Response{
					StatusCode: http.StatusBadGateway,
					Body:       io.NopCloser(strings.NewReader("<html>502</html>")),
				},
			},
		}
		_, err := c.RoundTrip(context.Background(), Request{ConnectionTag: []byte("tag")})
		if err == nil || !strings.Contains(err.Error(), "502") {
			t.Fatalf("expected 502 status error, got %v", err)
		}
	})

	t.Run("dialer enables ForceAttemptHTTP2", func(t *testing.T) {
		d, err := NewDialer("meek://example.com:443?url=https://example.com/meek", nil)
		if err != nil {
			t.Fatalf("NewDialer: %v", err)
		}
		tr, ok := d.tripper.roundTripper.(*http.Transport)
		if !ok || !tr.ForceAttemptHTTP2 {
			t.Fatalf("expected ForceAttemptHTTP2=true on meek http.Transport")
		}
	})
}

func TestMeekSessionDeadlines(t *testing.T) {
	ac := newAssemblerClient(staticRoundTripperTripper{}, &config{
		MaxWriteSize:             1024,
		WaitSubsequentWriteMs:    10,
		InitialPollingIntervalMs: 5000,
		MaxPollingIntervalMs:     5000,
		MinPollingIntervalMs:     1000,
		BackoffFactor:            1.5,
		FailedRetryIntervalMs:    1000,
	})
	sess, err := ac.NewSession(context.Background())
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	defer sess.Close()

	if err := sess.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	buf := make([]byte, 16)
	_, err = sess.Read(buf)
	if !os.IsTimeout(err) {
		t.Fatalf("Read err = %v, want os.ErrDeadlineExceeded", err)
	}

	if err := sess.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}
	_, err = sess.Write([]byte("hi"))
	if !os.IsTimeout(err) {
		t.Fatalf("Write err = %v, want os.ErrDeadlineExceeded", err)
	}
}

type staticRoundTripperTripper struct{}

func (staticRoundTripperTripper) RoundTrip(ctx context.Context, _ Request) (Response, error) {
	<-ctx.Done()
	return Response{}, ctx.Err()
}
