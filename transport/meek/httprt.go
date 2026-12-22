package meek

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
)

const maxMeekResponseBytes = 4 << 20

// httpTripperClient round-trips meek requests over a transport that is fixed
// at dialer construction: the meek URL, the TLS settings and the parent
// dialer are all per-proxy configuration, so each dialer owns one transport
// outright and no runtime cache is needed.
type httpTripperClient struct {
	url          string
	roundTripper http.RoundTripper
}

func (c *httpTripperClient) RoundTrip(ctx context.Context, req Request) (resp Response, err error) {
	connectionTagStr := base64.RawURLEncoding.EncodeToString(req.ConnectionTag)

	// Bind the request to the caller's context: without it neither the round
	// trip nor the body read can be cancelled, so a silent meek relay wedges
	// the caller (and the connectivity check that issued it) forever.
	httpRequest, err := http.NewRequestWithContext(ctx, "POST", c.url, bytes.NewReader(req.Data))
	if err != nil {
		return
	}
	httpRequest.Header.Set("X-Session-ID", connectionTagStr)

	httpResp, err := c.roundTripper.RoundTrip(httpRequest)
	if err != nil {
		return
	}
	defer httpResp.Body.Close()

	if httpResp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(httpResp.Body, 4096))
		return Response{}, fmt.Errorf("meek: unexpected HTTP status %d", httpResp.StatusCode)
	}

	result, err := io.ReadAll(io.LimitReader(httpResp.Body, maxMeekResponseBytes+1))
	if err != nil {
		return
	}
	if len(result) > maxMeekResponseBytes {
		return Response{}, fmt.Errorf("meek: response body exceeds limit (%d bytes)", maxMeekResponseBytes)
	}
	return Response{Data: result}, nil
}
