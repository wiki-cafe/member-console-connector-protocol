// SPDX-License-Identifier: Apache-2.0

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"membcons.dev/connector/sidecar/internal/loopback"
	"membcons.dev/connector/sidecar/internal/pair"
)

// ShowCode asks the push sidecar at listen, its local interface, for its code with
// `POST /pairing` and writes what it answers: the secret as two groups of five and the
// time it lapses, or why no code is live. It returns true when a code is live.
func ShowCode(ctx context.Context, listen string, out io.Writer) (bool, error) {
	host, port, err := loopback.HostPort(listen)
	if err != nil {
		return false, err
	}
	url := "http://" + net.JoinHostPort(host, port) + "/pairing"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, nil)
	if err != nil {
		return false, err
	}
	cl := &http.Client{Timeout: 10 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		return false, fmt.Errorf("no sidecar answers at %s", listen)
	}
	defer resp.Body.Close()
	var v pair.View
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&v); err != nil || resp.StatusCode != http.StatusOK {
		return false, errors.New("the sidecar at " + listen + " makes no code: it is not a push sidecar")
	}
	switch v.State {
	case pair.StateLive:
		fmt.Fprintf(out, "%s\nlapses at %s\n", v.Code, v.LapsesAt)
		return true, nil
	case pair.StatePaired:
		fmt.Fprintln(out, "no code: the sidecar is paired; start it with --repair to pair it again")
	default:
		fmt.Fprintf(out, "no code is live: the last one ended because %s\n", v.Ended)
	}
	return false, nil
}
