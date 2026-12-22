// SPDX-License-Identifier: Apache-2.0

// Package connector calls the connector's own code, at the loopback address in
// `--connector`. A call is a JSON `POST`; the sidecar sends no field of the protocol's
// signed envelope in the body, names the connection in the header `ConnectionHeader`, and the
// code answers with JSON.
package connector

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"google.golang.org/protobuf/proto"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/sidecar/internal/localjson"
	"membcons.dev/connector/sidecar/internal/manifestfile"
	"membcons.dev/connector/sign"
)

// ErrUndeclared is the refusal to call the connector's code for an optional class its
// manifest does not declare. No request is made.
var ErrUndeclared = errors.New("the manifest does not declare the class")

// ConnectionHeader is the request header that names, on every call to the connector's code,
// the identifier of the connection the call is for. A mark that locks a password names the
// connection (spec/obligations.md, "A switch entry"), and a name the code made up would be lost
// with its store.
const ConnectionHeader = "Membcons-Connection-Id"

// Client calls the connector's code.
type Client struct {
	// Base is the connector's base URL, without a trailing slash.
	Base string
	// HTTP is the HTTP client; it defaults to one with a 30 second timeout that follows
	// no redirect.
	HTTP *http.Client
	// Manifest returns the manifest the sidecar announces, which says which optional
	// classes the connector's code carries out.
	Manifest func() *v0_1.Manifest
	// ConnectionID is the identifier sent in ConnectionHeader.
	ConnectionID string
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Post sends in, without the members of the signed envelope and the generations of the
// sidecar's store, to the connector's code at
// path, and reads the JSON answer into out. A status other than 200, an answer that is
// not JSON and an answer that does not read are errors, and none of them carries the
// body, which may hold what the code answered about a person.
func (c *Client) Post(ctx context.Context, path string, in, out proto.Message) error {
	body, err := localjson.Marshal(localjson.WithoutEnvelope(in))
	if err == nil {
		body, err = localjson.WithoutGenerations(body)
	}
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", localjson.ContentType)
	req.Header.Set("Accept", localjson.ContentType)
	req.Header.Set(ConnectionHeader, c.ConnectionID)
	resp, err := c.http().Do(req)
	if err != nil {
		return fmt.Errorf("the connector's code at %s did not answer", path)
	}
	defer resp.Body.Close()
	raw, err := sign.ReadBody(resp.Body, resp.Header.Get("Content-Encoding"))
	switch {
	case errors.Is(err, sign.ErrTooLarge):
		return fmt.Errorf("the connector's code at %s answered a body larger than 1 MiB", path)
	case err != nil:
		return fmt.Errorf("the connector's code at %s answered no body", path)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the connector's code at %s answered HTTP status %d", path, resp.StatusCode)
	}
	if !localjson.IsJSON(resp.Header.Get("Content-Type")) {
		return fmt.Errorf("the connector's code at %s answered %w", path, localjson.ErrNotJSON)
	}
	if err := localjson.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("the connector's code at %s answered a body that does not read", path)
	}
	return nil
}

// PostClass is Post for an operation of an optional class. It makes no request, and
// returns ErrUndeclared, when the manifest does not declare the class.
func (c *Client) PostClass(ctx context.Context, class, path string, in, out proto.Message) error {
	if c.Manifest == nil || !manifestfile.Declares(c.Manifest(), class) {
		return fmt.Errorf("%w %q", ErrUndeclared, class)
	}
	return c.Post(ctx, path, in, out)
}
