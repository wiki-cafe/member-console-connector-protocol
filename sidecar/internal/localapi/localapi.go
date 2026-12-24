// SPDX-License-Identifier: Apache-2.0

// Package localapi is the sidecar's local interface: the JSON the connector's own code
// exchanges with the sidecar on the loopback interface. Every request carries JSON and
// every answer is JSON.
package localapi

import (
	"net"
	"net/http"
	"net/netip"
	"strings"

	"membcons.dev/connector/sidecar/internal/localjson"
	"membcons.dev/connector/sidecar/internal/pair"
)

// Pairing is what `/pairing` shows and does under push.
type Pairing interface {
	View() pair.View
	MakeCode() (pair.View, error)
}

// Config says what the local interface serves.
type Config struct {
	// Pairing serves `/pairing`; it is nil under pull, which makes no code.
	Pairing Pairing
}

// Handler returns the local interface. It serves `/pairing` under push, and nothing of
// the console's endpoints: a path it does not serve is a JSON 404.
func Handler(c Config) http.Handler {
	mux := http.NewServeMux()
	if c.Pairing != nil {
		mux.HandleFunc("GET /pairing", func(w http.ResponseWriter, r *http.Request) {
			// How the pairing stands, never the code: many programs fetch an address for
			// somebody else and show what came back, and all of them send `GET`. Whoever
			// holds the code can pair the sidecar with a console of their own.
			v := c.Pairing.View()
			v.Code = ""
			localjson.Object(w, http.StatusOK, v)
		})
		mux.HandleFunc("POST /pairing", func(w http.ResponseWriter, r *http.Request) {
			v, err := c.Pairing.MakeCode()
			if err != nil {
				localjson.Error(w, http.StatusInternalServerError, "no code could be made")
				return
			}
			localjson.Object(w, http.StatusOK, v)
		})
	}
	return sameMachineOnly(jsonOnly(mux))
}

// sameMachineOnly refuses a request that names a host other than the loopback addresses
// and `localhost`, and a request a web page sent (it carries an `Origin`): a page in a
// browser on the sidecar's machine reaches the loopback interface by rebinding a name
// to it, and the interface answers `POST /pairing` with the live push code. The connector's own code sends
// neither.
func sameMachineOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !loopbackHost(r.Host) || r.Header.Get("Origin") != "" {
			localjson.Error(w, http.StatusForbidden, "the local interface answers the connector's own code at a loopback address")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// loopbackHost reports whether a Host header, without its port, is `localhost` or a
// loopback IP address.
func loopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// jsonOnly refuses a request that carries a body that is not JSON, and answers every
// refusal the mux makes with JSON.
func jsonOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength != 0 && !localjson.IsJSON(r.Header.Get("Content-Type")) {
			localjson.Error(w, http.StatusUnsupportedMediaType, "the request is JSON: send Content-Type: application/json")
			return
		}
		next.ServeHTTP(&jsonErrors{ResponseWriter: w}, r)
	})
}

// jsonErrors turns the plain-text 404 and 405 of the mux into JSON answers.
type jsonErrors struct {
	http.ResponseWriter
	replaced bool
}

func (j *jsonErrors) WriteHeader(status int) {
	if (status == http.StatusNotFound || status == http.StatusMethodNotAllowed) &&
		j.Header().Get("Content-Type") != localjson.ContentType {
		j.replaced = true
		msg := "no such path on the local interface"
		if status == http.StatusMethodNotAllowed {
			msg = "the method is not allowed on this path"
		}
		h := j.Header()
		h.Del("Content-Length")
		localjson.Error(j.ResponseWriter, status, msg)
		return
	}
	j.ResponseWriter.WriteHeader(status)
}

func (j *jsonErrors) Write(p []byte) (int, error) {
	if j.replaced {
		return len(p), nil
	}
	return j.ResponseWriter.Write(p)
}
