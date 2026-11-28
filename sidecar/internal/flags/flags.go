// SPDX-License-Identifier: Apache-2.0

// Package flags reads the sidecar's command line and checks it before anything is
// bound or sent. Every refusal here happens at start, with no listener open and no
// request made.
package flags

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"membcons.dev/connector/pairing"
	"membcons.dev/connector/sidecar/internal/loopback"
)

// The two transports.
const (
	Push = "push"
	Pull = "pull"
)

// The defaults.
const (
	// DefaultListen is the local interface's address.
	DefaultListen = "127.0.0.1:8470"
	// DefaultConnector is where the connector's own code is called.
	DefaultConnector = "127.0.0.1:8471"
	// DefaultPushListen is the address the console's endpoints are served on under push.
	DefaultPushListen = "127.0.0.1:8443"
)

// Command is what the program was asked to do.
type Command string

const (
	// Run carries the protocol for a connector until it is stopped.
	Run Command = "run"
	// Code asks a running push sidecar for its pairing code.
	Code Command = "code"
)

// Config is a command line, checked.
type Config struct {
	Command Command
	// Transport is Push or Pull.
	Transport string
	// Listen is the local interface's `host:port`, a loopback address.
	Listen string
	// Connector is the base URL of the connector's own code, a loopback address.
	Connector string
	// PushListen is, under push, the address the console's endpoints are served on.
	PushListen string
	// TLSCert and TLSKey are, under push, the PEM files of the push listener's
	// certificate chain and private key; both or neither.
	TLSCert, TLSKey string
	// Manifest is the connector's manifest file.
	Manifest string
	// Store is the sidecar's store file.
	Store string
	// Repair pairs again, keeping the store of the same connection.
	Repair bool
	// PullCode is the code argument under pull, as given; PullParsed is its parse.
	PullCode   string
	PullParsed *pairing.PullCode
}

// Usage is the text of the command line.
const Usage = `usage:
  membcons-sidecar --transport pull --manifest FILE --store FILE [flags] [PULL-CODE]
  membcons-sidecar --transport push --manifest FILE --store FILE [flags]
  membcons-sidecar code [--listen HOST:PORT]

flags:
  --transport push|pull   the transport the connection runs under
  --listen HOST:PORT      the local interface, a loopback address (default ` + DefaultListen + `)
  --connector ADDRESS     the connector's own code, a loopback address (default ` + DefaultConnector + `)
  --manifest FILE         the connector's manifest, a JSON file
  --store FILE            the sidecar's store
  --repair                pair again, keeping the store of the same connection
  --push-listen ADDRESS   push only: where the console's endpoints are served (default ` + DefaultPushListen + `)
  --tls-cert FILE         push only: the certificate chain, PEM
  --tls-key FILE          push only: its private key, PEM

The pull code is the one argument under pull. Under push the sidecar makes the code
when its connector's code sends POST /pairing or an operator runs "membcons-sidecar code".`

// ErrHelp is returned for -h and --help; the usage has been written.
var ErrHelp = flag.ErrHelp

// Parse reads args, which exclude the program's name. Usage and flag errors go to
// errOut.
func Parse(args []string, errOut io.Writer) (Config, error) {
	cmd := Run
	if len(args) > 0 && args[0] == string(Code) {
		cmd, args = Code, args[1:]
	}
	var c Config
	c.Command = cmd
	fs := flag.NewFlagSet("membcons-sidecar", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.Usage = func() { fmt.Fprintln(errOut, Usage) }
	fs.StringVar(&c.Listen, "listen", DefaultListen, "")
	if cmd == Run {
		fs.StringVar(&c.Transport, "transport", "", "")
		fs.StringVar(&c.Connector, "connector", DefaultConnector, "")
		fs.StringVar(&c.PushListen, "push-listen", "", "")
		fs.StringVar(&c.TLSCert, "tls-cert", "", "")
		fs.StringVar(&c.TLSKey, "tls-key", "", "")
		fs.StringVar(&c.Manifest, "manifest", "", "")
		fs.StringVar(&c.Store, "store", "", "")
		fs.BoolVar(&c.Repair, "repair", false, "")
	}
	// The standard parser stops at the first argument that is not a flag; the pull
	// code may stand anywhere among the flags, so each stop takes one positional
	// argument and parsing goes on.
	var positional []string
	for {
		if err := fs.Parse(args); err != nil {
			return Config{}, err
		}
		if fs.NArg() == 0 {
			break
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	if err := c.check(positional, given); err != nil {
		return Config{}, err
	}
	return c, nil
}

func (c *Config) check(positional []string, given map[string]bool) error {
	if _, _, err := loopback.HostPort(c.Listen); err != nil {
		return fmt.Errorf("--listen: %w", err)
	}
	if c.Command == Code {
		if len(positional) > 0 {
			return fmt.Errorf("unexpected argument %q", positional[0])
		}
		return nil
	}
	if len(positional) > 1 {
		return fmt.Errorf("unexpected argument %q: the pull code is the only argument", positional[1])
	}
	base, err := loopback.BaseURL(c.Connector)
	if err != nil {
		return fmt.Errorf("--connector: %w", err)
	}
	c.Connector = base
	switch c.Transport {
	case Push:
		if len(positional) > 0 {
			return errors.New("--transport push takes no code: the sidecar makes its own and shows it on request")
		}
		if (c.TLSCert == "") != (c.TLSKey == "") {
			return errors.New("--tls-cert and --tls-key are given together or not at all")
		}
		if !given["push-listen"] {
			c.PushListen = DefaultPushListen
		}
	case Pull:
		for _, name := range []string{"push-listen", "tls-cert", "tls-key"} {
			if given[name] {
				return fmt.Errorf("--%s belongs to --transport push", name)
			}
		}
		if len(positional) > 0 {
			c.PullCode = positional[0]
			code, err := pairing.ParsePullCode(c.PullCode)
			if err != nil {
				return errors.New("the pull code is malformed")
			}
			c.PullParsed = &code
		}
		if c.Repair && c.PullParsed == nil {
			return errors.New("--repair under pull needs the new pull code")
		}
	default:
		return errors.New("--transport is push or pull")
	}
	if strings.TrimSpace(c.Manifest) == "" {
		return errors.New("--manifest is needed")
	}
	if strings.TrimSpace(c.Store) == "" {
		return errors.New("--store is needed")
	}
	return nil
}
