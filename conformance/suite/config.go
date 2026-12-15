// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os/exec"
	"strings"
	"time"
)

// The two transports a run can play.
const (
	Push = "push"
	Pull = "pull"
)

// Release is the conformance suite's release, set when the program is built.
var Release = "development"

// Config is a run's command line.
type Config struct {
	// Transport is `push` or `pull`.
	Transport string
	// Address is the push connector's address: an https URL that may carry a path,
	// without user information, query or fragment, stored without a trailing slash.
	Address string
	// Code is the pairing code the push connector shows.
	Code string
	// Listen is the host:port the suite serves the console's endpoints on. It
	// defaults to the host and port of PublicURL.
	Listen string
	// PublicURL is the console's base the connector reaches: the base the pull code
	// carries, the `console_base` of the push `pair` call, and the name the test
	// authority's certificate carries.
	PublicURL string
	// Report is a file the JSON report is also written to.
	Report string
	// CAOut is a file the test authority's certificate is written to as soon as the
	// suite has made it, so a connector can trust it before the run pairs.
	CAOut string
	// CADir is the directory the test authority is kept in across runs. ParseArgs
	// defaults it to DefaultAuthorityDir, unless --per-run-authority is given. A Config
	// that leaves it empty makes the run's own authority, which lives for a day and
	// limits no name.
	CADir string
	// SystemRoots is a PEM file of the system's authorities for the trust file, for a
	// platform that keeps them in no file.
	SystemRoots string
	// PairTimeout is how long a pull run waits for the connector to pair.
	PairTimeout time.Duration
	// Driver is a program the suite sends every request to, run once for each, in place
	// of asking the author on standard error and reading standard input.
	Driver string
	// DriverTimeout is how long one request to Driver may take; it defaults to
	// DefaultDriverTimeout.
	DriverTimeout time.Duration
}

// ParseArgs reads the command line. Usage and flag errors go to errOut.
func ParseArgs(args []string, errOut io.Writer) (Config, error) {
	var c Config
	var perRun bool
	fs := flag.NewFlagSet("membcons-conformance", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.Usage = func() {
		fmt.Fprint(errOut, "usage: membcons-conformance --transport push|pull --public-url URL [flags]\n       membcons-conformance cert [flags]\n\nThe cert command issues a push connector's listener certificate from the test authority.\n")
		fs.PrintDefaults()
	}
	fs.StringVar(&c.Transport, "transport", "", "the transport to play: push or pull")
	fs.StringVar(&c.Address, "address", "", "push: the connector's address, an https URL that may carry a path")
	fs.StringVar(&c.Code, "code", "", "push: the pairing code the connector shows")
	fs.StringVar(&c.Listen, "listen", "", "host:port the console's endpoints are served on (default: the host and port of --public-url)")
	fs.StringVar(&c.PublicURL, "public-url", "", "the console's base the connector reaches, an https URL")
	fs.StringVar(&c.Report, "report", "", "write the JSON report to this file")
	fs.StringVar(&c.CAOut, "ca-out", "", "write the test authority's certificate to this file")
	fs.StringVar(&c.CADir, "ca-dir", "", "the directory the test authority is kept in across runs (default: membcons-conformance in the user's data directory)")
	fs.StringVar(&c.SystemRoots, "system-roots", "", "a PEM file of the system's authorities, for the trust file, where the platform keeps them in no file")
	fs.BoolVar(&perRun, "per-run-authority", false, "use an authority made for this run alone, which lives for a day and signs any name, in place of the lasting one; for a console name outside the permitted names (not with --ca-dir or --system-roots)")
	fs.DurationVar(&c.PairTimeout, "pair-timeout", 10*time.Minute, "pull: how long to wait for the connector to pair")
	fs.StringVar(&c.Driver, "driver", "", "the path of a program (./driver.sh; a bare name is looked up on PATH) that does what the suite asks of the connector's author, run once for each request as `PROGRAM VERB [-- VALUES...]` without a shell, in place of asking on standard error and reading standard input; see \"Running unattended with --driver\" in the README")
	fs.DurationVar(&c.DriverTimeout, "driver-timeout", DefaultDriverTimeout, "with --driver: how long one request may take before the program is killed and the case fails")
	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}
	if fs.NArg() > 0 {
		return Config{}, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if perRun {
		// The run's own authority keeps nothing in a directory, so a flag about the
		// directory is a mistake that would otherwise do nothing.
		if c.CADir != "" {
			return Config{}, errors.New("--per-run-authority and --ca-dir are exclusive: the authority of one run is kept in no directory")
		}
		if c.SystemRoots != "" {
			return Config{}, errors.New("--per-run-authority and --system-roots are exclusive: the authority of one run writes no trust file")
		}
	} else {
		if err := checkSystemRootsFlag(c.SystemRoots); err != nil {
			return Config{}, err
		}
		if c.CADir == "" {
			dir, err := DefaultAuthorityDir()
			if err != nil {
				return Config{}, err
			}
			c.CADir = dir
		}
	}
	if err := c.Normalise(); err != nil {
		return Config{}, err
	}
	return c, nil
}

// Normalise checks the configuration and fills what it defaults.
func (c *Config) Normalise() error {
	switch c.Transport {
	case Push:
		if c.Address == "" {
			return errors.New("--transport push needs --address")
		}
		if strings.TrimSpace(c.Code) == "" {
			return errors.New("--transport push needs --code")
		}
		addr, err := httpsURL("--address", c.Address)
		if err != nil {
			return err
		}
		c.Address = addr
	case Pull:
		if c.Address != "" || c.Code != "" {
			return errors.New("--address and --code belong to --transport push")
		}
	default:
		return errors.New("--transport is push or pull")
	}
	if c.PublicURL == "" {
		return errors.New("--public-url is needed: the console's base the connector reaches")
	}
	base, err := httpsURL("--public-url", c.PublicURL)
	if err != nil {
		return err
	}
	c.PublicURL = base
	if c.CADir != "" {
		u, _ := url.Parse(base)
		if _, err := PermittedName(u.Hostname()); err != nil {
			return fmt.Errorf("--public-url: %w; its host is the name the console's certificate carries", err)
		}
	}
	if c.Listen == "" {
		u, _ := url.Parse(base)
		port := u.Port()
		if port == "" {
			port = "443"
		}
		c.Listen = net.JoinHostPort(u.Hostname(), port)
	}
	if c.PairTimeout <= 0 {
		c.PairTimeout = 10 * time.Minute
	}
	if c.DriverTimeout <= 0 {
		c.DriverTimeout = DefaultDriverTimeout
	}
	if c.Driver != "" {
		if _, err := exec.LookPath(c.Driver); err != nil {
			return fmt.Errorf("--driver: %w", err)
		}
	}
	return nil
}

// httpsURL checks an https URL with no user information, query or fragment and
// returns it without a trailing slash.
func httpsURL(flagName, s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("%s is an https URL", flagName)
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(s, "#") {
		return "", fmt.Errorf("%s carries no user information, query or fragment", flagName)
	}
	return strings.TrimRight(s, "/"), nil
}
