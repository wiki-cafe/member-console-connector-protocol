// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"membcons.dev/connector/pairing"
)

// ErrNoCode is the reason a case that needs a live code is reported failed when
// none comes.
var ErrNoCode = errors.New("no further code came from standard input")

// Codes holds the push connector's pairing code and reads further ones. A code
// ends once a proof has verified under it or five failed proofs have been spent on
// it, so a case that needs a live code after that names itself and reads a further
// code the connector shows from standard input. The suite needs one further code for
// the cases of failed proofs and one for the cases that need a proof that verifies.
type Codes struct {
	mu     sync.Mutex
	secret string // the secret held, after the entry normalisation; empty when none
	in     *bufio.Reader
	prompt io.Writer
	// show, when it is set, asks the connector's author for a live code in place of reading
	// one from in: it returns the line the author gave.
	show  func(ctx context.Context, caseID string) (string, error)
	given []string // every form of a code the suite has seen, for the report's redaction
	// ended is the run's note of standard input ending; it is nil outside a run.
	ended *inputEnd
}

// NewCodes starts with the code entered on the command line, which may be empty,
// and reads further codes from in, naming the case on prompt.
func NewCodes(initial string, in io.Reader, prompt io.Writer) (*Codes, error) {
	c := &Codes{prompt: prompt}
	if in != nil {
		c.in = bufio.NewReader(in)
	}
	if strings.TrimSpace(initial) != "" {
		if err := c.hold(initial); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (c *Codes) hold(entered string) error {
	entered = strings.TrimSpace(entered)
	s, err := pairing.NormaliseSecret(entered)
	if err != nil {
		return err
	}
	c.secret = s
	c.given = append(c.given, entered, s, pairing.ShowSecret(s))
	return nil
}

// Live returns the secret of a live code for the case. When the suite holds none,
// it names the case on the prompt, reads one line from standard input and holds it.
// A line that is no code returns ErrNoCode, and the case is reported failed; an end of
// input stops the run. The read ends with ctx, so an interrupt does not wait for a line.
func (c *Codes) Live(ctx context.Context, caseID string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.secret != "" {
		return c.secret, nil
	}
	if c.show != nil {
		line, err := c.show(ctx, caseID)
		if err != nil {
			return "", fmt.Errorf("no live code: %w", err)
		}
		if herr := c.hold(line); herr != nil {
			return "", fmt.Errorf("%w: the driver program printed what is no code", ErrNoCode)
		}
		return c.secret, nil
	}
	const asked = "enter the code the connector shows"
	if c.ended != nil {
		if err := c.ended.stopped(); err != nil {
			return "", err
		}
	}
	if c.in == nil {
		return "", ErrNoCode
	}
	if c.prompt != nil {
		if _, err := fmt.Fprintf(c.prompt, "membcons-conformance: the case %s needs a live code; enter the code the connector shows:\n", caseID); err != nil {
			return "", err
		}
	}
	type read struct {
		line string
		err  error
	}
	got := make(chan read, 1)
	go func() {
		line, err := c.in.ReadString('\n')
		got <- read{line, err}
	}()
	var line string
	var err error
	select {
	case r := <-got:
		line, err = r.line, r.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
	if strings.TrimSpace(line) == "" {
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		if errors.Is(err, io.EOF) && c.ended != nil {
			return "", c.ended.end(caseID, asked)
		}
		return "", ErrNoCode
	}
	if herr := c.hold(line); herr != nil {
		return "", fmt.Errorf("%w: %v", ErrNoCode, herr)
	}
	return c.secret, nil
}

// Ended tells Codes that the code it holds can no longer be used: a proof verified
// under it, or failed proofs ended it.
func (c *Codes) Ended() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.secret = ""
}

// Secrets returns every form of a code the suite saw, so a report can leave them out.
func (c *Codes) Secrets() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.given...)
}
