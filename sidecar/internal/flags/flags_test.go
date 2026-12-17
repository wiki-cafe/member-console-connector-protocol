// SPDX-License-Identifier: Apache-2.0

package flags_test

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"membcons.dev/connector/pairing"
	"membcons.dev/connector/sidecar/internal/flags"
)

const id = "0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12"

func pullCode() string {
	return pairing.FormatPullCode("https://console.example.org", id, make(ed25519.PublicKey, 32), "A0CDE1GHJK")
}

func parse(args ...string) (flags.Config, error) {
	return flags.Parse(args, strings.NewReader(""), &bytes.Buffer{})
}

func parseWithStdin(stdin string, args ...string) (flags.Config, error) {
	return flags.Parse(args, strings.NewReader(stdin), &bytes.Buffer{})
}

func TestDefaultsApply(t *testing.T) {
	c, err := parse("--transport", "push", "--manifest", "m.json", "--store", "s.json")
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != "127.0.0.1:8470" || c.Connector != "http://127.0.0.1:8471" || c.PushListen != flags.DefaultPushListen {
		t.Errorf("%+v", c)
	}
	if c.Command != flags.Run {
		t.Errorf("command %q", c.Command)
	}
}

func TestANonLoopbackListenIsRefused(t *testing.T) {
	_, err := parse("--transport", "push", "--manifest", "m", "--store", "s", "--listen", "0.0.0.0:8470")
	if err == nil || !strings.Contains(err.Error(), "--listen") {
		t.Fatalf("%v", err)
	}
	if _, err := parse("code", "--listen", "10.0.0.5:8470"); err == nil {
		t.Error("code accepted a non-loopback listen")
	}
}

func TestANonLoopbackConnectorIsRefused(t *testing.T) {
	_, err := parse("--transport", "push", "--manifest", "m", "--store", "s", "--connector", "10.0.0.5:9000")
	if err == nil || !strings.Contains(err.Error(), "--connector") {
		t.Fatalf("%v", err)
	}
}

func TestOneTLSFlagAloneIsRefused(t *testing.T) {
	for _, one := range [][]string{{"--tls-cert", "c.pem"}, {"--tls-key", "k.pem"}} {
		args := append([]string{"--transport", "push", "--manifest", "m", "--store", "s"}, one...)
		if _, err := parse(args...); err == nil {
			t.Errorf("%v accepted", one)
		}
	}
	if _, err := parse("--transport", "push", "--manifest", "m", "--store", "s", "--tls-cert", "c", "--tls-key", "k"); err != nil {
		t.Errorf("both: %v", err)
	}
}

func TestPushFlagsUnderPullAreRefused(t *testing.T) {
	for _, flag := range [][]string{{"--push-listen", "127.0.0.1:1"}, {"--tls-cert", "c"}, {"--tls-key", "k"}} {
		args := append([]string{"--transport", "pull", "--manifest", "m", "--store", "s"}, flag...)
		if _, err := parse(args...); err == nil || !strings.Contains(err.Error(), "push") {
			t.Errorf("%v: %v", flag, err)
		}
	}
}

func TestAPushSidecarTakesNoCode(t *testing.T) {
	if _, err := parse("--transport", "push", "--manifest", "m", "--store", "s", "A0CDE-1GHJK"); err == nil {
		t.Fatal("a code was accepted")
	}
}

func TestAPullCodeIsParsedFromTheOneArgumentWhereverItStands(t *testing.T) {
	for _, args := range [][]string{
		{"--transport", "pull", "--manifest", "m", "--store", "s", pullCode()},
		{pullCode(), "--transport", "pull", "--manifest", "m", "--store", "s"},
		{"--transport", "pull", pullCode(), "--manifest", "m", "--store", "s"},
	} {
		c, err := parse(args...)
		if err != nil {
			t.Fatalf("%v", err)
		}
		if c.PullParsed == nil || c.PullParsed.ConnectionID != id || c.PullParsed.Base != "https://console.example.org" || c.PullParsed.Secret != "A0CDE1GHJK" {
			t.Errorf("%+v", c.PullParsed)
		}
	}
}

func TestAMalformedPullCodeIsRefusedAtStart(t *testing.T) {
	_, err := parse("--transport", "pull", "--manifest", "m", "--store", "s", "123456789")
	if err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("%v", err)
	}
	if strings.Contains(err.Error(), "123456789") {
		t.Error("the refusal echoes the code")
	}
}

func TestADashTakesThePullCodeFromTheFirstLineOfStandardInput(t *testing.T) {
	for _, stdin := range []string{pullCode() + "\n", pullCode(), pullCode() + "\r\n", pullCode() + "\nsecond line\n"} {
		for _, args := range [][]string{
			{"--transport", "pull", "--manifest", "m", "--store", "s", "-"},
			{"-", "--transport", "pull", "--manifest", "m", "--store", "s", "--repair"},
		} {
			c, err := parseWithStdin(stdin, args...)
			if err != nil {
				t.Fatalf("%q %v: %v", stdin, args, err)
			}
			if c.PullParsed == nil || c.PullParsed.ConnectionID != id || c.PullParsed.Secret != "A0CDE1GHJK" || c.PullCode != strings.TrimSpace(pullCode()) {
				t.Errorf("%q %v: %+v", stdin, args, c.PullParsed)
			}
		}
	}
}

func TestAMalformedPullCodeOnStandardInputIsRefusedAsAMalformedArgumentIs(t *testing.T) {
	_, err := parseWithStdin("123456789\n", "--transport", "pull", "--manifest", "m", "--store", "s", "-")
	if err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("%v", err)
	}
	if strings.Contains(err.Error(), "123456789") {
		t.Error("the refusal echoes the code")
	}
}

func TestNoPullCodeOnStandardInputIsRefused(t *testing.T) {
	for _, stdin := range []string{"", "\n", "  \n"} {
		_, err := parseWithStdin(stdin, "--transport", "pull", "--manifest", "m", "--store", "s", "-")
		if err == nil || !strings.Contains(err.Error(), "standard input") {
			t.Errorf("%q: %v", stdin, err)
		}
	}
}

// A reader that fails the test when it is read.
type unreadable struct{ t *testing.T }

func (u unreadable) Read([]byte) (int, error) {
	u.t.Error("standard input was read")
	return 0, io.EOF
}

func TestStandardInputIsReadOnlyAfterTheOtherFlagsAreChecked(t *testing.T) {
	for _, args := range [][]string{
		{"--transport", "pull", "--store", "s", "-"},
		{"--transport", "pull", "--manifest", "m", "-"},
		{"--transport", "pull", "--manifest", "m", "--store", "s", "--push-listen", "127.0.0.1:1", "-"},
	} {
		if _, err := flags.Parse(args, unreadable{t}, &bytes.Buffer{}); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}

func TestTheFirstLineIsReadWithoutWaitingForTheEndOfStandardInput(t *testing.T) {
	r, w := io.Pipe()
	defer w.Close()
	go func() { _, _ = io.WriteString(w, pullCode()+"\n") }()
	type result struct {
		c   flags.Config
		err error
	}
	done := make(chan result, 1)
	go func() {
		c, err := flags.Parse([]string{"--transport", "pull", "--manifest", "m", "--store", "s", "-"}, r, &bytes.Buffer{})
		done <- result{c, err}
	}()
	select {
	case res := <-done:
		if res.err != nil || res.c.PullParsed == nil || res.c.PullParsed.ConnectionID != id {
			t.Errorf("%+v %v", res.c.PullParsed, res.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Parse waited for standard input to end after its first line")
	}
}

// counted counts the bytes read of it.
type counted struct {
	r io.Reader
	n int
}

func (c *counted) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func TestALineLongerThanTheBoundIsMalformedAndReadNoFurther(t *testing.T) {
	in := &counted{r: strings.NewReader(strings.Repeat("a", 1<<20) + "\n")}
	_, err := flags.Parse([]string{"--transport", "pull", "--manifest", "m", "--store", "s", "-"}, in, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("%v", err)
	}
	if in.n > 1<<16 {
		t.Errorf("%d bytes were read of standard input, more than the bound of %d", in.n, 1<<16)
	}
}

// failing gives some text and then fails.
type failing struct{ text string }

func (f *failing) Read(p []byte) (int, error) {
	if f.text == "" {
		return 0, errors.New("the read failed")
	}
	n := copy(p, f.text)
	f.text = f.text[n:]
	return n, nil
}

func TestAFailingStandardInputIsRefusedWithoutTheTextRead(t *testing.T) {
	_, err := flags.Parse([]string{"--transport", "pull", "--manifest", "m", "--store", "s", "-"}, &failing{text: "SECRETPART-1GHJK"}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "cannot be read") {
		t.Fatalf("%v", err)
	}
	if strings.Contains(err.Error(), "SECRETPART") {
		t.Error("the refusal echoes what was read")
	}
}

func TestADashIsNoCodeUnderPushAndForTheCodeCommand(t *testing.T) {
	if _, err := parseWithStdin(pullCode()+"\n", "--transport", "push", "--manifest", "m", "--store", "s", "-"); err == nil {
		t.Error("push accepted a dash")
	}
	if _, err := parseWithStdin(pullCode()+"\n", "code", "-"); err == nil {
		t.Error("code accepted a dash")
	}
}

func TestRepairUnderPullNeedsACode(t *testing.T) {
	if _, err := parse("--transport", "pull", "--manifest", "m", "--store", "s", "--repair"); err == nil {
		t.Error("accepted")
	}
	if _, err := parse("--transport", "push", "--manifest", "m", "--store", "s", "--repair"); err != nil {
		t.Errorf("push: %v", err)
	}
}

func TestTransportManifestAndStoreAreNeeded(t *testing.T) {
	for _, args := range [][]string{
		{"--manifest", "m", "--store", "s"},
		{"--transport", "carrier", "--manifest", "m", "--store", "s"},
		{"--transport", "push", "--store", "s"},
		{"--transport", "push", "--manifest", "m"},
	} {
		if _, err := parse(args...); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}

func TestTheCodeCommand(t *testing.T) {
	c, err := parse("code")
	if err != nil || c.Command != flags.Code || c.Listen != flags.DefaultListen {
		t.Fatalf("%+v %v", c, err)
	}
	if _, err := parse("code", "extra"); err == nil {
		t.Error("an argument was accepted")
	}
}

func TestHelp(t *testing.T) {
	var out bytes.Buffer
	_, err := flags.Parse([]string{"--help"}, strings.NewReader(""), &out)
	if !errors.Is(err, flags.ErrHelp) || !strings.Contains(out.String(), "usage") {
		t.Errorf("%v %q", err, out.String())
	}
}
