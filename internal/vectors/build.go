// SPDX-License-Identifier: Apache-2.0

package vectors

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf16"
)

// Dir is where the vectors of protocol 0.1 are written, from the repository's
// root.
const Dir = "vectors/0.1"

// SamplePath is the sample manifest, which the vectors keep as a file of its own.
const SamplePath = Dir + "/manifest/sample.json"

// Files returns every generated vector file, by path from the repository's root,
// computed from the definitions and the rules of this package and from the sample
// manifest, which is read by the caller. Writing the same inputs gives the same
// bytes.
func Files(sample []byte) (map[string][]byte, error) {
	pd, err := buildPairing()
	if err != nil {
		return nil, fmt.Errorf("pairing vectors: %w", err)
	}
	mf, err := buildMessages(pd)
	if err != nil {
		return nil, fmt.Errorf("message vectors: %w", err)
	}
	var applyBody string
	for _, m := range mf.Messages {
		if m.Message == "Apply" {
			applyBody = m.Canonical
			break
		}
	}
	sf, err := buildSignatures(applyBody)
	if err != nil {
		return nil, fmt.Errorf("signature vectors: %w", err)
	}
	out := map[string][]byte{}
	for path, v := range map[string]any{
		Dir + "/messages.json":         mf,
		Dir + "/signatures.json":       sf,
		Dir + "/pairing.json":          &pd.file,
		Dir + "/manifest/valid.json":   buildValidManifests(sample),
		Dir + "/manifest/refused.json": buildRefusedManifests(),
	} {
		b, err := Marshal(v)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out[path] = b
	}
	return out, nil
}

// Marshal writes a vector file: indented JSON, in ASCII only (a character
// outside ASCII is written as its \u escape, so that a tab or a no-break space in
// a vector can be seen), with a final newline.
func Marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	var out strings.Builder
	for _, r := range b.String() {
		switch {
		case r < 0x80:
			out.WriteRune(r)
		case r > 0xffff:
			r1, r2 := utf16.EncodeRune(r)
			fmt.Fprintf(&out, `\u%04x\u%04x`, r1, r2)
		default:
			fmt.Fprintf(&out, `\u%04x`, r)
		}
	}
	return []byte(out.String()), nil
}
