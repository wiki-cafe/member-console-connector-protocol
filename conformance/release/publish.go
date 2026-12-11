// SPDX-License-Identifier: Apache-2.0

package release

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Forge is the forge's API a release is made on: Gitea's, which Forgejo serves too.
type Forge struct {
	// BaseURL is the forge's address, without a path.
	BaseURL string
	// Repo is `owner/name`.
	Repo string
	// Token is a token that may write releases of the repository. It is sent in the
	// Authorization header and nowhere else, and no error carries it.
	Token string
	// Client sends the requests; it defaults to one with a timeout.
	Client *http.Client
}

type apiRelease struct {
	ID      int64  `json:"id"`
	TagName string `json:"tag_name"`
	Draft   bool   `json:"draft"`
	Assets  []struct {
		Name string `json:"name"`
	} `json:"assets"`
}

func (f Forge) client() *http.Client {
	if f.Client != nil {
		return f.Client
	}
	return &http.Client{Timeout: 10 * time.Minute}
}

func (f Forge) do(ctx context.Context, method, path string, contentType string, body io.Reader, out any) (int, error) {
	// path may carry a query, which a path join would escape.
	u := strings.TrimRight(f.BaseURL, "/") + "/api/v1/repos/" + f.Repo + path
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "token "+f.Token)
	req.Header.Set("Accept", "application/json")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := f.client().Do(req)
	if err != nil {
		return 0, errors.New(strings.ReplaceAll(err.Error(), f.Token, "***"))
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("%s %s: HTTP status %d", method, path, resp.StatusCode)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, fmt.Errorf("%s %s: the answer does not decode: %v", method, path, err)
		}
	}
	return resp.StatusCode, nil
}

// Publish makes the release of a tag, if there is none, and attaches the programs and
// the licence files of dir to it. A directory that holds anything but the programs and
// the licence files of a release is refused, and so is a published release that
// already holds one of them: a published release is never changed.
//
// A release made here is a draft until all five programs and the licence files are
// attached, and is then published, so that a failure half way leaves no public release
// with some of the programs or without the licences. A run again finds the draft and
// attaches the files it lacks.
func Publish(ctx context.Context, f Forge, tag, dir string) error {
	return Conformance.Publish(ctx, f, tag, dir)
}

// Publish makes the release of a tag of the product and attaches its programs and the
// licence files, as the package's Publish does for the conformance suite.
func (p Product) Publish(ctx context.Context, f Forge, tag, dir string) error {
	if _, err := p.VersionOfTag(tag); err != nil {
		return err
	}
	if f.BaseURL == "" || f.Repo == "" || f.Token == "" {
		return errors.New("release: the forge's address, the repository and a token are needed")
	}
	if _, err := p.Listing(dir); err != nil {
		return err
	}
	prerelease := strings.Contains(tag, "-")
	rel, found, err := f.draftOf(ctx, tag)
	if err != nil {
		return err
	}
	if !found {
		body, _ := json.Marshal(map[string]any{"tag_name": tag, "name": tag, "draft": true, "prerelease": prerelease})
		status, err := f.do(ctx, http.MethodPost, "/releases", "application/json", bytes.NewReader(body), &rel)
		switch {
		case err == nil:
			rel.Draft = true
		case status == http.StatusConflict:
			if _, err := f.do(ctx, http.MethodGet, "/releases/tags/"+url.PathEscape(tag), "", nil, &rel); err != nil {
				return err
			}
		default:
			return err
		}
	}
	have := map[string]bool{}
	for _, a := range rel.Assets {
		have[a.Name] = true
	}
	for _, name := range p.Assets() {
		if have[name] && !rel.Draft {
			return fmt.Errorf("release: the release of %s already holds %s", tag, name)
		}
	}
	for _, name := range p.Assets() {
		if have[name] {
			continue
		}
		if err := f.attach(ctx, rel.ID, filepath.Join(dir, name), name); err != nil {
			return err
		}
	}
	if !rel.Draft {
		return nil
	}
	body, _ := json.Marshal(map[string]any{"draft": false, "prerelease": prerelease})
	_, err = f.do(ctx, http.MethodPatch, fmt.Sprintf("/releases/%d", rel.ID), "application/json", bytes.NewReader(body), nil)
	return err
}

// draftOf finds the draft release a run that failed half way left for a tag.
func (f Forge) draftOf(ctx context.Context, tag string) (rel apiRelease, found bool, err error) {
	var drafts []apiRelease
	if _, err := f.do(ctx, http.MethodGet, "/releases?draft=true&limit=50", "", nil, &drafts); err != nil {
		return rel, false, err
	}
	for _, d := range drafts {
		if d.TagName == tag && d.Draft {
			return d, true, nil
		}
	}
	return rel, false, nil
}

func (f Forge) attach(ctx context.Context, id int64, file, name string) error {
	in, err := os.Open(file)
	if err != nil {
		return err
	}
	defer in.Close()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	part, err := w.CreateFormFile("attachment", name)
	if err != nil {
		return err
	}
	if _, err := io.Copy(part, in); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	_, err = f.do(ctx, http.MethodPost, fmt.Sprintf("/releases/%d/assets?name=%s", id, url.QueryEscape(name)), w.FormDataContentType(), &buf, nil)
	return err
}
