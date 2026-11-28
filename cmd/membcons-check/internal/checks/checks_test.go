// SPDX-License-Identifier: Apache-2.0

package checks_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"membcons.dev/connector/cmd/membcons-check/internal/checks"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.work")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no repository root above the test")
		}
		dir = parent
	}
}

func realFile(t *testing.T, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), rel))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const header = `syntax = "proto3";
package membcons.connector.%s;
import "membcons/connector/options.proto";
option go_package = "membcons.dev/connector/protocol/%s";
`

// fixture builds a repository root holding the real options file, the real
// reservations and one definition file under the version folder.
func fixture(t *testing.T, version, body string) fstest.MapFS {
	t.Helper()
	root := fstest.MapFS{
		"proto/membcons/connector/options.proto": {Data: realFile(t, "proto/membcons/connector/options.proto")},
		"spec/reservations.json":                 {Data: realFile(t, "spec/reservations.json")},
	}
	h := strings.ReplaceAll(header, "%s", version)
	root["proto/membcons/connector/"+version+"/m.proto"] = &fstest.MapFile{Data: []byte(h + body)}
	return root
}

func expectPass(t *testing.T, fs []checks.Finding, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 0 {
		t.Fatalf("want no finding, got %v", fs)
	}
}

func expectFail(t *testing.T, fs []checks.Finding, err error, contains string) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) == 0 {
		t.Fatalf("want a finding containing %q, got none", contains)
	}
	for _, f := range fs {
		if strings.Contains(f.String(), contains) {
			return
		}
	}
	t.Fatalf("want a finding containing %q, got %v", contains, fs)
}

// The repository's own definitions pass every check.
func TestRepositoryPasses(t *testing.T) {
	root := os.DirFS(repoRoot(t))
	f, err := checks.Run(root, checks.Options{})
	expectPass(t, f, err)
}

const goodList = `
message M {
  // kind is a or b. A value the receiver does not know means a.
  string kind = 1 [(membcons.connector.closed_list) = {values: ["a", "b_2"]}];
}
`

func TestClosedLists(t *testing.T) {
	t.Run("passing definition", func(t *testing.T) {
		f, err := checks.CheckClosedLists(fixture(t, "v0_1", goodList), nil)
		expectPass(t, f, err)
	})
	fail := map[string]struct{ body, want string }{
		"enum":       {`enum E { E_UNSPECIFIED = 0; }`, "an enum"},
		"enum field": {`message M { enum E { E_UNSPECIFIED = 0; } E e = 1; }`, "a field of enum type"},
		// An enum of another file is listed by no check of the enums: only the field.
		"imported enum": {`import "google/protobuf/struct.proto"; message M { google.protobuf.NullValue v = 1; }`, "a field of enum type"},
		"option on a non-string": {`message M {
  // An unknown value means a.
  int32 kind = 1 [(membcons.connector.closed_list) = {values: ["a"]}];
}`, "is not a string"},
		"value with a capital": {`message M {
  // A value the receiver does not know means a.
  string kind = 1 [(membcons.connector.closed_list) = {values: ["Switch"]}];
}`, "outside the grammar"},
		"value starting with a digit": {`message M {
  // A value the receiver does not know means a.
  string kind = 1 [(membcons.connector.closed_list) = {values: ["1a"]}];
}`, "outside the grammar"},
		"value of 65 bytes": {`message M {
  // A value the receiver does not know means a.
  string kind = 1 [(membcons.connector.closed_list) = {values: ["a` + strings.Repeat("b", 64) + `"]}];
}`, "outside the grammar"},
		"empty value": {`message M {
  // A value the receiver does not know means a.
  string kind = 1 [(membcons.connector.closed_list) = {values: [""]}];
}`, "outside the grammar"},
		"value listed twice": {`message M {
  // A value the receiver does not know means a.
  string kind = 1 [(membcons.connector.closed_list) = {values: ["a", "a"]}];
}`, "listed twice"},
		"comment without the meaning": {`message M {
  // kind is a or b.
  string kind = 1 [(membcons.connector.closed_list) = {values: ["a", "b"]}];
}`, "does not say what a value outside the list means"},
		"no comment": {`message M {
  string kind = 1 [(membcons.connector.closed_list) = {values: ["a", "b"]}];
}`, "does not say what a value outside the list means"},
	}
	for name, c := range fail {
		t.Run(name, func(t *testing.T) {
			f, err := checks.CheckClosedLists(fixture(t, "v0_1", c.body), nil)
			expectFail(t, f, err, c.want)
		})
	}

	// From 1.0 a list that lost a value against the published version fails.
	pub := fixture(t, "v1", `
message M {
  // A value the receiver does not know means a.
  string kind = 1 [(membcons.connector.closed_list) = {values: ["a", "b"]}];
}`)
	t.Run("a v1 list that lost a value", func(t *testing.T) {
		cur := fixture(t, "v1", `
message M {
  // A value the receiver does not know means a.
  string kind = 1 [(membcons.connector.closed_list) = {values: ["a"]}];
}`)
		f, err := checks.CheckClosedLists(cur, pub)
		expectFail(t, f, err, `lost the value "b"`)
	})
	t.Run("a v1 list that gained a value", func(t *testing.T) {
		cur := fixture(t, "v1", `
message M {
  // A value the receiver does not know means a.
  string kind = 1 [(membcons.connector.closed_list) = {values: ["a", "b", "c"]}];
}`)
		f, err := checks.CheckClosedLists(cur, pub)
		expectPass(t, f, err)
	})
	t.Run("a v1 field that dropped its closed_list option", func(t *testing.T) {
		cur := fixture(t, "v1", `
message M {
  // A value the receiver does not know means a.
  string kind = 1;
}`)
		f, err := checks.CheckClosedLists(cur, pub)
		expectFail(t, f, err, `lost the value "a"`)
	})
	t.Run("a 0.y list may lose a value", func(t *testing.T) {
		old := fixture(t, "v0_1", goodList)
		cur := fixture(t, "v0_1", `
message M {
  // kind is a. A value the receiver does not know means a.
  string kind = 1 [(membcons.connector.closed_list) = {values: ["a"]}];
}`)
		f, err := checks.CheckClosedLists(cur, old)
		expectPass(t, f, err)
	})
}

func TestScalarPresence(t *testing.T) {
	body := `message M { string name = 1; optional int64 n = 2; repeated string xs = 3; M child = 4; }`
	listed := func(entries ...string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte("# comment\n" + strings.Join(entries, "\n") + "\n")}
	}
	t.Run("a listed scalar passes", func(t *testing.T) {
		root := fixture(t, "v0_1", body)
		root[checks.ScalarListPath] = listed("membcons.connector.v0_1.M.name string")
		f, err := checks.CheckScalarPresence(root)
		expectPass(t, f, err)
	})
	t.Run("a new unlisted scalar fails", func(t *testing.T) {
		root := fixture(t, "v0_1", body+`message N { bool flag = 1; }`)
		root[checks.ScalarListPath] = listed("membcons.connector.v0_1.M.name string")
		f, err := checks.CheckScalarPresence(root)
		expectFail(t, f, err, "membcons.connector.v0_1.N.flag bool")
	})
	t.Run("a listed field that gained optional fails", func(t *testing.T) {
		root := fixture(t, "v0_1", `message M { optional string name = 1; }`)
		root[checks.ScalarListPath] = listed("membcons.connector.v0_1.M.name string")
		f, err := checks.CheckScalarPresence(root)
		expectFail(t, f, err, "no such singular scalar field")
	})
	t.Run("a field that lost optional fails", func(t *testing.T) {
		root := fixture(t, "v0_1", `message M { string name = 1; }`)
		root[checks.ScalarListPath] = listed()
		f, err := checks.CheckScalarPresence(root)
		expectFail(t, f, err, "M.name string")
	})
}

func TestReservedNames(t *testing.T) {
	t.Run("passing definition", func(t *testing.T) {
		f, err := checks.CheckReservedNames(fixture(t, "v0_1", goodList))
		expectPass(t, f, err)
	})
	cases := map[string]string{
		"the reserved field name": `message M { string reserved_field = 1; }`,
		"closed-list value": `message M {
  // A value the receiver does not know means a.
  string kind = 1 [(membcons.connector.closed_list) = {values: ["a", "reserved_value"]}];
}`,
		"the reserved person identifier":       `message M { string x = 1 [json_name = "reserved-test-person"]; }`,
		"the reserved workspace identifier":    `message reserved_test_x { } message M { string x = 1 [json_name = "reserved-test-workspace"]; }`,
		"the reserved organization identifier": `message M { string x = 1 [json_name = "reserved-test-organization"]; }`,
		"the reserved person's email address":  `message M { string x = 1 [json_name = "reserved-person@reserved.invalid"]; }`,
		"the reserved person's subject":        `message M { string x = 1 [json_name = "reserved-test-subject"]; }`,
	}
	for what, body := range cases {
		t.Run(what, func(t *testing.T) {
			f, err := checks.CheckReservedNames(fixture(t, "v0_1", body))
			expectFail(t, f, err, what)
		})
	}
}

func TestPersonalDataMarks(t *testing.T) {
	t.Run("a marked email passes", func(t *testing.T) {
		f, err := checks.CheckPersonalDataMarks(fixture(t, "v0_1", `message M { string email = 1 [(membcons.connector.personal_data) = true]; }`))
		expectPass(t, f, err)
	})
	for _, name := range []string{"email", "contact_email", "phone", "first_name", "oidc_subject", "sub"} {
		t.Run("unmarked "+name, func(t *testing.T) {
			f, err := checks.CheckPersonalDataMarks(fixture(t, "v0_1", `message M { string `+name+` = 1; }`))
			expectFail(t, f, err, "lacks the personal_data option")
		})
	}
	t.Run("a field that is not personal passes", func(t *testing.T) {
		f, err := checks.CheckPersonalDataMarks(fixture(t, "v0_1", `message M { string display_name = 1; string key = 2; }`))
		expectPass(t, f, err)
	})
	t.Run("a reviewed field passes", func(t *testing.T) {
		root := fixture(t, "v0_1", `message M { string address = 1; }`)
		root[checks.PersonalReviewedPath] = &fstest.MapFile{Data: []byte("membcons.connector.v0_1.M.address\n")}
		f, err := checks.CheckPersonalDataMarks(root)
		expectPass(t, f, err)
	})
	t.Run("the identity items of the definitions are marked", func(t *testing.T) {
		set, err := checks.LoadSet(os.DirFS(repoRoot(t)))
		if err != nil {
			t.Fatal(err)
		}
		got := checks.PersonalDataFields(set)
		want := map[string]string{
			"membcons.connector.v0_1.Record":      "email,oidc_subject",
			"membcons.connector.v0_1.OidcSubject": "iss,sub",
		}
		for m, w := range want {
			if g := strings.Join(got[m], ","); g != w {
				t.Errorf("%s: marked %q, want %q", m, g, w)
			}
		}
	})
}

func TestVersionPackageKept(t *testing.T) {
	base := func() fstest.MapFS {
		root := fixture(t, "v0_1", goodList)
		root["protocol/v0_1/m.pb.go"] = &fstest.MapFile{Data: []byte("package v0_1\n")}
		root[checks.VersionRegisterPath] = &fstest.MapFile{Data: []byte("v0_1\n")}
		return root
	}
	t.Run("the version kept passes", func(t *testing.T) {
		f, err := checks.CheckVersionPackageKept(base(), nil)
		expectPass(t, f, err)
	})
	t.Run("a version added beside it passes", func(t *testing.T) {
		root := base()
		root["proto/membcons/connector/v0_2/m.proto"] = &fstest.MapFile{Data: []byte(`syntax = "proto3"; package membcons.connector.v0_2;`)}
		root["protocol/v0_2/m.pb.go"] = &fstest.MapFile{Data: []byte("package v0_2\n")}
		f, err := checks.CheckVersionPackageKept(root, nil)
		expectPass(t, f, err)
	})
	t.Run("the definitions removed", func(t *testing.T) {
		root := base()
		delete(root, "proto/membcons/connector/v0_1/m.proto")
		root["proto/membcons/connector/v0_2/m.proto"] = &fstest.MapFile{Data: []byte(`syntax = "proto3"; package membcons.connector.v0_2;`)}
		f, err := checks.CheckVersionPackageKept(root, nil)
		expectFail(t, f, err, "deleted or renamed")
	})
	t.Run("the definitions renamed", func(t *testing.T) {
		root := base()
		root["proto/membcons/connector/v0_3/m.proto"] = root["proto/membcons/connector/v0_1/m.proto"]
		delete(root, "proto/membcons/connector/v0_1/m.proto")
		f, err := checks.CheckVersionPackageKept(root, nil)
		expectFail(t, f, err, "proto/membcons/connector/v0_1")
	})
	t.Run("the package renamed inside its directory", func(t *testing.T) {
		root := base()
		root["proto/membcons/connector/v0_1/m.proto"] = &fstest.MapFile{Data: []byte(`syntax = "proto3"; package membcons.connector.v0_9;`)}
		f, err := checks.CheckVersionPackageKept(root, nil)
		expectFail(t, f, err, "declares the package membcons.connector.v0_1")
	})
	t.Run("a version and its register line removed together", func(t *testing.T) {
		// The tree alone passes: the register was edited to match.
		cur := base()
		cur["proto/membcons/connector/v0_2/m.proto"] = &fstest.MapFile{Data: []byte("syntax = \"proto3\";\npackage membcons.connector.v0_2;\n")}
		cur["protocol/v0_2/m.pb.go"] = &fstest.MapFile{Data: []byte("package v0_2\n")}
		cur[checks.VersionRegisterPath] = &fstest.MapFile{Data: []byte("v0_2\n")}
		delete(cur, "proto/membcons/connector/v0_1/m.proto")
		delete(cur, "protocol/v0_1/m.pb.go")
		f, err := checks.CheckVersionPackageKept(cur, nil)
		expectPass(t, f, err)
		// Against the published version it fails.
		f, err = checks.CheckVersionPackageKept(cur, base())
		expectFail(t, f, err, "deleted or renamed")
	})
	t.Run("the update never removes a version", func(t *testing.T) {
		cur := fstest.MapFS{
			"proto/membcons/connector/v0_2/m.proto": {Data: []byte(`syntax = "proto3"; package membcons.connector.v0_2;`)},
			checks.VersionRegisterPath:              {Data: []byte("v0_1\n")},
		}
		b, err := checks.UpdatedVersionRegister(cur)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "\nv0_1\n") || !strings.Contains(string(b), "\nv0_2\n") {
			t.Errorf("register after the update: %s", b)
		}
	})
	t.Run("the generated Go code removed", func(t *testing.T) {
		root := base()
		delete(root, "protocol/v0_1/m.pb.go")
		f, err := checks.CheckVersionPackageKept(root, nil)
		expectFail(t, f, err, "committed Go code")
	})
}

// Breaking changes are held back from 1.0, once a version folder is v1 or later.
func TestBreakingEnabledFromOnePointZero(t *testing.T) {
	for _, c := range []struct {
		versions []string
		want     bool
	}{{[]string{"v0_1"}, false}, {[]string{"v0_1", "v1"}, true}, {[]string{"v2_1"}, true}, {nil, false}} {
		if got := checks.BreakingEnabled(c.versions); got != c.want {
			t.Errorf("BreakingEnabled(%v) = %v, want %v", c.versions, got, c.want)
		}
	}
}

// The drift check runs against the committed files and what generation writes.
func TestGeneratedComparesTheTreeWithWhatIsGenerated(t *testing.T) {
	dir := t.TempDir()
	write := func(root, rel, content string) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(dir, "gen/jsonschema/v0_1/M.schema.json", "{}\n")
	same := func(out string) error { write(out, "gen/jsonschema/v0_1/M.schema.json", "{}\n"); return nil }
	f, err := checks.Generated(dir, same)
	expectPass(t, f, err)
	changed := func(out string) error { write(out, "gen/jsonschema/v0_1/M.schema.json", `{"a":1}`+"\n"); return nil }
	f, err = checks.Generated(dir, changed)
	expectFail(t, f, err, "differs from what `buf generate` produces")
	if _, err := checks.Generated(dir, func(string) error { return os.ErrInvalid }); err == nil {
		t.Error("a failed generation passed")
	}
}

func TestCompareGenerated(t *testing.T) {
	gen := func(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }
	committed := fstest.MapFS{
		"gen/jsonschema/v0_1/M.schema.json": gen("{}\n"),
		"gen/openapi/.gitkeep":              gen(""),
		"protocol/v0_1/m.pb.go":             gen("// Code generated by protoc-gen-go. DO NOT EDIT.\n"),
		"protocol/v0_1/version.go":          gen("package v0_1\n"),
	}
	fresh := func() fstest.MapFS {
		return fstest.MapFS{
			"gen/jsonschema/v0_1/M.schema.json": gen("{}\n"),
			"protocol/v0_1/m.pb.go":             gen("// Code generated by protoc-gen-go. DO NOT EDIT.\n"),
		}
	}
	t.Run("equal", func(t *testing.T) {
		f, err := checks.CompareGenerated(committed, fresh())
		expectPass(t, f, err)
	})
	t.Run("a committed file differs", func(t *testing.T) {
		g := fresh()
		g["gen/jsonschema/v0_1/M.schema.json"] = gen(`{"a":1}` + "\n")
		f, err := checks.CompareGenerated(committed, g)
		expectFail(t, f, err, "differs from what `buf generate` produces")
	})
	t.Run("a generated file is not committed", func(t *testing.T) {
		g := fresh()
		g["gen/openapi/v0_1.openapi.json"] = gen("{}\n")
		f, err := checks.CompareGenerated(committed, g)
		expectFail(t, f, err, "not committed")
	})
	t.Run("a committed Go file with the marker is no longer produced", func(t *testing.T) {
		c := fstest.MapFS{}
		for k, v := range committed {
			c[k] = v
		}
		c["protocol/v0_1/old.pb.go"] = gen("// Code generated by protoc-gen-go. DO NOT EDIT.\n")
		f, err := checks.CompareGenerated(c, fresh())
		expectFail(t, f, err, "no longer produces")
	})
	t.Run("a committed generated file is no longer produced", func(t *testing.T) {
		g := fresh()
		delete(g, "gen/jsonschema/v0_1/M.schema.json")
		f, err := checks.CompareGenerated(committed, g)
		expectFail(t, f, err, "no longer produces")
	})
}
