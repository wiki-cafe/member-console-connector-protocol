// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"io/fs"
	"strings"

	"membcons.dev/connector/cmd/membcons-check/internal/defs"
)

// PersonalReviewedPath lists, one full field name per line, fields whose names
// look personal and that a reviewer judged not to carry personal data.
const PersonalReviewedPath = "spec/personal-data-reviewed.txt"

// personalTokens are the words of a field name (split at `_`) that mark a field
// as carrying data about a person.
var personalTokens = map[string]bool{
	"email": true, "mail": true, "phone": true, "username": true, "login": true,
	"surname": true, "birthday": true, "birthdate": true, "address": true,
	"oidc": true, "subject": true, "sub": true, "iss": true, "nickname": true,
}

// personalPhrases are word sequences of a field name that mark it.
var personalPhrases = []string{"first_name", "last_name", "full_name", "given_name", "family_name", "middle_name"}

func looksPersonal(name string) bool {
	for _, t := range strings.Split(name, "_") {
		if personalTokens[t] {
			return true
		}
	}
	padded := "_" + name + "_"
	for _, p := range personalPhrases {
		if strings.Contains(padded, "_"+p+"_") {
			return true
		}
	}
	return false
}

// PersonalDataFields returns, per message full name, the names of the fields
// marked personal_data, for the generated mask.
func PersonalDataFields(set *defs.Set) map[string][]string {
	out := map[string][]string{}
	for _, fd := range set.Fields() {
		if defs.PersonalData(fd) {
			m := string(fd.ContainingMessage().FullName())
			out[m] = append(out[m], string(fd.Name()))
		}
	}
	return out
}

// CheckPersonalDataMarks is the check `personal-data-marks`: a field that looks
// like a data item about a person (by its name) carries the personal_data option,
// unless the reviewed list says otherwise. A field that holds a message with
// marked fields needs no mark of its own: clearing the marked fields clears the
// nested ones.
func CheckPersonalDataMarks(root fs.FS) ([]Finding, error) {
	set, err := defs.Load(root)
	if err != nil {
		return nil, err
	}
	reviewed, err := readList(root, PersonalReviewedPath)
	if err != nil {
		return nil, err
	}
	ok := map[string]bool{}
	for _, r := range reviewed {
		ok[r] = true
	}
	var out []Finding
	for _, fd := range set.Fields() {
		if defs.PersonalData(fd) || ok[string(fd.FullName())] {
			continue
		}
		if looksPersonal(string(fd.Name())) {
			out = append(out, finding(PersonalDataMarks, defs.Where(fd), "looks like a data item about a person and lacks the personal_data option"))
		}
	}
	return sortFindings(out), nil
}
