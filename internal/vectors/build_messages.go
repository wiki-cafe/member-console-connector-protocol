// SPDX-License-Identifier: Apache-2.0

package vectors

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	v0_1 "membcons.dev/connector/protocol/v0_1"
)

type rawJSON = json.RawMessage

// ErrorAnswer is the error a receiver answers a refused message with.
type ErrorAnswer struct {
	Code       string `json:"code"`
	HTTPStatus int    `json:"http_status"`
}

type messageVector struct {
	Name    string `json:"name"`
	Message string `json:"message"`
	Note    string `json:"note,omitempty"`
	// Body is the body as JSON. A body whose spelling a JSON parser does not keep (a
	// name given twice, a number written with an exponent or a fraction) is carried
	// as BodyText instead: its exact bytes, which a receiver's test sends as they are.
	Body      rawJSON      `json:"body,omitempty"`
	BodyText  string       `json:"body_text,omitempty"`
	Canonical string       `json:"canonical,omitempty"`
	Declares  Declared     `json:"declares,omitempty"`
	Verdict   string       `json:"verdict,omitempty"`
	Reading   any          `json:"reading,omitempty"`
	Error     *ErrorAnswer `json:"error,omitempty"`
}

type messagesFile struct {
	Description string          `json:"description"`
	Version     string          `json:"protocol_version"`
	Messages    []messageVector `json:"messages"`
	Refusals    []messageVector `json:"refusals"`
	Readings    []messageVector `json:"readings"`
}

// VerdictProtocolError is the verdict of a refused answer, which a requester
// counts as not done, retries and shows.
const VerdictProtocolError = "protocol_error"

// answerMessages are the messages a side sends in reply to another.
var answerMessages = map[string]bool{
	"PairResult": true, "AnnounceResult": true, "ApplyResult": true, "ReadBackResult": true, "ForgetResult": true,
	"FeedItems": true, "FeedAnswerResult": true, "FullReadPage": true, "KeyReplaced": true,
}

func i64(n int64) *int64 { return &n }
func bp(b bool) *bool    { return &b }
func day(n int) *durationpb.Duration {
	return durationpb.New(time.Duration(n) * 24 * time.Hour)
}
func at(y int, m time.Month, d int) *timestamppb.Timestamp {
	return timestamppb.New(time.Date(y, m, d, 0, 0, 0, 0, time.UTC))
}

var (
	personRecipient    = &v0_1.Recipient{Kind: "person", Id: "person-7f3a"}
	workspaceRecipient = &v0_1.Recipient{Kind: "workspace", Id: "ws-2c19", OrganizationId: "org-91d4"}
)

const (
	hashA = "5d41402abc4b2a76b9719d911017c592a1b2c3d4e5f60718293a4b5c6d7e8f90"
	hashB = "7d793037a0760186574b0282f2f435e7c3d4e5f60718293a4b5c6d7e8f9a0b1c"
)

var sitesDeclared = Declared{"wikifarm_sites": {"read_only": "restrict", "archived": "reclaim"}}

// sampleManifest is the manifest of the pairing messages.
func sampleManifest() *v0_1.Manifest {
	return &v0_1.Manifest{
		ProtocolVersion: "0.1", Provider: "wikifarm", DisplayName: "Wiki farm",
		MaxReadBackPage: 500, Identity: []string{"email"},
		Keys: []*v0_1.ManifestKey{{Key: "wikifarm_editing", DisplayName: "Editing", Recipient: "person", Kind: "switch",
			WhileOff: "The person's sites stay online and read-only."}},
		OnForget: &v0_1.ManifestOnForget{Value: "detach", Sentence: "The account and what other people can reach in it stay without the person's name and email address, and what only the person could reach is deleted."},
	}
}

func buildMessages(pd *pairingData) (*messagesFile, error) {
	f := &messagesFile{Version: "0.1"}
	f.Description = "Message vectors of protocol 0.1. `messages` are well-formed bodies with the canonical bytes a signature covers. `refusals` are bodies a receiver refuses, applying nothing: a request is answered with the Connect error given, and an answer, which has nothing to answer, is a protocol error that the requester counts as not done, retries and shows. `readings` are bodies a receiver accepts and reads as stated. A reading is what the receiver takes from the body: an entry of a record reads as {key, kind, granted} for a switch and {key, kind, limit, step} for a limit, where step is the id of the step to apply or null; a read-back item reads as the counts and the `granted` it stores. `declares` names, for the key of a limit entry, the steps its manifest declared and what each does."

	const reqID = "msg_2f9Lk3"
	person := &v0_1.Record{Recipient: personRecipient, Generation: 5, ContentHash: hashA,
		Entitlements: []*v0_1.Entry{{Kind: "switch", Key: "wikifarm_editing", Granted: bp(true)}},
		Email:        "member@example.org", OidcSubject: &v0_1.OidcSubject{Iss: "https://issuer.example.org", Sub: "subject-4b7e"}}
	workspaceKeep := &v0_1.Record{Recipient: workspaceRecipient, Generation: 12, ContentHash: hashB,
		Entitlements: []*v0_1.Entry{{Kind: "limit", Key: "wikifarm_sites", Limit: i64(3), OverLimit: "keep", DeleteAfter: day(30)}}}
	workspaceStep := &v0_1.Record{Recipient: workspaceRecipient, Generation: 13, ContentHash: hashA,
		Entitlements: []*v0_1.Entry{{Kind: "limit", Key: "wikifarm_sites", Limit: i64(1), OverLimit: "step", Step: "read_only", DeleteAfter: day(30)}}}
	counting := &v0_1.Record{Recipient: workspaceRecipient, Generation: 14, ContentHash: hashB,
		Entitlements: []*v0_1.Entry{{Kind: "limit", Key: "wikifarm_sites", Limit: i64(1), OverLimit: "step", Step: "read_only", DeleteAfter: day(30),
			ComingSteps: []*v0_1.ComingStep{{Id: "archived", StartsAt: at(2027, time.March, 1)}}}}}
	paused := &v0_1.Record{Recipient: workspaceRecipient, Generation: 15, ContentHash: hashA,
		Entitlements: []*v0_1.Entry{{Kind: "limit", Key: "wikifarm_sites", Limit: i64(1), OverLimit: "step", Step: "read_only", DeleteAfter: day(30),
			ComingSteps: []*v0_1.ComingStep{{Id: "archived"}}}}}
	reclaim := &v0_1.Record{Recipient: workspaceRecipient, Generation: 16, ContentHash: hashB,
		Entitlements: []*v0_1.Entry{{Kind: "limit", Key: "wikifarm_sites", Limit: i64(0), OverLimit: "step", Step: "archived", DeleteAfter: day(30)}}}

	reportedSwitch := &v0_1.ReportedEntry{Key: "wikifarm_editing", Granted: bp(true), Held: i64(1)}
	reportedLimit := &v0_1.ReportedEntry{Key: "wikifarm_sites", Limit: i64(3), Held: i64(2), Restricted: i64(0), Locked: i64(0), BeforeDelete: i64(0), Moved: i64(0)}
	// A read-back item reports no `moved`: it is written on an apply answer only.
	readBackLimit := &v0_1.ReportedEntry{Key: "wikifarm_sites", Limit: i64(3), Held: i64(2), Restricted: i64(0), Locked: i64(0), BeforeDelete: i64(0)}
	item := &v0_1.ReadBackItem{Recipient: workspaceRecipient, AppliedGeneration: 12, BegunGeneration: 12, AppliedContentHash: hashB, Entitlements: []*v0_1.ReportedEntry{readBackLimit}}
	personItem := &v0_1.ReadBackItem{Recipient: personRecipient, AppliedGeneration: 5, BegunGeneration: 5, AppliedContentHash: hashA, Entitlements: []*v0_1.ReportedEntry{reportedSwitch}}

	callerKey, answerKey := pd.file.Code.Caller.Key, pd.file.Code.Answerer.Key
	cb := consoleBase

	list := []proto.Message{
		&v0_1.Pair{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "pair", CallerKey: callerKey, Proof: pd.callerProof, ConsoleBase: cb},
		&v0_1.Pair{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "pair", CallerKey: callerKey, Proof: pd.callerProof, Manifest: sampleManifest()},
		&v0_1.PairResult{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "pair_result", InReplyTo: reqID, Outcome: "paired", AnswerProof: pd.answerProof, AnswerKey: answerKey, Manifest: sampleManifest()},
		&v0_1.PairResult{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "pair_result", InReplyTo: reqID, Outcome: "paired", AnswerProof: pd.answerProof},
		&v0_1.PairResult{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "pair_result", InReplyTo: reqID, Outcome: "proof_failed"},
		&v0_1.PairResult{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "pair_result", InReplyTo: reqID, Outcome: "no_code"},
		&v0_1.PairResult{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "pair_result", InReplyTo: reqID, Outcome: "code_proved_twice"},
		&v0_1.PairResult{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "pair_result", InReplyTo: reqID, Outcome: "refused", Problem: "missing", Field: "/on_forget/sentence"},
		&v0_1.Announce{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "announce", Manifest: sampleManifest()},
		&v0_1.AnnounceResult{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "announce_result", InReplyTo: reqID, Outcome: "staged"},
		&v0_1.AnnounceResult{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "announce_result", InReplyTo: reqID, Outcome: "unchanged"},
		&v0_1.AnnounceResult{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "announce_result", InReplyTo: reqID, Outcome: "refused", Problem: "unknown_field", Field: "/keys/0"},
		&v0_1.AnnounceResult{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "announce_result", InReplyTo: reqID, Outcome: "refused", Problem: "unknown_field", Field: ""},
		&v0_1.AnnounceResult{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "announce_result", InReplyTo: reqID, Outcome: "refused", Problem: "unsupported_version", Field: "/protocol_version", Versions: []string{"0.1"}},
		&v0_1.Apply{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "apply", Record: person},
		&v0_1.Apply{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "apply", Record: workspaceKeep},
		&v0_1.Apply{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "apply", Record: workspaceStep},
		&v0_1.Apply{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "apply", Record: counting},
		&v0_1.Apply{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "apply", Record: paused},
		&v0_1.Apply{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "apply", Record: reclaim},
		&v0_1.ApplyResult{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "apply_result", InReplyTo: reqID, Outcome: "applied", Recipient: personRecipient, AppliedGeneration: 5, BegunGeneration: 5, AppliedContentHash: hashA, Entitlements: []*v0_1.ReportedEntry{reportedSwitch}},
		&v0_1.ApplyResult{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "apply_result", InReplyTo: reqID, Outcome: "applied", Recipient: workspaceRecipient, AppliedGeneration: 12, BegunGeneration: 12, AppliedContentHash: hashB, Entitlements: []*v0_1.ReportedEntry{reportedLimit}},
		&v0_1.ApplyResult{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "apply_result", InReplyTo: reqID, Outcome: "unlinked", NextAction: "sign_in", Recipient: personRecipient, BegunGeneration: 5},
		&v0_1.ApplyResult{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "apply_result", InReplyTo: reqID, Outcome: "failed", Recipient: personRecipient, AppliedGeneration: 4, BegunGeneration: 5},
		&v0_1.ApplyResult{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "apply_result", InReplyTo: reqID, Outcome: "linked_elsewhere", Recipient: personRecipient, BegunGeneration: 5},
		&v0_1.ApplyResult{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "apply_result", InReplyTo: reqID, Outcome: "stale", Recipient: personRecipient, AppliedGeneration: 7, BegunGeneration: 8},
		&v0_1.ApplyResult{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "apply_result", InReplyTo: reqID, Outcome: "conflict", Recipient: personRecipient, AppliedGeneration: 5, BegunGeneration: 5, AppliedContentHash: hashB},
		&v0_1.ReadBack{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "read_back"},
		&v0_1.ReadBack{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "read_back", Cursor: "cur_Zm9v-_", Limit: 200},
		&v0_1.ReadBackResult{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "read_back_result", InReplyTo: reqID, Items: []*v0_1.ReadBackItem{personItem, item}, NextCursor: "cur_YmFy"},
		&v0_1.ReadBackResult{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "read_back_result", InReplyTo: reqID, Items: []*v0_1.ReadBackItem{item}},
		&v0_1.Forget{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "forget", Recipient: personRecipient},
		&v0_1.ForgetResult{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "forget_result", InReplyTo: reqID, Outcome: "forgotten"},
		&v0_1.Feed{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "feed"},
		&v0_1.Feed{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "feed", Position: "pos_100"},
		&v0_1.FeedItems{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "feed_items", InReplyTo: reqID, Position: "pos_103", Items: []*v0_1.FeedItem{
			{Id: "item_1", Op: "apply", Record: person},
			{Id: "item_2", Op: "read_back", Cursor: "cur_Zm9v-_", Limit: 50},
			{Id: "item_3", Op: "forget", Recipient: personRecipient}}},
		&v0_1.FeedItems{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "position_lost", InReplyTo: reqID},
		&v0_1.FeedAnswer{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "feed_answer", InReplyTo: "item_1", Outcome: "applied", Recipient: personRecipient, AppliedGeneration: 5, BegunGeneration: 5, AppliedContentHash: hashA, Entitlements: []*v0_1.ReportedEntry{reportedSwitch}},
		&v0_1.FeedAnswer{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "feed_answer", InReplyTo: "item_2", Items: []*v0_1.ReadBackItem{item}, NextCursor: "cur_YmFy"},
		&v0_1.FeedAnswer{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "feed_answer", InReplyTo: "item_3", Outcome: "forgotten"},
		&v0_1.FeedAnswerResult{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "feed_answer_result", InReplyTo: "item_1"},
		&v0_1.FullRead{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "full_read"},
		&v0_1.FullRead{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "full_read", Cursor: "page_2"},
		&v0_1.FullReadPage{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "full_read_page", InReplyTo: reqID, Records: []*v0_1.Record{person, workspaceKeep}, NextCursor: "page_2"},
		&v0_1.FullReadPage{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "full_read_page", InReplyTo: reqID, Records: []*v0_1.Record{workspaceStep}, Last: true, FeedPosition: "pos_103"},
		&v0_1.KeyReplaced{ProtocolVersion: "0.1", ConnectionId: ConnID, Op: "apply_result", InReplyTo: reqID, Outcome: "key_replaced", ReplacedAt: at(2027, time.January, 15)},
	}
	names := map[string]int{}
	for _, m := range list {
		canon, err := Canonical(m)
		if err != nil {
			return nil, err
		}
		kind := string(m.ProtoReflect().Descriptor().Name())
		name := messageVectorName(m, names)
		f.Messages = append(f.Messages, messageVector{Name: name, Message: kind, Body: canon, Canonical: string(canon)})
	}

	// Refusals and readings, written as the bodies a sender could send.
	// A refused request is answered with the Connect error. An answer is a response
	// and has nothing to answer: the requester counts it as not done, retries and
	// shows a protocol error.
	refuseAs := func(name, note, message string, body rawJSON, text string) {
		v := messageVector{Name: name, Note: note, Message: message, Body: body, BodyText: text, Verdict: "refused",
			Error: &ErrorAnswer{Code: ErrorCode, HTTPStatus: ErrorStatus}}
		if answerMessages[message] {
			v.Verdict, v.Error = VerdictProtocolError, nil
		}
		f.Refusals = append(f.Refusals, v)
	}
	refuse := func(name, note, message, body string) { refuseAs(name, note, message, rawJSON(body), "") }
	// refuseText is a refusal of a body whose spelling a JSON parser does not keep: a
	// repeated name collapses into one and `2e2` reads as 200, so a vector that held
	// the body as JSON would be a well-formed body marked refused.
	refuseText := func(name, note, message, body string) { refuseAs(name, note, message, nil, body) }
	read := func(name, note, message, body string, declares Declared, reading any) {
		f.Readings = append(f.Readings, messageVector{Name: name, Note: note, Message: message, Body: rawJSON(body), Declares: declares, Verdict: "accepted", Reading: reading})
	}
	rec := func(recipient, generation string, entries ...string) string {
		g := ""
		if generation != "" {
			g = `"generation":` + generation + `,`
		}
		return fmt.Sprintf(`{"recipient":%s,%s"content_hash":%q,"entitlements":[%s]}`, recipient, g, hashA, strings.Join(entries, ","))
	}
	ws := `{"kind":"workspace","id":"ws-2c19","organization_id":"org-91d4"}`
	pr := `{"kind":"person","id":"person-7f3a"}`
	apply := func(record string) string {
		return `{"protocol_version":"0.1","connection_id":"` + ConnID + `","op":"apply","record":` + record + `}`
	}
	one := func(entry string) string { return apply(rec(ws, `"9"`, entry)) }
	sw := func(rest string) string { return `{"kind":"switch","key":"wikifarm_editing"` + rest + `}` }
	lim := func(rest string) string { return `{"kind":"limit","key":"wikifarm_sites"` + rest + `}` }

	// Refusals.
	refuse("entry kind absent", "an entry with no kind: the connector applies nothing of the record", "Apply", one(`{"key":"wikifarm_editing","granted":true}`))
	refuse("entry kind null", "", "Apply", one(`{"kind":null,"key":"wikifarm_editing","granted":true}`))
	refuse("entry kind empty", "", "Apply", one(`{"kind":"","key":"wikifarm_editing","granted":true}`))
	refuse("entry kind unknown", "allowance and balance are reserved as kinds and no version before one that defines them sends either", "Apply", one(`{"kind":"allowance","key":"wikifarm_sites"}`))
	refuse("entry kind in another case", "SWITCH is not switch: a closed-list value is compared byte for byte, so this is a kind the receiver does not know", "Apply", one(`{"kind":"SWITCH","key":"wikifarm_editing","granted":true}`))
	refuse("entry kind as a JSON number", "a number where a closed-list string stands is out of specification", "Apply", one(`{"kind":1,"key":"wikifarm_editing","granted":true}`))
	refuse("over_limit as a JSON number", "", "Apply", one(lim(`,"limit":"1","over_limit":1`)))
	refuse("recipient kind unknown", "", "Apply", apply(rec(`{"kind":"organization","id":"org-91d4"}`, `"9"`, sw(`,"granted":true`))))
	refuse("recipient kind absent", "", "Apply", apply(rec(`{"id":"person-7f3a"}`, `"9"`, sw(`,"granted":true`))))
	refuse("recipient kind in another case", "", "Apply", apply(rec(`{"kind":"Person","id":"person-7f3a"}`, `"9"`, sw(`,"granted":true`))))
	refuse("recipient kind as a JSON number", "", "Apply", apply(rec(`{"kind":2,"id":"person-7f3a"}`, `"9"`, sw(`,"granted":true`))))
	refuse("generation absent", "a record without a generation is refused", "Apply", apply(rec(pr, "", sw(`,"granted":true`))))
	refuse("generation 0", "a generation of 0 is invalid", "Apply", apply(rec(pr, `"0"`, sw(`,"granted":true`))))
	refuse("generation below 0", "", "Apply", apply(rec(pr, `"-1"`, sw(`,"granted":true`))))
	refuse("generation null", "", "Apply", apply(rec(pr, `null`, sw(`,"granted":true`))))
	// The spellings spec/json-spelling.md has a receiver refuse: each is a message a receiver
	// would read under Protobuf's own JSON mapping, and none is read here.
	genRec := func(generation string) string {
		return apply(`{"recipient":` + pr + `,"generation":` + generation + `,"content_hash":"` + hashA + `","entitlements":[` + sw(`,"granted":true`) + `]}`)
	}
	refuse("generation as a JSON number", "a 64-bit integer is a JSON string: the number 9 is out of specification", "Apply", genRec(`9`))
	refuse("generation with a leading zero", "", "Apply", genRec(`"018"`))
	refuse("generation as minus zero", "", "Apply", genRec(`"-0"`))
	refuse("limit of an entry as minus zero", "a limit of 0 is valid, so only the spelling refuses -0", "Apply", one(lim(`,"limit":"-0"`)))
	refuse("generation with a plus sign", "", "Apply", genRec(`"+18"`))
	refuse("generation with a space", "", "Apply", genRec(`" 18"`))
	refuse("generation with an exponent", "", "Apply", genRec(`"1.8e1"`))
	refuse("generation with a fraction", "", "Apply", genRec(`"18.0"`))
	refuse("generation above its range", "9223372036854775808 is one above the largest 64-bit integer", "Apply", genRec(`"9223372036854775808"`))
	refuse("generation as an empty string", "", "Apply", genRec(`""`))
	refuse("generation under a lowerCamelCase name", "a member travels under its snake_case name only", "Apply", apply(`{"recipient":`+pr+`,"generation":"9","contentHash":"`+hashA+`","entitlements":[`+sw(`,"granted":true`)+`]}`))
	refuse("entry member under a lowerCamelCase name", "", "Apply", one(lim(`,"limit":"1","overLimit":"keep"`)))
	refuseText("generation given twice", "a name appears at most once in an object, even with the same value", "Apply", apply(`{"recipient":`+pr+`,"generation":"9","generation":"9","content_hash":"`+hashA+`","entitlements":[`+sw(`,"granted":true`)+`]}`))
	refuseText("limit given twice", "", "Apply", one(lim(`,"limit":"1","limit":"2"`)))
	refuse("limit of an entry as a JSON number", "", "Apply", one(lim(`,"limit":1`)))
	refuse("limit of an entry with a leading zero", "", "Apply", one(lim(`,"limit":"01"`)))
	answer := func(member string) string {
		return `{"protocol_version":"0.1","connection_id":"` + ConnID + `","op":"apply_result","in_reply_to":"` + reqID + `","outcome":"applied","recipient":` + pr + `,` + member + `}`
	}
	refuse("applied_generation as a JSON number", "an answer with a number where a 64-bit integer belongs counts as not done", "ApplyResult", answer(`"applied_generation":18,"begun_generation":"18"`))
	refuse("begun_generation as a JSON number", "", "ApplyResult", answer(`"applied_generation":"18","begun_generation":18`))
	refuse("begun_generation with a leading zero", "", "ApplyResult", answer(`"applied_generation":"18","begun_generation":"018"`))
	refuse("applied_generation under a lowerCamelCase name", "", "ApplyResult", answer(`"appliedGeneration":"18","begun_generation":"18"`))
	refuse("begun_generation under a lowerCamelCase name", "", "ApplyResult", answer(`"applied_generation":"18","begunGeneration":"18"`))
	refuse("count of a report as minus zero", "", "ApplyResult", answer(`"applied_generation":"18","begun_generation":"18","entitlements":[{"key":"wikifarm_sites","held":"-0"}]`))
	refuse("count of a report as a JSON number", "", "ApplyResult", answer(`"applied_generation":"18","begun_generation":"18","entitlements":[{"key":"wikifarm_sites","held":2}]`))
	refuse("count of a report with a plus sign", "", "ApplyResult", answer(`"applied_generation":"18","begun_generation":"18","entitlements":[{"key":"wikifarm_sites","held":"+2"}]`))
	refuseText("answer member given twice", "", "ApplyResult", answer(`"applied_generation":"18","begun_generation":"18","applied_generation":"18"`))
	// A time and a duration travel in one spelling of Protobuf's JSON mapping: its parser
	// also reads other offsets and any count of fractional digits, and a receiver refuses
	// each. The body with the pinned form is accepted, so only the spelling refuses.
	comingAt := func(at string) string {
		return one(lim(`,"limit":"1","over_limit":"step","step":"read_only","coming_steps":[{"id":"archived","starts_at":` + at + `}]`))
	}
	refuse("starts_at with an offset", "a time is written in UTC with the suffix Z: Protobuf's parser also reads +00:00", "Apply", comingAt(`"2027-03-01T00:00:00+00:00"`))
	refuse("starts_at with 2 fractional digits", "a time has 0, 3, 6 or 9 fractional digits", "Apply", comingAt(`"2027-03-01T00:00:00.12Z"`))
	refuse("delete_after with 2 fractional digits", "a duration has 0, 3, 6 or 9 fractional digits", "Apply", one(lim(`,"limit":"0","over_limit":"step","step":"archived","delete_after":"1.50s"`)))
	refuse("delete_after without the suffix s", "a duration is decimal seconds followed by s", "Apply", one(lim(`,"limit":"0","over_limit":"step","step":"archived","delete_after":"2592000"`)))
	refuse("read-back limit as a string", "a 32-bit integer is a JSON number", "ReadBack", `{"protocol_version":"0.1","connection_id":"`+ConnID+`","op":"read_back","limit":"200"}`)
	refuseText("read-back limit with an exponent", "", "ReadBack", `{"protocol_version":"0.1","connection_id":"`+ConnID+`","op":"read_back","limit":2e2}`)
	refuseText("read-back limit with a fraction", "", "ReadBack", `{"protocol_version":"0.1","connection_id":"`+ConnID+`","op":"read_back","limit":200.0}`)
	refuse("read-back limit above its range", "", "ReadBack", `{"protocol_version":"0.1","connection_id":"`+ConnID+`","op":"read_back","limit":2147483648}`)
	refuse("read-back item generation as a JSON number", "", "ReadBackResult", `{"protocol_version":"0.1","connection_id":"`+ConnID+`","op":"read_back_result","in_reply_to":"`+reqID+`","items":[{"recipient":`+ws+`,"applied_generation":"12","begun_generation":12}]}`)

	readBack := func(cursor string) string {
		return `{"protocol_version":"0.1","connection_id":"` + ConnID + `","op":"read_back","cursor":"` + cursor + `","limit":200}`
	}
	cursor := func(n int) string { return strings.Repeat("Ab3_-9xY", n/8+1)[:n] }
	readBackPage := func(next string) string {
		return `{"protocol_version":"0.1","connection_id":"` + ConnID + `","op":"read_back_result","in_reply_to":"` + reqID + `","next_cursor":"` + next + `"}`
	}
	refuse("read-back cursor of 4,097 characters", "a read-back cursor is at most 4,096 characters", "ReadBack", readBack(cursor(4097)))
	refuse("read-back cursor with =", "a cursor is written from A-Z, a-z, 0-9, - and _, and padding is outside that alphabet", "ReadBack", readBack("Zm9vYg=="))
	refuse("read-back cursor with a full stop", "", "ReadBack", readBack("cur.1"))
	refuse("read-back cursor with a space", "", "ReadBack", readBack("cur 1"))
	refuse("feed position of 257 characters", "a feed position is at most 256 characters", "Feed", `{"protocol_version":"0.1","connection_id":"`+ConnID+`","op":"feed","position":"`+cursor(257)+`"}`)
	refuse("feed position with a plus sign", "", "Feed", `{"protocol_version":"0.1","connection_id":"`+ConnID+`","op":"feed","position":"pos+100"}`)
	refuse("full-read cursor of 257 characters", "", "FullRead", `{"protocol_version":"0.1","connection_id":"`+ConnID+`","op":"full_read","cursor":"`+cursor(257)+`"}`)
	refuse("full-read cursor with a slash", "", "FullRead", `{"protocol_version":"0.1","connection_id":"`+ConnID+`","op":"full_read","cursor":"page/2"}`)
	refuse("read-back result cursor of 4,097 characters", "a read-back page's cursor is at most 4,096 characters", "ReadBackResult", readBackPage(cursor(4097)))
	refuse("read-back result cursor with =", "", "ReadBackResult", readBackPage("Zm9vYg=="))

	// Readings.
	swOff := func(key string) map[string]any { return map[string]any{"key": key, "kind": "switch", "granted": false} }
	entries := func(e ...any) map[string]any { return map[string]any{"entries": e} }
	limit := func(n int64, step any) map[string]any {
		return map[string]any{"key": "wikifarm_sites", "kind": "limit", "limit": n, "step": step}
	}
	read("switch with granted absent", "an absent granted reads off", "Apply", one(sw("")), nil, entries(swOff("wikifarm_editing")))
	read("switch with granted null", "a null granted reads off", "Apply", one(sw(`,"granted":null`)), nil, entries(swOff("wikifarm_editing")))
	read("switch with granted false", "", "Apply", one(sw(`,"granted":false`)), nil, entries(swOff("wikifarm_editing")))
	read("switch with granted true", "", "Apply", one(sw(`,"granted":true`)), nil, entries(map[string]any{"key": "wikifarm_editing", "kind": "switch", "granted": true}))
	read("limit absent", "an absent limit reads 0 with no step, though the word and the step are there", "Apply", one(lim(`,"over_limit":"step","step":"read_only"`)), sitesDeclared, entries(limit(0, nil)))
	read("limit null", "", "Apply", one(lim(`,"limit":null,"over_limit":"step","step":"read_only"`)), sitesDeclared, entries(limit(0, nil)))
	read("limit below 0", "a limit of -1 reads 0 with no step", "Apply", one(lim(`,"limit":"-1","over_limit":"step","step":"read_only"`)), sitesDeclared, entries(limit(0, nil)))
	read("limit 0 under a step", "a limit of 0 is written as the string 0 and applies its step", "Apply", one(lim(`,"limit":"0","over_limit":"step","step":"read_only"`)), sitesDeclared, entries(limit(0, "read_only")))
	read("limit under keep", "", "Apply", one(lim(`,"limit":"3","over_limit":"keep"`)), sitesDeclared, entries(limit(3, nil)))
	read("keep with a step", "keep names no step and a connector never refuses a record because the two fields disagree", "Apply", one(lim(`,"limit":"3","over_limit":"keep","step":"read_only"`)), sitesDeclared, entries(limit(3, nil)))
	read("step without an id", "", "Apply", one(lim(`,"limit":"1","over_limit":"step"`)), sitesDeclared, entries(limit(1, nil)))
	read("step with an empty id", "", "Apply", one(lim(`,"limit":"1","over_limit":"step","step":""`)), sitesDeclared, entries(limit(1, nil)))
	read("step with an id it did not declare", "", "Apply", one(lim(`,"limit":"1","over_limit":"step","step":"frozen"`)), sitesDeclared, entries(limit(1, nil)))
	read("step with a declared id", "", "Apply", one(lim(`,"limit":"1","over_limit":"step","step":"read_only"`)), sitesDeclared, entries(limit(1, "read_only")))
	read("unknown over_limit", "a word the receiver does not know means no step", "Apply", one(lim(`,"limit":"1","over_limit":"reserved_value","step":"read_only"`)), sitesDeclared, entries(limit(1, nil)))
	read("over_limit in another case", "Step is not step", "Apply", one(lim(`,"limit":"1","over_limit":"Step","step":"read_only"`)), sitesDeclared, entries(limit(1, nil)))
	read("over_limit absent", "", "Apply", one(lim(`,"limit":"1","step":"read_only"`)), sitesDeclared, entries(limit(1, nil)))
	read("over_limit null", "", "Apply", one(lim(`,"limit":"1","over_limit":null,"step":"read_only"`)), sitesDeclared, entries(limit(1, nil)))
	read("reclaim with delete_after", "", "Apply", one(lim(`,"limit":"0","over_limit":"step","step":"archived","delete_after":"2592000s"`)), sitesDeclared, entries(limit(0, "archived")))
	read("reclaim with delete_after absent", "a reclaim without a length before destruction reads as no step and destroys nothing", "Apply", one(lim(`,"limit":"0","over_limit":"step","step":"archived"`)), sitesDeclared, entries(limit(0, nil)))
	read("reclaim with delete_after null", "", "Apply", one(lim(`,"limit":"0","over_limit":"step","step":"archived","delete_after":null`)), sitesDeclared, entries(limit(0, nil)))
	read("reclaim with delete_after 0s", "", "Apply", one(lim(`,"limit":"0","over_limit":"step","step":"archived","delete_after":"0s"`)), sitesDeclared, entries(limit(0, nil)))
	read("restrict with delete_after 0s", "a restrict step does not depend on delete_after", "Apply", one(lim(`,"limit":"1","over_limit":"step","step":"read_only","delete_after":"0s"`)), sitesDeclared, entries(limit(1, "read_only")))
	read("reserved field at every level", "a field the receiver does not know, the reserved one included, is discarded and the rest is applied",
		"Apply", `{"protocol_version":"0.1","connection_id":"`+ConnID+`","op":"apply","reserved_field":"reserved_value","record":{"recipient":{"kind":"person","id":"person-7f3a","reserved_field":"reserved_value"},"generation":"9","reserved_field":"reserved_value","entitlements":[{"kind":"switch","key":"wikifarm_editing","granted":true,"reserved_field":"reserved_value"}]}}`,
		nil, entries(map[string]any{"key": "wikifarm_editing", "kind": "switch", "granted": true}))

	rb := func(entry string) string {
		return `{"protocol_version":"0.1","connection_id":"` + ConnID + `","op":"read_back_result","in_reply_to":"` + reqID + `","items":[{"recipient":` + ws + `,"applied_generation":"12","applied_content_hash":"` + hashB + `","entitlements":[` + entry + `]}]}`
	}
	stores := func(key string, s map[string]any) map[string]any {
		return entries(map[string]any{"key": key, "stores": s})
	}
	read("read-back count absent", "an absent count changes nothing the console stores", "ReadBackResult", rb(`{"key":"wikifarm_sites"}`), nil, stores("wikifarm_sites", map[string]any{}))
	read("read-back count null", "", "ReadBackResult", rb(`{"key":"wikifarm_sites","held":null}`), nil, stores("wikifarm_sites", map[string]any{}))
	read("read-back count below 0", "", "ReadBackResult", rb(`{"key":"wikifarm_sites","held":"-1"}`), nil, stores("wikifarm_sites", map[string]any{}))
	read("read-back count 0", "a count of 0 is written as the string 0 and is stored", "ReadBackResult", rb(`{"key":"wikifarm_sites","held":"0"}`), nil, stores("wikifarm_sites", map[string]any{"held": int64(0)}))
	read("read-back counts", "a read-back item's moved is not stored: it is written on an apply answer only", "ReadBackResult", rb(`{"key":"wikifarm_sites","limit":"3","held":"2","restricted":"1","locked":null,"before_delete":"-1","moved":"0"}`), nil,
		stores("wikifarm_sites", map[string]any{"limit": int64(3), "held": int64(2), "restricted": int64(1)}))
	read("read-back granted absent", "a granted that is not reported is stored as not reported", "ReadBackResult", rb(`{"key":"wikifarm_editing"}`), nil, stores("wikifarm_editing", map[string]any{}))
	read("read-back granted false", "", "ReadBackResult", rb(`{"key":"wikifarm_editing","granted":false}`), nil, stores("wikifarm_editing", map[string]any{"granted": false}))
	read("read-back cursor of 4,096 characters", "a read-back cursor of 4,096 characters is accepted", "ReadBack", readBack(cursor(4096)), nil, map[string]any{})
	read("read-back cursor absent", "", "ReadBack", `{"protocol_version":"0.1","connection_id":"`+ConnID+`","op":"read_back","limit":200}`, nil, map[string]any{})
	read("read-back result cursor of 4,096 characters", "", "ReadBackResult", readBackPage(cursor(4096)), nil, entries())
	read("feed position of 256 characters", "", "Feed", `{"protocol_version":"0.1","connection_id":"`+ConnID+`","op":"feed","position":"`+cursor(256)+`"}`, nil, map[string]any{})
	read("full-read cursor of 256 characters", "", "FullRead", `{"protocol_version":"0.1","connection_id":"`+ConnID+`","op":"full_read","cursor":"`+cursor(256)+`"}`, nil, map[string]any{})
	return f, nil
}

// messageVectorName names a message vector after its operation, the outcome or
// the shape that sets it apart, and a counter where that still leaves two alike.
func messageVectorName(m proto.Message, seen map[string]int) string {
	pm := m.ProtoReflect()
	get := func(name string) string {
		fd := pm.Descriptor().Fields().ByName(protoreflect.Name(name))
		if fd == nil || fd.Kind() != protoreflect.StringKind {
			return ""
		}
		return pm.Get(fd).String()
	}
	parts := []string{get("op")}
	if o := get("outcome"); o != "" {
		parts = append(parts, o)
	}
	switch m := m.(type) {
	case *v0_1.Pair:
		if m.GetManifest() != nil {
			parts = append(parts, "pull")
		} else {
			parts = append(parts, "push")
		}
	case *v0_1.PairResult:
		if m.GetAnswerKey() != "" {
			parts = append(parts, "push")
		} else if m.GetOutcome() == "paired" {
			parts = append(parts, "pull")
		}
	case *v0_1.Apply:
		r := m.GetRecord()
		parts = append(parts, r.GetRecipient().GetKind())
		if e := r.GetEntitlements()[0]; e.GetKind() == "limit" {
			switch {
			case len(e.GetComingSteps()) > 0 && e.GetComingSteps()[0].GetStartsAt() == nil:
				parts = append(parts, "limit with coming steps, clock paused")
			case len(e.GetComingSteps()) > 0:
				parts = append(parts, "limit with coming steps, clock counting")
			case e.GetStep() == "archived":
				parts = append(parts, "limit step reclaim with delete_after")
			case e.GetOverLimit() == "step":
				parts = append(parts, "limit under step")
			default:
				parts = append(parts, "limit under keep")
			}
		} else {
			parts = append(parts, "switch")
		}
	case *v0_1.FullReadPage:
		if m.GetLast() {
			parts = append(parts, "last")
		}
	}
	name := strings.Join(parts, " ")
	seen[name]++
	if seen[name] > 1 {
		name = fmt.Sprintf("%s (%d)", name, seen[name])
	}
	return name
}
