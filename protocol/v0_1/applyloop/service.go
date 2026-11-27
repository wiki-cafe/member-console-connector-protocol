// SPDX-License-Identifier: Apache-2.0

package applyloop

import (
	"context"
	"errors"

	"connectrpc.com/connect"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/protocol/v0_1/connectapi"
	"membcons.dev/connector/protocol/v0_1/decode"
)

// Service returns the procedures of a push connector the loop answers: apply,
// read-back and forget. The envelope package names the answers' version, connection,
// operation and request, so none is set here. A refusal is the Connect error
// invalid_argument; a failure of the store or the application, and a forget not yet
// done, are CodeUnavailable, HTTP 503, which the console reads as no answer.
func (l *Loop) Service() connectapi.Service { return service{l: l} }

type service struct {
	connectapi.UnimplementedService
	l *Loop
}

func toError(err error) error {
	var ref *decode.Refusal
	if errors.As(err, &ref) {
		return connect.NewError(connect.CodeInvalidArgument, errors.New(ref.Reason))
	}
	return connect.NewError(connect.CodeUnavailable, errors.New("not done"))
}

func (s service) Apply(ctx context.Context, req *connect.Request[v0_1.Apply]) (*connect.Response[v0_1.ApplyResult], error) {
	a, err := s.l.Apply(ctx, req.Msg.GetRecord())
	if err != nil {
		return nil, toError(err)
	}
	return connect.NewResponse(&v0_1.ApplyResult{
		Outcome:            a.Outcome,
		NextAction:         a.NextAction,
		Recipient:          a.Recipient,
		AppliedGeneration:  a.AppliedGeneration,
		BegunGeneration:    a.BegunGeneration,
		AppliedContentHash: a.AppliedContentHash,
		Entitlements:       a.Entries,
	}), nil
}

func (s service) ReadBack(ctx context.Context, req *connect.Request[v0_1.ReadBack]) (*connect.Response[v0_1.ReadBackResult], error) {
	items, next, err := s.l.ReadBack(ctx, req.Msg.GetCursor(), int(req.Msg.GetLimit()))
	if err != nil {
		return nil, toError(err)
	}
	return connect.NewResponse(&v0_1.ReadBackResult{Items: items, NextCursor: next}), nil
}

func (s service) Forget(ctx context.Context, req *connect.Request[v0_1.Forget]) (*connect.Response[v0_1.ForgetResult], error) {
	if err := s.l.Forget(ctx, req.Msg.GetRecipient()); err != nil {
		return nil, toError(err)
	}
	return connect.NewResponse(&v0_1.ForgetResult{Outcome: decode.OutcomeForgotten}), nil
}
