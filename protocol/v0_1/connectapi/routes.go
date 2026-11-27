// SPDX-License-Identifier: Apache-2.0

package connectapi

import (
	"context"
	"errors"
	"mime"
	"net/http"

	"connectrpc.com/connect"

	v0_1 "membcons.dev/connector/protocol/v0_1"
	"membcons.dev/connector/sign"
)

// Service is the set of procedures of protocol 0.1. A side serves the ones that
// belong to it and leaves the rest to UnimplementedService.
type Service interface {
	Pair(context.Context, *connect.Request[v0_1.Pair]) (*connect.Response[v0_1.PairResult], error)
	Announce(context.Context, *connect.Request[v0_1.Announce]) (*connect.Response[v0_1.AnnounceResult], error)
	Apply(context.Context, *connect.Request[v0_1.Apply]) (*connect.Response[v0_1.ApplyResult], error)
	ReadBack(context.Context, *connect.Request[v0_1.ReadBack]) (*connect.Response[v0_1.ReadBackResult], error)
	Forget(context.Context, *connect.Request[v0_1.Forget]) (*connect.Response[v0_1.ForgetResult], error)
	Feed(context.Context, *connect.Request[v0_1.Feed]) (*connect.Response[v0_1.FeedItems], error)
	FeedAnswer(context.Context, *connect.Request[v0_1.FeedAnswer]) (*connect.Response[v0_1.FeedAnswerResult], error)
	FullRead(context.Context, *connect.Request[v0_1.FullRead]) (*connect.Response[v0_1.FullReadPage], error)
}

// UnimplementedService answers every procedure with CodeUnimplemented. Embed it
// in a Service that serves some of the procedures.
type UnimplementedService struct{}

var errUnimplemented = connect.NewError(connect.CodeUnimplemented, nil)

func (UnimplementedService) Pair(context.Context, *connect.Request[v0_1.Pair]) (*connect.Response[v0_1.PairResult], error) {
	return nil, errUnimplemented
}

func (UnimplementedService) Announce(context.Context, *connect.Request[v0_1.Announce]) (*connect.Response[v0_1.AnnounceResult], error) {
	return nil, errUnimplemented
}

func (UnimplementedService) Apply(context.Context, *connect.Request[v0_1.Apply]) (*connect.Response[v0_1.ApplyResult], error) {
	return nil, errUnimplemented
}

func (UnimplementedService) ReadBack(context.Context, *connect.Request[v0_1.ReadBack]) (*connect.Response[v0_1.ReadBackResult], error) {
	return nil, errUnimplemented
}

func (UnimplementedService) Forget(context.Context, *connect.Request[v0_1.Forget]) (*connect.Response[v0_1.ForgetResult], error) {
	return nil, errUnimplemented
}

func (UnimplementedService) Feed(context.Context, *connect.Request[v0_1.Feed]) (*connect.Response[v0_1.FeedItems], error) {
	return nil, errUnimplemented
}

func (UnimplementedService) FeedAnswer(context.Context, *connect.Request[v0_1.FeedAnswer]) (*connect.Response[v0_1.FeedAnswerResult], error) {
	return nil, errUnimplemented
}

func (UnimplementedService) FullRead(context.Context, *connect.Request[v0_1.FullRead]) (*connect.Response[v0_1.FullReadPage], error) {
	return nil, errUnimplemented
}

// Route is one path of the protocol and the handler that serves it.
type Route struct {
	// Pattern is an http.ServeMux pattern, method included.
	Pattern string
	// Handler serves it.
	Handler http.Handler
}

// Routes returns the routes of svc, each registered through connect-go's
// NewUnaryHandler under the procedure string that is also its path. The
// console's pairing route is the subtree `/connectors/pair/`, whose last
// segment is the connection identifier, and a push connector's is the exact
// path `/connectors/pair`; a side mounts the ones it serves.
//
// Every handler speaks JSON over HTTP only: a request whose content type is not
// application/json, gRPC and gRPC-Web included, is answered 415. An error
// answer carries `code` and `message` and never `details`.
func Routes(svc Service, opts ...connect.HandlerOption) []Route {
	base := append([]connect.HandlerOption{
		connect.WithCodec(codec{name: "json"}),
		connect.WithCodec(codec{name: "json; charset=utf-8"}),
		connect.WithInterceptors(withoutDetails{}),
		// No receiver reads a body past the largest one a signature layer reads.
		connect.WithReadMaxBytes(sign.MaxBodyBytes),
		// A signature covers the body's bytes before any content coding, so the
		// handler compresses no response. A request's coding is removed by the
		// layer that verifies its signature, before the handler reads it.
		connect.WithCompression("gzip", nil, nil),
	}, opts...)

	unary := func(path string, h http.Handler) Route {
		return Route{Pattern: "POST " + path, Handler: jsonOnly(h)}
	}
	pair := connect.NewUnaryHandler(v0_1.PathPair, svc.Pair, base...)
	return []Route{
		unary(v0_1.PathPair, pair),
		unary(v0_1.PathPair+"/", pair),
		unary(v0_1.PathManifest, connect.NewUnaryHandler(v0_1.PathManifest, svc.Announce, base...)),
		unary(v0_1.PathApply, connect.NewUnaryHandler(v0_1.PathApply, svc.Apply, base...)),
		unary(v0_1.PathReadBack, connect.NewUnaryHandler(v0_1.PathReadBack, svc.ReadBack, base...)),
		unary(v0_1.PathForget, connect.NewUnaryHandler(v0_1.PathForget, svc.Forget, base...)),
		unary(v0_1.PathFeed, connect.NewUnaryHandler(v0_1.PathFeed, svc.Feed, base...)),
		unary(v0_1.PathFeedAnswers, connect.NewUnaryHandler(v0_1.PathFeedAnswers, svc.FeedAnswer, base...)),
		unary(v0_1.PathRecords, connect.NewUnaryHandler(v0_1.PathRecords, svc.FullRead, base...)),
	}
}

// Mount registers every route of Routes on mux.
func Mount(mux *http.ServeMux, svc Service, opts ...connect.HandlerOption) {
	for _, r := range Routes(svc, opts...) {
		mux.Handle(r.Pattern, r.Handler)
	}
}

// jsonOnly refuses a request whose content type is not application/json, which
// leaves Protobuf's binary form out of this version's one binding.
func jsonOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mt != "application/json" {
			http.Error(w, "unsupported content type", http.StatusUnsupportedMediaType)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// withoutDetails keeps an error answer to `code` and `message`: no answer carries
// Connect error details, whatever a service attached.
type withoutDetails struct{}

func (withoutDetails) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		res, err := next(ctx, req)
		var ce *connect.Error
		if errors.As(err, &ce) {
			err = connect.NewError(ce.Code(), errors.New(ce.Message()))
		}
		return res, err
	}
}

func (withoutDetails) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (withoutDetails) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return next
}
