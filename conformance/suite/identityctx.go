// SPDX-License-Identifier: Apache-2.0

package suite

import (
	"context"

	"membcons.dev/connector/protocol/v0_1"
)

// identityCtxKey is the context key under which the suite puts the identity of the person a request
// to a Driver is about.
type identityCtxKey struct{}

// ctxIdentity is the identity the record for a person carries: the email address where the manifest
// declares email, and the provider identity where it declares oidc_subject.
type ctxIdentity struct {
	email string
	oidc  *v0_1.OidcSubject
}

// WithIdentity returns a context that carries the identity of a person, as IdentityOf reads it.
func WithIdentity(ctx context.Context, email string, oidc *v0_1.OidcSubject) context.Context {
	return context.WithValue(ctx, identityCtxKey{}, ctxIdentity{email: email, oidc: oidc})
}

// IdentityOf returns the identity the suite gave the person a request to a Driver is about: the
// email address, empty where the manifest does not declare email, and the issuer and the subject of
// the provider identity, empty where it does not declare oidc_subject. A Driver written for a
// manifest that declares oidc_subject finds the account by them where it finds none by the email:
// a Go Driver reads them from the context its method is given, and the command driver passes them to
// the program after the values of the request.
func IdentityOf(ctx context.Context) (email, issuer, subject string) {
	id, ok := ctx.Value(identityCtxKey{}).(ctxIdentity)
	if !ok {
		return "", "", ""
	}
	return id.email, id.oidc.GetIss(), id.oidc.GetSub()
}

// ctxOIDC is the provider identity the context carries, nil where it carries none.
func ctxOIDC(ctx context.Context) *v0_1.OidcSubject {
	if id, ok := ctx.Value(identityCtxKey{}).(ctxIdentity); ok {
		return id.oidc
	}
	return nil
}
