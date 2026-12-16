# The sidecar

`membcons-sidecar` carries the connector protocol for an application that cannot
serve it itself. It pairs with the console, signs and verifies every message, speaks
both transports, keeps the generation store, answers the read-back and carries out the
full read. The application's own code, in any language, exchanges plain JSON with it on
the loopback interface and imports no signing or Protobuf code.

An author needs no Go toolchain: each `sidecar/vX.Y.Z` release attaches the program for
Linux and macOS on amd64 and arm64 and for Windows on amd64, named
`membcons-sidecar_<os>_<arch>` (`.exe` on Windows). The sidecar passes the conformance
suite's core (the root README's "The core and the command line") on each transport as a
connector whose own code does only what this page describes; `go test ./...` in this
directory runs the suite against it, with the test doubles in `internal/gate/`, which
are not a template for a connector's code (see "The gate's test doubles").

## What the connector's code does

The code writes a manifest file in the version the sidecar's build supports, replaces it
by writing a new file beside it and renaming that over it (a file written in place can be
read while it is empty), serves
three paths on the loopback address given by `--connector`, and calls the sidecar's
local interface on `--listen` for a push code. Every request and answer is JSON, every
64-bit number in it is a JSON string, as on the wire, and a count the application does
not know is left out, never `0`.

| Call | Path | Body | Answer |
| --- | --- | --- | --- |
| the sidecar posts a record | `POST <connector>/records` | `recipient` (`kind`, `id` and, for a workspace, `organization_id`), `generation`, `entitlements` with every declared key listed, and for a person the identity items the manifest declares (`email`; `oidc_subject` as `iss` and `sub`) | `outcome` (`applied`, `failed`, `unlinked` with `next_action: "sign_in"`, or `linked_elsewhere`) and, per entry, the counts the code knows |
| the sidecar asks what is held | `POST <connector>/counts` | `recipient` and `entitlements` naming the keys | the same shape with the counts the code knows |
| the sidecar forgets a recipient | `POST <connector>/forget` | `recipient` | `{"outcome": "forgotten"}` once the code has finished |
| the code asks for a push code | `POST /pairing` on `--listen` | none | the code, see below |
| the code or an operator reads it | `GET /pairing` on `--listen` | none | the live code or why the last one ended |

A record reaches the code once, whole, one recipient at a time. No field of the signed
envelope reaches it, and the sidecar stores a generation as carried out only when the
code answered `applied`. A record for a recipient the specification reserves for tests
is carried out in the sidecar's own store and never posted. The sidecar never asks for
an optional class the manifest does not declare.

`spec/obligations.md`, "What `applied` covers, and the other answers", says when the
code may answer `applied` and when it gives each other answer. A record that turns a
switch off must end what the recipient holds through it ("A switch entry"), and the
conformance suite tries it.

The local interface listens on `127.0.0.1` and `::1` only. `--listen` and `--connector`
refuse any address that is not a loopback address.

## Flags

```
membcons-sidecar --transport push|pull --manifest FILE --store FILE [flags] [PULL-CODE]
membcons-sidecar code [--listen HOST:PORT]
```

| Flag | Meaning |
| --- | --- |
| `--transport` | `push` or `pull` |
| `--listen` | the local interface, default `127.0.0.1:8470` |
| `--connector` | where the code is called, default `127.0.0.1:8471` |
| `--manifest` | the manifest file, announced after pairing, after each restart and whenever it changes |
| `--store` | the sidecar's store file |
| `--repair` | pair again, keeping the store of the same connection identifier |
| `--push-listen` | push only: where the console's endpoints are served, default `127.0.0.1:8443` |
| `--tls-cert`, `--tls-key` | push only: PEM files of the certificate chain and its private key, given together |

The sidecar refuses to start for a manifest above the version it supports, and for
`--push-listen`, `--tls-cert` or `--tls-key` under pull.

## Running under pull

Give the pull code the console shows as the one argument, once:

```
membcons-sidecar --transport pull --manifest manifest.json --store sidecar.store \
  'https://console.example.org/membcons/connectors/pair/<connection identifier>#k=<key>&s=<secret>'
```

The sidecar parses the console's address, the connection identifier and the console's
key from the code, pairs, and then polls the console's feed. A malformed code is refused
before any request is sent. After that, start it without the code. To pair again, start
it with `--repair` and the new code.

## Running under push

Start the sidecar without a code. It serves the console's endpoints on `--push-listen`
and makes a secret on request while it is unpaired or was started with `--repair`:

```
membcons-sidecar --transport push --manifest manifest.json --store sidecar.store \
  --push-listen 0.0.0.0:8443 --tls-cert fullchain.pem --tls-key privkey.pem
membcons-sidecar code
```

`membcons-sidecar code`, and `POST /pairing` from the connector's code, show the code as
two groups of five and the time it lapses, or why the last one ended. The secret lives in
memory only, a restart ends it, and it is never logged. The operator enters it in the
console beside the address the console reaches the sidecar at.

The sidecar answers each operation at any request path that ends in
`/connectors/<operation>`, so the address given to the console may carry a path:
`https://example.org/forum` makes the console call `https://example.org/forum/connectors/apply`.

### HTTPS from certificate files

With `--tls-cert` and `--tls-key` the sidecar serves HTTPS. It reads both files again at
each TLS handshake that presents a certificate and serves the last pair that loaded until
a changed pair loads together, so a certificate renewed in place, key file and certificate
file written in either order, is served from the next handshake with no restart. A
connection already open keeps its pair. A certificate and key that do not match are
refused at start.

### Plain HTTP behind a TLS-terminating proxy

Without the two flags the sidecar serves plain HTTP and closes, before it reads a
request, any connection whose peer is not a loopback address, a private address under
RFC 1918 or RFC 4193, or a shared address under RFC 6598. The proxy must therefore reach
the sidecar from one of those. Bind `--push-listen` to the address the proxy connects to.

Caddy, keeping the path the console calls (the console's address is
`https://example.org/forum`):

```
example.org {
	handle /forum/connectors/* {
		reverse_proxy 127.0.0.1:8443
	}
}
```

Caddy, stripping it, so that the sidecar sees `/connectors/<operation>`:

```
example.org {
	handle_path /forum/* {
		reverse_proxy 127.0.0.1:8443
	}
}
```

`handle_path` removes `/forum`, so with the console's address `https://example.org/forum`
the request `/forum/connectors/apply` reaches the sidecar as `/connectors/apply`. The
sidecar answers either form, so stripping is a choice of the proxy's, not a need of the
sidecar's.

Traefik, file provider, keeping the path:

```yaml
http:
  routers:
    membcons:
      rule: "Host(`example.org`) && PathPrefix(`/forum/connectors`)"
      entryPoints: [websecure]
      tls: {}
      service: membcons
  services:
    membcons:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:8443"
```

Traefik, stripping `/forum`:

```yaml
http:
  routers:
    membcons:
      rule: "Host(`example.org`) && PathPrefix(`/forum/connectors`)"
      entryPoints: [websecure]
      tls: {}
      middlewares: [membcons-strip]
      service: membcons
  middlewares:
    membcons-strip:
      stripPrefix:
        prefixes: ["/forum"]
  services:
    membcons:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:8443"
```

## Trust: `SSL_CERT_FILE` and `SSL_CERT_DIR`

Under either transport the sidecar verifies the console's certificate against Go's
system pool and sends no request to a console whose certificate does not verify. The
released programs read `SSL_CERT_FILE` and `SSL_CERT_DIR` on every platform, so an author
can name an authority of their own. The conformance suite keeps one for development and
writes `trust.pem`, which holds the system's authorities and the suite's own. Every run
prints its path in the `SSL_CERT_FILE` line, and unless `--ca-dir` names another
directory it is in `$XDG_DATA_HOME/membcons-conformance`, when that variable is an
absolute path, or else `~/.local/share/membcons-conformance` on Linux and the BSDs,
`~/Library/Application Support/membcons-conformance` on macOS and
`%LocalAppData%\membcons-conformance` on Windows:

```
SSL_CERT_FILE=/home/you/.local/share/membcons-conformance/trust.pem membcons-sidecar ...
```

`membcons-conformance cert` issues the files `--tls-cert` and `--tls-key` take from that
authority. The README of the repository's root says how.

On Linux, `SSL_CERT_FILE` leaves the distribution's certificate directories loaded unless
`SSL_CERT_DIR` is set too. On Windows and macOS it replaces the platform's trust store:
only the authorities in the file are trusted.

## Running the conformance suite against a connector behind the sidecar

The root README's "What the suite asks of the author" lists what the suite asks while it
runs. Each request is carried out in the application, by the connector's code and the
sidecar together. When the suite asks to restart the connector, stop and start the
connector's own code as well as the sidecar. When it asks to restart with the store
deleted, delete the sidecar's `--store` file and leave what the
application holds as it is.

## The gate's test doubles

`internal/gate/stub.go` and `internal/gate/gate_test.go` are test doubles for the
sidecar's own gate. The stub is not an application: it holds accounts in memory, and the
driver the test gives the suite (`--driver`, the test binary run again) answers the suite's
requests from that memory. The driver a connector's author copies is
`conformance/driver/driver.sh`. A connector for a real application
neither copies them nor ports them; its code makes the application do what each record
says and reads what the application holds.

## The store

`--store` is one file for every connection the sidecar has paired to, with a lock file
beside it (`<store>.lock`). It holds, for each connection identifier, the console's key,
the sidecar's own key, the latest refused manifest, under push the console's base, the
highest generation begun and the highest carried out whole for each recipient, the
identifiers of forgotten recipients, and under pull the feed position reached. A restart
keeps all of it, and a pull sidecar's first poll after a restart names that position. The
sidecar saves a position only once it has answered every item before it, except an item
whose `op` is outside the list, which it answers nothing for, and an apply item that a
later apply item of the same record settles. An item that the code refused or did not
finish, or whose answer the console refused, stays unanswered and holds the position back
until a later answer settles it, a full read after `position_lost` ends, or the sidecar
restarts. When the first full read ends while an item is unanswered, the sidecar saves the
position the feed began from, not the one the read's last first page gave. Keep the file
private: it holds the sidecar's private key.

The sidecar holds an exclusive lock on the store while it runs, and a second sidecar on
the same store refuses to start. On an update, stop the old process and wait for it to
exit before starting the new one.

If the store is lost and the sidecar is paired again onto the same connection, it asks the
code for the held counts through `/counts`, reports them in the next read-back, takes
nothing out before the last page of the full read, and makes nothing twice. Paired to a
different connection identifier, it applies nothing from the first.

## Logging

The sidecar writes one line to standard error for each pairing, announcement, apply,
read-back and forget: the connection identifier, the operation, the outcome and, for an
apply, the generation.

```
membcons-sidecar: connection=0b8c7a14-5d3e-4f60-9a1b-2c4d6e8f0a12 op=apply outcome=applied generation=5
```

A line never holds an identity item, the text of a record or an answer, a secret or a
private key. What an operator needs to read of a refusal, such as the `problem` and
`field` of a refused manifest, is written apart from these lines and holds the same
promise.

## Building

```
go -C sidecar build ./cmd/membcons-sidecar
```

Go 1.27 or later is needed. The main package carries `//go:debug x509sslcertoverrideplatform=1`,
which is what makes `SSL_CERT_FILE` and `SSL_CERT_DIR` count on Windows and macOS.
