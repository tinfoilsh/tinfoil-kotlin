# Transports

A client protects its requests with the keys that the enclave's attestation
endorses, in one of two ways, which its `transport` option selects.

`Transport.Tls`, the default, pins every connection to the attested TLS
key. It protects the whole request and response, and needs a direct
connection to the enclave, so it takes no URL.

`Transport.Ehbp` seals request and response bodies to the attested HPKE key
with [EHBP](https://docs.tinfoil.sh/resources/ehbp), so that they stay
private through a proxy, its `proxyUrl`, or on a direct connection when that
is null:

```kotlin
val client = EnclaveHttpClient.create(
    enclave = "inference.tinfoil.sh",
    trust = Trust.RepoPin("tinfoilsh/confidential-model-router"),
) {
    transport = Transport.Ehbp(proxyUrl = "https://proxy.example.com/")
}
```

The attestation endorses the enclave's HPKE key as its `hpke` item, in one
of two formats, and the format names the KEM that bodies are sealed with:
DHKEM(X25519, HKDF-SHA256) for an `https://tinfoil.sh/key/x25519-hpke/v1`
key, and the hybrid post-quantum MLKEM768-X25519 (X-Wing) for an
`https://tinfoil.sh/key/mlkem768-x25519-hpke/v1` key, whose shared secret
stays secret as long as either ML-KEM-768 or X25519 is unbroken.
`VerifiedFacts.hpkePublicKey` and `VerifiedFacts.hpkePublicKeyFormat` give
that key and its format.

An enclave may also endorse a second key, an MLKEM768-X25519 key, as its
`hpke-pq` item, and then holds both. The client seals to the `hpke-pq` key
when there is one, and to the `hpke` key otherwise;
`VerifiedFacts.hpkePqPublicKey` gives the `hpke-pq` key. The key and the KEM
are never chosen from the enclave's EHBP key discovery, which the client
does not use, and no failure of a request that was sealed to the `hpke-pq`
key, a key configuration mismatch included, leads to sealing to the `hpke`
key: the request that is sent again after the enclave is verified again is
sealed to the `hpke-pq` key of the new verification. A response to a
request that was sealed to the `hpke-pq` key is authenticated, and fails,
as one to a request that was sealed to the `hpke` key does, as described
below.

A document whose `hpke` item is in any other format, or whose `hpke-pq` item
is in any format but MLKEM768-X25519, fails verification with an
`AttestationException`, whichever transport the client uses. With
`Transport.Ehbp`, a document without an `hpke` item, whether or not it has
an `hpke-pq` item, is an `AttestationException` too, since there is then no
key to seal to; `Transport.Tls` does not need one. So is a hybrid key that
the client would seal to and whose ML-KEM-768 part fails the encapsulation
key check of FIPS 203 Section 7.2, raised before anything is sealed; a
refused `hpke-pq` key is never a reason to seal to the `hpke` key instead.
Both KEMs are implemented by Bouncy Castle, in Java, so every supported
Android version (API level 29 and later) can seal to either key.

The proxy URL's path is where the proxy is mounted: request paths, and the
OpenAI clients' `v1/`, join under it whether or not it ends with `/`. A proxy
on the enclave's own origin is refused; leave `proxyUrl` null to connect
directly.

What this mode does not protect:

- **Only bodies are sealed.** The method, the URL and the headers of every
  request, an API key among them, are not: the proxy reads them and can
  change them. The proxy must therefore use HTTPS; `http://` is accepted only
  for `localhost` or a loopback IP address. A proxy on this machine is
  reached directly, whatever HTTP proxy the system is configured with.
- **A request without a body is not sealed, and neither is its response.**
  The same goes for a body that is empty: one that declares a length of
  zero, or one of undeclared length that writes nothing.
- Connections are validated as any HTTPS connection is, and are not pinned to
  the enclave's key: whoever holds a valid certificate for the host that you
  named, the proxy's or the enclave's own, reads what is not sealed. The
  router clients are the exception, because you do not name the router's
  host: without a proxy, their connections are pinned to the router's
  attested key in this mode too. With a proxy, which makes the connection to
  the router itself, the router that discovery chose is named to the proxy.
  An attestation document is not tied to the host that serves it, so the
  router source, Tinfoil's or yours, is then trusted not to pair a host with
  another router's attestation document: such a host would receive the
  request headers, the API key among them, though not the sealed bodies.
- A response with an error status of 400 or above may come from the proxy and
  not from the enclave. A response that the enclave did not seal is
  authenticated by nothing.
- **A sealed response can be cut short without an error.** Every piece of a
  sealed body is authenticated: a piece that does not authenticate fails the
  read with an `AttestationException`, and a body that ends inside a piece
  fails it as a failure of the network does. A body that ends between two
  pieces does not: the protocol does not mark the last piece, so a proxy can
  end a response early. What you read is the enclave's, but only its content
  shows that it is complete, such as the `[DONE]` event at the end of a
  stream, or JSON that parses.
- Protocol upgrades, such as WebSockets, and `CONNECT` are refused.
- A response that is marked as sealed has to show it. It is returned only
  once the first piece of its body has authenticated: a first piece that does
  not authenticate fails the request with an `AttestationException`, and a
  response with a status below 400 that ends before any piece fails it as a
  body that is cut short does. An empty response that the enclave sealed is
  read as empty, except with an error status of 400 or above, where its read
  fails: the sealing library does not tell it there from one that only claims
  to be sealed.
- A success that is not sealed, and a response whose nonce is malformed or
  repeated, fail the request with an `AttestationException`. Such a failure,
  like a piece that does not authenticate, means that the response may not
  be the enclave's: it is never retried, by this SDK or by the OpenAI SDK,
  and does not make the client verify the enclave again.

Requests to a proxy carry `X-Tinfoil-Enclave-Url: https://<enclave>`, which
tells the proxy where to forward them. See `EnclaveHttpClient.execute` for
the full rules.

## TLS version and key exchange

A connection that is pinned to an attested TLS key, which is every
connection with `Transport.Tls` and a router client's direct connections
with `Transport.Ehbp`, offers TLS 1.3 and nothing earlier. A server that
does not accept TLS 1.3 fails the handshake, before any of a request is
written, and the request fails with a `NetworkException` whose cause is the
HTTP client's failure. The enclave is not verified again for it, as it is
when its certificate does not carry the attested key.

Android's TLS stack has TLS 1.3 from Android 10 (API level 29), which is
why the SDK needs that version. Should the app's default TLS stack still
not enable TLS 1.3, as with a security provider without it that the app
installed ahead of the platform's, a client whose connections would be
pinned is refused with a `ConfigurationException` when it is created,
before anything is contacted, rather than with a connection that falls back
to TLS 1.2.

The key exchange groups that a pinned connection offers are those that
Android's TLS stack offers by default, because Android has no setting for
them. The SDK does not restrict them to hybrid post-quantum groups, such as
`X25519MLKEM768`, and does not remove any that the stack offers: a server
that accepts only a classical group, such as `X25519`, is accepted, and a
connection uses a hybrid group only where the device's TLS stack offers one.

Every other connection, such as the fetch of an attestation document, one
to a proxy or an unpinned connection with `Transport.Ehbp`, keeps the TLS
settings of the HTTP client, which accept TLS 1.2 as well. These carry
public data that is verified by signature, or bodies that EHBP seals.

## Relays

By default, a client fetches each attestation document directly from the
enclave, and the router client fetches each candidate router, together with
that router's attestation document, from
`https://atc.tinfoil.sh/router-attestation`. The `fetchAttestation` option
of the enclave and router clients, and the `fetchRouterAttestation` option
of the router client, change how they are obtained, so that, together with
a proxy, a client reaches only your own origin: for a device that should
not reveal its address to enclaves, or a network that allows one
destination.

```kotlin
val client = RouterHttpClient.create {
    transport = Transport.Ehbp(proxyUrl = "https://app.example/tinfoil/proxy")
    fetchAttestation = AttestationRelay("https://app.example/tinfoil")
    fetchRouterAttestation = RouterAttestationRelay("https://app.example/tinfoil")
}
```

`AttestationRelay(url)` sends
`GET <url>/.well-known/tinfoil-attestation?nonce=<hex>&enclave=<host>`, which
the relay forwards to `https://<host>/.well-known/tinfoil-attestation?nonce=<hex>`,
returning the body unchanged. `RouterAttestationRelay(url)` sends
`GET <url>/router-attestation?nonce=<hex>[&exclude=<hosts>]`, which the relay
forwards to `https://atc.tinfoil.sh/router-attestation` with the same query,
returning the status, the body and the `Tinfoil-Router-Host` header
unchanged. A relay should forward attestation requests only to the enclave
hosts that the application expects, so that it is not an open proxy. A
relay URL follows the rules of a proxy URL, and is checked when the relay is
made. Any other function can take either place:
`fetchAttestation = AttestationFetcher { host, nonce -> ... }`, or
`fetchRouterAttestation = RouterAttestationFetcher { nonce, exclude -> ... }`,
which returns a `RouterAttestation(host, document)`.

Neither option changes what is trusted. Every document is verified as a
fetched one is, and a router fetch only proposes a candidate: discovery
always runs, verifies each candidate's document against the nonce that it
chose for it, excludes each router that fails from the next fetch, and
falls back to `inference.tinfoil.sh` when a fetch fails. The fallback, and
the chosen router whenever it is verified again, are verified through
`fetchAttestation`, or directly. An attestation fetcher's failure is a
`NetworkException` that keeps it as its cause, unless it is already one of
this SDK's exceptions; a router fetcher's failure is not reported, and
leaves the fallback.

## Session recovery

With `Transport.Ehbp`, `executeRecoverable` returns a response together
with its session recovery token, which can open that one response again
later, without the client that sent the request. Use it for a response that
the server keeps and that can be fetched again after an interruption:

```kotlin
client.executeRecoverable(request).use { recoverable ->
    recoverable.recoveryToken?.let { store(it.toJson()) }   // before reading the body
    read(recoverable.response.body!!.source())
}

// Later, with the sealed response fetched again from where it is kept:
val plaintext = SessionRecoveryToken.fromJson(stored).decryptResponse(sealedResponse)
```

A response whose first piece fails to authenticate, or does not arrive, fails
`executeRecoverable` itself, and no token is returned for it.

A token is secret key material for its response. Keep it in protected
storage, never log it, and delete it once the response has been read.
