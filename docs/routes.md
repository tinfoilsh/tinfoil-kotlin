# Routes

## Choosing the route

`Client.create(apiKey)` says nothing about how requests reach the models, so
that the route can change. To choose the route, create one of the attested
HTTP clients of the `tinfoil` artifact and put an OpenAI client over it:

- `RouterHttpClient` sends to one of Tinfoil's routers, which it chooses and
  verifies when it is created;
- `EnclaveHttpClient` sends to an enclave that you name, verified under the
  trust that you name for it (see [What is trusted](verification.md#what-is-trusted));
- `GatewayHttpClient` sends through Tinfoil's gateway (see
  [Gateway](#gateway-experimental)).

```kotlin
import sh.tinfoil.RouterHttpClient
import sh.tinfoil.Transport
import sh.tinfoil.openai.Client
import sh.tinfoil.openai.TinfoilEvent

val router = RouterHttpClient.create {
    transport = Transport.Ehbp(proxyUrl = "https://proxy.example.com/")
    userCacheSecret = cacheSecret
}
val client = Client.create(router, apiKey) {
    tinfoilEvents = setOf(TinfoilEvent.WEB_SEARCH)
}
```

```kotlin
import sh.tinfoil.EnclaveHttpClient
import sh.tinfoil.Trust

val enclave = EnclaveHttpClient.create(
    enclave = "inference.tinfoil.sh",
    trust = Trust.RepoPin("tinfoilsh/confidential-model-router"),
)
val client = Client.create(enclave, apiKey) {
    apiPath = "/v1/"
}
println(enclave.currentVerification()?.verifiedFacts?.codeDigest)
```

Creating the OpenAI client does no network I/O: the HTTP client verified
its service when it was created, and verifies it again by itself. Requests
go to `apiPath`, `/v1/` by default, under the HTTP client's `baseUrl`: the
enclave's origin, `https://<enclave>/`, the proxy URL of `Transport.Ehbp`,
whose path is where the proxy is mounted, or the gateway's URL, which is
its origin, `https://inference-gateway.tinfoil.sh/` by default, or the URL
that it is mounted under, never the API path. An `apiPath` must be an
absolute path, and an empty one is refused: leave it unset for `/v1/`. The
OpenAI client does not own the HTTP client: close each, and one
HTTP client can serve several OpenAI clients, each with its own API key.
`Client.create(apiKey)` makes its own router client, and closes it with
itself.

## Gateway (experimental)

The gateway route is new, and its API may change or be removed in a later
release. Its classes are marked `@ExperimentalTinfoilApi`, and using them is
a compile error until the code opts in.

Tinfoil's gateway forwards each request to an enclave that serves the model
that the request names: a replica of that model. The gateway is not trusted
with what a request says. `GatewayHttpClient` verifies the attestation of a
replica, and seals the request's body to the key that the attestation
endorses, so the gateway forwards a body that it cannot read. It does read
everything else: the URL, the headers, the API key among them, and the name
of the model.

The gateway selects the replica. A request that the client remembers no
replica for asks
the gateway for one, and the gateway answers with the replica's attestation
document and with the label that it names the replica by. The client
verifies that document under its own policy before it seals anything,
remembers the replica for the requests that follow it, and follows the gateway
when it routes a request to another replica. A label is never resolved or
connected to. Creating a client does no network I/O: a gateway that cannot
be reached fails the first request.

```kotlin
import sh.tinfoil.ExperimentalTinfoilApi
import sh.tinfoil.GatewayHttpClient
import sh.tinfoil.openai.Client

@OptIn(ExperimentalTinfoilApi::class)
suspend fun gateway(apiKey: String): Client {
    val gateway = GatewayHttpClient.create()
    val client = Client.create(gateway, apiKey)
    println(gateway.ensureVerified("a-model").verifiedFacts?.codeDigest)
    return client
}
```

A gateway client serves the models that its `modelPins` name, and a model
without a pin only from the `tinfoil-inference` config registry project that
the gateway names for it, which its replicas are verified against; a request
for any other model fails with a `ConfigurationException` before anything is
sealed. A pin names a `tinfoil-inference` project,
`ModelPin(project = "tinfoil-inference/name[@revision][@sha256:digest]")`: a
pinned model's replicas are verified against that project alone, and against
one config of it if the pin has a revision or a digest, and the gateway must
name that project for the model, or the request fails with an
`AttestationException` before any document is verified. A model without a
pin, and a pin without a policy of its own, take the client's `policy`.

When the gateway refuses to select a replica for a request, for example with
a `404` for a model that it does not serve or a `503` for one without a
healthy replica, its answer is the request's response, as its refusal of a
sealed request is: nothing is verified or sealed, and no enclave
authenticates the answer. The OpenAI client reports it as an API error, such
as a `NotFoundException`. `ensureVerified` and `reverify`, which have no
response, throw a `ConfigurationException` for a `404` and a
`NetworkException` for any other error status.

A pin may instead name a repository, `ModelPin("tinfoilsh/name[@tag][@sha256:digest]")`,
which is deprecated: a repository pin matches only v2 collateral, Tinfoil's
model enclaves attest through `tinfoil-inference` projects, and repository
pins will be removed together with v2 collateral. A repository pin's
replicas are verified against that repository alone, and the gateway must
name it for the model. A pin that names both a project and a repository, or
neither, is refused with a `ConfigurationException` when the client is
created. Neither kind of pin is satisfied by collateral for the other
namespace, even under the same name, because the two namespaces have
unrelated owners.

The gateway client verifies each model's replicas separately, so its
`ensureVerified(model)` and `reverify(model)` take the model. They verify a
replica that the gateway selects without a credential or cache hints, since
no request asks for them. `reverify` verifies again the replica that
`ensureVerified` would return for the model. When that replica fails with an
`AttestationException`, its verification is withdrawn and `reverify` moves
on to another replica, which it asks the gateway for, as `ensureVerified`
then does; any other failure keeps the replica's verification while it is
valid, and is thrown. `replicas()` returns an entry for each replica that
the client has tried to verify and still keeps, with its host, which is the
label that the gateway names it by, the models requested through it, its
`current` verification, which follows the rule of `currentVerification()`
for that replica, and its `lastAttempt`. The client keeps the 256 replicas
that it used last, failed ones included; one that it lets go is forgotten
for every request, and is verified again before it is used again.

The client remembers one replica for each model and each value of a
request's cache hints, apart from the size of its body, so a later turn of a
conversation goes to the replica of the first; a credential is no part of
what it remembers. A caller can choose the replicas itself, with the
`catalog` option: a
function that returns, for each model, its project or repository and its
replicas, such as what `GatewayHttpClient.fetchCatalog(host)` reads from a
gateway. A request that no replica is remembered for then takes one of the
hosts of the model's entry, the first that verifies of them in a random
order, and the
client never asks the gateway to
select one.

A request has to name its model, so the calls of the OpenAI SDK that name
none are refused, but for listing models: a `GET` without a body whose path
ends with `/models` is sent to the gateway as it is, but for the SDK's name
and version, which every request to the gateway carries, with nothing sealed,
and the gateway answers it itself. That list is not attested, and nothing depends on
it: a model that it lists is verified like any other when a request names
it. A JSON body that names `model`, `user_cache_secret` or
`cache_salt` twice, or in another case, such as `Model`, is refused too,
since a server could read another member than the client did.
`userCacheSecret` scopes the prompt cache as it does for the router client:
on the chat, completions and responses requests the body carries two values
that are derived from it, and the secret itself never leaves the device. The
client also sends the gateway cache hints, keyed tokens of the start of the
prompt under a key that is derived from the same secret, by which the
gateway keeps a conversation on one replica without reading it.
`GatewayHttpClient` is the HTTP client itself, and describes all of this.

## Without the OpenAI SDK

The HTTP clients of the `tinfoil` artifact are what the OpenAI clients send
through, and work without them. Each is an OkHttp `Call.Factory` that sends
a request only to the service that it verified:

```kotlin
import okhttp3.Request
import sh.tinfoil.EnclaveHttpClient
import sh.tinfoil.Trust

val client = EnclaveHttpClient.create(
    enclave = "inference.tinfoil.sh",
    trust = Trust.RepoPin("tinfoilsh/confidential-model-router"),
)

val request = Request.Builder()
    .url(client.baseUrl.resolve("v1/models")!!)
    .header("Authorization", "Bearer $apiKey")
    .build()
client.execute(request).use { response -> println(response.body!!.string()) }

client.close()
```
