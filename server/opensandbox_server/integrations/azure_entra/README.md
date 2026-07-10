# Azure Entra Agent ID resolver

An **optional, vendor-specific** identity-resolver adapter for OpenSandbox. It binds a
sandbox to a **Microsoft Entra Agent Identity** — a first-class cloud identity the sandbox
acts as — delivered by an in-pod **Entra auth sidecar**, with **no long-lived credentials in
the sandbox image**.

This package is isolated: the neutral core imports nothing here unless an operator selects it
with `[identity] resolver = "azure_entra"`. All Entra/Azure specifics live under this directory.

## How it fits the neutral seam

```
create request  extensions{ "identity.binding": "<ref>" }
   │
   ├─ core authorizes caller→ref (deny-by-default)           [neutral, PR-2]
   └─ core dispatches to this adapter by config name          [neutral, PR-1]
         resolve(request, app_config, caller) ──► IdentityBinding
                                                    ├─ sidecar   (Entra auth-sidecar container)
                                                    ├─ sa_name   (server-owned WI ServiceAccount)
                                                    ├─ endpoint  (pod-local token URL, agent-id pinned)
                                                    └─ pod_labels{ azure.workload.identity/use: "true" }
   core injects the sidecar + pod mutations; sandbox gets only
   OPENSANDBOX_IDENTITY_ENDPOINT — an address, never a credential.
```

The sandbox obtains a token with a single GET:

```
GET $OPENSANDBOX_IDENTITY_ENDPOINT
  → { "authorizationHeader": "Bearer <jwt>" }
```

The endpoint already encodes the **server-pinned** AgentIdentity, so the sandbox cannot choose
or override which identity it runs as.

## Why a per-pod sidecar (and not a shared token service)

The token-minting *API* — `GET → {token}` — is trivial, and a single cluster-internal service
could expose the exact same call. So the sidecar is **not** justified by *how* tokens are handed
out. It is justified by **where the trust boundary sits**, and the guiding assumption of a
sandbox: **the code inside it is untrusted.**

Against that assumption, a shared token service and a per-pod sidecar differ in ways that matter:

- **Reachability is the boundary.** A shared service that can mint identity tokens for the whole
  fleet is reachable over the cluster network. An untrusted sandbox has a *network route* to it;
  the only fence is a NetworkPolicy — one CNI bug or mis-written rule away from cross-tenant token
  theft. A sidecar's endpoint lives on `localhost:5000` inside the pod's own network namespace, so
  other sandboxes **physically cannot reach it** — isolation is a namespace fact, not a policy that
  must be kept correct.
- **No shared high-value target.** A fleet-wide minter that holds the Blueprint credential is a
  single blast-radius sink: compromise it once, impersonate everyone. The sidecar distributes that
  capability per-pod, with no central node to attack.
- **The token never goes on the wire.** With a shared service the token crosses the network
  (requiring mTLS, plus a client credential the sandbox must itself hold — reintroducing the very
  "where do credentials live" problem) and is visible to the mesh/CNI. With a sidecar the token
  never leaves the pod.
- **Lifecycle.** The minter lives and dies with the pod; there is never a token service still
  issuing for a sandbox that is already gone.

In short: a shared service bets isolation on the correctness of network policy; the sidecar makes
it a namespace-level physical fact. For workloads that run untrusted code, that trade is worth the
extra container.

> **Scope of what this buys today.** The isolation above (localhost-only reachability, no shared
> minter) holds now. The *stronger* per-pod claim — that the platform itself attests each pod's
> identity — is only partially realized here: every sandbox runs under one server-owned
> ServiceAccount and one Blueprint, and the specific AgentIdentity is selected by the
> `?AgentIdentity=<id>` query the server bakes into the endpoint (a server-side pin, but a *soft*
> one at the sidecar layer). To make the identity pin *hard*, either (a) lock the sidecar to a
> single AgentIdentity so a caller-forged query cannot switch it, or (b) give each agent identity
> its own SA + Blueprint so the pod's projected token can only exchange for its intended identity.

## Configuration

Selected by name; all Entra specifics live in the neutral **`[identity.options]`** bag (the core
never reads these keys):

```toml
[identity]
resolver = "azure_entra"

[identity.grants]                       # neutral caller→ref authorization (see configuration.md)
path = "/etc/opensandbox/identity_grants.toml"

[identity.options]
tenant_id           = "00000000-0000-0000-0000-000000000000"   # Entra tenant (directory) ID
blueprint_client_id = "11111111-1111-1111-1111-111111111111"   # Agent Identity Blueprint app
service_account     = "opensandbox-agent-identity"             # server-owned WI ServiceAccount
# sidecar_image     = "mcr.microsoft.com/entra-sdk/auth-sidecar:1.0.0-azurelinux3.0-distroless"
# downstreams       = ["Graph"]   # which APIs the sidecar mints tokens for; first is the default
#                                 # the sandbox endpoint targets. Built-ins: "Graph", "Arm".

# Map an authorizable binding ref → the pinned AgentIdentity client-id it runs as.
# The ref is what a caller names; the client-id is NEVER caller input (server-pinned).
[identity.options.agent_identities]
prod-reader    = "22222222-2222-2222-2222-222222222222"
staging-writer = "33333333-3333-3333-3333-333333333333"
```

| Option | Required | Description |
|--------|----------|-------------|
| `tenant_id` | yes | Entra ID tenant (directory) ID. |
| `blueprint_client_id` | yes | The Agent Identity **Blueprint** app's client-id. The pod's ServiceAccount is federated to this app; the sidecar authenticates as it. |
| `service_account` | yes | Name of the **server-owned**, workload-identity-annotated ServiceAccount the sandbox pod runs under. Referenced by name only — never created per-sandbox. |
| `sidecar_image` | no | Entra auth-sidecar image. Defaults to the pinned MCR image. |
| `downstreams` | no | Which APIs the sidecar can mint app tokens for. Built-in names: `Graph` (graph.microsoft.com, authorized by Graph **app-permissions**, inheritable from the Blueprint) and `Arm` (management.azure.com, authorized by **Azure RBAC** role assignments on the agent's object-id, **not** inheritable). Defaults to `["Graph"]`; the first entry is the default the sandbox endpoint (`/AuthorizationHeaderUnauthenticated/<key>`) targets. |
| `agent_identities` | no | `ref → AgentIdentity client-id` map. A ref absent here is **denied** (403), never run without an identity. |

## Prerequisite: the server-owned ServiceAccount (provision once)

The adapter **references** the ServiceAccount by name; it never creates it. Provision it once
per cluster (Helm/manifest), federated directly to the Blueprint app (single-hop FIC):

```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: opensandbox-agent-identity            # == [identity.options] service_account
  annotations:
    azure.workload.identity/client-id: "<BLUEPRINT_CLIENT_ID>"
```

On the Blueprint app, add a **federated credential**: issuer = the AKS cluster's OIDC issuer,
subject = `system:serviceaccount:<namespace>:opensandbox-agent-identity`. The AKS cluster needs
the **OIDC issuer** and **Workload Identity** features enabled.

Auth chain (all inside the sidecar): AKS WI webhook projects the SA token into the pod → sidecar
reads it via `SignedAssertionFilePath` → uses it as a **single-hop FIC** assertion for the
Blueprint → Blueprint issues an agent token for the pinned AgentIdentity. Do **not** route
through an MSI intermediary: Entra blocks FIC chaining (AADSTS700231).

## Authorization planes (know the difference)

- **Graph application permissions** granted to the Blueprint are inheritable by its agent
  identities.
- **Azure RBAC** role assignments are per agent-object-id and are **not** inheritable — assign
  them to each AgentIdentity's service principal directly.

## Live-Azure end-to-end verification

Using `entra-agentid-demo/scripts/` (adjust to your subscription):

1. `./scripts/setup-blueprint.sh` → creates the Blueprint app; prints `BLUEPRINT_CLIENT_ID`,
   `TENANT_ID`.
2. `./scripts/setup-agent-identity.sh` → creates an agent identity; prints
   `AGENT_IDENTITY_CLIENT_ID`.
3. Provision the server-owned SA (above), federated to the Blueprint. Ensure AKS OIDC + WI are on.
4. Configure OpenSandbox as shown, mapping a ref (`prod-reader`) → `AGENT_IDENTITY_CLIENT_ID`, and
   grant the caller principal that ref in the identity-grants file.
5. Create a sandbox with `extensions={"identity.binding": "prod-reader"}`. Verify the pod has the
   auth sidecar (port 5000), the WI ServiceAccount, and the `azure.workload.identity/use: "true"`
   label; the sandbox container has `OPENSANDBOX_IDENTITY_ENDPOINT` and **no** credentials.
6. From inside the sandbox: `GET $OPENSANDBOX_IDENTITY_ENDPOINT` → a Bearer token. Decode it and
   confirm `idtyp=app` and `sub`/`oid` = the agent identity's service principal. Call
   `https://graph.microsoft.com/v1.0/organization` with it → `200`.
7. Confirm a caller **cannot** override the AgentIdentity: passing a different id in `extensions`
   does not change the identity the sandbox runs as (it stays server-pinned).
