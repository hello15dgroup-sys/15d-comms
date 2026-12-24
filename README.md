# 15D-Comms

Independent Cloudflare Worker for identity-bound communications, persistent chat, WebSocket delivery and call coordination across authorised 15D Wings applications.

**Cloudflare Worker name:** `15d-comms`  
**Production repository:** `hello15dgroup-sys/15d-comms`  
**Worker entry point:** `comms/worker.ts`

## Architecture

- `ConversationRoomDO`: one SQLite-backed Durable Object per canonical conversation key; stores messages and fans out WebSocket events.
- `CallSessionDO`: one SQLite-backed Durable Object per call UUID; coordinates call lifecycle, participant SFU sessions and track publications.
- Supabase Postgres stores the authoritative conversation directory and membership ACL.
- Cloudflare Realtime SFU carries audio/video media. The Worker authorizes call operations and keeps the SFU App Secret server-side.

Conversation access is based on authenticated identity plus an active membership row. Mission IDs and ORM identities are locators, not access credentials. Provisioning must be performed by trusted server-side issuers after they verify stakeholder relationships.

## Channels and identity boundaries

| Channel | Canonical key | Participants |
|---|---|---|
| OCC relationship | `orm:<ORM number>:icc-occ` | Active OCC organisation users; ICC staff enter through audited oversight |
| Client ↔ Protocol | `mission:<Mission ID>:client-protocol` | Client + assigned departure Protocol |
| Protocol ↔ ICC | `mission:<Mission ID>:icc-protocol` | Assigned Protocol + authorised ICC staff |
| Client ↔ ICC | `mission:<Mission ID>:client-icc` | Client + authorised ICC staff |

There is deliberately **no OCC ↔ Client channel, no OCC ↔ Protocol channel, and no three-party Client/ICC/Protocol group room**. OCC conversations are keyed only by the permanent ORM number. The three mission conversations are keyed by the same canonical Mission ID, but each has a separate conversation record, membership ACL and SQLite-backed Durable Object room.

## Durable Object isolation

Each chat has its own `ConversationRoomDO`, addressed only after the Worker resolves the conversation from Supabase. The Durable Object name is the canonical `conversation_key`:

- Mission rooms: `mission:<Mission ID>:<channel>` — the Mission ID is shared across Client↔Protocol, Protocol↔ICC and Client↔ICC, while the channel suffix keeps each room isolated.
- OCC room: `orm:<ORM number>:icc-occ` — the ORM number is the only relationship key for OCC↔ICC. The OCC Worker resolves the organisation's `orm_operator_id` UUID through `operators.id` and uses the canonical human-readable `operators.operator_id` value (for example, `15D-OP-00001`) as the scope. The UUID is never the chat identity.

Messages and replay/ticket state live in that room's Durable Object SQLite storage. There is no global `default` chat object and no client-supplied Durable Object ID. The Worker resolves the database record and derives the DO ID server-side.

Mission IDs and ORM numbers are routing/query keys, not credentials. Mission API calls must carry `X-15D-Mission-ID` matching the `mission_id` database scope; mission WebSocket URLs carry the same `mission_id`. OCC API calls must carry `X-15D-ORM-Identity`; OCC WebSocket URLs carry the same `orm_identity`. The Worker checks these against the conversation record on list, history, ticket, socket and call routes. Every request still requires an authenticated identity and an active membership. The Worker rejects OCC membership in every mission channel and rejects Client/Protocol membership in the ORM channel.

ICC has audited oversight of all four channel types. A verified ICC staff member with AAL2 may enter only scopes allowed by their active role permissions and jurisdiction. Mission rooms require mission-read scope; ORM rooms require operator-read scope. Suspending, resuming or permanently closing a room additionally requires the relevant mission-disruption or entity-region management permission. The active Strategic Authority principal retains global oversight. These actions are written to the append-only `comms_conversation_audit` table with the Mission ID or ORM identity. Suspension/closure immediately closes active chat WebSockets and local media sessions; provisioning cannot reopen a closed conversation. ICC oversight does not create an OCC connection to Client or Protocol.

## Required Cloudflare configuration

The Wrangler file contains only the public Supabase project URL. Configure the following as Worker secrets in Cloudflare; never commit their values:

- `SUPABASE_SERVICE_ROLE_KEY`
- `COMMS_ISSUER_KEYS` — JSON object containing independent 32+ character keys for the `client` and `occ` issuers. Protocol and ICC authenticate with their Supabase user sessions.
- `COMMS_TICKET_SECRET` — independent 32+ character secret for short-lived WebSocket tickets.
- `COMMS_PROVISIONING_KEYS` — JSON object with separate independent 32+ character HMAC keys for `client` and `occ` provisioning issuers. The Client Mission and Charter Workers must never share a provisioning key. The Worker enforces issuer-specific channel ownership: `client` can provision only Mission channels; `occ` can provision only `ORM_DIRECT`.
- `ALLOWED_ORIGINS` is only for direct browser origins if direct browser access is deliberately enabled. Production apps should call through their same-account service bindings; consumer proxies strip the browser Origin before the internal Worker request.
- On Client Mission, set `COMMS_CLIENT_ISSUER_SECRET` to the exact `client` key configured in `COMMS_ISSUER_KEYS`, and set `COMMS_CLIENT_PROVISIONING_SECRET` to the `client` key configured in `COMMS_PROVISIONING_KEYS`.
- On Charter Operators, set `COMMS_OCC_ISSUER_SECRET` to the exact `occ` key configured in `COMMS_ISSUER_KEYS`, and set `COMMS_OCC_PROVISIONING_SECRET` to the `occ` key configured in `COMMS_PROVISIONING_KEYS`.
- `CLOUDFLARE_CALLS_APP_ID`
- `CLOUDFLARE_CALLS_APP_SECRET`

Set `ALLOWED_ORIGINS` as a Worker variable containing the exact comma-separated browser origins permitted to call the API. Include only deployed 15D Wings application origins.

Deploy the standalone Worker through the Cloudflare dashboard's GitHub integration. The repository workflow is validation-only; do not create a second GitHub Actions deployment path or add Cloudflare deployment tokens to the repository. Application secrets must be configured separately in the Cloudflare Worker settings before authenticated production traffic is enabled.

## Supabase setup

The base `comms/schema.sql` creates the conversation directory, membership tables and append-only audit table, enables RLS, and revokes direct browser access. The topology/oversight migration in `supabase/migrations/20261224080000_comms_channel_topology_and_icc_oversight.sql` has been applied to the shared Supabase project. The Worker accesses these tables using the server-only service-role key.

## Deploy

The standalone Worker is configured in `wrangler.toml` with the exact script name `15d-comms`, both Durable Object bindings and the initial SQLite class migration.

Cloudflare's dashboard GitHub integration owns deployment. The GitHub Actions workflow validates the Worker bundle only; it does not deploy and requires no Cloudflare API token. The Worker remains available on its workers.dev endpoint for controlled health checks.

Local commands:

```bash
npm install
npm run deploy:dry-run
npm run deploy
```

Health check:

```text
GET https://15d-comms.<your-workers-subdomain>.workers.dev/health
```

Expected response:

```json
{"success":true,"service":"15D communications","status":"ready"}
```

## Consumer service bindings

Once this Worker has been deployed successfully, consumer Workers in the same Cloudflare account can bind to it using the exact script name:

```toml
[[services]]
binding = "COMMS_SERVICE"
service = "15d-comms"
```

For Durable Object access across scripts, use the appropriate cross-script Durable Object binding and the target script name. Deploy the target Worker and establish its Durable Object migrations before deploying consumers that reference those classes.

A successful deployment only proves that the Worker is uploaded and active. Before production messaging, configure secrets, apply the SQL schema, provision verified memberships, and run authentication, membership-revocation, cross-tenant and call-capability tests.

## Security boundary

This implementation provides identity-bound, membership-authorized communications. It does **not** claim cryptographic end-to-end encryption of message bodies. Do not describe it as cryptographically E2EE unless device-key registration, authenticated key exchange, group-key rotation, device revocation and recovery have been implemented and audited.
