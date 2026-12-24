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
| OCC relationship | `orm:<ORM number>:icc-occ` | ICC + authorised OCC users linked to that exact ORM identity |
| Client ↔ Protocol | `mission:<Mission ID>:client-protocol` | Client + assigned departure Protocol |
| Protocol ↔ ICC | `mission:<Mission ID>:icc-protocol` | Assigned Protocol + authorised ICC staff |
| Client ↔ ICC | `mission:<Mission ID>:client-icc` | Client + authorised ICC staff |

There is deliberately **no OCC ↔ Client channel, no OCC ↔ Protocol channel, and no three-party Client/ICC/Protocol group room**. OCC conversations are keyed only by the permanent ORM number. The three mission conversations are keyed by the same canonical Mission ID, but each has a separate conversation record, membership ACL and SQLite-backed Durable Object room.

Mission IDs and ORM numbers are routing/query keys, not credentials. Every request still requires an authenticated identity and an active membership. The Worker rejects OCC membership in every mission channel and rejects Client/Protocol membership in the ORM channel.

ICC has audited oversight of mission conversations. A verified ICC staff member with AAL2 may enter a Client↔Protocol room, suspend it, resume a suspended room, or permanently close it. These actions are written to the append-only `comms_conversation_audit` table. Suspension/closure immediately closes active chat WebSockets; closed conversations cannot be reopened. ICC oversight does not create an OCC connection to Client or Protocol.

## Required Cloudflare configuration

The Wrangler file contains only the public Supabase project URL. Configure the following as Worker secrets in Cloudflare; never commit their values:

- `SUPABASE_SERVICE_ROLE_KEY`
- `COMMS_ISSUER_KEYS` — JSON object mapping trusted issuer names to independent 32+ character signing keys.
- `COMMS_TICKET_SECRET` — independent 32+ character secret for short-lived WebSocket tickets.
- `COMMS_PROVISIONING_SECRET` — independent 32+ character HMAC secret for trusted conversation provisioning.
- `CLOUDFLARE_CALLS_APP_ID`
- `CLOUDFLARE_CALLS_APP_SECRET`

Set `ALLOWED_ORIGINS` as a Worker variable containing the exact comma-separated browser origins permitted to call the API. Include only deployed 15D Wings application origins.

Deploy the standalone Worker through the Cloudflare dashboard's GitHub integration. The repository workflow is validation-only; do not create a second GitHub Actions deployment path or add Cloudflare deployment tokens to the repository. Application secrets must be configured separately in the Cloudflare Worker settings before authenticated production traffic is enabled.

## Supabase setup

Apply `comms/schema.sql` once to the shared Supabase project. It creates the conversation directory and membership tables, enables RLS, and revokes direct browser access. The Worker accesses these tables using the server-only service-role key.

## Deploy

The standalone Worker is configured in `wrangler.toml` with the exact script name `15d-comms`, both Durable Object bindings and the initial SQLite class migration.

After the Cloudflare GitHub Actions secrets are configured, push to `main` or run the **Deploy 15D-Comms** workflow manually. The Worker is exposed on its workers.dev endpoint for health checks during rollout.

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
