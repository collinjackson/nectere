# Contract changes

The history of the Nexus API contract, which Nexus serves at <https://api.nexus.inc/v1/openapi.json> without a public history.
`tools/refresh_contract.py` writes one entry per change, newest first; `contract-watch.yml` runs it
daily. Core areas (`scope.json`) are listed in full; other areas are counted. An operation is
"changed" when its own text changed; a change to a shared schema is listed once under the schemas.

## 2026-12-18

- Source: <https://api.nexus.inc/v1/openapi.json>
- sha256: `f75fafe980b494d0be5eb5e7342a4e5cfa93aab44f268c6fb962505bd16aa74f`
- `info.version`: 0.45.0 → 0.45.0
- Operations: 815 → 839

### Added: 24

- **Computers** `DELETE /v1/computers/consent`: Turns Remote control off on this device
- **Computers** `DELETE /v1/computers/{computerId}/sessions/{sessionId}`: Delete a session Gateway holds, with its events
- **Computers** `GET /v1/computers/consent`: Whether the person accepted Remote control on this device, and whether the organization keeps sessions end-to-end encrypted
- **Computers** `GET /v1/computers/live`: A viewer's session server socket, a WebSocket: it watches the person's sessions on every computer and steers them
- **Computers** `GET /v1/computers/sessions`: The sessions Gateway holds for the person, most recently active first
- **Computers** `GET /v1/computers/{computerId}/serve`: A computer's session server socket, a WebSocket: it streams its sessions up and gets its commands down
- **Computers** `GET /v1/computers/{computerId}/sessions/{sessionId}/events`: One page of a held session's history, in seq order
- **Computers** `PUT /v1/computers/consent`: Records that the person accepted Remote control on this device
- Other areas: Meetings 6, Orgs 6, Bots 2, Analytics 1, Connectors 1

### Changed: 25

- **Agents** `GET /v1/agents/sessions`: This tenant's coding-agent sessions, newest first
- Other areas: Bots 7, Nexus Gateway 5, Cloud machines 3, Meetings 3, Orgs 3, Analytics 2, Cloud sessions 1

### Changed shared schemas: 36

- Reached by core operations (count): `CloudMachine` (1)
- Others: 35

## 2026-12-15

- Source: <https://api.nexus.inc/v1/openapi.json>
- sha256: `281c835e6962b1828e00210f637d9da4a9be55c2256d2d6c90d7ab29aa166a1f`
- `info.version`: 0.45.0 → 0.45.0
- Operations: 541 → 815

### Added: 334

- **Computers** `DELETE /v1/computers/{computerId}`: Remove an offline computer from your list, and keep its device
- **Computers** `GET /v1/computers/connected`: Your computers whose link host is connected to Gateway now
- **Computers** `GET /v1/computers/default`: Your computer for local sessions, or null
- **Computers** `GET /v1/computers/{computerId}/link/connect`: A phone's leg to one of your computers, a WebSocket (device link v1)
- **Computers** `GET /v1/computers/{computerId}/link/host`: A computer's link host control connection, a WebSocket (device link v1)
- **Computers** `GET /v1/computers/{computerId}/link/host/streams/{stream}`: The computer's leg of one link stream, a WebSocket: the answer to an `open` frame
- **Computers** `GET /v1/computers/{computerId}/sessions`: Your computer's open local sessions with inputs that wait, oldest first, at most 50
- **Devices** `GET /v1/devices/presence`: When each of your devices last said it is here, latest first: which phones are online now
- **Agents** `POST /v1/agents/sessions/{id}/pull-requests`: Report a GitHub pull request the agent opened in this session, so owners and admins can count pull requests per coding agent
- **Agents** `POST /v1/agents/sessions/{id}/token`: Mint a coding agent's own token for this session, in place of the person's sign-in
- **Agents** `POST /v1/agents/tools-token`: Mint an agent's tools token: what Nexus's own agent, the built-in nexus MCP server and a cloud machine's nexus CLI run on, in place of the person's sign-in or the machine's key
- **Computers** `PUT /v1/computers/default`: Picks your computer for local sessions, or clears it with `computerId: null`
- **Devices** `PUT /v1/devices/{id}/presence`: Say that your device is here now: a heartbeat signed by its own key
- **Session store** `PUT /v1/threads/{threadId}/archived`: Archive one of your synced threads, or bring it back
- Other areas: Connectors 178, Bots 33, Catalog 21, Meetings 21, Cloud sessions 11, Orgs 9, Profiles 8, Analytics 7, Nexus Gateway 7, Models 5, Account 4, Budgets 4, Operator grants 4, Routines 3, Cloud machines 2, Projects 2, Artifacts 1

### Removed: 60

- Other areas: Agent API 52, Apps 6, Chat 1, GitHub 1

### Changed: 58

- **Agents** `GET /v1/agents/policy`: Deprecated: an alias of `GET /v1/policies/agents/{agent}`
- **Computers** `GET /v1/computers/stream`: Your computer requests' and Code commands' new states, live, as server-sent events
- **Session store** `GET /v1/threads`: Your synced threads in this organization, newest first, with their readable summaries; for an auditor, one member's or every member's; for a teammate, the team-visible ones
- **Agents** `POST /v1/agents/check`: May the agent launch on this model (no model: what `nexus/default` resolves to)? The model policy's decision, the same the gateway makes on every call
- **Agents** `POST /v1/agents/sessions`: Open a session before launching an agent
- **Agents** `POST /v1/agents/sessions/{id}/usage`: Report own-plan session usage as an OpenTelemetry logs export (OTLP/HTTP JSON)
- **Session store** `POST /v1/threads/{threadId}/events`: Upload a thread's next sealed events
- **Agents** `PUT /v1/agents/access`: Choose the route each of your coding agents takes when you name none (`nexus agents use`), in every client: `gateway` or `subscription`; null forgets it (the default: subscription, or gateway when the organization turned subscription mode off)
- Other areas: Orgs 15, Nexus Gateway 8, Pages 8, Cloud machines 6, Cloud sessions 6, Projects 4, Analytics 1, Connectors 1, Models 1

### Changed shared schemas: 36

- Reached by core operations (count): `AgentLaunchers` (2), `AgentSessionAgent` (2), `AgentId` (8), `AgentPolicy` (1), `AgentSession` (5), `CloudMachine` (1), `Error` (89), `GatewayFeatures` (1), `Session` (1), `SyncedEvent` (2), `SyncedThread` (6), `Whoami` (1)
- Others: 24

## 2026-12-08

- Source: nexus-xyz/nexus `crates/nexus-client/contract/openapi.json` at `bd71e52c`, MIT (the last full copy in the repository; removed in `ef71023e` on 2026-12-10)
- sha256: `58d0d5490b9d0851878b62036098571c01054c1880ad3c360b2a0fff18003582`
- `info.version`: 0.45.0 → 0.45.0
- Operations: 541 → 541

### Changed shared schemas: 1

- Others: 1

## 2026-12-03 (baseline)

- Source: nexus-xyz/nexus `crates/nexus-client/contract/openapi.json` at `063d8fd1` (also at
  `3b00c401`, the commit nectere's acceptance tests build), MIT, as copied on 2026-12-04
- sha256: `e1adb0510b65e842d887b4e27deac50a0c67ce6a315b068c4dd864e758d30f15`
- `info.version`: 0.45.0
- Operations: 541
