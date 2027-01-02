# Contract changes

The history of the Nexus API contract, which Nexus serves at <https://api.nexus.inc/v1/openapi.json> without a public history.
`tools/refresh_contract.py` writes one entry per change, newest first; `contract-watch.yml` runs it
daily. Core areas (`scope.json`) are listed in full; other areas are counted. An operation is
"changed" when its own text changed; a change to a shared schema is listed once under the schemas.

## 2027-01-02

- Source: <https://api.nexus.inc/v1/openapi.json>
- sha256: `de73faac7cee8c4af629f521f237992d3172843777687797063a520531033f32`
- `info.version`: 0.45.0 → 0.45.0
- Operations: 815 → 1088

### Added: 281

- **Agents** `DELETE /v1/agents/conversations/{id}`: Delete one of your conversations with the assistant: its title and every message, archived or not
- **Computers** `DELETE /v1/computers/consent`: Turns Remote control off on this device
- **Computers** `DELETE /v1/computers/{computerId}/machine-devices/{deviceId}`: Removes a same-machine device of the computer
- **Computers** `DELETE /v1/computers/{computerId}/sessions/{sessionId}`: Delete a session Gateway holds, with its events
- **Computers** `DELETE /v1/directory/sessions/{id}`: Takes your local session off the directory, as its computer does when the session is archived
- **Computers** `DELETE /v1/mail/consents/{senderOwner}`: Takes back a standing yes: that owner's messages wait for your yes again
- **Devices** `DELETE /v1/orgs/members/{userId}/device-reset`: Cancel a member's waiting device reset that started in this organization (owners and admins)
- **Agents** `GET /v1/actions/catalog`: The Nexus app actions a bot run or a cloud session may ask for, each with its class (`state`: runs without a window; `window`: needs the person's Nexus window), whether its person's grant lets it run, and why not
- **Agents** `GET /v1/actions/{id}`: One action request: for the bot run or cloud session that asked, and for the person it acts for or who decides on it
- **Computers** `GET /v1/computers/consent`: Whether the person accepted Remote control on this device, and whether the organization keeps sessions end-to-end encrypted
- **Computers** `GET /v1/computers/live`: A viewer's session server socket, a WebSocket: it watches the person's sessions on every computer and steers them
- **Computers** `GET /v1/computers/machine-devices`: Your same-machine devices that count now, with their proofs
- **Computers** `GET /v1/computers/sessions`: The sessions Gateway holds for the person, most recently active first
- **Computers** `GET /v1/computers/{computerId}/inbox`: What waits for your computer, oldest first: at once when something does, else after the first new item or `wait` seconds (at most 25)
- **Computers** `GET /v1/computers/{computerId}/serve`: A computer's session server socket, a WebSocket: it streams its sessions up and gets its commands down
- **Computers** `GET /v1/computers/{computerId}/sessions/{sessionId}/events`: One page of a held session's history, in seq order
- **Devices** `GET /v1/devices/notices`: Always empty: a new device is an email now
- **Devices** `GET /v1/devices/reset`: Your waiting device reset, or null
- **Computers** `GET /v1/directory/sessions`: The sessions your sessions may message, newest first: your computers' local sessions and your cloud sessions and bot runs
- **Computers** `GET /v1/directory/sessions/{id}`: One session your sessions may message
- **Computers** `GET /v1/mail/consents`: The owners whose messages reach your sessions without asking: your standing yeses
- **Computers** `GET /v1/mail/requests`: Messages from other people's sessions and bots to your sessions that wait for your yes, oldest first (100 at most)
- **Devices** `GET /v1/orgs/members/{userId}/device-reset`: A member's waiting device reset that started in this organization, or null (owners and admins)
- **Agents** `GET /v1/policies/agent-actions`: What you let your bots and cloud sessions do in the Nexus app: which state actions, whether window actions, and whose sessions
- **Agents** `POST /v1/actions`: A bot run or a cloud session asks for a Nexus app action on its person's behalf
- **Agents** `POST /v1/actions/{id}/approve`: Approve an action request that waits for you: Gateway runs it now (`done`, `queued` or `refused`)
- **Agents** `POST /v1/actions/{id}/deny`: Deny an action request that waits for you: `refused`, reason `denied`
- **Computers** `POST /v1/computers/{computerId}/inbox/{itemId}/ack`: Takes an item off your computer's inbox, with an optional result
- **Devices** `POST /v1/devices/reset/cancel`: Cancel your waiting device reset from one of your trusted devices: "Not me"
- **Devices** `POST /v1/devices/reset/claim`: Claim your device reset with the code your admin gave you: this device becomes your root
- **Devices** `POST /v1/devices/{id}/notice/dismiss`: Always 404: no new-device notice is ever open
- **Computers** `POST /v1/mail`: Sends a message from a session, a bot or a person to a session it may reach, wherever each runs, or to a bot with an enabled `mail` trigger (`route: bot`; 409 `bot_takes_no_mail` for a bot without one)
- **Computers** `POST /v1/mail/requests/{requestId}`: Answers a message that waits for your yes
- **Computers** `POST /v1/mail/tokens`: A mail token for one of your local sessions in the directory, so it sends as itself
- **Devices** `POST /v1/orgs/members/{userId}/device-reset`: Start a reset of a member's devices, for a member who lost every device and has no recovery key (owners and admins)
- **Computers** `PUT /v1/computers/consent`: Records that the person accepted Remote control on this device
- **Computers** `PUT /v1/computers/{computerId}/machine-devices/{deviceId}`: The computer's runner device vouches that another device of the person runs on the same machine
- **Computers** `PUT /v1/directory/sessions`: Your computer publishes its local sessions: title, status and project name, never content
- **Agents** `PUT /v1/policies/agent-actions`: Change what you let your bots and cloud sessions do in the Nexus app
- Other areas: Connectors 137, Bots 30, Cloud machines 20, Projects 16, Orgs 10, Meetings 6, Analytics 5, Cloud sessions 5, Nexus Gateway 5, Catalog 3, Account 2, Chat 1, GitHub 1, Profiles 1

### Removed: 8

- **Computers** `GET /v1/computers/{computerId}/requests/inbox`: Read at most 20 queued encrypted computer requests
- **Computers** `GET /v1/computers/{computerId}/requests/{id}`: Reconcile an encrypted computer request after expiry
- **Computers** `POST /v1/computers/{computerId}/requests`: Submit an encrypted request to your computer
- **Computers** `POST /v1/computers/{computerId}/requests/{id}/claim`: Claim a computer request once
- **Computers** `POST /v1/computers/{computerId}/requests/{id}/reply`: Store a signed encrypted reply for the exact sender
- Other areas: Connectors 3

### Changed: 101

- **Agents** `GET /v1/agents/sessions`: This tenant's coding-agent sessions, newest first
- **Agents** `GET /v1/agents/sessions/export.csv`: Every coding-agent session of the organization that matches the filters, as CSV (owners and admins)
- **Agents** `GET /v1/agents/sessions/export.jsonl`: Every coding-agent session of the organization that matches the filters, as JSON Lines (owners and admins)
- **Auth** `GET /v1/auth/device/{code}`: A pending `nexus auth login` code, before approval (Nexus UI's server only)
- **Computers** `GET /v1/computers/stream`: Your Code commands' new states and your local sessions' inputs, live, as server-sent events
- **Computers** `GET /v1/computers/{computerId}/link/connect`: A phone's leg to one of your computers, a WebSocket (device link v1)
- **Computers** `GET /v1/computers/{computerId}/link/host`: A computer's link host control connection, a WebSocket (device link v1)
- **Synced sessions** `GET /v1/devices/{runnerDeviceId}/code-commands`: Read queued encrypted commands across your runner's sessions
- **Synced sessions** `GET /v1/threads/{threadId}/commands`: Read up to 20 queued commands for your trusted runner
- **Synced sessions** `GET /v1/threads/{threadId}/commands/{commandId}`: Read the delivery state of your own Code command
- **Synced sessions** `GET /v1/threads/{threadId}/control`: Read whether your Code session accepts phone control
- **Agents** `POST /v1/agents/sessions`: Open a session before launching an agent
- **Agents** `POST /v1/agents/sessions/{id}/usage`: Report own-plan session usage as an OpenTelemetry logs export (OTLP/HTTP JSON)
- **Auth** `POST /v1/auth/authorize`: The phone's sign-in (Nexus UI's server only), after the person's tap, or at once for the app's claimed HTTPS redirect: a code for the signed-in person in the selected organization, bound to the app's PKCE challenge and redirect URI
- **Synced sessions** `POST /v1/threads/{threadId}/commands`: Queue an encrypted command for your own Code session
- **Synced sessions** `POST /v1/threads/{threadId}/commands/{commandId}/claim`: Claim a Code command once before executing it
- **Synced sessions** `POST /v1/threads/{threadId}/commands/{commandId}/result`: Report a claimed Code command completed or rejected
- **Agents** `PUT /v1/agents/access`: Choose the route each of your coding agents takes when you name none (`nexus agents use`), in every client: `gateway` or `subscription`; null forgets it (the default: subscription, or gateway when the organization turned subscription mode off)
- **Synced sessions** `PUT /v1/threads/{threadId}/control`: Renew a signed, locally enabled Code runner lease
- Other areas: Bots 14, Nexus Gateway 13, Cloud machines 10, Cloud sessions 7, Orgs 7, Budgets 6, Models 6, Analytics 4, Meetings 4, Cloud sandboxes 3, Connectors 3, Chat 2, GitHub 2, Account 1

### Changed shared schemas: 83

- Reached by core operations (count): `AgentSessionStatus` (2), `AgentId` (9), `AgentPolicy` (1), `AgentSession` (5), `CloudMachine` (1), `DeviceList` (1), `GatewayFeatures` (1), `Session` (1)
- Others: 75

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
