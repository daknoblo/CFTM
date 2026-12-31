# Tunnel insights

Insights answer two questions the Cloudflare status cannot: what do the logs of
a tunnel complain about, and what should be done about it. The feature has two
independent halves, both **off by default**:

- **Log recording** follows the live log of every connector and keeps warnings
  and errors as counted patterns.
- **AI assessments** put those patterns, together with everything else CFTM
  knows about the tunnel, into a short assessment with recommendations.

The log patterns are useful without a model, and an assessment also works
without logs, just with less to go on.

## Setup

1. Allow the API token to stream logs, see [below](#the-permission).
2. Set `CFTM_LOGS_ENABLED=true` and restart. The **Insights** page says whether
   the token was accepted.
3. For assessments set `CFTM_AI_ENABLED=true` and one model:
   - **Azure AI Foundry**: `AZURE_RESOURCE_ID`, `AZURE_TENANT_ID`,
     `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`. The app registration needs
     *Reader* on the resource (or its resource group) to find the models and
     *Cognitive Services OpenAI User* to use them.
   - **Any OpenAI-compatible service**: `CFTM_AI_ENDPOINT`, `CFTM_AI_API_KEY`
     and `CFTM_AI_MODEL`. Plain `http` is accepted for a service in the local
     network only.
4. That is all. Recorded tunnels are assessed after their first recording and then
   every six hours if there is something new, see
   [when a tunnel is assessed](#when-a-tunnel-is-assessed).

All variables are listed in [configuration.md](configuration.md#tunnel-insights).

## The permission

Streaming logs needs **Account · Cloudflare Tunnel · Edit**. Read is not enough:
Cloudflare treats the live log as sensitive and hides it from read-only roles
([log streams](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/monitor-tunnels/logs/)).
The API reference calls the permission *Cloudflare Tunnel Write* and also accepts
*Cloudflare One Connector: cloudflared Write* or *Cloudflare One Connectors
Write* ([management token](https://developers.cloudflare.com/api/resources/zero_trust/subresources/tunnels/subresources/cloudflared/subresources/management/methods/create/)).
Edit includes Read, so it replaces the existing entry.

A token with this permission can change and delete tunnels. CFTM never does:

- Every request to the Cloudflare API passes an allow list directly above the network
  (`internal/cloudflare/guard.go`). It names each permitted method and path. What
  is not on it does not leave the process, whatever code asked for it.
- The only entry that is not a read requests the short-lived log token
  (`POST …/cfd_tunnel/{id}/management`), with a fixed body that asks for the
  resource `logs` and nothing else. It is only on the list while recording is on.
- The log stream itself is a separate connection to one fixed address. It carries
  only the short-lived log token, never the API token.

That protects against mistakes in CFTM, not against somebody who steals the
token from the environment. Two ways to limit the damage:

- **One token** (default): edit the existing token. Fewer secrets, but the one
  CFTM uses for everything can now change tunnels.
- **Two tokens**: leave `CLOUDFLARE_API_TOKEN` read-only and put a second one
  with only the permission above into `CFTM_LOGS_API_TOKEN`. The client that
  uses it may request log tokens and nothing else.

Without the permission the page names it and everything else keeps working. CFTM
asks again every hour.

## How logs are recorded

The way is the one of `cloudflared tail`: request a management token for one
tunnel, open a websocket to `management.argotunnel.com`, send `start_streaming`
with a level, read JSON messages. The protocol was taken from the source of
[cloudflare/cloudflared](https://github.com/cloudflare/cloudflared) (`management/`,
`cmd/cloudflared/tail/`). The websocket client is about 200 lines on top of
`net/http`; no dependency and no `cloudflared` binary is involved.

What that means in practice:

- **There is no past.** Only what is said while CFTM listens is known.
- **A session keeps one processor core busy** on the machine that runs
  `cloudflared`. Its `streamLogs` loop polls without waiting
  (`management/service.go`, the same from 2026.10.4 to 2026.12.2); an open session
  without a single log line used 0.9 to 1.0 of a core. That is why CFTM records
  five minutes and then pauses for fifteen. A lasting problem shows up in every
  session, a short one may be missed.
- **The ratio of session and pause is a hard limit** per connector. Everything
  counts: failed attempts, sessions that break off, and the time `cloudflared` may
  stay busy after a session whose end it did not confirm. CFTM assumes two minutes
  for that. It cannot measure it, and `cloudflared` itself sets no limit. Every minute of that is followed by three
  minutes of rest with the defaults, also across restarts of CFTM.
- `CFTM_LOGS_PAUSE=0` records without a pause, at the price of that core per
  connector. `CFTM_LOGS_TUNNELS` limits recording to the tunnels that matter.
- **Under load lines are lost.** `cloudflared` buffers 30 lines per session and
  drops the rest silently. Seconds with that many lines are counted, and the page
  says that the figures are lower bounds.
- **One viewer at a time.** `cloudflared` serves a single log session. While CFTM
  records, the *Live logs* of the Cloudflare dashboard may be refused, or may take
  the session over. CFTM then stays away for five minutes.
- Every connector is recorded, at most ten at the same time.
- **Silence is normal.** On a quiet tunnel nothing arrives for minutes, not even
  the pings `cloudflared` sends. CFTM sends its own, but the answer may come from
  Cloudflare's edge and only proves that much. So at the end of a session it stops
  the stream and sends a message `cloudflared` does not know. `cloudflared` repeats
  it in its answer, which proves that it was there on this very connection the
  whole time.
- **That leaves a line in the journal of `cloudflared`** after every session:
  `invalid client message type was provided: CFTM ended its log session, this is
  not an error`. A plain close would be quieter, but it neither proves anything nor
  reliably stops the loop.
- Recording costs one API request per session and connector and never more than
  20 per five minutes. Failures are retried after 30 seconds, then less and less
  often up to 15 minutes, but never before the rest described above is over: about
  8 minutes after a session that was lost right at the start.

The connectors of a tunnel are recorded in the same minutes, and tunnels take
turns. With more than ten connectors some have to wait, which counts as a gap.
The page says how much CFTM listens by plan, for example *5 of every 20 minutes*,
and warns if more than half an hour of the last 24 is missing on top of that.
**Details** shows when and why: a refused token, a lost connection, another log
viewer, or CFTM not running. In the first six hours the page says *collecting*.
A moment only counts as recorded if every connector that CFTM knows to have run
then was listened to. A connector that came and went between two polls stays
unnoticed.

If `cloudflared` neither logged anything nor answered at the end, the time is shown
as *silent and unconfirmed*, neither as recorded nor as a gap: probably nothing
happened, but CFTM cannot know.

### What is stored

Lines are never stored one by one. Equal messages become a pattern with a count,
the first and last time, the hostname and the service, plus a count per hour.
Requests that fail are logged twice by `cloudflared` and counted once. Patterns
are deleted when they have not been seen for `CFTM_LOGS_RETENTION_DAYS`, and a
tunnel keeps at most `CFTM_LOGS_MAX_PATTERNS`. A new message then takes the place
of one that has been quiet for a day; if there is none, it is only counted.

Before storing, the following is removed or replaced:

| In the log | Stored |
| --- | --- |
| IP addresses | their kind: `[loopback]`, `[private-ip]`, `[public-ip]` |
| Mail addresses | `[email]` |
| Tokens, cookies, headers, passwords in addresses | `[secret]`, `[headers]` or nothing |
| Path and query of an address | nothing |
| Tunnel, connector, request and other identifiers | `[id]` |
| File paths | `[path]` |
| Names in the certificate of a service | `[host]` |
| Quoted text, where errors repeat what somebody sent | `[text]` |
| Host names that are not part of the tunnel's configuration | `[host]` |

The rules know the messages of `cloudflared` and of Go. A service that writes
something unusual into an error could still get a word through, so look at the
patterns before sending them anywhere.

Request headers and paths are not even decoded, and the level `debug`, at which
`cloudflared` logs both, cannot be set.

## Reading the page

The light sums up a tunnel, and the words next to it say the same as the color:

| Light | Meaning |
| --- | --- |
| *Needs action now* | a critical recommendation or finding is open |
| *Worth a look* | a warning is open, the last check of a hostname failed, or visitors got errors in the last 24 hours that no recommendation covers |
| *Collecting* | recording began less than six hours ago and nothing stands out so far |
| *All good* | nothing above "info" is open |

An assessment can be hours old. What CFTM noticed since, or what the model did not
mention, is added below its sentence as *CFTM also sees*. Muted recommendations and
findings do not count, and neither does a recommendation whose log messages have not
occurred for 24 hours. A log message can be muted as well, which also mutes the
recommendation about it. Ten or more failures a day that no model has judged are
worth a look too.

The color of a log message says what it means for visitors, not the level it was
logged at: `cloudflared` logs a canceled request as an error, although it is usually
harmless. A message that has not occurred for 24 hours turns gray. The trend shows
one bar per hour; hours in which nobody listened are left blank.

## When a tunnel is assessed

With log recording and a model in place this happens by itself:

- for the first time after the first complete recording of a tunnel,
- then every `CFTM_AI_INTERVAL` (six hours by default, at least one), if something is
  new since the last assessment. If not, it waits until something is.

A change does not trigger an assessment early. The time is worked out from the
stored assessments, so a restart neither resets it nor starts one. **Details** shows
the interval and the next time. **Assess again** starts one by hand, which counts
like any other. Within an hour it only does so if something is new. `CFTM_AI_INTERVAL=off` leaves it to that button, and so does running
without log recording unless the variable is set. Tunnels that `CFTM_LOGS_TUNNELS`
leaves out are only assessed by hand.

If a request fails, CFTM tries again after 15 minutes, then waits twice as long each
time, up to a day. Meanwhile the page keeps the last assessment that worked. If all
problems are gone, CFTM says so itself instead of asking the model.

## How an assessment is made

CFTM counts, dates and names the evidence. The model only explains and sorts:

1. CFTM builds a list of facts: log patterns, open findings, failed checks and
   status changes, each with an identifier, plus the ingress rules, the
   `cloudflared` versions and how much of the log was recorded.
2. The text is scrubbed a second time and sent. **What is sent is shown** on the
   tunnel page, before and after.
3. The answer has to follow a fixed schema. A recommendation is dropped if it
   names no evidence from the list, if it contains a host name, address or link
   that is neither in the data nor part of the machine or Cloudflare itself, or if
   it suggests a script, a deletion or an unknown container. Title, cause and
   summary may not contain a figure that is not in the data; the next step may,
   because an instruction can need one. The page says how many statements were
   dropped.
4. Counts and times next to a recommendation are written by CFTM, not by the
   model.

Nothing is sent if there is nothing to assess or nothing has changed since the
last time: new log messages, one that has stopped for 24 hours, another finding, a check that started or stopped
failing, a status change, another version or another ingress rule. Assessments never trigger an action, and nothing in them can be
clicked. A recommendation can be muted like a finding; it stays muted when the
model words the same problem differently.

A [disabled](configuration.md#switching-a-hostname-off) hostname is left out
entirely: its messages, checks, findings and ingress rule are not sent. A message
in which `cloudflared` names neither hostname nor service cannot be assigned and
is treated like any other, only the name of the disabled service becomes `[host]`.
Messages from the time it was off do not count as current once it is enabled again.

With `CFTM_AI_SEND_HOSTNAMES=false` tunnel, host and service names are replaced by
`hostname-1`, `service-1` and so on before sending, and put back on the page.

### Hostile log content

Anybody who can reach a hostname influences its log. The defenses, in order:
request data is removed before storing; host names are only taken from the
configuration; the model gets the rest as data with the instruction to ignore
instructions; the answer is checked as above; the page shows it as plain text
under a content security policy without foreign scripts. No list of
dangerous commands is complete and a model can be wrong, so understand a step
before you run it.

### Size and number

Each assessment is one request. A typical one is 4 to 7 KB, the largest possible one
about 25 KB, and the answer is limited by `CFTM_AI_MAX_OUTPUT_TOKENS`. The page
shows the tokens each assessment took, as reported by the service.

`CFTM_AI_MAX_PER_DAY` stops a loop that nobody notices: after that many requests in
a day (UTC), failed ones included, nothing more is sent until the next. The page
only mentions it when it is reached. A request is repeated only if the service
turned it away because it was busy.

## What cannot be tested without a real account

The tests and the demo use a scripted log server and a scripted model. Not
covered by them:

- how Cloudflare's edge passes on the end of a session; if the answer of
  `cloudflared` gets lost there, silent sessions stay unconfirmed,
- that Cloudflare accepts the token with the permission above,
- whether the dashboard and CFTM push each other out of the log session, which
  depends on the identity Cloudflare puts into the management token,
- how well a particular model explains the problems.
