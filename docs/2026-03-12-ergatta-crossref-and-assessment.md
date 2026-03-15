# Ergatta APK Analysis — Cross-Reference & Tool Assessment

**Date**: 2026-03-12
**APK**: Ergatta (Seaborn) — Android rowing machine app
**Pipeline run**: First successful 7/7 agent completion

---

## Cross-Reference: Agent Findings vs. Prior Manual Research

Prior research source: `/home/edible/Projects/smart_rower_server/docs/` (API_ENDPOINTS.md, BURP_ANALYSIS.md)

### What the agents found that prior research missed

#### Hardware / System Layer (entirely new)
- **iFit GlassOS gRPC services** — `BluetoothServiceGrpc` (12 RPCs: StartScan, ConnectDevice, ConnectWithMACAddress, DisconnectDevice, GetPairedDevices, ScanStateChanged, FoundDevicesChanged, battery/connection/RSSI subscriptions) and `WorkoutServiceGrpc` (StartNewWorkout, Pause, Resume, Stop, GetWorkoutState, GetCurrentWorkout, WorkoutStateChanged, GetWorkoutSource). This is the hardware abstraction layer talking to the GlassOS, which sits between the app and the physical rower.
- **`com.barchart.udt.net.NetServerSocketUDT`** — raw UDT/TCP server socket. Likely the local IPC channel between the GlassOS layer and the Ergatta app.
- **WebSocket usage** (`RawSocketWebSocketClient`, `WebSocketsJvmKt`) — not in prior research at all.

#### Security Findings
- **`FakeHttpsTrustManager`** with explicit code evidence in `HttpClientJvm` — prior research knew SSL pinning was absent but didn't have the smoking gun class name with the disabling logic confirmed.
- **`api-staging.ergatta.com`** discovered as a base URL — prior research only knew the production URL.

#### REST API Coverage — Massive Gap Filled

Prior research captured the core workout session flow. The agents found dozens of endpoint groups that weren't captured:

| Category | Agent Found |
|---|---|
| **Social / Rivals** | `/users/{id}/friend` (GET/PUT/DELETE), `/users/{id}/block` (PUT/DELETE), `/relationships`, `/users/{id}/info`, `/users/{id}/history`, `/rival_workouts`, `/settings` (GET/PUT) |
| **Challenges** | Monthly challenges, opt-in challenges, private challenges (full CRUD + invite/accept/reject), `/milestones` |
| **Goal Setting** | `/goal` (GET/PUT/DELETE), `/goal/subscriptions` (GET/PUT) |
| **Calibration** | `POST calibration`, `POST users/{id}/calibration`, `GET /calibrated`, `GET /calibrations/{id}` |
| **Personal Records** | Per workout type — echos, infinity, meteors, open_rows, pulses, races, vortexes + overall |
| **Live Race / Matchmaking** | `matchmaking/races/{raceId}/users/{userId}`, `matchmaking/tickets/{ticket}` (GET/DELETE), `live/signup/{id}` (GET/POST + cancel), `live/races/users/{id}`, `live/workouts` |
| **Workout Types** | Vortex (rankings/all-time, records, stats), Echo (community/friends/personal rankings, records), Meteor (community/friends/personal, `meteor_records`) |
| **Workout History** | `workout_history`, `aggregate_workout_history`, `workout_history/deleted`, `deleted_workouts`, `workout_reporting_detailed` |
| **Programs** | `workout_programs`, `progressive_programs` (full CRUD + start), `program_reports`, `program_results` |
| **Recommendations** | `recommended/program`, `recommended/workouts` |
| **Infinity** | `infinity/{workout_id}/records`, `GET /infinity_campaigns` |
| **Tutorial** | `tutorial_event` (GET/POST), `tutorial_series` |
| **Favorites** | `favorite_workouts` (GET/POST) |
| **Notifications** | `notifications` (GET), `notifications/read` (PUT), `notifications/ack` (PUT) |
| **Strava** | `DELETE /users/{id}/integrations/strava`, `/workout_results/{id}/strava_upload` (GET/DELETE), `POST /workout_results/{id}/screenshot` |
| **Survey** | `GET/PUT survey` |
| **Segment rankings** | `races/{id}/segment_rankings/{index}`, `workout_results/{id}/segment_rankings`, `races/{workout_id}/segment_results` |
| **Device Info** | `GET device_info/{deviceId}`, `PUT device_info` |
| **Release Notes** | `GET release_notes` |
| **Workout speed** | `workout_results/{id}/progress/samples` |

#### Third-party SDKs Fully Mapped
- Feed.fm audio SDK — full REST + Simulcast API (20+ endpoints)
- Chargebee billing SDK — v2/plans, v2/items, v2/in_app_subscriptions, tokens, addons, auth, receipts
- Stripe — `POST tokens`

---

### What prior research had that the agents missed

| Gap | Reason |
|---|---|
| **JWT payload structure** (RS256, `UserID`, `Username`, `PartnerClaims`) | Runtime only — not in source code |
| **Custom headers** `X-Rudder-Version: 33`, `X-Seaborn-Flavor: standard` | Retrofit `@Header` annotations not captured by regex at the time (fixed in P2 improvement) |
| **Actual runtime base URL** = `api.ergatta.com` resolving `BASE.URL.PLACEHOLDER` | Static analysis sees the placeholder; traffic confirms the actual value |
| **Startup sequence order** (11 specific calls on boot) | Requires runtime observation |
| **Braze domain** `sdk.iad-05.braze.com` | String extractor found the URL fragment but didn't surface as a network finding |
| **Firebase logging** `firebaselogging-pa.googleapis.com` | Not in any agent's top-20 file set |
| **WorkoutResults data model field list** | Burp response capture; static analysis didn't recover response schemas |

---

### Synthesis

The agents went **wide** (social features, challenges, hardware gRPC layer, billing SDK, audio SDK) while prior manual research went **deep** on the auth + workout session flow. The combined picture is substantially more complete than either alone.

The gRPC hardware layer (iFit GlassOS) is a finding unique to the agents — there's no way to surface it without decompiling and semantically understanding the code. MobSF would not have found it.

---

## Honest Tool Assessment

### The benchmark: MobSF

MobSF is the real standard for this category. It does manifest analysis, permissions, cert analysis, dangerous API pattern matching, known-vulnerable library detection, and CVSS-style scoring — all in under 30 seconds, rule-based, zero hallucinations. Years of community-contributed rules and a polished web UI.

### Where this tool is currently weaker than MobSF

- **Speed** — MobSF takes 30 seconds. This pipeline takes 10-20 minutes.
- **Hallucinations** — the report_synthesizer confidently reported permissions that needed fact-checking. Rule-based tools don't have this failure mode.
- **No call graph or taint analysis** — Androguard can build inter-procedural CFGs. This does file-level LLM analysis; you can't trace "user input → network call" chains.
- **No dynamic analysis** (by design, for now).
- **Coverage of known CVE patterns** — MobSF has curated rules for hundreds of dangerous patterns. This discovers them contextually.

### Where this tool is genuinely ahead

- **Request/response schema extraction** — nothing in the open source world does this. MobSF finds endpoints but has no concept of what fields go in or out. This is the unique value.
- **gRPC / hardware IPC layer detection** — MobSF would not have surfaced the iFit GlassOS service definitions as structured output. Phase 4's LLM fallback found it because the model understood what the code was doing, not because a rule matched.
- **Locally hosted, air-gapped** — for IoT targets, APKs are often proprietary or under NDA. Sending them to a cloud analysis service is a problem. Running Ollama locally is a real differentiator.
- **Extensible agent architecture** — adding a new analysis dimension means adding one agent. The MCP + SSE transport means agents can be in different languages/containers.

### IoT-specific angle

The IoT Android APK space is under-tooled compared to mobile. The tools that exist (Firmwalker, Binwalk, EMBA) target firmware, not Android APKs. IoT apps often have exactly the pattern found here: a standard REST API layer *plus* a proprietary local hardware abstraction layer via gRPC or Unix sockets. MobSF finds the REST layer. Only the Phase 4 LLM pass found the gRPC layer.

### Recommendation

MobSF should be in the stack as a **pre-pass**, not a competitor. Run MobSF first for the standard security checklist in 30 seconds, then run the agents for the semantic extraction MobSF can't do. The two are complementary. A `mobsf_analyzer` agent that calls MobSF's REST API and injects its findings into the job context (cert info, known-vulnerable libs, apkid packer detection, NIAP compliance) before the LLM agents run would give the best of both worlds with minimal effort.

MobSF integration plan: see `docs/plans/` in memory.
