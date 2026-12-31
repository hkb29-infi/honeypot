# Aegis Edge

Aegis Edge is a three-stage Cloudflare deception pipeline:

1. **Fingerprint and score** requests at the edge using Cloudflare metadata, user-agent signals, canary paths, injection signatures, bot score, and a sliding window that flags more than 15 requests in 60 seconds.
2. **Proxy legitimate traffic** to `ORIGIN_URL` while routing suspicious traffic to a stateful AI decoy. When `ORIGIN_URL` is not configured, a small local catalog response is returned for demos.
3. **Record attacks** in D1 and expose the last 25 events through `/_aegis/stats` for a SOC dashboard.

`/_aegis/` serves the dark-mode SOC dashboard from `public/index.html`. It polls `/_aegis/stats` every two seconds and displays the all-time total, attacker IPs, countries, ASNs and Cloudflare locations, trigger badges, and the decoy payload. Every other path, including `/`, belongs to the protected site.

## Setup

```powershell
npm install
npx wrangler kv namespace create THREAT_KV
npx wrangler d1 create aegis-telemetry
```

Replace the placeholder IDs in `wrangler.toml` with the IDs returned by Wrangler. Apply the schema locally or remotely:

```powershell
npx wrangler d1 migrations apply aegis-telemetry --local
npx wrangler d1 migrations apply aegis-telemetry --remote
```

Apply new migrations before deploying a new version of the Worker, because it writes to the new columns.

Choose a long, random dashboard password. Until it is set, nobody can sign in:

```powershell
npx wrangler secret put DASHBOARD_PASSWORD
```

Signing in at `/_aegis/` sets a signed cookie that lasts 8 hours. Changing the password ends every session. After 5 attempts in 5 minutes, an IP (or IPv6 /64 network) has to wait; correct passwords count as attempts too. Scripts ask for a token instead, and get `401` from `/_aegis/stats` without one:

```sh
TOKEN=$(curl -s -H 'Accept: application/json' --data-urlencode "password=$DASHBOARD_PASSWORD" https://aegis-edge.example.workers.dev/_aegis/login | jq -r .token)
curl -H "Authorization: Bearer $TOKEN" https://aegis-edge.example.workers.dev/_aegis/stats
```

For local development, copy `.dev.vars.example` to `.dev.vars`, change `DASHBOARD_PASSWORD`, and set `ORIGIN_URL` only when a protected origin is available:

```powershell
npm run dev
```

Set `ORIGIN_URL` as a Wrangler secret or dashboard variable in deployed environments; do not commit credentials or origin URLs containing credentials.

Decoys are written by the Cloudflare Workers AI model `@cf/meta/llama-4-scout-17b-16e-instruct`. The previously used `@cf/meta/llama-3.1-8b-instruct` model was deprecated and causes Workers AI error 5028.

Each decoy is checked against a schema inferred from the path in `src/decoy-schema.ts`. For example, `/api/v1/users` returns a list of users and `/api/v1/orders/42` returns order 42. If the model fails, takes longer than 8 seconds or returns data that doesn't fit, the Worker fills in the same schema itself, so the probe still gets a believable HTTP 200. Decoys are cached for 10 minutes, and checked against the schema again when they are read back.

A circuit breaker (`src/circuit-breaker.ts`) stops calling a failing model. After 5 errors or timeouts in a row, every decoy comes from the fallback for 30 seconds. Then one trial call decides whether to resume. A reply that doesn't fit the schema isn't counted, because a visitor's path could provoke one. A trial that doesn't report back within 13 seconds gives up its place to the next caller. The breaker is a single Durable Object, so all locations share it, but a decoy that isn't cached may wait for a call to another region. If the breaker can't be reached within a second, the fallback is used.

### Shadow mode and live settings

Scoring can be tuned without a deploy, through one JSON entry in KV. Changes show within about a minute. Every field is optional; these are the defaults:

```json
{
  "mode": "enforce",
  "threshold": 50,
  "weights": { "canary": 80, "userAgent": 50, "demo": 50, "injection": 90, "botScore": 30, "rate": 60 },
  "rate": { "limit": 15, "assetLimit": 300, "windowMs": 60000, "timeoutMs": 250 },
  "ai": { "timeoutMs": 8000, "failureThreshold": 5, "openMs": 30000 }
}
```

Put the fields you want to change in a file, such as `settings.json` with `{ "mode": "shadow" }`. Passing the JSON on the command line isn't safe, because Windows PowerShell 5.1 strips its quotes.

```sh
npx wrangler kv key put --remote --binding THREAT_KV config:settings --path settings.json
npx wrangler kv key delete --remote --binding THREAT_KV config:settings   # back to the defaults
```

- **Shadow mode** scores and logs suspicious requests, but sends them to the origin. It makes no AI calls and creates no decoys. Attacks do reach the origin, so use it to check for false alarms, not for protection.
- Numbers outside the bounds in `src/settings.ts` are moved to the nearest bound. A weight of 0 turns a signal off.
- An entry with an unknown name, mode or type is rejected as a whole, and the last good settings stay in use. A Worker instance that has just started has none, so it uses the defaults, which means enforce mode. The same happens if KV can't be read within a second. After switching to shadow mode, check that the dashboard shows it.
- `THREAT_THRESHOLD` in `wrangler.toml` sets the threshold for when KV doesn't.

### Injection and traversal checks

`src/injection.ts` checks the path, the query, and JSON and form bodies for SQL injection and path traversal. Values are URL-decoded up to 3 times. At most 16 KB of a body is read, whatever its `Content-Length` says, and the request is still forwarded whole. `tests/unit/injection.test.ts` lists the attacks that must be caught and the innocent look-alikes that must not.

Request headers, other body types, compressed bodies and anything past the first 16 KB are not checked. Signatures can't catch every payload, so the origin still needs its own protection.

### Rate tracking

Each client IP has its own Durable Object (`src/rate-limiter.ts`) that stores the times of its recent requests. The object handles one request at a time, so a concurrent burst is counted exactly. An IPv6 client is counted by its /64 network, because it can usually pick any address in it. An alarm deletes the data once the window is empty.

- Files that a page loads by itself, such as scripts, styles, images and fonts, have their own limit of 300 a minute. They are recognized by extension. Everything else, including API calls that a page makes, shares the limit of 15.
- A request that other signals already divert skips the tracker, to save Durable Object quota. It isn't counted towards the rate.
- If the tracker takes longer than its timeout (250 ms) or fails, the request is scored without the rate signal.
- If the tracker sheds load, the IP is treated as over the limit, because the object serves only that IP.

## Demo

Run the request simulator against a local or deployed worker:

```powershell
node scripts/attack_sim.mjs http://localhost:8787
# Or use the deployment URL:
$env:BASE_URL="https://aegis-edge.example.workers.dev"; node scripts/attack_sim.mjs
```

The simulator sends canary-path, SQL injection, traversal, and automated-client traffic. Suspicious requests receive a cached, endpoint-specific JSON response with HTTP 200 while the event is written asynchronously to D1.

The simulator intentionally uses safe demo paths, a normal browser user-agent, and the `X-Aegis-Demo: 1` header. It does not spoof Cloudflare-managed headers such as `CF-Connecting-IP`; Cloudflare supplies those at the edge. It sends requests sequentially so Cloudflare does not mistake a demo burst for an upstream attack. Real SQL injection, traversal, `.env`, and admin probes can be blocked by Cloudflare before they reach the Worker and therefore will not appear in D1. The simulator prints how many requests reached Aegis versus were blocked upstream.

To demonstrate legitimate routing, omit `X-Aegis-Demo` and use an ordinary endpoint:

```powershell
curl.exe -i "https://aegis-edge.example.workers.dev/catalog"
```

Responses carry no header that tells a decoy from a real response. To see how a request was routed, check the dashboard. Suspicious demo traffic appears in the SOC dashboard; legitimate traffic is not written to `attack_logs`.

## Architecture

```mermaid
flowchart LR
  V[Visitor] --> W[Worker at the nearest location]
  W --> R{Cheap checks: path, user agent, injection rules}
  R -- over the threshold --> K
  R -- undecided --> D[Rate tracker: one Durable Object per IP]
  D -- under the limit --> O[Your origin]
  D -- over the limit --> K{Decoy in KV?}
  K -- yes --> V2[Decoy]
  K -- no --> B[AI circuit breaker: one Durable Object]
  B -- closed --> A[Workers AI] --> V2
  B -- open --> F[Fallback from the same schema] --> V2
  W -. after the response .-> L[(D1 attack log)]
```

### Why rates are in Durable Objects and decoys in KV

| | Durable Objects | KV |
| --- | --- | --- |
| Consistency | Each object handles one request at a time, so counts are exact | Eventually consistent: a write can take a minute or more to show elsewhere |
| Concurrent updates | None are lost | The last write wins, so parallel read-then-write counts lose updates |
| Writes to one key | About 1,000 requests a second per object | 1 a second |
| Latency | A call to the one location that holds the object | Read from a nearby cache when the key is popular |
| Used here for | Rate counts and the AI circuit breaker | Decoys and settings |

A rate count has to be exact while a burst is happening, which is when KV is least reliable. The price is one Durable Object call for each request that the cheap checks don't settle, and its latency depends on how far the visitor is from the object. If the call takes over 250 ms, the request passes without the rate check: a slow tracker costs detection, not availability.

A decoy can be stale. If two locations miss at the same moment, each makes one, which costs an extra AI call and may show an attacker two versions for a while. That is a fair trade for cheap reads near the visitor.

## Benchmarks

```powershell
npm run bench
```

This takes about 80 seconds on the Linux machine described below. Windows can take many times longer: one review run on a Windows 11 laptop took about 14 minutes. If the report says that the machine could not keep up, use a lower `--speed`, such as `npm run bench -- --speed 1`. It runs the real Worker in `workerd`, with real local Durable Objects, KV and D1, against a small local origin.

### Local results

Measured on 2026-12-31 with seed 1, on a shared 4-CPU cloud machine (Intel Xeon, 2.30 GHz, Node 22.24.0). In a second run, the counts in each traffic row differed by at most 1 request. Latency varies more from run to run: the median for a returning IP was 5.6 ms in this run and 4.3 ms in the second. The raw numbers are in `bench/results/local.json`.

**These are not production numbers.** There is no network between the visitor, the Worker, its storage and the origin, and `wrangler dev` adds its own overhead. Workers AI is simulated with a fixed 800 ms delay, so the cold decoy row shows that delay plus about 50 ms, not how fast the model is.

| Latency (ms) | Requests | P50 | P95 | P99 | Errors |
| --- | ---: | ---: | ---: | ---: | ---: |
| Origin, without Aegis Edge | 500 | 0.1 | 0.1 | 0.2 | 0 |
| Pass-through, returning IP | 500 | 5.6 | 9.0 | 12.7 | 0 |
| Pass-through, first request from an IP | 500 | 9.1 | 13.5 | 17.0 | 0 |
| Decoy, KV cache hit | 500 | 4.7 | 8.3 | 12.7 | 0 |
| Decoy, cold (simulated AI, 800 ms) | 200 | 852.5 | 897.3 | 897.7 | 0 |
| Decoy, fallback with the breaker open | 500 | 7.9 | 21.3 | 33.6 | 0 |

| Burst | Requests | In parallel | Errors | Reached the origin | Requests/s | P50 | P95 | P99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| One IP | 1000 | 100 | 0 (0.0%) | 15 | 483 | 203.4 | 266.9 | 287.0 |
| A new IP for each request | 500 | 100 | 0 (0.0%) | 500 | 209 | 443.3 | 643.4 | 663.9 |

The burst rows send 100 requests at a time to one machine, so their latency is mostly waiting in line. The first row shows that the limit holds under concurrency: exactly 15 of 1,000 requests reached the origin.

| Traffic | Label | IPs | IPs diverted at least once | Requests | Requests diverted | Decoys from cache | AI calls |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Steady visitors | Legitimate | 20 | 0 (0.0%) | 1099 | 0 (0.0%) | n/a | 0 |
| Bursty page loads | Legitimate | 8 | 3 (37.5%) | 1560 | 5 (0.3%) | 100.0% | 0 |
| API-heavy app | Legitimate | 6 | 6 (100.0%) | 719 | 277 (38.5%) | 91.7% | 23 |
| Shared office IP | Legitimate | 2 | 2 (100.0%) | 1167 | 162 (13.9%) | 82.1% | 29 |
| Fast API scrapers | Hostile | 5 | 5 (100.0%) | 601 | 526 (87.5%) | 0.0% | 526 |
| Slow API scrapers | Hostile | 5 | 0 (0.0%) | 103 | 0 (0.0%) | n/a | 0 |
| SQLi probes (PayloadsAllTheThings) | Hostile | 921 | 864 (93.8%) | 921 | 864 (93.8%) | 98.5% | 13 |
| SQLi probes (sqlmap 1.10.12) | Hostile | 1120 | 804 (71.8%) | 1120 | 804 (71.8%) | 98.6% | 11 |

| Whole replay | Result |
| --- | ---: |
| Precision (diverted requests that were hostile) | 83.2% |
| Recall (hostile requests that were diverted) | 79.9% |
| False positives (legitimate requests that were diverted) | 9.8% |
| Decoy cache hit rate | 77.2% |
| AI calls avoided (decoys served without one) | 77.2% |
| Errors | 0.0% |
| Requests slowed down by the test machine (over 250 ms) | 0.0% |

What the replay shows:

- **The default limit of 15 requests a minute is too low for some real sites.** Steady visitors were never diverted, but pages with many API calls and offices that share an IP were. Before enforcing, run in shadow mode and raise `rate.limit` to fit the site.
- **Slow scrapers aren't caught.** At 10 requests a minute with a browser user agent, they look like visitors.
- **Expect the sqlmap score for SQL injection, not the other one.** The rules were written with the PayloadsAllTheThings list in view. The sqlmap payloads weren't used to write them.
- **Scrapers cost AI calls.** Decoys are cached per path, so a scraper that asks for a new product each time never hits the cache.

The totals depend on the mix of traffic, which is an assumption (see `bench/traffic.mjs`), not a recording of real visitors. Compare the rows rather than quoting the totals. To replay in 30 seconds instead of 2 minutes, traffic is sent 4 times faster and the rate window is 4 times shorter; `--speed 1` replays in real time.

### Live results

**Not measured yet.** This version has not been deployed. Once it is, this measures latency from your computer, including the network and the real model:

```powershell
npm run bench -- --target https://aegis-edge.example.workers.dev
```

It sends about 430 requests, makes up to 20 AI calls and adds about 220 rows to the attack log. Only use it on your own deployment, in enforce mode.

## Validation

```powershell
npm test
npm run typecheck
```

`npm test` runs two sets of tests, and GitHub Actions runs both on every push to `main` and on every pull request:

- `tests/unit` checks single modules in Node, with in-memory stand-ins for storage.
- `tests/integration` runs the whole Worker in `workerd`, Cloudflare's own runtime, with real Durable Objects, KV and D1. Workers AI only runs on Cloudflare, so these tests use a stand-in for the model.
