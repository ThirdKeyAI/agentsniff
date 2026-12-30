# Changelog

## 2.6.5

### Detection

- Catalog check on 2026-12-27. Four agents join the catalog: Cognition's
  `Devin` (fetches for a user) and `CogBot` (crawler), You.com's `YouBot`
  (signs with Web Bot Auth as `https://you.com`), and the Manus cloud browser
  (`Manus-User`, key directory at `https://api.manus.im`, reported by a third
  party). The Chrome baseline is 159. Source links follow the Meta,
  Perplexity, Amazon, and Google pages to their new addresses, and every
  entry checked against a live page or key directory carries the new date.

### Security

- Gate: a tripwire hit that a browser marks `Sec-Fetch-Site: cross-site` is
  still denied but no longer puts the client in the penalty box. Tripwire
  paths are public, so a page or email embedding one as an image could
  otherwise lock every reader's address out for `penalty_secs`. A fetcher
  that forges the header escapes only the hold, never the denial.
- Scanner: a signal whose evidence exceeds the 256 KiB per-signal limit is
  kept as a stub (address, port, shortened description, and
  `evidence_truncated: true`) and no longer fails its batch. Before, one
  oversized AgentPin document or A2A card from a scanned host dropped every
  later host's signals from that detector, marked the scan as errored, and
  with that suppressed the baseline diff and the alert.

### Dependencies

- Cargo: anyhow 1.0.105, http 1.6.0, redis 1.8.4, tokio-stream 0.1.19, and
  uuid 1.29.3.
- Container image: newer Rust and Debian bookworm base digests, and Go
  1.27.5 for the bundled scanners.
- Docs toolchain and release workflow actions moved to current releases.

## 2.6.4

### Security

- serde_json 1.0.157 fixes a stack overflow when parsing nested raw values
  (RUSTSEC-2026-0650) along with RUSTSEC-2026-0649 and RUSTSEC-2026-0659. The
  detectors parse JSON that scanned hosts return, so a hostile host could
  crash a scan or the dashboard server. Upgrade if you scan networks you do
  not fully control.
- lettre 0.11.26 fixes SMTP command and header injection and three related
  advisories (RUSTSEC-2026-0665 through RUSTSEC-2026-0669) in the email
  alert path.
- serde 1.0.230 and ecdsa 0.17.1 replace releases that were yanked.

## 2.6.3

### Dashboard

- The web dashboard takes Flawharbor's visual language: paper and forest-ink
  light theme, chart-paper dark theme, the same severity colors in both, and
  the Manrope, DM Sans, and IBM Plex Mono fonts, now embedded in the binary
  and served at `/fonts/<file>` behind the dashboard's authentication. A
  chooser in the top bar offers System theme (the default, following the
  operating system), Light, and Dark, remembered in the browser. Presence,
  identity, and change states are chips; risk is a severity flag; confidence
  shows as five pips. The settings panel is a native dialog, alerts land in a
  status line under the top bar, and scan history is a disclosure. Nothing
  about the API or the stored data changed.
- Stopping a scan right after starting it no longer leaves the page on
  "Stopping..." for the whole scan. The stop request used to be able to
  overtake the start request, which the server answered with nothing to
  cancel; the page now waits for the start to be acknowledged before asking
  for the stop, drops a start that has not been sent yet, and puts the
  previous results back when a stop produced none.

### Detection

- Agent catalog check (2026-12-04): Amazon's `Amzn-User`, the fetcher that
  answers Alexa and other Amazon assistants on a user's behalf, joins the
  catalog as `amazon_amzn_user` from Amazon's own crawler page. Every other
  vendor page, Web Bot Auth key directory, and listed domain was rechecked
  with no change; OpenAI's allowlisting source moved to its developer site
  and the entry now cites the new address.
- The endpoint prober recognizes agentic attack-framework consoles by icon:
  `frameworks.json` entries may list `favicon_mmh3` hashes in Shodan's
  `http.favicon.hash` convention, and a matching `/favicon.ico` or
  `<link rel="icon">` target yields the new `framework_favicon_match` signal
  at Medium confidence. Hashes ship for ARTEX and its AntiFox fork, Agent
  Zero, PentAGI, CyberStrikeAI, Strix, RedAmon, Xalgorix, Decepticon,
  NyxStrike, NeuroSploit, Pentest Copilot, LazyOwn, Nebula, Pentest Harness,
  and 0security. They come from first-hand honeypot captures and the
  ThreatDefence agentic-attack-detections repository, whose rows have not
  yet been verified against captured intrusions; only its high- and
  medium-confidence hashes are included.
- Zeek `http.log` joins the conn, dns, and ssl logs as a passive source. Two
  new signals come from it: `framework_user_agent`, which makes the catalog's
  long-dormant `request_user_agents` field live (one signal per client and
  framework, High confidence), and `model_server_probe`, which flags a client
  whose only two requests to a server are a model list (`/v1/models`,
  `/api/tags`) followed within two seconds by one small completion request:
  the endpoint validation scanners perform, Medium confidence or High when the
  user agent names a framework. A new `model_server_scanner` entry carries the
  user agents of tools seen sweeping for exposed inference servers in November
  2026 (first-hand honeypot captures, each from two or more sources).
  Because the field is now matched, the `vercel_ai_sdk` token narrows from
  `ai` to `ai-sdk`; the bare pair would have flagged every OpenAI client.
- Request user-agent markers now match on token boundaries: a marker that
  begins or ends with a letter or digit must not touch another one, so `jan`
  no longer matches `Django/4.2` while `jan/1.0` and `(jan)` still do. A
  request's user agent is also cut to 512 bytes before it enters evidence.
- Service enrichment (`--enrich`) now probes only addresses in the scan's
  target set. Clients that passive sources (Zeek) observe talking to a target
  are reported but never port-scanned.

### Dependencies

- Routine bumps: rusqlite 0.43 (libsqlite3-sys 0.40.0), clap 4.6, rust-embed
  8.14, serde 1.0.229, sha2 0.11.3, and pin-project-lite 0.2.19, whose
  previous release was yanked and had begun failing the audit. The release
  image's Rust base digest and the Actions pins moved with Dependabot.

## 2.6.2

### Detection

- Agent catalog refresh (2026-11-30): new entries for Anthropic's `Claude-Agent`
  hosted browser, OpenAI's `OAI-AdsBot`, Google's `Google-GeminiNotebook` (and
  the former `Google-NotebookLM`), Mistral's `MistralAI-Index` and
  `MistralAI-Training`, and the Web Bot Auth signers of the Browserbase,
  Hyperbrowser, and Kernel cloud-browser fleets. Meta Muse now carries its
  `https://muse.ai` signing origin and Meta's crawlers `https://www.meta.com`.
  Entries their operators document moved from `cdn_directory` to
  `operator_documented` with the operator page and address list recorded, and
  every entry checked against its source today has `last_confirmed` set. The
  Chrome baseline is 158 and eleven hosting networks join `hosting_asns`.
- The MCP remote-domain overlay allows seventeen more first-party publishers
  from the official registry (Supabase, Vercel, PostHog, DigitalOcean,
  Airtable, Wix, Webflow, WorkOS, Amplitude, Resend, Make, Mintlify, Honeycomb,
  New Relic, Lucid, Railway, Prisma), growing it from 29 to 47 hosts. Twelve
  more vendor MCP endpoints verified live join `agent_infra_domains`, fifteen
  inference API hosts join `llm_domains`, and twenty hostnames that no longer
  resolve leave both lists.
- ARTEX, the agentic penetration-testing framework seen against financial
  targets in autumn 2026, and its AntiFox fork: a `frameworks.json` entry with
  the named user agents, the `X-Artex-Auth` response header, the `artex` MCP
  client name, and the console ingest route, plus console port 8787 and the
  recording-proxy port 8788 in `ports.json`. Indicators come from first-hand
  honeypot captures and the ThreatDefence agentic-attack-detections
  repository.

### Gate

- `gate_load`, a cargo example that load- and soak-tests `/check` with a
  realistic request mix from many client addresses and reports latency
  percentiles, decision counts, and the gate's resident memory; and four
  `cargo fuzz` targets for the structured-field parser, CIDR parsing, Web Bot
  Auth verification, and the whole decision path. `scripts/gate_vegeta_targets.py`
  writes the same request mix for vegeta as an independent cross-check. See the
  gate docs.
- A `Gate fuzz` CI workflow runs the four fuzz targets on pull requests that
  touch the gate or signatures crates, weekly, and on demand.

### Dependencies

- rusqlite 0.41 (libsqlite3-sys 0.39.1) now that sqlx 0.9.1 lifts its SQLite
  cap, closing RUSTSEC-2026-0459 and retiring the temporary audit exception.
  curve25519-dalek 5.1.0 (RUSTSEC-2026-0620), lettre 0.11.24 (RUSTSEC-2026-0560
  through 0565), quinn-udp 0.5.16 (RUSTSEC-2026-0538), and url 2.5.9
  (RUSTSEC-2026-0592).
- http 1.5, tokio-util 0.7.20, redis 1.8, chrono 0.4.45, and sha2 0.11 (the
  only API used, `Digest::digest`, is unchanged). `cargo audit` ignores
  RUSTSEC-2026-0543, the informational notice that chrono is unmaintained,
  until the migration to jiff or time; the reasoning is in `.cargo/audit.toml`.

## 2.6.1

### Detection

- The signed MCP remote-domain overlay now carries 29 first-party hosted MCP
  server hostnames (Cloudflare, Atlassian, Stripe, Linear, Notion, PayPal,
  Zapier, Exa, Apify, Neon, Figma, Canva, monday.com, Postman) imported from
  the official MCP Registry under a publisher allowlist. A DNS lookup of one
  from an internal host is an agent-infrastructure indicator. The importer
  keeps only hosts with an `mcp` DNS label, so shared vendor hosts never
  become indicators, and skips templated hostnames.
- The reference MCP `fetch` server's `ModelContextProtocol/` user agent is an
  automation-client token.

### Dependencies

- aya 0.16 and aya-log 0.4 for the optional eBPF capture (the loader now
  passes the interface name as a C string, which aya 0.16 requires),
  quick-xml 0.42 for the Nmap XML importer, ed25519-dalek 3 for Web Bot Auth
  verification, socket2 0.6, serde_json 1.0.154. The lock file now carries a
  single aya and a single socket2.

## 2.6.0

### Gate

- Catalog entries are split by surface: `meta_muse` is now `meta_muse_browser`
  (plus `meta_muse_text_fetch`), `xai_grok_agent` is `xai_grok_bot`, and
  `openai_chatgpt_agent` is `openai_chatgpt_cloud_browser` (aliases `dots`).
  Configs that name the old ids in `agent_actions`, `allow_verified_agents`, or
  `web_bot_auth.trusted_keys` fail at startup with the id in the message.
- Entries carry `aliases`, `last_confirmed`, and a `lab_observed` provenance
  tier; Grok Bot's `cursorusercontent.com` signer is pinned to its entry.
- New `cdn_egress_browser` signal (0.50): Chrome on desktop Linux from
  Cloudflare or Fastly, the exit cloud browser agents use.
- New `gate.tripwires`: paths that penalty-box any client requesting them.
- `GateEngine::agent_policy` and catalog iteration (`agents`, `automation_tokens`, `hosting_asns`, `cdn_egress_asns`) for tooling that compiles the policy elsewhere.

## 2.5.0

### Security and reliability

- Replace unmaintained libyaml parsing with bounded safe-Rust YAML parsing and
  secret-safe diagnostics; preserve numeric port keys, aliases, and defaults.
- Upgrade P-256 cryptography and require the compatible AgentPin 0.3.1 security
  backport; preserve existing signed datasets, identity signatures, and pins.

- Reject DNS-rebinding/cross-origin management requests; deny framing and MIME sniffing.
- Validate release tags as data and bind packaging/signing to the checked-out tag commit.
- Bound passive event retention, aggregate MCP evidence, scan storage, API pages, and backups.
- Cancel detector child tasks promptly and finish scans independently of slow notification servers.
- Restrict Unix SQLite database and sidecar permissions; preserve existing history on quota failure.
- Update TLS/runtime dependencies, lock release builds, pin container images, and schedule dependency updates.
- Honor YAML/environment/explicit CLI precedence, passive DNS duration, and container detector toggles.

Release maintainers should configure the GitHub `release` environment with
required reviewers and protected release-tag rules. Dispatch releases from the
matching tag ref; branch-dispatched releases are rejected.

### Added

- `agentsniff gate`: an inbound agent gate for reverse proxies (nginx
  `auth_request`, Envoy `ext_authz`, Traefik ForwardAuth, Caddy
  `forward_auth`). Per request it answers allow (200), challenge (401) or block
  (403), and starts in monitor mode. It blocks agents that name themselves in
  their user agent or `Signature-Agent` header (such as xAI Grok Bot, ChatGPT
  agent, Claude-User and Perplexity-User); enforces per-client burst and
  sustained rate limits with a penalty box, counting IPv6 clients per /64;
  and scores every unverified client from behavior (browser user agents
  without browser headers, stale browser versions, hosting and proxy ASNs,
  agent operator networks such as Meta's for Muse, JA4/user-agent
  mismatches). A claimed agent gets the stricter of its policy and its score.
  Web Bot Auth (RFC 9421, Ed25519) signatures verified against
  operator-pinned keys, with a required nonce, can admit named agents; the
  gate never fetches key directories. Denials carry no scoring detail unless
  `deny_details` is set. See `docs/gate.md`.
- New signed dataset `agent_clients.json`. It is part of the complete
  signature set, so `update-signatures` and runtime overlays now require it.
  A runtime overlay in `~/.agentsniff/signatures` from an earlier release
  lacks the file; AgentSniff warns and uses the embedded set until you run
  `agentsniff update-signatures`.

### Changed

- Detection datasets and their verification now live in the
  `agentsniff-signatures` crate, and the gate engine in `agentsniff-gate`. The
  `agentsniff` binary re-exports both, so library paths such as
  `agentsniff::gate` and `agentsniff::signatures` are unchanged.
- The signed datasets moved to `crates/agentsniff-signatures/assets/signatures/`.
  `agentsniff update-signatures` on 2.4.x and earlier downloads from the old
  path, gets a 404, and fails closed, keeping its embedded datasets. Upgrade to
  2.5.0 to receive updates.

## 2.4.0

### Added

- `agentsniff probe IP:PORT --detectors ...`: checks a single endpoint with
  named active detectors and prints its agent record as JSON. It sends traffic
  only to that address and port, with no discovery, DNS, update checks or
  telemetry. `--rate` caps connections and requests per second combined, and
  `--max-time` bounds the whole probe. The exit code is non-zero only for tool
  failures. Detector and signal identifiers for probe-capable detectors are now
  documented as stable (see the CLI reference).

### Changed

- The TLS fingerprint detector no longer follows HTTP redirects.
- AgentPin probe URLs now bracket IPv6 addresses correctly.

## 2.3.1

### Fixed

- Service enrichment (`--enrich`) and Nmap XML import (`--nmap-xml`) are meant
  to halve an agent's confidence when every service on its host is non-agent
  infrastructure (for example only CUPS, PostgreSQL or SSH) and no other
  detector corroborates the agent. Since the enrichment was added, the score
  was recomputed afterwards and the reduction was lost. It now persists through
  every recompute and is recorded as a `non_agent_services` signal, with the
  services as evidence, so the scan output shows the reason. Some detections
  now score lower, and may move from Detected to Suspected. This can change
  alert thresholds and the result of a baseline diff.

## 2.3.0

### Breaking

- AgentSniff no longer runs Nmap. The `--nmap` and `--nmap-args` flags and the
  `nmap_enabled`, `nmap_scan_args` and `nmap_timeout` config keys were removed.
  `--nmap`, `--nmap-args` and `nmap_enabled: true` now fail with an error that
  points to `--enrich` and `--nmap-xml`. Other leftover `nmap_*` keys are
  ignored with a warning.
- The container image no longer includes Nmap.

### Added

- `--enrich` (config `enrich_enabled`, `enrich_timeout`): service enrichment of
  detected agents with naabu (MIT), httpx (MIT) and zgrab2 (Apache-2.0). It
  uses the same agent-like and non-agent service classification as before, and
  adds signals from the new `service_enricher` detector. ProjectDiscovery update
  checks are disabled, and nothing is uploaded to ProjectDiscovery's cloud.
- `--nmap-xml FILE` on `scan` (config `nmap_xml_import`) and a new
  `agentsniff enrich --input scan.json --nmap-xml FILE` command import your own
  Nmap XML results. Neither runs Nmap.
- The container image includes naabu 2.6.1, httpx 1.12.0 and zgrab2 1.0.0 at
  pinned versions, with their license texts in
  `/usr/share/doc/agentsniff/third-party/`.
