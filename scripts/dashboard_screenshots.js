// Regenerates the dashboard screenshots in the repository root (AgentSniff-Dashboard-Main.png,
// -Dark.png, -Settings.png) from a running dashboard and a representative sample scan.
// The server, HTML, and fonts are real; only the five JSON endpoints the page reads on load
// are answered from the fixture below, so the pictures never show a real network.
//
//   cargo build -p agentsniff
//   target/debug/agentsniff serve --port 9099 --db /tmp/agentsniff-shots.db &
//   NODE_PATH=/path/to/node_modules node scripts/dashboard_screenshots.js .
//
// Needs the playwright package (any recent 1.x) and its Chromium build.
const { chromium } = require('playwright');
const out = process.argv[2];
const T0 = '2026-12-04T19:02:11Z', T1 = '2026-12-04T19:03:58Z';
const sig = (detector, signal_type, description, confidence) => ({ detector, signal_type, description, confidence, evidence: {}, timestamp: T1 });
const agent = (o) => ({ transport: 'network', status: 'detected', agentpin_identity: null, mcp_capabilities: null, tls_fingerprint: null, metadata: {}, fingerprint: '', first_seen: T0, last_seen: T1, ...o, signal_count: o.signals.length });
const agents = [
  agent({ id: 'a1f3c9d2', host: '192.168.1.57', ip_address: '192.168.1.57', port: 8000, agent_type: 'mcp_server', framework: 'fastapi', confidence_score: 0.96, confidence_level: 'confirmed', presence_status: 'confirmed', identity_assurance: 'self_asserted', risk_level: 'medium', change_status: 'new',
    mcp_capabilities: { server_info: { name: 'ops-tools', version: '0.4.2' } },
    signals: [sig('mcp_detector', 'mcp_server_confirmed', 'MCP initialize succeeded (protocol 2025-06-18): 4 tools, 2 resources, 1 prompt', 'confirmed'), sig('mcp_detector', 'mcp_agentpin_binding', 'MCP server on 192.168.1.57:8000 advertises AgentPin credential binding', 'high'), sig('port_scanner', 'open_port', 'Port 8000 open on 192.168.1.57 - candidate service(s): mcp_server, fastapi', 'low')] }),
  agent({ id: 'b7e21a40', host: '192.168.1.104', ip_address: '192.168.1.104', port: 8080, agent_type: 'a2a_agent', framework: 'a2a', confidence_score: 0.97, confidence_level: 'confirmed', presence_status: 'confirmed', identity_assurance: 'trusted_verified', risk_level: 'low', change_status: 'unchanged',
    agentpin_identity: { agent_id: 'billing-reconciler', entity: 'Finance Platform' },
    signals: [sig('a2a_detector', 'a2a_agent_card_identity_verified', 'A2A Agent Card identity cryptographically verified (trusted key: platform-signer)', 'confirmed'), sig('agentpin_prober', 'agentpin_discovery', 'AgentPin discovery document at /.well-known/agent-identity.json (unsigned discovery evidence)', 'medium'), sig('port_scanner', 'open_port', 'Port 8080 open on 192.168.1.104 - candidate service(s): a2a_agent', 'low')] }),
  agent({ id: 'c04d88e1', host: '192.168.1.42', ip_address: '192.168.1.42', port: 11434, agent_type: 'framework', framework: 'ollama', confidence_score: 0.91, confidence_level: 'high', presence_status: 'confirmed', identity_assurance: 'unknown', risk_level: 'high', change_status: 'unchanged',
    signals: [sig('endpoint_prober', 'framework_endpoint', 'ollama detected at http://192.168.1.42:11434/api/tags (body marker: "models")', 'high'), sig('endpoint_prober', 'framework_header', 'ollama detected at http://192.168.1.42:11434/ (header: Ollama is running)', 'high'), sig('port_scanner', 'open_port', 'Port 11434 open on 192.168.1.42 - candidate service(s): ollama', 'low')] }),
  agent({ id: 'd9ab5f77', host: '192.168.1.23', ip_address: '192.168.1.23', port: 2024, agent_type: 'framework', framework: 'langgraph', confidence_score: 0.82, confidence_level: 'high', presence_status: 'detected', identity_assurance: 'unknown', risk_level: 'medium', change_status: 'changed',
    signals: [sig('endpoint_prober', 'framework_endpoint', 'langgraph detected at http://192.168.1.23:2024/assistants/search (json: assistants)', 'high'), sig('endpoint_prober', 'openapi_spec', 'OpenAPI spec at http://192.168.1.23:2024/openapi.json (title: LangGraph Platform)', 'medium'), sig('port_scanner', 'open_port', 'Port 2024 open on 192.168.1.23 - candidate service(s): langgraph_studio', 'low')] }),
  agent({ id: 'e5c7120b', host: '192.168.1.88', ip_address: '192.168.1.88', port: 5678, agent_type: 'agent_service', framework: 'n8n', confidence_score: 0.74, confidence_level: 'high', presence_status: 'detected', identity_assurance: 'unknown', risk_level: 'low', change_status: 'unchanged',
    signals: [sig('endpoint_prober', 'framework_endpoint', 'n8n detected at http://192.168.1.88:5678/rest/settings (json: endpointWebhook)', 'high'), sig('port_scanner', 'open_port', 'Port 5678 open on 192.168.1.88 - candidate service(s): n8n', 'low')] }),
  agent({ id: 'f26e9a93', host: '192.168.1.77', ip_address: '192.168.1.77', port: 8443, agent_type: 'framework', framework: 'pentagi', confidence_score: 0.68, confidence_level: 'medium', presence_status: 'detected', identity_assurance: 'unknown', risk_level: 'critical', change_status: 'new',
    signals: [sig('endpoint_prober', 'framework_favicon_match', 'pentagi console favicon match at 192.168.1.77:8443/favicon.ico', 'medium'), sig('tls_fingerprint', 'tls_endpoint', 'TLS endpoint at 192.168.1.77:8443 (TLSv1.3)', 'low'), sig('port_scanner', 'open_port', 'Port 8443 open on 192.168.1.77 - candidate service(s): code_server', 'low')] }),
  agent({ id: '0a4b6c8d', host: '192.168.1.12', ip_address: '192.168.1.12', port: null, transport: 'passive', agent_type: 'ai_client', framework: 'unknown', confidence_score: 0.63, confidence_level: 'medium', presence_status: 'detected', identity_assurance: 'unknown', risk_level: 'informational', change_status: 'unchanged',
    signals: [sig('dns_monitor', 'llm_api_dns', 'DNS query matching anthropic signature: api.anthropic.com', 'high'), sig('traffic_analyzer', 'llm_api_connection', 'Host 192.168.1.12 has connections to LLM API ports (eBPF)', 'medium')] }),
  agent({ id: '1b5c7d9e', host: '192.168.1.150', ip_address: '192.168.1.150', port: 443, agent_type: 'unknown', framework: 'unknown', confidence_score: 0.34, confidence_level: 'low', presence_status: 'suspected', identity_assurance: 'unknown', risk_level: 'unknown', change_status: 'unchanged',
    signals: [sig('tls_fingerprint', 'tls_endpoint', 'TLS endpoint at 192.168.1.150:443 (TLSv1.3)', 'low')] }),
];
const detectors_run = ['dns_monitor', 'port_scanner', 'agentpin_prober', 'a2a_detector', 'mcp_detector', 'endpoint_prober', 'tls_fingerprint', 'traffic_analyzer'];
const results = { scan_id: '7c3e91ab', scope_id: 'scope', target_network: '192.168.1.0/24', agents, detectors_run, errors: [], started_at: T0, completed_at: T1, cancelled: false,
  diff: { new_assets: agents.filter(a => a.change_status === 'new'), changed_assets: agents.filter(a => a.change_status === 'changed'), unchanged_assets: agents.filter(a => a.change_status === 'unchanged'), removed_assets: [{ ip_address: '192.168.1.61', port: 7860 }] },
  pagination: { total: agents.length, offset: 0, limit: 100, next_offset: null } };
const history = { scans: [
  { scan_id: '7c3e91ab', target_network: '192.168.1.0/24', started_at: T0, agent_count: 8, status: 'completed', duration_seconds: 107.0, new_assets: 2, changed_assets: 1, removed_assets: 1 },
  { scan_id: '5d2f08c4', target_network: '192.168.1.0/24', started_at: '2026-12-03T19:00:09Z', agent_count: 7, status: 'completed', duration_seconds: 112.4, new_assets: 0, changed_assets: 0, removed_assets: 0 },
  { scan_id: '3e8a7b19', target_network: '192.168.1.0/24', started_at: '2026-12-02T19:00:12Z', agent_count: 7, status: 'completed', duration_seconds: 109.8, new_assets: 1, changed_assets: 2, removed_assets: 0 },
  { scan_id: '2f9c6d05', target_network: '10.40.8.0/22', started_at: '2026-11-30T15:21:44Z', agent_count: 3, status: 'cancelled', duration_seconds: 41.2, new_assets: 3, changed_assets: 0, removed_assets: 0 },
] };
const settings = { alert_enabled: true, alert_changes_only: true, alert_min_agents: 1, alert_min_confidence: 'medium', alert_cooldown: 300, webhook_url: 'https://hooks.example.com/agentsniff', smtp_host: 'smtp.example.com', smtp_port: 587, smtp_user: 'alerts@example.com', smtp_password: true, smtp_use_tls: true, smtp_from: 'agentsniff@example.com', smtp_to: ['secops@example.com'] };
const health = { status: 'ok', signatures: { all_verified: true, has_invalid: false } };

(async () => {
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1600, height: 1080 }, deviceScaleFactor: 1, locale: 'en-US', timezoneId: 'America/Los_Angeles' });
  const page = await ctx.newPage();
  const json = (route, body) => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
  await page.route('**/api/health', r => json(r, health));
  await page.route('**/api/scan/status', r => json(r, { status: 'completed' }));
  await page.route('**/api/scan/results*', r => json(r, results));
  await page.route('**/api/scan/history*', r => json(r, history));
  await page.route('**/api/settings', r => r.request().method() === 'GET' ? json(r, settings) : r.continue());
  await page.goto('http://127.0.0.1:9099/');
  await page.waitForSelector('#agentsTable table');
  await page.evaluate(() => document.fonts.ready);
  await page.evaluate(() => toggleDetail(0));
  await page.waitForTimeout(200);
  await page.screenshot({ path: `${out}/AgentSniff-Dashboard-Main.png` });

  await page.emulateMedia({ colorScheme: 'dark' });
  await page.evaluate(() => { toggleDetail(0); document.getElementById('historyPanel').open = true; });
  await page.waitForSelector('#historyBody table');
  await page.waitForTimeout(200);
  await page.screenshot({ path: `${out}/AgentSniff-Dashboard-Dark.png` });

  await page.emulateMedia({ colorScheme: 'light' });
  await page.evaluate(() => { document.getElementById('historyPanel').open = false; openSettings(); document.activeElement.blur(); });
  await page.waitForTimeout(300);
  await page.screenshot({ path: `${out}/AgentSniff-Dashboard-Settings.png` });
  await browser.close();
})().catch(e => { console.error(e); process.exit(1); });
