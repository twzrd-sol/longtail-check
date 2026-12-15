// Long-Tail Pre-Trade Check for Agents
// Built 2026-12-15 for Long Tail: AI Agents with CoinGecko Data (Superteam x CoinGecko).
// New, separate feature: a deterministic ALLOW / DENY / CANNOT_TELL check an agent
// runs BEFORE buying a long-tail Solana token, with a signed receipt of the evidence.
// Data: CoinGecko onchain (GeckoTerminal) REST + CoinGecko simple/price cross-check.
// No API key required for the public endpoints used; COINGECKO_API_KEY optional.
import http from 'node:http';
import crypto from 'node:crypto';

const PORT = process.env.PORT || 8791;
const GT = 'https://api.geckoterminal.com/api/v2'; // CoinGecko onchain (GeckoTerminal)
const CG = 'https://api.coingecko.com/api/v3';
const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const PUBKEY_PEM = publicKey.export({ type: 'spki', format: 'pem' });

const num = (v) => (v === null || v === undefined || v === '' ? null : Number(v));
const canonical = (o) => JSON.stringify(o, Object.keys(o).sort());

const cache = new Map(); // url -> {at, data}; 60s, respects public rate limits
async function fetchJson(url) {
  const hit = cache.get(url);
  if (hit && Date.now() - hit.at < 60000) return hit.data;
  const headers = { Accept: 'application/json', 'User-Agent': 'twzrd-longtail-check/0.1' };
  if (process.env.COINGECKO_API_KEY && url.startsWith(CG)) headers['x-cg-demo-api-key'] = process.env.COINGECKO_API_KEY;
  for (let attempt = 0; attempt < 3; attempt++) {
    const r = await fetch(url, { headers, signal: AbortSignal.timeout(20000) });
    if (r.status === 429 && attempt < 2) { await new Promise(s => setTimeout(s, 1500 * (attempt + 1))); continue; }
    if (!r.ok) throw new Error(`upstream ${r.status} for ${new URL(url).pathname}`);
    const data = await r.json();
    cache.set(url, { at: Date.now(), data });
    return data;
  }
}

// Pure, deterministic verdict logic. Every threshold is stated in the receipt.
export function evaluate({ token, pool, crossPriceUsd, amountUsd, now = Date.now() }) {
  const checks = [];
  const add = (name, status, value, rule) => checks.push({ name, status, value, rule });
  if (!token || !pool) {
    add('data_present', 'fail', false, 'token and top pool must be returned by CoinGecko onchain');
    return { verdict: 'CANNOT_TELL', checks };
  }
  add('data_present', 'pass', true, 'token and top pool returned by CoinGecko onchain');

  const reserve = num(token.total_reserve_in_usd) ?? num(pool.reserve_in_usd);
  const vol24 = num(token.volume_usd?.h24);
  const price = num(token.price_usd);
  const fdv = num(token.fdv_usd), mcap = num(token.market_cap_usd);
  const poolAgeH = pool.pool_created_at ? (now - Date.parse(pool.pool_created_at)) / 3.6e6 : null;
  const change24 = num(pool.price_change_percentage?.h24);
  const traders24 = num(pool.transactions?.h24?.unique_traders);
  const amount = num(amountUsd);

  // Hard denies: exit liquidity too thin for any agent auto-buy.
  if (reserve === null) add('exit_liquidity_usd', 'unknown', null, 'total reserve must be known');
  else if (reserve < 5000) add('exit_liquidity_usd', 'deny', Math.round(reserve), 'deny if total reserve < $5,000');
  else if (reserve < 50000) add('exit_liquidity_usd', 'warn', Math.round(reserve), 'warn if total reserve < $50,000');
  else add('exit_liquidity_usd', 'pass', Math.round(reserve), 'total reserve >= $50,000');

  if (amount !== null && reserve) {
    const pct = (amount / reserve) * 100;
    if (pct > 10) add('amount_vs_reserve_pct', 'deny', +pct.toFixed(2), 'deny if intended buy > 10% of total reserve');
    else if (pct > 2) add('amount_vs_reserve_pct', 'warn', +pct.toFixed(2), 'warn if intended buy > 2% of total reserve');
    else add('amount_vs_reserve_pct', 'pass', +pct.toFixed(2), 'intended buy <= 2% of total reserve');
  }

  if (poolAgeH === null) add('top_pool_age_hours', 'unknown', null, 'pool creation time must be known');
  else if (poolAgeH < 24 && (reserve ?? 0) < 50000) add('top_pool_age_hours', 'deny', +poolAgeH.toFixed(1), 'deny if top pool < 24h old and reserve < $50,000');
  else if (poolAgeH < 24 * 30) add('top_pool_age_hours', 'warn', +poolAgeH.toFixed(1), 'warn if top pool < 30 days old');
  else add('top_pool_age_hours', 'pass', Math.round(poolAgeH), 'top pool >= 30 days old');

  if (vol24 === null || reserve === null) add('volume_to_reserve_24h', 'unknown', null, '24h volume and reserve must be known');
  else if (vol24 === 0) add('volume_to_reserve_24h', 'deny', 0, 'deny if 24h volume is zero');
  else {
    const ratio = vol24 / reserve;
    if (ratio < 0.05) add('volume_to_reserve_24h', 'warn', +ratio.toFixed(3), 'warn if 24h volume < 5% of reserve (stale)');
    else if (ratio > 3) add('volume_to_reserve_24h', 'warn', +ratio.toFixed(3), 'warn if 24h volume > 3x reserve (churn)');
    else add('volume_to_reserve_24h', 'pass', +ratio.toFixed(3), '24h volume between 5% and 300% of reserve');
  }

  if (change24 === null) add('price_change_24h_pct', 'unknown', null, '24h price change must be known');
  else if (Math.abs(change24) > 50) add('price_change_24h_pct', 'warn', change24, 'warn if |24h move| > 50%');
  else add('price_change_24h_pct', 'pass', change24, '|24h move| <= 50%');

  if (traders24 === null) add('unique_traders_24h', 'unknown', null, 'unique traders must be known');
  else if (traders24 < 50) add('unique_traders_24h', 'warn', traders24, 'warn if < 50 unique traders in 24h');
  else add('unique_traders_24h', 'pass', traders24, '>= 50 unique traders in 24h');

  if (fdv && mcap) {
    const r = fdv / mcap;
    if (r > 2) add('fdv_to_mcap', 'warn', +r.toFixed(2), 'warn if FDV > 2x market cap (unlock overhang)');
    else add('fdv_to_mcap', 'pass', +r.toFixed(2), 'FDV <= 2x market cap');
  }

  if (crossPriceUsd && price) {
    const div = Math.abs(crossPriceUsd - price) / price * 100;
    if (div > 5) add('coingecko_cross_price_divergence_pct', 'warn', +div.toFixed(2), 'warn if CoinGecko simple/price diverges > 5% from onchain price');
    else add('coingecko_cross_price_divergence_pct', 'pass', +div.toFixed(2), 'CoinGecko simple/price within 5% of onchain price');
  } else {
    add('coingecko_cross_price_divergence_pct', 'unknown', null, 'no CoinGecko coin id or cross-price unavailable');
  }

  const verdict = checks.some(c => c.status === 'deny') ? 'DENY'
    : checks.some(c => c.status === 'warn' || c.status === 'unknown' || c.status === 'fail') ? 'CANNOT_TELL'
    : 'ALLOW';
  return { verdict, checks };
}

export async function checkToken(mint, amountUsd) {
  if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(mint || '')) throw new Error('invalid Solana mint address');
  let token = null, pool = null, crossPriceUsd = null, upstreamError = null;
  try {
    const d = await fetchJson(`${GT}/networks/solana/tokens/${mint}?include=top_pools`);
    token = d.data?.attributes ?? null;
    pool = d.included?.[0]?.attributes ?? null;
  } catch (e) { upstreamError = String(e.message || e); }
  if (token?.coingecko_coin_id) {
    try {
      const c = await fetchJson(`${CG}/simple/price?ids=${encodeURIComponent(token.coingecko_coin_id)}&vs_currencies=usd`);
      crossPriceUsd = num(c[token.coingecko_coin_id]?.usd);
    } catch { /* cross-check is fail-soft; recorded as unknown */ }
  }
  const { verdict, checks } = evaluate({ token, pool, crossPriceUsd, amountUsd });
  const receipt = {
    schema: 'twzrd.longtail-check.v1',
    mint, amount_usd: num(amountUsd), verdict, checks,
    token: token ? { name: token.name, symbol: token.symbol, price_usd: token.price_usd, coingecko_coin_id: token.coingecko_coin_id ?? null } : null,
    top_pool: pool ? { name: pool.name, address: pool.address, created_at: pool.pool_created_at } : null,
    sources: [
      `${GT}/networks/solana/tokens/${mint}?include=top_pools`,
      token?.coingecko_coin_id ? `${CG}/simple/price?ids=${token.coingecko_coin_id}&vs_currencies=usd` : null,
    ].filter(Boolean),
    attribution: 'Data by CoinGecko (onchain via GeckoTerminal)',
    observed_at: new Date().toISOString(),
    authorizes_spend: false,
    note: 'Evidence check only. ALLOW means no rule fired on this evidence; it is not a buy recommendation and never authorizes spend.',
    ...(upstreamError ? { upstream_error: upstreamError } : {}),
  };
  const body = canonical(receipt);
  receipt.receipt_id = crypto.createHash('sha256').update(body).digest('hex');
  receipt.signature_ed25519_b64 = crypto.sign(null, Buffer.from(body), privateKey).toString('base64');
  receipt.signer_pubkey_pem = PUBKEY_PEM;
  return receipt;
}

const HTML = `<!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>Long-Tail Pre-Trade Check for Agents</title>
<style>body{font-family:ui-monospace,Menlo,monospace;background:#0b0e11;color:#e6edf3;max-width:860px;margin:40px auto;padding:0 18px;line-height:1.5}
h1{font-size:24px} .sub{color:#9fb0c0} input,button{font:inherit;padding:10px;border-radius:8px;border:1px solid #2b3644;background:#12181f;color:#e6edf3}
#mint{width:100%;box-sizing:border-box} button{cursor:pointer} button:hover{border-color:#4ade80}
.row{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0} .verdict{font-size:34px;font-weight:700;margin:18px 0 4px}
.ALLOW{color:#4ade80}.DENY{color:#f87171}.CANNOT_TELL{color:#fbbf24}
table{border-collapse:collapse;width:100%;margin:14px 0}td,th{border-bottom:1px solid #22303f;padding:7px;text-align:left;font-size:14px}
.pass{color:#4ade80}.warn,.unknown{color:#fbbf24}.deny,.fail{color:#f87171}
pre{background:#12181f;border:1px solid #22303f;border-radius:8px;padding:12px;overflow:auto;font-size:12px}
a{color:#7dd3fc} footer{color:#9fb0c0;font-size:13px;margin:28px 0}</style></head><body>
<h1>Long-Tail Pre-Trade Check <span class=sub>for agents</span></h1>
<p class=sub>Before an agent buys a long-tail Solana token, it checks the evidence: exit liquidity, pool age,
volume, trader breadth, price move, FDV overhang, and a CoinGecko cross-price. Deterministic rules.
Verdict: <b class=ALLOW>ALLOW</b> / <b class=DENY>DENY</b> / <b class=CANNOT_TELL>CANNOT_TELL</b> — with a signed receipt.
It never authorizes spend.</p>
<div class=row>
<button onclick="preset('DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263',100)">BONK · $100</button>
<button onclick="preset('EKpQGSJtjMFqKZ9KQanSqYXRcF8fBopzLHYxdM65zcjm',5000)">WIF · $5,000</button>
<button onclick="newPool()">Newest Solana pool (live) · $100</button>
<button onclick="preset('11111111111111111111111111111111',100)">Unknown mint</button>
</div>
<input id=mint placeholder="Solana token mint address">
<div class=row><input id=amount type=number value=100 min=0 style="width:140px" aria-label="intended buy USD">
<button onclick="run()">Run check</button><span class=sub>intended buy (USD)</span></div>
<div id=out></div>
<footer>Data by <a href="https://www.coingecko.com/en/api">CoinGecko</a> (onchain via GeckoTerminal).
Agent API: <code>GET /api/check?mint=…&amp;amount_usd=…</code> · MCP: <code>POST /mcp</code> tool <code>check_token</code> ·
<a href="llms.txt">llms.txt</a>. Built for Long Tail: AI Agents with CoinGecko Data.</footer>
<script>
const $=id=>document.getElementById(id);
function preset(m,a){$('mint').value=m;$('amount').value=a;run()}
async function newPool(){ $('out').innerHTML='<p class=sub>Finding newest pool…</p>';
 const r=await fetch('api/new-pool-mint'); const d=await r.json(); preset(d.mint,100); }
async function run(){ const mint=$('mint').value.trim(), amount=$('amount').value;
 $('out').innerHTML='<p class=sub>Checking live CoinGecko onchain data…</p>';
 const r=await fetch('api/check?mint='+encodeURIComponent(mint)+'&amount_usd='+encodeURIComponent(amount));
 const d=await r.json();
 if(d.error){$('out').innerHTML='<p class=DENY>'+d.error+'</p>';return}
 const rows=d.checks.map(c=>'<tr><td>'+c.name+'</td><td class='+c.status+'>'+c.status.toUpperCase()+'</td><td>'+(c.value??'—')+'</td><td class=sub>'+c.rule+'</td></tr>').join('');
 $('out').innerHTML='<div class="verdict '+d.verdict+'">'+d.verdict.replace('_',' ')+'</div>'
 +'<p class=sub>'+(d.token?d.token.name+' ('+d.token.symbol+') · $'+d.token.price_usd+' · top pool '+(d.top_pool?.name||'—'):'No token data returned')
 +' · observed '+d.observed_at+'</p>'
 +'<table><tr><th>check</th><th>status</th><th>value</th><th>rule</th></tr>'+rows+'</table>'
 +'<p class=sub>Signed receipt (Ed25519) — verify offline with <code>node verify.mjs receipt.json</code>:</p><pre>'+JSON.stringify(d,null,2).replace(/</g,'&lt;')+'</pre>';
}
preset('DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263',100);
</script></body></html>`;

const send = (res, code, type, body) => { res.writeHead(code, { 'Content-Type': type, 'Access-Control-Allow-Origin': '*' }); res.end(body); };

http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x');
  if (u.pathname.startsWith('/longtail')) u.pathname = u.pathname.slice('/longtail'.length) || '/';
  try {
    if (u.pathname === '/') return send(res, 200, 'text/html', HTML);
    if (u.pathname === '/llms.txt') return send(res, 200, 'text/plain',
      `# Long-Tail Pre-Trade Check for Agents\nBefore buying a long-tail Solana token, GET /api/check?mint=<mint>&amount_usd=<usd>.\nVerdict ALLOW, DENY, or CANNOT_TELL, with per-check evidence and an Ed25519-signed receipt.\nDENY or CANNOT_TELL means do not auto-buy. This check never authorizes spend.\nMCP: POST /mcp, tool check_token {mint, amount_usd}. Data by CoinGecko (onchain via GeckoTerminal).\n`);
    if (u.pathname === '/api/pubkey') return send(res, 200, 'text/plain', PUBKEY_PEM);
    if (u.pathname === '/api/check') {
      const r = await checkToken(u.searchParams.get('mint'), u.searchParams.get('amount_usd'));
      return send(res, 200, 'application/json', JSON.stringify(r, null, 2));
    }
    if (u.pathname === '/api/new-pool-mint') {
      const d = await fetchJson(`${GT}/networks/solana/new_pools?page=1`);
      const id = d.data?.[0]?.relationships?.base_token?.data?.id || '';
      return send(res, 200, 'application/json', JSON.stringify({ mint: id.replace(/^solana_/, '') }));
    }
    if (u.pathname === '/mcp' && req.method === 'POST') {
      let raw = ''; for await (const c of req) raw += c;
      const rpc = JSON.parse(raw || '{}');
      const reply = (result) => send(res, 200, 'application/json', JSON.stringify({ jsonrpc: '2.0', id: rpc.id ?? null, result }));
      if (rpc.method === 'tools/list') return reply({ tools: [{
        name: 'check_token',
        description: 'Pre-trade evidence check for a long-tail Solana token. Returns ALLOW, DENY, or CANNOT_TELL with signed receipt. Never authorizes spend.',
        inputSchema: { type: 'object', required: ['mint'], properties: { mint: { type: 'string' }, amount_usd: { type: 'number' } } },
      }]});
      if (rpc.method === 'tools/call' && rpc.params?.name === 'check_token') {
        const r = await checkToken(rpc.params.arguments?.mint, rpc.params.arguments?.amount_usd);
        return reply({ content: [{ type: 'text', text: JSON.stringify(r) }], structuredContent: r });
      }
      if (rpc.method === 'initialize') return reply({ protocolVersion: '2024-11-05', capabilities: { tools: {} }, serverInfo: { name: 'longtail-check', version: '0.1.0' } });
      return reply({});
    }
    return send(res, 404, 'text/plain', 'not found');
  } catch (e) { return send(res, 400, 'application/json', JSON.stringify({ error: String(e.message || e) })); }
}).listen(PORT, () => console.log(`longtail-check on :${PORT}`));
