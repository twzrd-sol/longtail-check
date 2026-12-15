# Long-Tail Pre-Trade Check for Agents

**Before an agent buys a long-tail Solana token, it checks the evidence — and gets a signed receipt of what it relied on.**

Live demo: https://intel.twzrd.xyz/longtail/

An agent (or a human) submits a Solana mint and an intended buy size. The check pulls live
CoinGecko onchain data, applies deterministic rules, and returns one of three verdicts:

- **ALLOW** — no rule fired on this evidence. Not a buy recommendation.
- **DENY** — a hard rule fired (e.g. exit liquidity under $5,000, buy > 10% of total reserve,
  brand-new thin pool, zero 24h volume). Do not auto-buy.
- **CANNOT_TELL** — evidence is missing or a warning fired. Do not auto-buy; a human or a
  deeper check decides.

Every response is a receipt: each check with its value and the exact rule that judged it, the
source URLs, an observation timestamp, a SHA-256 receipt id, and an Ed25519 signature you can
verify offline. `authorizes_spend` is always `false` — this is an evidence check, never a
spend authorization.

## Why

Agents are starting to buy long-tail tokens autonomously. The failure mode is not picking the
wrong token; it is buying a token you cannot exit — thin reserve, a pool created an hour ago,
volume that is churn, a price that already moved 80% today. Those facts are in CoinGecko's
onchain data before the trade. This tool makes an agent look at them, deterministically, and
keeps the receipt so the decision can be re-checked after the fact.

## Run it

Requires Node 20+. No dependencies, no API key required.

```bash
node server.mjs            # http://127.0.0.1:8791
```

Optional: copy `.env.example` to `.env` and set `COINGECKO_API_KEY` (Demo/Analyst) to raise
cross-price rate limits, and `PORT` to change the port.

### Agent API

```bash
curl "http://127.0.0.1:8791/api/check?mint=DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263&amount_usd=100"
```

Returns the signed receipt JSON: `verdict`, `checks[]` (name, status, value, rule), `sources`,
`observed_at`, `receipt_id`, `signature_ed25519_b64`, `signer_pubkey_pem`.

### MCP

`POST /mcp` (JSON-RPC) exposes one tool:

- `check_token { mint, amount_usd }` → the same signed receipt.

`GET /llms.txt` describes the API for agents. `GET /api/pubkey` returns the signer key.

### Verify a receipt offline

```bash
curl -s "http://127.0.0.1:8791/api/check?mint=<mint>&amount_usd=100" > receipt.json
node verify.mjs receipt.json
# { receipt_id: true, signature: true, verdict: 'DENY', mint: '…' }
```

## The rules

| Check | DENY | Warning (→ CANNOT_TELL) |
|---|---|---|
| Exit liquidity (total reserve) | < $5,000 | < $50,000 |
| Intended buy vs reserve | > 10% | > 2% |
| Top pool age | < 24h and reserve < $50,000 | < 30 days |
| 24h volume / reserve | volume = 0 | < 5% (stale) or > 300% (churn) |
| 24h price move | — | \|move\| > 50% |
| Unique traders 24h | — | < 50 |
| FDV / market cap | — | > 2x (unlock overhang) |
| CoinGecko cross-price divergence | — | > 5% vs onchain price |
| Missing token/pool data | — | CANNOT_TELL |

Thresholds are stated in every receipt, so a verdict can be audited rule by rule.

## How CoinGecko API is used

CoinGecko data is the product's only evidence source:

- **Onchain token + top pools** (`/networks/solana/tokens/{mint}?include=top_pools`, CoinGecko
  onchain via GeckoTerminal): price, total reserve (exit liquidity), 24h volume, FDV, market
  cap, pool creation time, price-change windows, and 24h transaction/trader counts drive every
  rule above.
- **Simple price cross-check** (`/simple/price?ids={coingecko_coin_id}`): when the token has a
  CoinGecko coin id, the aggregated market price is compared with the onchain pool price;
  divergence over 5% downgrades the verdict to CANNOT_TELL.
- **New pools** (`/networks/solana/new_pools`): powers the live "newest pool" demo preset, so
  judges can watch a minutes-old pool get denied in real time.

Responses are cached for 60 seconds and 429s are retried with backoff, respecting public rate
limits. Data is attributed in the UI and in every receipt: *Data by CoinGecko (onchain via
GeckoTerminal)*.

## How Solana is used

The check is Solana-native: it takes a Solana mint address, reads that token's Solana DEX pools
(reserve, age, trades, traders) from CoinGecko's onchain index, and judges whether an agent
could exit a position of the intended size. It is designed to sit in front of a Solana swap
(Jupiter, Solana Agent Kit, or any agent wallet): check first, sign the receipt, then decide.

## What was built during the hackathon

Built from scratch on 15 Dec 2026 for **Long Tail: AI Agents with CoinGecko Data**, as a new,
separate feature in the TWZRD evidence-check family (TWZRD's existing work checks agent
purchases in commerce; the long-tail token pre-trade check, its rules, MCP tool, and signed
receipt are new here). Everything in this repo — server, rules engine, UI, MCP endpoint,
receipt signing/verification — was written for this submission.

## Screenshots

![ALLOW — BONK, $100](screenshots/allow-bonk.png)
![DENY — newest Solana pool](screenshots/deny-new-pool.png)
![CANNOT_TELL — unknown mint](screenshots/cannot-tell.png)

## Limits, stated plainly

- ALLOW means "no rule fired on this evidence," not "this token is safe or will go up."
- Reserve and volume are point-in-time observations; the receipt timestamps them.
- The signer key is generated at server start for the demo; receipts verify against the key
  embedded in each receipt. A production deployment would pin a long-lived key.
- Public CoinGecko onchain endpoints are rate-limited; an Analyst key raises the ceiling.

MIT licensed.
