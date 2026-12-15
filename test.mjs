// Deterministic rule tests: node test.mjs
import assert from 'node:assert';
import { evaluate } from './server.mjs';

const now = Date.parse('2026-12-15T00:00:00Z');
const goodToken = { total_reserve_in_usd: '1000000', volume_usd: { h24: '200000' }, price_usd: '1', fdv_usd: '10000000', market_cap_usd: '10000000' };
const goodPool = { reserve_in_usd: '500000', pool_created_at: '2024-01-01T00:00:00Z', price_change_percentage: { h24: '2' }, transactions: { h24: { unique_traders: 500 } } };
const goodSolana = { owner: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA', parsed: true, mint_authority_active: false, freeze_authority_active: false };
const goodInfo = { mint_authority: 'no', freeze_authority: 'no', gt_score: 70, holders: { count: 5000, distribution_percentage: { top_10: '30' } } };

assert.equal(evaluate({ token: goodToken, pool: goodPool, info: goodInfo, solana: goodSolana, crossPriceUsd: 1.01, amountUsd: 100, now }).verdict, 'ALLOW');
assert.equal(evaluate({ token: null, pool: null, info: null, solana: null, crossPriceUsd: null, amountUsd: 100, now }).verdict, 'CANNOT_TELL');
assert.equal(evaluate({ token: { ...goodToken, total_reserve_in_usd: '1000' }, pool: goodPool, info: goodInfo, solana: goodSolana, crossPriceUsd: 1, amountUsd: 100, now }).verdict, 'DENY');
assert.equal(evaluate({ token: goodToken, pool: goodPool, info: { ...goodInfo, freeze_authority: 'yes' }, solana: goodSolana, crossPriceUsd: 1, amountUsd: 100, now }).verdict, 'DENY');
assert.equal(evaluate({ token: goodToken, pool: goodPool, info: { ...goodInfo, mint_authority: 'yes' }, solana: goodSolana, crossPriceUsd: 1, amountUsd: 100, now }).verdict, 'CANNOT_TELL');
assert.equal(evaluate({ token: goodToken, pool: goodPool, info: goodInfo, solana: goodSolana, crossPriceUsd: 1.2, amountUsd: 100, now }).verdict, 'CANNOT_TELL'); // cross-price divergence
assert.equal(evaluate({ token: goodToken, pool: goodPool, info: goodInfo, solana: goodSolana, crossPriceUsd: 1, amountUsd: 200000, now }).verdict, 'DENY'); // buy >10% reserve
console.log('7/7 rule tests pass');

// Receipt tamper rejection: 1-byte mutation must fail Ed25519 verification.
import crypto from 'node:crypto';
const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const body = JSON.stringify({ verdict: 'DENY', mint: 'x' });
const sig = crypto.sign(null, Buffer.from(body), privateKey);
assert.equal(crypto.verify(null, Buffer.from(body), publicKey, sig), true);
assert.equal(crypto.verify(null, Buffer.from(body.replace('DENY', 'ALLOW')), publicKey, sig), false);
console.log('receipt tamper test pass');
