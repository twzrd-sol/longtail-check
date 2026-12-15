// Verify a receipt offline: node verify.mjs receipt.json
import fs from 'node:fs';
import crypto from 'node:crypto';
const r = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const { receipt_id, signature_ed25519_b64, signer_pubkey_pem, ...body } = r;
const canonical = JSON.stringify(body, Object.keys(body).sort());
const idOk = crypto.createHash('sha256').update(canonical).digest('hex') === receipt_id;
const sigOk = crypto.verify(null, Buffer.from(canonical), signer_pubkey_pem, Buffer.from(signature_ed25519_b64, 'base64'));
console.log({ receipt_id: idOk, signature: sigOk, verdict: r.verdict, mint: r.mint });
process.exit(idOk && sigOk ? 0 : 1);
