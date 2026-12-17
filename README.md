# VeilLink

**Get paid on BNB Chain without publishing your salary.**

Private payment links, payroll batches and selective-disclosure receipts built
for the **BNB Privacy Hackathon — AnomaPay track ($10,000)**, 15 Dec 2026 to
15 Jan 2027 on HackQuest.

## The problem
A freelancer in Ilorin, a creator in Lagos, a remote team anywhere: the moment
a client pays in USDT on a public chain, anyone can see who paid, how much,
and the full history of both wallets. Salary privacy is not a luxury feature.
It is the reason normal people refuse on-chain pay.

## What VeilLink does
1. **Private invoice links.** Turn an AnomaPay pay address into a shareable
   invoice link. The memo is hashed, never carried in clear. Pay-address
   checksum validation catches copy errors before money moves.
2. **Privacy audit.** An interactive score (public transfer 28/100 "Exposed"
   vs shielded 92/100 "Strong") that flags the habits that re-identify you
   even when you shield: address reuse, public memos, posting links socially,
   timing correlation. This is the "privacy made easy to understand" layer
   the AnomaPay track asks for.
3. **Private payroll batches.** CSV in, one private link per person out.
   No employee can see another's salary. Bad rows are reported, never dropped.
4. **Selective disclosure.** Reveal memo + salt to one auditor; they verify
   it against the public commitment. Everyone else learns nothing. Privacy
   with accountability, not privacy versus accountability.

## Run it
```bash
npm test        # 15 tests, dependency-free core + browser parity
npm run demo    # end-to-end terminal demo
npm run serve   # web app at http://localhost:4173
```

## AnomaPay integration
`src/anomapay-adapter.js` is the only SDK touchpoint, written against
https://docs.anoma.net/getting-started and
https://docs.anoma.net/build-simple-app (`@anomaorg/anoma-app-sdk@2.0.1`):
`initWasm`, `createUserKeyring`, `getPayAddressFromKeyring`,
`isValidPayAddress`, indexer key registration, then the live flow
(mint via Permit2, shielded transfer, indexer fetch + decrypt, burn).
The core logic and tests run offline so judges can verify everything
without a funded wallet.

Live identity proof (free, no funds moved):
```bash
npm install
node scripts/proof-identity.mjs   # writes docs/PROOF-identity.json
```
The script creates a real keyring, validates the pay address, registers
discovery keys with the indexer, and keeps the serialized keyring in
`~/.veillink/keyring.json` (0600, outside the repo). Per Anoma docs,
`allSupportedChains` covers Base mainnet, Ethereum mainnet, Ethereum
Sepolia and BSC, with no BSC testnet, and backend/indexer access lists
Heliax credentials as a prerequisite. A shielded transfer therefore
needs a funded ERC-20 wallet (Sepolia for a free proof) and is never run
with mainnet funds in this build.
Demo addresses in the offline build have the correct 135-byte AnomaPay
shape and CRC32 checksum and are labelled demo only. They cannot
receive funds.

## Security notes
- Private keys never enter a payment link, log, or server.
- A serialized AnomaPay keyring contains private keys: secure, user-controlled
  storage only.
- Testnet/demo only in this build. No real funds, no custody.

## Structure
- `src/core.js` — pay-address validation, invoices, disclosure, audit, payroll
- `src/anomapay-adapter.js` — AnomaPay SDK layer
- `src/demo.js` — terminal demo
- `public/index.html` — web app (invoice, audit, payroll, disclosure, recipient view)
- `public/core.js` — browser port of the core, parity-tested against `src/core.js`
- `test/` — 15 tests (core edge cases + browser/Node parity)
- `docs/` — architecture, winning strategy, pitch drafts, registration
