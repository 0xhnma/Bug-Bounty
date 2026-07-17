# Bug Report: NetNet Capital — Security Assessment
# Target: app.netnet.capital | Robinhood Chain (4663)
# Date: 2026-07-18

---

## REPORT #1: CORS Misconfiguration + Missing Security Headers

---

### Summary

| Field | Value |
|-------|-------|
| **Severity** | **HIGH** 🔴 |
| **Category** | CWE-942: Permissive Cross-domain Policy / OWASP A05:2021 |
| **Program** | NetNet Capital — app.netnet.capital |
| **Date** | 2026-07-18 |

---

### Description

The server at `app.netnet.capital` responds with `access-control-allow-origin: *` on **all** responses — HTML pages, JavaScript bundles (567KB), CSS, and all static assets. No `Content-Security-Policy` header is present.

This is not a theoretical issue — the full 567KB JavaScript bundle containing all contract addresses, RPC endpoints, environment variables, and internal architecture is fetchable from any origin. A malicious website can:
1. Fetch and analyze the full application source code
2. Embed the real NetNet app in an invisible iframe
3. Read responses cross-origin
4. Amplify any XSS vector (if discovered) to full compromise

**Code Location:** Vercel deployment — headers set at edge/CDN level.

---

### Reproduction Steps

**Prerequisites:** None — accessible from any browser.

**Steps:**

1. **CORS verification:**
```bash
curl -sI -H "Origin: https://evil-phishing.com" \
  "https://app.netnet.capital/assets/index-CNYNIka5.js"
```
Observe: `access-control-allow-origin: *` in response headers. The 567KB JS bundle is returned.

2. **Clickjacking verification:**
```html
<!DOCTYPE html>
<html><body>
<iframe src="https://app.netnet.capital/" width="800" height="600"></iframe>
</body></html>
```
Observe: Full NetNet app renders inside the iframe — no framing protection.

3. **Missing security headers:**
```bash
curl -sI "https://app.netnet.capital/" | grep -iE \
  "(content-security|x-frame|x-content|referrer-policy|permissions)"
```
Observe: No output — none of these headers are present.

---

### Proof of Concept

**Cross-Origin Data Exfiltration Attack:**
```
attacker.com
    → fetch('https://app.netnet.capital/assets/index-CNYNIka5.js')
        → Server responds with access-control-allow-origin: *
        → Attacker gets full source code, all contract addresses, RPC URLs
    → Embed <iframe src="https://app.netnet.capital/">
        → No X-Frame-Options blocks it
        → Overlay transparent "Connect" button
        → User connects wallet → attacker intercepts
```

**Impact Chain:**
```
CORS: * → full source code exfil
    → No CSP → XSS amplification (if XSS found)
    → No X-Frame-Options → clickjacking wallet connection
        → User signs malicious transaction
            → Funds drained
```

### Affected Endpoints
- `GET /` — HTML page, CORS: *
- `GET /assets/index-CNYNIka5.js` — 567KB JS bundle, CORS: *
- `GET /assets/index-BweIiAkS.css` — CSS, CORS: *
- All static assets under `/assets/`

---

### Impact

**Direct Impact:**
- Any website can fetch and analyze the full NetNet application source code
- Attackers can embed the real app, making phishing indistinguishable from the real thing
- Combined with clickjacking, users can be tricked into connecting wallets

**Cascading Impact:**
- No CSP means any discovered XSS is trivially exploitable
- Full architecture exposure accelerates smart contract exploitation research
- Testnet RPC URL exposed in bundle → potential testnet attack surface

**Severity Justification:**

| Criterion | Assessment |
|-----------|-----------|
| Likelihood | **HIGH** — trivial to exploit, no authentication needed |
| Impact | **HIGH** — enables phishing, clickjacking, source code analysis |
| Funds at risk | Indirect — enables social engineering that leads to wallet compromise |

---

### Mitigation Recommendations

**Option A: Restrictive CORS (Preferred)**
```
Access-Control-Allow-Origin: https://app.netnet.capital
```

**Option B: Add Security Headers**
```
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src https://rpc.mainnet.chain.robinhood.com
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()
```

**Additional Hardening:**
- Add `.well-known/security.txt` with vulnerability disclosure contact
- Consider using nonce-based CSP for inline scripts
- Remove testnet RPC URLs from production bundle

---

## REPORT #2: USDG Proxy Upgradeability (Centralization Risk)

---

### Summary

| Field | Value |
|-------|-------|
| **Severity** | **MEDIUM** 🟡 |
| **Category** | CWE-829: Inclusion of Functionality from Untrusted Control Sphere |
| **Program** | NetNet Capital — USDG Token |
| **Contract** | `0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168` |
| **Date** | 2026-07-18 |

---

### Description

The `USDG` stablecoin — the protocol's base asset — is deployed as an `ERC1967Proxy` (verified: v0.8.29). This is an upgradeable proxy pattern where the implementation contract can be swapped by the proxy admin at any time.

USDG is the backbone of the entire protocol:
- All reserves are denominated in USDG
- Bond subscriptions use USDG
- Buyback program pays out in USDG
- Dividend distributions are backed by USDG reserves
- NAV is calculated in USDG

If the proxy admin key is compromised (or acts maliciously), the implementation can be upgraded to one that:
- Mints unlimited USDG to the attacker
- Freezes all USDG transfers
- Redirects all USDG to a different address

**Code Location:** Deployed at `0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168` — ERC1967Proxy pattern.

---

### Impact Chain

```
Proxy Admin (single key?)
    → upgradeTo(newImplementation)
        → newImplementation.mint(attacker, unlimited)
            → Drain all protocol reserves
                → All NET becomes worthless
```

### Severity Justification

| Criterion | Assessment |
|-----------|-----------|
| Likelihood | **MEDIUM** — requires proxy admin compromise |
| Impact | **CRITICAL** — would destroy the protocol |
| Funds at risk | All USDG reserves (~$55,562) + protocol TVL |

---

### Mitigation Recommendations

**Option A: Timelock + Multi-sig (Preferred)**
- Add a 48-hour timelock to all proxy upgrades
- Implement 3/5 Gnosis Safe as proxy admin
- Emit events on upgrade proposals

**Option B: Immutable Deployment**
- If upgradeability is not essential, deploy USDG as a non-proxy contract
- The protocol's other contracts are already immutable (Wired pattern)

---

## REPORT #3: Guardian Add-Only Key (Centralization Risk)

---

### Summary

| Field | Value |
|-------|-------|
| **Severity** | **MEDIUM** 🟡 |
| **Category** | CWE-287: Improper Authentication / Centralization Risk |
| **Program** | NetNet Capital — NET Token |
| **Contract** | `0xCA9c78Dd337A67F6e0077F65F5E9218719d30eDf` |
| **Date** | 2026-07-18 |

---

### Description

The `NET` token contract has a `guardian` address (`0x3Bb7A23316f82C0e984fA2E784846d8928a35f42`) with an ADD-ONLY key (Q7) that can:
- **Instantly** add AMM pairs to the tax mapping (`isTaxedPair`)
- Queue permanent tax exemptions with a delay (`exemptQueuedAt`)

Critical design flaw: **there is no removal path.** Once a pair is added to the tax mapping, it can never be removed. The code explicitly states: "No removal path exists."

If the guardian key is compromised:
1. Attacker adds their own malicious Uniswap pair to `isTaxedPair`
2. NET trades through that pair are now taxed at 5%
3. The pair can never be removed — permanent damage
4. Alternatively, attacker queues a permanent exemption for their address

**Code Location:**
```solidity
// NET.sol — guardian functions
function addTaxedPair(uint256 factoryId, address pair) external {
    if (msg.sender != guardian) revert NotGuardian();
    // ... validates factory, adds to isTaxedPair
    // NO REMOVAL PATH EXISTS
}

function queueExempt(address account) external {
    if (msg.sender != guardian) revert NotGuardian();
    // ... queues exemption with delay
}
```

---

### Impact Chain

```
Guardian key compromised
    → addTaxedPair(attackerPair)
        → Permanent — no removal path
    → OR queueExempt(attacker)
        → Tax exemption after delay
            → Attacker trades NET tax-free
```

### Severity Justification

| Criterion | Assessment |
|-----------|-----------|
| Likelihood | **MEDIUM** — requires guardian key compromise |
| Impact | **HIGH** — permanent tax mapping corruption |
| Funds at risk | 5% of all trades through the malicious pair |

---

### Mitigation Recommendations

**Option A: Multi-sig + Timelock (Preferred)**
- Replace single guardian address with a 3/5 Gnosis Safe
- Add 24-hour timelock to all pair additions
- Add a `removeTaxedPair()` function with same or stricter constraints

**Option B: Add Removal Path**
```solidity
function removeTaxedPair(address pair) external {
    if (msg.sender != guardian) revert NotGuardian();
    if (!isTaxedPair[pair]) revert NotANetPool();
    isTaxedPair[pair] = false;
    emit TaxedPairRemoved(pair);
}
```

---

## REPORT #4: Clickjacking (Wallet Connection Theft)

---

### Summary

| Field | Value |
|-------|-------|
| **Severity** | **MEDIUM** 🟡 |
| **Category** | CWE-1021: Improper Restriction of Rendered UI Layers |
| **Program** | NetNet Capital — app.netnet.capital |
| **Date** | 2026-07-18 |

---

### Description

The application lacks ALL anti-framing protections:
- No `X-Frame-Options` header
- No `frame-ancestors` CSP directive

The entire app — including the "Connect account" button, Bond Desk, and Buyback Program — can be embedded in an invisible iframe on a malicious website. An attacker can overlay transparent elements to trick users into:

1. Connecting their wallet (the "Connect account" button is a prominent target)
2. Signing malicious transactions
3. Subscribing to bonds with attacker-controlled parameters

---

### Reproduction

```html
<!-- clickjack_poc.html -->
<!DOCTYPE html>
<html>
<head><title>Free NET Airdrop!</title></head>
<body>
<h1>Claim Your Free NET Tokens!</h1>
<p>Click "Connect" below to claim:</p>
<!-- Real NetNet app in transparent iframe -->
<iframe src="https://app.netnet.capital/" 
        width="100%" height="900" 
        style="opacity:0.1; position:absolute; top:0; left:0; z-index:999;">
</iframe>
<!-- Fake "Connect" button overlaid -->
<button style="position:absolute; top:200px; left:100px; z-index:1000;">
  Claim Free NET!
</button>
</body>
</html>
```

---

### Mitigation

```
X-Frame-Options: DENY
```
OR
```
Content-Security-Policy: frame-ancestors 'none'
```

---

## REPORT #5: JavaScript Bundle Information Disclosure

---

### Summary

| Field | Value |
|-------|-------|
| **Severity** | **LOW** 🟢 |
| **Category** | CWE-200: Exposure of Sensitive Information |
| **Program** | NetNet Capital — app.netnet.capital |
| **Date** | 2026-07-18 |

---

### Description

The 567KB JavaScript bundle (`/assets/index-CNYNIka5.js`) exposes internal configuration:

**Environment Variables:**
- `VITE_NETNET_MODE` — application mode
- `VITE_NET_RPC_URL` — RPC endpoint
- `VITE_NET_CHAIN_ID` — chain ID (4663)
- `VITE_NET_ADDRESSES` — all contract addresses

**Both mainnet AND testnet RPC URLs:**
- `https://rpc.mainnet.chain.robinhood.com`
- `https://rpc.testnet.chain.robinhood.com`

**All 11 contract addresses with labels:**
- NET, sNET, USDG, Staking, Distributor, GenesisBond, etc.

---

### Impact
- Accelerates attacker reconnaissance — no need to reverse-engineer
- Testnet RPC exposed → potential testnet attack surface
- Contract addresses + labels → faster exploit development

---

### Mitigation

- Remove testnet configs from production build
- Proxy RPC calls through backend instead of exposing in client
- Tree-shake unused env vars

---

## REPORT #6: Missing Security Headers

---

### Summary

| Field | Value |
|-------|-------|
| **Severity** | **LOW** 🟢 |
| **Category** | CWE-693: Protection Mechanism Failure |
| **Program** | NetNet Capital — app.netnet.capital |
| **Date** | 2026-07-18 |

---

### Missing Headers

| Header | Status | Risk |
|--------|--------|------|
| `Content-Security-Policy` | ❌ Missing | High — no script/asset restrictions |
| `X-Frame-Options` | ❌ Missing | Medium — clickjacking |
| `X-Content-Type-Options` | ❌ Missing | Low — MIME sniffing |
| `Referrer-Policy` | ❌ Missing | Low — URL leakage |
| `Permissions-Policy` | ❌ Missing | Low — API abuse |
| `.well-known/security.txt` | ❌ Missing | Info — no disclosure policy |

**Present headers (good):**
- `Strict-Transport-Security: max-age=63072000` ✅
- `Cache-Control: public, max-age=0, must-revalidate` ✅

---

## COMPLETE FINDINGS INDEX

| # | Finding | Severity | Layer | Contract/URL |
|---|---------|----------|-------|--------------|
| R1 | CORS `*` + No CSP | **HIGH** 🔴 | Web | app.netnet.capital |
| R2 | USDG Proxy Upgradeable | **MEDIUM** 🟡 | Contract | `0x5fc5...` |
| R3 | Guardian Add-Only Key | **MEDIUM** 🟡 | Contract | `0xCA9c...` |
| R4 | Clickjacking | **MEDIUM** 🟡 | Web | app.netnet.capital |
| R5 | JS Bundle Info Disclosure | **LOW** 🟢 | Web | `/assets/index-CNYNIka5.js` |
| R6 | Missing Security Headers | **LOW** 🟢 | Web | app.netnet.capital |

---

## POSITIVE FINDINGS ✅

| Area | Status |
|------|--------|
| Contract verification | ✅ All 11 contracts verified on Blockscout |
| Solidity version | ✅ v0.8.30 (latest) |
| No hardcoded secrets | ✅ No private keys, API keys, or mnemonics in JS |
| Wired pattern | ✅ One-time initialization, immutable after wiring |
| RFV hard cap | ✅ Distributor D2 — prevents over-minting |
| Oracle fail-closed | ✅ InverseBond — stale oracle → no settlement |
| HSTS | ✅ max-age=63072000 |
| No .env/.git exposure | ✅ 404 on all sensitive paths |
| NatSpec comments | ✅ Extensive code documentation |
| Safe math | ✅ Solidity 0.8.x built-in overflow checks |

---

## REFERENCES

- [Robinhood Chain Blockscout](https://robinhoodchain.blockscout.com/)
- [NET Token Contract](https://robinhoodchain.blockscout.com/address/0xCA9c78Dd337A67F6e0077F65F5E9218719d30eDf)
- [USDG Proxy Contract](https://robinhoodchain.blockscout.com/address/0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168)
- [CWE-942: Permissive Cross-domain Policy](https://cwe.mitre.org/data/definitions/942.html)
- [CWE-1021: Improper Restriction of Rendered UI Layers](https://cwe.mitre.org/data/definitions/1021.html)
- [OWASP A05:2021 — Security Misconfiguration](https://owasp.org/Top10/A05_2021-Security_Misconfiguration/)