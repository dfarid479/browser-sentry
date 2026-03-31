# Browser Sentry

A Manifest V3 Chrome/Edge extension for security professionals that combines two capabilities in one popup:

- **Secrets Scanner** — real-time detection of hardcoded API keys, tokens, and credentials across DOM text, inline scripts, web storage, and external scripts
- **Extension Auditor** — permission risk scoring for all installed browser extensions with MITRE ATT&CK context

![Chrome](https://img.shields.io/badge/Chrome-MV3-blue) ![Edge](https://img.shields.io/badge/Edge-MV3-blue) ![License](https://img.shields.io/badge/license-MIT-green)

---

## Features

### Secrets Scanner
- 60+ regex patterns covering AWS, GCP, Azure, GitHub, GitLab, Stripe, Slack, Discord, SendGrid, Twilio, npm, OpenAI, Anthropic, HashiCorp Vault, Firebase, Shopify, Square, PayPal, Datadog, PagerDuty, JWT, private keys, database connection strings, and more
- Shannon entropy scoring catches high-entropy tokens that don't match a named pattern
- Scans four surfaces: DOM text nodes, inline `<script>` blocks, `localStorage`/`sessionStorage`, and external scripts (fetched via service worker to bypass CORS)
- MutationObserver re-scans on SPA route transitions
- False-positive suppression via global, per-domain, and per-pattern allow-lists
- Secrets are masked in the UI — only first/last 4 characters shown

### Extension Auditor
- Scores every installed extension against a permission risk rubric
- Individual scores for dangerous permissions (`nativeMessaging`, `debugger`, `proxy`, `webRequest`, `clipboardRead`, etc.)
- Compound risk bonuses for dangerous permission combinations
- Staleness penalty (no update in 12+ months), MV2 penalty, anonymous publisher penalty
- Risk tiers: **CRITICAL** (60+) / **HIGH** (36+) / **MEDIUM** (16+) / **LOW**

---

## Installation

No build step required — plain JavaScript, no bundler.

1. Clone or download this repository
2. Open `chrome://extensions/` (or `edge://extensions/`)
3. Enable **Developer mode**
4. Click **Load unpacked** and select the repository folder
5. Pin the extension from the puzzle-piece menu

> To scan `file://` pages: go to Extension Details → enable **Allow access to file URLs**

---

## Usage

Click the shield icon in the toolbar. The popup opens with two tabs:

**Secrets tab** — automatically scans the active page on open. Shows severity badge, pattern name, masked value, source type, and hostname for each finding.

**Extensions tab** — click **Scan** to audit all installed extensions. Each card shows the risk score, tier, dangerous permissions, and days since last update. Click a card to expand full details.

Settings (⚙) let you toggle individual scan surfaces, adjust the entropy threshold, and whitelist domains.

---

## Pattern Coverage

| Category | Patterns |
|---|---|
| AWS | Access Key ID, Secret Key, Session Token, MWS Key |
| GCP | API Key, Service Account, OAuth Client |
| Azure | Client Secret, Storage Key |
| GitHub | PAT Classic, Fine-Grained PAT, OAuth, App Token, Legacy |
| GitLab | PAT, Runner Token |
| Stripe | Secret Key, Restricted Key, Publishable Key |
| Slack | Bot Token, User Token, Webhook, App Token |
| Discord | Bot Token, Webhook |
| Communication | SendGrid, Mailgun, Mailchimp, Twilio |
| Infrastructure | npm, Heroku, Terraform Cloud, HashiCorp Vault |
| Cloud/SaaS | Firebase, Shopify, Square, PayPal/Braintree |
| AI | OpenAI, Anthropic |
| Monitoring | Datadog, PagerDuty |
| Auth | JWT, JWT Secret, Google OAuth Token |
| Credentials | Private Keys (RSA/EC/OpenSSH/PGP/PKCS8), DB Connection Strings, Credentials in URL |
| Generic | High-entropy string detection, Generic secret assignment |

---

## Project Structure

```
browser-sentry/
├── manifest.json
├── background/
│   ├── service-worker.js      # Message router, badge, tab lifecycle
│   └── extension-auditor.js   # Permission risk scoring
├── content/
│   ├── entropy.js             # Shannon entropy scorer
│   ├── patterns.js            # Pattern loader + matcher
│   └── scanner.js             # 4-surface page scanner + MutationObserver
├── lib/
│   ├── constants.js           # Shared enums (MsgType, Severity, etc.)
│   ├── storage.js             # chrome.storage.local wrappers
│   └── utils.js               # maskSecret, hostnameFromUrl, etc.
├── data/
│   ├── patterns.json          # 60+ secret detection patterns
│   ├── permission-risks.json  # Extension permission risk scores
│   └── known-safe-patterns.json  # False-positive suppression lists
├── popup/
│   ├── popup.html
│   ├── popup.css
│   └── popup.js
├── options/
│   ├── options.html
│   └── options.js
├── icons/
└── tests/
    ├── test-page.html         # Local test page with 25+ fake secrets
    └── unit/
        ├── test-patterns.js   # 59 pattern unit tests (node)
        └── test-entropy.js    # Entropy function tests
```

---

## Running Tests

```bash
node tests/unit/test-patterns.js
node tests/unit/test-entropy.js
```

To test the full extension end-to-end:

```bash
python3 -m http.server 8765 --directory tests/
# Navigate to http://localhost:8765/test-page.html
# Open the extension popup — should show 25 findings
```

---

## MITRE ATT&CK

Findings are tagged with relevant ATT&CK techniques:

- `T1552.001` — Credentials in Files
- `T1552.004` — Private Keys
- `T1528` — Steal Application Access Token

---

## License

MIT
