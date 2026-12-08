# PhishGuard — Phishing Website Detector

A defensive, cloud-hosted web app that analyzes the **text of a URL** (it never opens the site) and returns a risk level — **Low Risk / Suspicious / High Risk** — with the reasons, in English and Arabic.

Cloud Computing course project — Sphinx University.

## Run locally

```bash
python -m venv venv
venv\Scripts\activate          # Windows  (Linux/Mac: source venv/bin/activate)
pip install -r requirements.txt
python app.py                  # open http://127.0.0.1:5000
```

## Tests

```bash
python -m pytest -q
```

## Project layout

| Path | Purpose |
|---|---|
| `analyzer.py` | Analysis engine: 7 indicators, weights, thresholds |
| `app.py` | Flask backend: `POST /scan`, `GET /health` |
| `static/` | Frontend (HTML/CSS/JS, EN/AR, mobile-friendly) |
| `tests/` | pytest suite (doc test plan + indicators + API) |
| `deploy/` | Gunicorn systemd unit, Nginx config, VM setup script |

## Scoring (tunable in `analyzer.py`)

| Indicator | Points |
|---|---|
| IP address instead of domain | 4 |
| Brand name in a different domain / look-alike (`faceb00k`) | 4 |
| `@` in the URL | 3 |
| Subdomains: 2 / 3+ | 1 / 2 |
| URL length > 75 / > 120 | 1 / 2 |
| Sensitive keyword (each, max 4) | 1 |
| No HTTPS | 1 |
| 2+ hyphens, 4+ digits in host, `//` in path | 1 each |
| Punycode (`xn--`) | 2 |

**0–2 → Low Risk · 3–5 → Suspicious · 6+ → High Risk**

## Deploy on a cloud VM (Ubuntu)

1. Create an Ubuntu VM (EC2 / Azure VM / GCP). In the firewall / security group allow **22, 80, 443**.
2. SSH in, then:
   ```bash
   git clone <your-repo-url> ~/phishguard
   cd ~/phishguard
   bash deploy/setup.sh
   ```
3. Open `http://<VM_PUBLIC_IP>/`.
4. (Optional) Point a domain to the IP, set `server_name` in `deploy/nginx.conf`, then:
   `sudo apt install certbot python3-certbot-nginx && sudo certbot --nginx`

> If your VM user is not `ubuntu` (e.g. `azureuser`), change `User=` and the paths in `deploy/phishguard.service`.

## Security notes

- Defensive only: no scanning or attacking of any website.
- Input is validated (length, scheme, host format); only `http`/`https` accepted.
- URLs are analyzed in memory and never stored or logged by the app.
- Limitation: URL-only detection — a well-crafted phishing URL may look clean, and some legitimate URLs may be flagged.
