# IOC Enrichment

Streamlit app that takes an IP, domain, or file hash, queries three threat
intel APIs in parallel, aggregates a threat score/verdict, and generates a
3-sentence SOC-analyst summary via LLM.

## How it works

- **Detection**: regex-based — IPv4 pattern, 32/40/64-char hex for
  MD5/SHA1/SHA256, dotted-label pattern for domains.
- **Sources queried** (via `concurrent.futures.ThreadPoolExecutor`, one API
  skipped if it doesn't apply to the IOC type):
  - AbuseIPDB — IPs only
  - AlienVault OTX — IPs, domains, hashes
  - VirusTotal — IPs, domains, hashes
- **Scoring rule** (see `ioc_utils.score_ioc`): each source normalizes to a
  0-100 score (AbuseIPDB's own confidence score; OTX's pulse count * 10,
  capped at 100; VirusTotal's malicious+suspicious engine ratio). The final
  score is the average of whichever sources responded successfully.
  Verdict: **< 20 Clean, 20-60 Suspicious, > 60 Malicious**.
- **AI summary**: sends the aggregated JSON to the HuggingFace Inference API
  (free tier). If that fails or `HF_API_TOKEN` isn't set, it automatically
  falls back to a local Ollama instance (`llama3` model at
  `localhost:11434`). If both fail, shows a plain "summary unavailable"
  message instead of crashing.

## Files

| File | Purpose |
|---|---|
| `app.py` | Streamlit UI and orchestration |
| `ioc_utils.py` | IOC detection, API calls, scoring |
| `llm_summary.py` | HF Inference call + Ollama fallback |
| `.env.example` | Placeholder for required API keys |
| `requirements.txt` | Python dependencies |
| `tests.txt` | Manual checklist to verify the app works |

## Setup

1. `pip install -r requirements.txt`
2. Copy `.env.example` to `.env` and fill in real keys:
   - `ABUSEIPDB_API_KEY` — https://www.abuseipdb.com/account/api (free, 1,000/day)
   - `OTX_API_KEY` — https://otx.alienvault.com/api (free, 10,000/hour)
   - `VIRUSTOTAL_API_KEY` — https://www.virustotal.com/gui/my-apikey (free, 500/day)
   - `HF_API_TOKEN` — https://huggingface.co/settings/tokens (free tier)
3. (Optional) Install [Ollama](https://ollama.com) and pull `llama3` locally
   if you want the fallback LLM to work without an HF token.

## Run

```
streamlit run app.py
```

If any required key is missing from `.env`, the app shows an error in the
UI naming the missing variable(s) rather than crashing.

## Notes

Portfolio/demo project — not hardened for production SOC use. No API keys
are committed; only `.env.example` placeholders are in this repo.
