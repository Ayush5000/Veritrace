# Where to Put Your OpenAI API Key (Setup Guide)

VeriTrace-MAS supports **two easy ways** to add your OpenAI API key—plus a safe **Demo Simulation Mode** so you can explore the entire dashboard before spending a single cent.

---

## Option 1: Put it in the `.env` file (Recommended)

1. Open the project folder:
   ```
   C:\Users\ayush\.gemini\antigravity\scratch\veritrace-mas
   ```
2. Copy the template file `.env.example` and rename the copy to **`.env`** (exact name, starting with a dot).
   - On Windows PowerShell:
     ```powershell
     Copy-Item .env.example .env
     ```
3. Open `.env` in Notepad or VS Code and replace the placeholder line with your real OpenAI key:
   ```env
   OPENAI_API_KEY=sk-proj-YOUR_ACTUAL_KEY_HERE
   ```
4. Save `.env` and start (or restart) the app with `python run.py` or `start.bat`.

> **Security Tip:** `.env` is already listed in `.gitignore`, so Git will never accidentally upload your API key to GitHub.

---

## Option 2: Paste it Directly in the Web App UI

1. Start the app (`python run.py` or double-click `start.bat`).
2. Open `http://127.0.0.1:8000` in your browser.
3. Click **🔑 OpenAI Settings** in the bottom-left sidebar.
4. Paste your `sk-...` key into the **OPENAI_API_KEY** box.
5. Click **💾 Save Settings & Write .env** — the app saves it into `.env` automatically.
6. Click **🔌 Test Connection** to confirm it replies `"OK"`.
7. On **Launch Project**, **uncheck** *Demo Simulation Mode* to run real OpenAI multi-agent calls!

---

## Option 3: Windows Environment Variable (Session / System)

In PowerShell, before launching:
```powershell
$env:OPENAI_API_KEY = "sk-proj-YOUR_ACTUAL_KEY_HERE"
python run.py
```

---

## Recommended Model Tiers & Cost Estimates

VeriTrace-MAS's **Cost-Aware Dynamic Router** automatically saves money by splitting calls between cheap and strong models:

| Tier | Default Model | Input / Output ($ per 1M tokens) | Used For |
|---|---|---|---|
| **Fast** | `gpt-4o-mini` | `$0.15 / $0.60` | Requirements, Release Review, Budget-throttled fallback |
| **Balanced** | `gpt-4o-mini` | `$0.15 / $0.60` | First-pass Code & Test Generation |
| **Strong** | `gpt-4o` | `$2.50 / $10.00` | Architecture escalation, Security defects, Repair loops |

*Typical live run cost:* **~$0.01 to $0.06 USD** per project run with `DEFAULT_BUDGET_USD=1.00`.  
*Full 5-task × 4-mode CoSE-Eval benchmark (20 runs):* **~$0.25 to $0.75 USD** total.

### Using Newer OpenAI Models (Optional)
You can switch tiers inside **OpenAI Settings** or `.env` to `gpt-4.1-mini`, `gpt-4.1`, `o3-mini`, `o4-mini`, `gpt-5-mini`, or `gpt-5`. The backend automatically detects reasoning models (`o1`/`o3`/`o4`) and omits the unsupported `temperature` parameter.

---

## Where to Get an OpenAI API Key
1. Sign in at https://platform.openai.com/api-keys
2. Click **Create new secret key**, name it `VeriTrace-MAS`, and copy it immediately.
3. Ensure your OpenAI API billing account has a small credit balance (e.g., $5 is more than enough for dozens of runs and full paper experiments).
