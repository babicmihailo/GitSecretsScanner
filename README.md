# Git Secrets Scanner

---
## Installation
**Create .env file and add:**
```text
GEMINI_API_KEY=your_api_key
```

**Windows:**

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

**Mac / Linux:**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```
---
## Usage

```bash
python scanner.py --repo <path|url> --n <commits> [--branch <branch>] [--out <file>] [--model <model>] [--batch <size>]
```

**Parameters:**

* `--repo` : Local path or Git repository URL (required)
* `--n` : Number of commits to scan (default: 10)
* `--branch` : Branch to scan (optional, defaults to default branch)
* `--out` : Output JSON file (default: prints to stdout)
* `--model` : LLM model name (default: `gemini-2.5-flash`)
* `--batch` : Number of commits per LLM batch (default: 3)

**Example:**

(For this example report.json output is provided in the repo)

```bash
python scanner.py --repo https://github.com/GitGuardian/sample_secrets --n 10 --out report.json
```
