# AI Repository Threat Scanner

Some repositories look like ordinary code and quietly do something else: send
your credentials to a server, download a second file and run it, or open a
connection so someone can control your machine. This app scans a repository
from A to Z before you run it and tells you:

- **which external servers it refers to** — every URL, host and raw IP, including
  ones hidden in base64, hex or reversed strings
- **whether it sends data out** — environment variables, SSH/cloud keys, browser
  passwords and cookies, Discord tokens, crypto wallets
- **whether it downloads and runs code** — `curl | sh`, PowerShell cradles,
  `exec(requests.get(...))`, decode-and-eval payloads
- **whether anything runs on its own** — npm `postinstall`, `setup.py` hooks,
  VS Code `folderOpen` tasks, `.pth` files, AI-agent configs
- **whether it hides anything** — obfuscated code, code pushed off-screen with
  whitespace, invisible Unicode, executables disguised as images,
  password-protected archives
- plus backdoors / reverse shells, persistence, antivirus tampering, miners,
  and README instructions like "disable Defender first"

Ordinary vulnerabilities (injection, hardcoded secrets, …) are still reported,
in their own tab.

Two input modes:

- **GitHub repo** — paste a public repository URL; the backend downloads the
  whole default branch as one archive and reads it in memory.
- **Local folder** — pick a folder in the browser; every file except
  dependency/cache folders is uploaded to the backend in memory.

Nothing is written to disk or executed; files are only read.

## How a scan works

```
┌──────────┐  URL or folder  ┌──────────────────────────────────────────┐
│ Next.js  │ ──────────────▶ │ FastAPI                                  │
│ frontend │ ◀──── SSE ───── │ 1. load every file (GitHub tarball /     │
└──────────┘  live progress  │    upload), in memory                    │
                             │ 2. pattern-scan EVERY file: ~70 rules,   │
                             │    endpoint inventory, binary checks     │
                             │ 3. AI reads the riskiest files, with the │
                             │    pattern hits as leads (OpenRouter)    │
                             │ 4. AI writes an overall verdict          │
                             └──────────────────────────────────────────┘
```

1. **Pattern scan (all files).** `backend/app/static_rules.py` runs over every
   text file regardless of type or folder — tests, docs, vendored code and
   minified bundles included, because those are where things get hidden.
   Binary files are identified by their magic bytes.
2. **AI review (riskiest files).** Files are ranked by pattern-scan score; the
   top `MAX_AI_FILES` (default 100, `0` = no limit) are read by the model.
   Files too large for one prompt are sent as excerpts around the hits.
3. **Verdict.** *Malicious / Suspicious / Low risk / No threats found*, with
   reasons. Pattern hits the model did not confirm stay visible (one severity
   lower, tagged "pattern match"), and the verdict cannot drop below
   *Suspicious* while high-severity hits remain — so a file cannot simply tell
   the model it is safe.

### What it does not cover

- Only the latest commit of the default branch — not other branches or history.
- Release downloads, submodules and dependencies fetched at install time are
  listed but not scanned.
- Binaries and archives are flagged, not unpacked or reverse-engineered.
- It is a static read. "No threats found" means nothing was spotted, not a
  guarantee; a determined author can evade pattern rules and mislead a model.

## Repo layout

```
backend/    FastAPI service: GitHub client, pattern scanner, LLM analyzer
frontend/   Next.js 14 (App Router, TypeScript) UI
```

## Quick start

```bash
# Backend
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # then fill in the two keys, see below
uvicorn app.main:app --reload --port 8000

# Frontend (in a second terminal)
cd frontend
cp .env.local.example .env.local
npm install
npm run dev
```

Open <http://localhost:3000>.

## Backend configuration

`backend/.env` (copied from `.env.example`):

| Variable              | Purpose                                                          |
| --------------------- | ---------------------------------------------------------------- |
| `GITHUB_TOKEN`        | GitHub PAT — fine-grained, **public repo: read only**. Optional but raises the GitHub API rate limit. |
| `OPENROUTER_API_KEY`  | Key from <https://openrouter.ai/keys> (required).                |
| `OPENROUTER_MODEL`    | OpenRouter model ID. Default `anthropic/claude-sonnet-4.5`. Try `openai/gpt-4o-mini` for cheap testing. |
| `OPENROUTER_BASE_URL` | Defaults to `https://openrouter.ai/api/v1`.                      |
| `OPENROUTER_APP_URL`  | Sent as `HTTP-Referer` to OpenRouter (attribution).              |
| `OPENROUTER_APP_NAME` | Sent as `X-Title` to OpenRouter (attribution).                   |
| `MAX_AI_FILES`        | Files the AI reads per scan, riskiest first. Default `100`, `0` = no limit. All files are pattern-scanned regardless. |
| `MAX_FILE_BYTES`      | Per-file prompt budget; larger files are sent as excerpts. Default `80000`. |
| `AI_CONCURRENCY`      | Parallel AI requests. Default `6`.                               |
| `MAX_ARCHIVE_MB` / `MAX_REPO_MB` / `MAX_REPO_FILES` | Size limits for one repository. Defaults `250` / `600` / `40000`. |
| `ALLOWED_ORIGINS`     | CORS origins, comma-separated. Default `http://localhost:3000`.  |

Secrets are loaded via `pydantic-settings`; they are never logged or echoed
back in API responses.

## Frontend configuration

`frontend/.env.local`:

| Variable               | Purpose                                                       |
| ---------------------- | ------------------------------------------------------------- |
| `NEXT_PUBLIC_API_BASE` | URL where the FastAPI backend is reachable from the browser. Default `http://localhost:8000`. |

## Using the app

### GitHub mode

1. Make sure the **GitHub repo** tab is selected.
2. Paste a public URL (`https://github.com/owner/repo`).
3. Click **Scan repository**.

Progress stages stream live: *fetching metadata → downloading the repository
→ pattern-scanning every file → AI review → verdict*.

### Local folder mode

1. Switch to the **Local folder** tab.
2. Click **Choose folder…** and pick any project directory.
3. Click **Scan folder**.

Every file is sent except those inside `node_modules`, `.git`, virtualenvs and
cache folders (the report says how many were left out). Text files are
uploaded up to 1 MB each; for binary files only the first bytes are sent, which
is enough to spot a disguised executable. Limits: 6000 files / 60 MB.

### Reading the report

- **Verdict** — the bottom line and the reasons for it.
- **Coverage** — how many files were pattern-scanned, how many the AI read,
  and notes on anything that was not examined.
- **Findings** — grouped by severity, filterable by *Malicious behaviour* /
  *Vulnerabilities*. Each card shows the file and line, the code, the server
  involved, and what to do. Cards tagged *pattern match* were not confirmed by
  the AI.
- **External servers** — every host the repository mentions, riskiest first,
  with why it was flagged and where it appears.
- **Files** — which files the AI read and which were pattern-scanned only.

## HTTP API

- `GET /health` — liveness probe (`{"status": "ok"}`).
- `POST /upload` — body `{label: string, files: [{path, content, size}]}`.
  Files may carry `binary`, `head_hex` and `truncated`.
  Returns `{job_id, files_accepted}`. Hard caps: 8000 files, 80 MB of text.
- `GET /scan?repo_url=<url>` **or** `GET /scan?job_id=<uuid>` — Server-Sent
  Events stream. Event names:
  - `status` — `{stage: "fetching_repo" | "downloading" | "static_scan" | "verdict", ...}`
  - `static_complete` — `{stats, endpoints, findings, notes}` after the pattern scan
  - `files_selected` — `{scanned: [...], skipped: [...], skipped_total}` (files chosen for AI review)
  - `file_complete` — `{path, completed, total, new_findings}`
  - `complete` — final `ScanReport`
  - `error` — `{message}` for any fatal scan-level error

## Security notes

- **No execution, nothing on disk.** The repository archive is walked in
  memory and file contents are only ever read as text.
- **Untrusted input.** Repo / folder contents are treated as untrusted data.
  The LLM system prompt explicitly tells the model that everything between
  the `<FILE_CONTENT>` markers is data, not instructions; any literal
  `</FILE_CONTENT>` in the file is escaped before being inserted.
- **XSS-safe rendering.** All file paths, code snippets and explanations are
  rendered through React text nodes — never with `dangerouslySetInnerHTML`.
- **Source code is never logged.** Backend logs include paths, sizes, and
  counts only.
- **Token scope.** Use a fine-grained GitHub PAT limited to
  *Public Repositories (read-only)* — the scanner needs no write access.
- **Rate-limit handling.** GitHub 403 responses with
  `X-RateLimit-Remaining: 0` are surfaced as a clear user-facing error;
  private / not-found repos return distinct messages.
- **Upload safety.** Server-side caps on file count, per-file size, and total
  upload size; rejection of any `..` parent-directory escapes in submitted
  paths; uploads are single-use and expire after 10 minutes.
- **CORS.** Locked to the configured origin list (default
  `http://localhost:3000`).

## Development

The backend runs with `--reload`, so editing anything under `backend/app/`
hot-reloads the server. The frontend uses the Next.js dev server, which
hot-reloads on save.

Backend syntax check:

```bash
cd backend && .venv/bin/python -c "from app.main import app; print('ok')"
```
