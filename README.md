# AI Security Reviewer

A web app that scans source code for common security vulnerabilities using an
LLM. Two input modes:

- **GitHub repo** — paste a public repository URL; the backend reads file
  contents via the GitHub REST API.
- **Local folder** — pick a folder in the browser; supported source files are
  filtered client-side and uploaded to the backend in memory.

Nothing is ever cloned or executed; files are only read as text.

```
┌──────────┐   URL or folder    ┌───────────────┐
│ Next.js  │ ─────────────────▶ │   FastAPI     │
│ frontend │ ◀──── SSE ──────── │   scanner     │
└──────────┘    live progress   │       │       │
                                │       ▼       │
                                │  GitHub REST  │   (GitHub mode)
                                │  in-memory    │   (Upload mode)
                                │       │       │
                                │       ▼       │
                                │  OpenRouter   │
                                │   (LLM call)  │
                                └───────────────┘
```

## Repo layout

```
backend/    FastAPI service: GitHub client + file selector + LLM analyzer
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
| `MAX_FILES`           | Cap on files analyzed per scan. Default `25`.                    |
| `MAX_FILE_BYTES`      | Per-file byte limit. Default `80000`.                            |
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

Progress stages stream live: *fetching repository metadata → fetching file tree
→ selecting files → analyzing files (with per-file progress)*.

### Local folder mode

1. Switch to the **Local folder** tab.
2. Click **Choose folder…** and pick any project directory.
3. Click **Scan folder**.

The browser walks the folder and pre-filters before upload — it keeps only
files with supported extensions, under 80 KB, and not inside vendored / test
/ build directories. The cap is 500 files of pre-upload. Files are sent as
JSON to `POST /upload`, which stages them in memory (TTL: 10 minutes, single
use). The same file selector then picks the top-25 most security-relevant
files for analysis.

### Findings UI

Findings are grouped by severity (**Critical / High / Medium / Low**) and each
card shows the flagged file path, line reference, code snippet, explanation,
and a suggested fix.

The severity pills at the top of the Findings section are toggleable filters —
click *Critical* to see only critical findings, click multiple pills for a
multi-select, and click *Clear filter* to reset.

## What the analyzer looks for

Per file, the LLM is asked to focus on:

- Injection (SQL, command, OS shell, LDAP, NoSQL, template, XPath)
- Hardcoded secrets, credentials, API keys, tokens, private keys
- Weak or misused cryptography (MD5/SHA1 for passwords, ECB mode, static IVs, weak RNG)
- Insecure deserialization (pickle, `yaml.load`, Java `readObject`, etc.)
- Path traversal / unsafe file handling
- Missing input validation with security impact
- Improper authentication / authorization
- SSRF, open redirects, XSS in server-rendered output

The model returns structured JSON; the backend validates each finding against
a Pydantic schema and discards malformed entries instead of aborting the file.

## Supported languages

`.py`, `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`, `.java`, `.go`.

Files in `node_modules`, `vendor`, `dist`, `build`, `.git`, `tests`, `__tests__`,
etc. are skipped; so are minified bundles, `*.d.ts`, generated Go files, and
empty files.

## HTTP API

- `GET /health` — liveness probe (`{"status": "ok"}`).
- `POST /upload` — body `{label: string, files: [{path, content, size}]}`.
  Returns `{job_id, files_accepted}`. Hard caps: 1000 files, 50 MB total.
- `GET /scan?repo_url=<url>` **or** `GET /scan?job_id=<uuid>` — Server-Sent
  Events stream. Event names:
  - `status` — `{stage: "fetching_repo" | "fetching_tree", ...}` (GitHub mode only)
  - `files_selected` — `{scanned: [...], skipped: [...]}`
  - `file_complete` — `{path, completed, total, new_findings}`
  - `complete` — final `ScanReport`
  - `error` — `{message}` for any fatal scan-level error

## Security notes

- **No cloning, no execution.** File contents are only ever read as text — via
  the GitHub Contents API or as the upload payload.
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
