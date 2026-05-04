# Malicious Email Scorer

Malicious Email Scorer is a Gmail add-on and FastAPI backend for explainable email risk triage. When a user opens a message in Gmail, the add-on collects message metadata, selected headers, body text, links, and attachment metadata, then sends them to the backend for analysis. The API returns a 0-100 maliciousness score, verdict, confidence level, summary, and detailed evidence.

This project is intentionally scoped as a demoable MVP. It focuses on practical security signals, clear trade-offs, and readable implementation instead of trying to be a full production mail security gateway.

## Key Features

- Gmail contextual add-on for analyzing the currently opened message.
- FastAPI backend with a small, explainable scoring model.
- Evidence-based results including top reasons and category breakdowns.
- Metadata-only attachment analysis to reduce privacy and malware-handling risk.
- Bounded primary-link journey analysis with redirect and final-page signals.
- No external threat-intelligence dependency.
- Local, Docker, and public HTTPS demo workflows.

## How It Works

```txt
Gmail Add-on
  -> reads the currently opened Gmail message
  -> extracts headers, body text, links, and attachment metadata
  -> calls POST /v1/analyze

FastAPI Backend
  -> runs sender, URL, text, and attachment analyzers
  -> applies scoring rules
  -> returns verdict, confidence, summary, breakdown, and evidence
```

The backend is organized as a small analysis pipeline:

1. `EmailAnalysisService` receives the API request and coordinates the work.
2. Analyzer classes inspect one area of the email: sender authentication, links, link journeys, text, and attachments.
3. Each analyzer returns an `AnalyzerResult` with score, evidence, and small flags used by final scoring.
4. `scoring.py` combines category scores, applies high-confidence rules, and chooses the final verdict.

The add-on displays the result directly in Gmail:

- Score
- Verdict
- Confidence
- Summary
- Top reasons
- Signal breakdown
- Detailed evidence

## Analyzed Signals

| Category              | Signals                                                                                                                                                                                                                                                                                              |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Sender authentication | SPF, DKIM, DMARC, authentication-result failures, and Reply-To domain mismatch                                                                                                                                                                                                                       |
| URLs                  | Primary link domain mismatch, redirect journeys, final-domain mismatch, HTTPS-to-HTTP redirects, password forms, brand/domain mismatch, URL shorteners, IP-literal hosts, punycode domains, `@` authority confusion, suspicious path keywords, anti-bot weak signals, and optional known-bad domains |
| Text                  | Common phishing-pressure language such as urgent requests, account suspension, password prompts, gift cards, and wire transfers                                                                                                                                                                      |
| Attachments           | Filename, MIME type, size, dangerous extensions, double extensions, macro-enabled Office files, archives, and unusually large files                                                                                                                                                                  |

## Scoring Model

Scores are additive, capped at 100, and adjusted by a few high-confidence rules.

| Score  | Verdict          |
| ------ | ---------------- |
| 0-29   | likely_safe      |
| 30-59  | suspicious       |
| 60-84  | likely_malicious |
| 85-100 | malicious        |

High-confidence rules:

- Dangerous executable or script attachment metadata raises the score to at least 85.
- Sender authentication failure combined with an unrelated primary link raises the score to at least 75.
- Text-only suspicion is capped at 55 when there are no other scored indicators.

## Privacy and Security Boundaries

The MVP is designed to avoid risky or privacy-heavy behavior by default.

- Email bodies are not logged by the backend.
- Attachment bytes are not uploaded or scanned.
- Attachment analysis uses metadata only.
- Only primary links are fetched for live journey analysis.
- Primary-link fetching is bounded to the first 3 primary links, 5 redirects, 200KB of final HTML, and a 3-second timeout by default.
- Private, local, and internal hosts are blocked before fetching.
- No external threat-intelligence API keys are required.
- Email content, headers, URLs, and attachment metadata are treated as untrusted input.

## Backend Design

The backend intentionally uses simple, reviewer-friendly structure instead of a heavy framework.

- `service.py` is the orchestration layer and is the best place to start reading.
- `analyzers/` contains the main analyzer classes with one clear public method, usually `analyze(...)`.
- `link_analysis/` contains supporting code for URL extraction, redirect crawling, HTML signals, and fetch safety.
- `evidence.py`, `models.py`, and `enums.py` keep repeated types and evidence creation consistent.
- `scoring.py` keeps score caps, score rules, verdicts, confidence, and summary logic in one place.

This keeps the project easy to explain: analyzers collect facts and evidence, then scoring decides the final risk.

## Repository Layout

```txt
backend/
  app/
    api/                  FastAPI routes and Pydantic schemas
    analysis/
      analyzers/          Main analyzer classes
      link_analysis/      URL extraction, crawling, safety, and link helpers
      utils/              Small shared utilities
      service.py          Analysis pipeline orchestration
      scoring.py          Final score, verdict, confidence, and summaries
    core/                 Application settings
  tests/                 backend unit and API tests

gmail-addon/             Google Apps Script add-on source
samples/                 sample analysis payloads
docker-compose.yml       local Docker entry point
```

## Run The Backend Locally

```bash
cd backend
pipenv install --dev
pipenv run uvicorn app.main:app --reload
```

Open the interactive API docs:

```txt
http://localhost:8000/docs
```

## Run With Docker

From the repository root:

```bash
docker compose up --build
```

The API will be available at:

```txt
http://localhost:8000
```

## Configuration

The backend reads configuration from environment variables or a local `.env` file.

| Variable                       | Default                  | Description                                     |
| ------------------------------ | ------------------------ | ----------------------------------------------- |
| `APP_NAME`                     | `Malicious Email Scorer` | Application name                                |
| `APP_ENV`                      | `development`            | Runtime environment label                       |
| `MAX_EMAIL_BODY_CHARS`         | `200000`                 | Maximum body text analyzed per request          |
| `MAX_LINKS`                    | `30`                     | Maximum extracted links analyzed per request    |
| `LINK_JOURNEY_ENABLED`         | `true`                   | Enables bounded live analysis for primary links |
| `MAX_LINK_JOURNEYS`            | `3`                      | Maximum primary links fetched per email         |
| `MAX_LINK_REDIRECTS`           | `5`                      | Maximum redirects followed per primary link     |
| `MAX_LINK_HTML_BYTES`          | `200000`                 | Maximum final-page HTML bytes inspected         |
| `LINK_REQUEST_TIMEOUT_SECONDS` | `3.0`                    | Timeout for each link request                   |
| `KNOWN_BAD_DOMAINS`            | empty                    | Comma-separated domain denylist                 |

Example:

```bash
KNOWN_BAD_DOMAINS=phishing.example,malware.example pipenv run uvicorn app.main:app --reload
```

## Gmail Add-on Setup

1. Create a Google Apps Script project.
2. Copy all files from `gmail-addon/` into the Apps Script project: `Code.gs`, `BackendClient.gs`, `Cards.gs`, `MessageReader.gs`, and `appsscript.json`.
3. Run the backend locally or deploy it.
4. Expose the backend through a public HTTPS URL that Gmail can reach, for example with ngrok.
5. Set the Apps Script property `BACKEND_BASE_URL` to the backend base URL.

Example:

```txt
https://your-ngrok-domain.ngrok-free.app
```

## API Reference

```txt
GET  /healthz
POST /v1/analyze
```

`POST /v1/analyze` accepts email metadata, headers, optional body content, and attachment metadata. It returns:

- `analysis_id`
- `score`
- `verdict`
- `confidence`
- `summary`
- `top_reasons`
- `breakdown`
- `evidence`
- `link_journeys`

## Example Request

```bash
curl -X POST http://localhost:8000/v1/analyze \
  -H "Content-Type: application/json" \
  -d '{
    "message_id": "demo-1",
    "subject": "Action required: verify your account",
    "from_address": "PayPal Security <security@paypal.com>",
    "reply_to_address": "support@example.ru",
    "headers": {
      "Authentication-Results": "mx.google.com; spf=fail dkim=fail dmarc=fail"
    },
    "text_body": "Your account will be suspended. Verify your account now.",
    "html_body": "<a href=\"https://paypal-login-secure.example.ru/login\">Verify account</a>",
    "attachments": [
      {
        "filename": "invoice.pdf.exe",
        "mime_type": "application/octet-stream",
        "size": 12000
      }
    ]
  }'
```

## Tests

```bash
cd backend
pipenv run pytest -q
pipenv run ruff check .
```

## Sample Payloads

The `samples/` directory includes ready-made JSON payloads for local API testing:

- `legitimate_email.json`
- `phishing_attachment.json`
- `phishing_link_mismatch.json`

Example:

```bash
curl -X POST http://localhost:8000/v1/analyze \
  -H "Content-Type: application/json" \
  -d @samples/phishing_attachment.json
```
