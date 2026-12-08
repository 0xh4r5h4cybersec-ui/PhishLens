# Deployment and Operating Modes

PhishLens is a Python Streamlit application. GitHub Pages serves static files and cannot run this application; use a Python-capable host such as Streamlit Community Cloud. The public deployment configuration must use **Public Demo Mode**.

## Operating modes

| Mode | Intended use | Persistent history | External lookups | Authentication |
|---|---|---|---|---|
| `local` | A single analyst on a trusted workstation | Redacted SQLite history | Optional, with per-lookup consent | Local OS account boundary |
| `demo` | A public, session-only demonstration | Disabled | Disabled | Not required; do not enter private data |
| `private` | Reserved for a future authenticated service | Disabled today | Disabled today | Mode is blocked until OIDC and per-user authorization are implemented and tested |

An unset or invalid `PHISHLENS_MODE` fails closed to `demo`. `local` is for a workstation and must not be selected for a public multi-user deployment: it enables a shared local database without user identity boundaries. Do not try to secure a public service by adding a homemade password form. Private Mode stays unavailable until supported OIDC and user-scoped storage are complete.

The dashboard bounds text, upload, and URL inputs, and limits analysis actions per Streamlit session. That limiter is in memory and does not coordinate between sessions or application instances. For an Internet-facing deployment with meaningful traffic, also configure the hosting platform's request/resource limits or a reverse proxy/WAF. Do not trust forwarded headers as identity.

## Local run on Kali Linux

Install the native `libmagic` runtime and create an isolated virtual environment:

```bash
sudo apt install python3 python3-venv libmagic1
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
PHISHLENS_MODE=local streamlit run app.py --server.address=127.0.0.1 --server.port=8501
```

Open `http://127.0.0.1:8501`. To try the session-only configuration locally, use `PHISHLENS_MODE=demo` instead. For tests, install the development dependency set with `python -m pip install -r requirements-dev.txt`.

### Local secrets

Provider credentials are optional. Set them as shell environment variables, or create an ignored `.streamlit/secrets.toml` file:

```toml
PHISHLENS_MODE = "local"
VIRUSTOTAL_API_KEY = ""
URLHAUS_AUTH_KEY = ""
```

Replace empty values only on the private workstation. The dashboard displays whether each key is configured, never its value. Each provider request still requires indicator-specific consent. Do not commit `.env` or `.streamlit/secrets.toml`.

## Streamlit Community Cloud

1. Push the reviewed project to a GitHub repository using your normal Git workflow. In Community Cloud, create an app from that repository, select the branch, and set the app file to `app.py` at the repository root.
2. Keep `requirements.txt` and `packages.txt` at the repository root. The former installs Python packages; the latter installs the Linux `libmagic1` package used by `python-magic`.
3. In the app's **Secrets** configuration, set only:

   ```toml
   PHISHLENS_MODE = "demo"
   ```

   Do not add personal VirusTotal or URLhaus keys to a public demo. External lookups are blocked by application mode even if a provider key is present.
4. Use the Python version supported by the current Community Cloud runtime and compatible with the project's Python 3.13 Docker image. Review the deployment logs for dependency or native-library installation errors.
5. Confirm the page shows the Public Demo notice, that reports are session-only, and that the Threat Intelligence page reports lookups disabled. Never use Local Mode on a public instance.

Community Cloud reads Python dependencies from `requirements.txt` and Linux packages from `packages.txt`; its Secrets interface accepts TOML values exposed to the application through `st.secrets`. See [Community Cloud dependency guidance](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/app-dependencies) and [Secrets management](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/secrets-management).

The repository configuration explicitly keeps Streamlit CORS and XSRF protection enabled, disables usage telemetry, limits uploads, and hides detailed client error output. Hosting providers can impose their own runtime configuration; verify the effective deployment settings and platform controls. Do not disable XSRF or CORS protections to work around a deployment problem. See [Streamlit configuration](https://docs.streamlit.io/develop/api-reference/configuration/config.toml).

### Health check

The Streamlit server exposes `/_stcore/health`. For a running local or containerized instance, check it with:

```bash
curl --fail --silent http://127.0.0.1:8501/_stcore/health
```

The response should be `ok`. Use the host's documented health-check feature if available; this endpoint reports app-server health only and does not validate provider connectivity or analysis quality.

## Optional Docker run

The Docker image runs as a non-root user and defaults to Public Demo Mode:

```bash
docker build -t phishlens .
docker run --rm -p 8501:8501 phishlens
```

Then browse to `http://127.0.0.1:8501`. Do not pass private provider keys to a public container. The image does not copy ignored local databases, virtual environments, `.env`, or Streamlit secrets because `.dockerignore` excludes them.

## Deployment privacy boundaries

- Demo analyses and report inputs remain in the current Streamlit session and are not written to SQLite by the dashboard.
- A report downloaded by a user can contain indicator values and investigation details. Review it before sharing.
- Per-session throttling is a basic guardrail, not a distributed denial-of-service defense.
- Do not place sensitive investigation data or private attachments in a public demo.
- No cloud deployment is claimed as complete until it is actually deployed and checked.
