# Twin Scan

Twin Scan is one container for the GMI Agent Marketplace. A Go agent serves HTTP on port 8080, checks code quality, and orchestrates the run. A Rust agent in the same image looks for vulnerabilities. Go merges both into one report with real wall-clock times and token counts taken from the model responses.

```mermaid
flowchart LR
  browser[Browser] --> goAgent["Go agent :8080"]
  goAgent --> fetch[Clone or unzip]
  fetch --> quality[Quality heuristics]
  fetch --> rust[Rust vulnscan]
  quality --> qModel["GMI chat: Qwen3.8-Max"]
  rust --> vModel["GMI chat: DeepSeek-V4-Pro"]
  qModel --> merge[One report]
  vModel --> merge
  merge --> browser
```

The Rust binary is a subprocess. Go writes one JSON object to its stdin and reads one JSON object from its stdout. The API key stays in the environment the child inherits. It is not placed on the command line. Mock mode skips both model calls.

## What the report records

Each model call stores `usage_source` and the token fields from that response:

| `usage_source` | Meaning |
| --- | --- |
| `api` | The numbers were in the response. A zero is a real zero. |
| `absent` | The call happened, or was attempted, and that field was not in the body. The field is JSON `null`. |
| `mock` | `SCANNER_MOCK` was on. No request was sent. Token fields are `null`, not zero. |

`token_totals` sums only `api` calls. If any included call omitted a field, that total stays `null` instead of a guessed number. `timing_ms` is measured with the process clock for the fetch, the quality agent (heuristics plus its model call), and the vulnerability agent (process start through its own model calls).

## Models

Calls go to `POST https://api.gmi-serving.com/v1/chat/completions` with `Authorization: Bearer $GMI_MAAS_API_KEY`. Agentbox injects that variable. These ids are the ones in the GMI model docs, not the injected `GMI_MODELS` value, which can be an internal id:

| Agent | Environment variable | Default |
| --- | --- | --- |
| Quality review | `QUALITY_MODEL` | `Qwen/Qwen3.8-Max` |
| Vulnerability triage | `VULN_MODEL` | `deepseek-ai/DeepSeek-V4-Pro` |

`GMI_MAAS_BASE_URL` overrides the API root. The default is `https://api.gmi-serving.com/v1`. Agentbox injected `https://api.gmi-serving.com` with no `/v1` in the sandbox. Both clients trim a trailing slash and append `/v1` when the root does not already end in `/v1`, then call `/chat/completions`. A model error includes that path and no API key. If the body is not JSON, the error includes the HTTP status and the first 200 characters, with the key and bearer tokens removed.

Quality sends source in batches of `SCANNER_BATCH_BYTES` (24 KiB), at most `SCANNER_MAX_BATCHES` (6). Triage batches findings the same way, at most 8 per call. Each call uses `max_tokens` 1024 (`SCANNER_MAX_TOKENS`) and asks for a stream so the gateway sees bytes while a reasoning model thinks. `reasoning_content` is not the answer. Empty `content` with `finish_reason` `length` is an error. Token counts are copied from `usage` when a chunk or body includes them, and left null with `usage_source` `absent` when it does not. Each call stops at `SCANNER_MODEL_TIMEOUT` (90 seconds), under the gateway cutoff described below. The vulnerability agent has its own budget, `SCANNER_VULN_TIMEOUT` (300 seconds). If that budget runs out, heuristic findings stay in the report with verdict `untriaged`.

## Limits

Public `https` URLs only. Hosts that are loopback, private, link-local, or carrier-grade NAT are rejected. `git clone` uses depth 1, disables hooks, and refuses `file://`. Archives are checked for zip-slip paths and symlinks.

| Limit | Default | Variable |
| --- | --- | --- |
| Unpacked size | 20 MiB | `SCANNER_MAX_BYTES` |
| File count | 1500 | `SCANNER_MAX_FILES` |
| Single file | 512 KiB | `SCANNER_MAX_FILE_BYTES` |
| Clone | 45 s | `SCANNER_FETCH_TIMEOUT` |
| One model call | 90 s | `SCANNER_MODEL_TIMEOUT` |
| Model max tokens | 1024 | `SCANNER_MAX_TOKENS` |
| Source per request | 24 KiB | `SCANNER_BATCH_BYTES` |
| Model batches | 6 | `SCANNER_MAX_BATCHES` |
| Vulnerability agent | 300 s | `SCANNER_VULN_TIMEOUT` |
| Whole job | 600 s | `SCANNER_JOB_TIMEOUT` |

`SCANNER_MOCK=1` (also `true`, `yes`, or `on`) runs the scan without a key.

## Run locally without Docker

Requires Go 1.22, Rust 1.83, curl, and git.

```bash
cargo build --manifest-path rust/vulnscan/Cargo.toml
CGO_ENABLED=0 go build -o bin/twin-scan ./cmd/twin-scan
SCANNER_MOCK=1 SCANNER_RUST_BIN="$PWD/rust/vulnscan/target/debug/vulnscan" ./bin/twin-scan
```

Open http://127.0.0.1:8080 and upload a zip of `examples/vulnerable-app`, or:

```bash
bash scripts/e2e-mock.sh
```

That script runs the unit tests, starts the server in mock mode, scans the example, and writes the report under `/tmp/twin-scan-e2e/`. The example secrets are fake and the bugs are intentional.

## Run with Docker

The image tag below is a version, not `latest`. This environment did not have a Docker daemon, so the Dockerfile has not been built here.

```bash
docker build --platform linux/amd64 -t twin-scan:0.1.2 .
docker run --rm -p 8080:8080 -e SCANNER_MOCK=1 twin-scan:0.1.2
```

With a key already in the environment (the value is not written into the command):

```bash
docker run --rm -p 8080:8080 \
  -e GMI_MAAS_API_KEY \
  -e QUALITY_MODEL='Qwen/Qwen3.8-Max' \
  -e VULN_MODEL='deepseek-ai/DeepSeek-V4-Pro' \
  twin-scan:0.1.2
```

`GET /health` returns `{"status":"ok"}`. `POST /scan` returns `202` and a `job_id`. `GET /jobs/{id}` returns status and, when finished, the report. `GET /jobs/{id}/report.md` and `GET /jobs/{id}/report.html` are the readable views.

```bash
curl -s -F archive=@demo.zip http://127.0.0.1:8080/scan
curl -s http://127.0.0.1:8080/jobs/JOB_ID
```

A public repository:

```bash
curl -s http://127.0.0.1:8080/scan \
  -H 'content-type: application/json' \
  -d '{"repo_url":"https://github.com/org/repo"}'
```

## Tests

```bash
make test
```

Go tests cover the quality rules, URL checks, zip limits, token parsing, and the mock scan. Rust tests cover the vulnerability rules and a local HTTP response whose `usage` object is copied into the report. `make e2e` is `bash scripts/e2e-mock.sh`.

## Publish the image

The workflow in `.github/workflows/publish-image.yml` builds `linux/amd64` and pushes to GHCR when a `vX.Y.Z` tag is pushed to GitHub. It does not push `:latest`. Origin may not run the workflow; the file is there for the GitHub repository.

```bash
git tag v0.1.2
git push origin v0.1.2
```

The image is `ghcr.io/adithyalearnings/twin-scan:v0.1.2`. The workflow does not push `:latest`. The package published from this public repository is public. A private package needs Requires sign-in on the template.

## Register, launch, and list on GMI

Publishing is three separate console steps. Registering is free and private. A sandbox bills per minute. Listing is what makes it public. Do this after the image tag exists. Nothing in this repository signs up for an account or calls a GMI API.

1. Console → Agentbox → Register Template. Choose Host on GMI.
2. Project name: `twin-scan`. This name stays internal.
3. Image URL: `ghcr.io/adithyalearnings/twin-scan:v0.1.2`. Leave Requires sign-in off. The package is public.
4. Pick a data center and Sandbox SMALL. You can change the size at launch.
5. Start Command: `/usr/local/bin/start.sh`. The image `CMD` is that script and there is no `ENTRYPOINT`, matching the sample Dockerfiles. If the sandbox still does not listen on 8080, change the field to `sh -c '/usr/local/bin/start.sh'`. Do not leave an older value of `/usr/local/bin/twin-scan` in the field: a saved Start Command overrides `CMD`. The script is idempotent. When it is not PID 1 it backgrounds the server, writes `/tmp/twin-scan.log`, and waits for `GET /health`.
6. Public access: protocol HTTPS/2, external port 443, internal port 8080.
7. Leave the locked `GMI_MAAS_API_KEY` row as auto-generated. Do not set `GMI_MODELS` as a model id. Add optional TEXT variables only if you want to override the defaults:
   - `QUALITY_MODEL` = `Qwen/Qwen3.8-Max`
   - `VULN_MODEL` = `deepseek-ai/DeepSeek-V4-Pro`
   - `SCANNER_MAX_TOKENS` = `1024`
   - `SCANNER_MODEL_TIMEOUT` = `90`
   - `SCANNER_VULN_TIMEOUT` = `300`
   Do not set `SCANNER_MOCK` on the template you list.
8. Register. Wait until the template is ready to launch. Confirm the tag is pushed, sign-in matches the registry, and the internal port is 8080.
9. Open the template and choose + Sandbox. Set Auto-delete after to longer than a scan (30 minutes is enough for a trial). Leave Add Model on so the sandbox receives `GMI_MAAS_API_KEY`. Launch it.
10. Open the sandbox endpoint. `GET /health` should be ok. Upload `examples/vulnerable-app` as a zip, or paste a small public HTTPS repository. Poll the job until the report shows `usage_source` of `api` and non-null token fields.
11. Delete the sandbox when you are done. Compute bills until you do.
12. My Agents → List an agent, or the template's Listing ▾ → Publish.
13. Link this template. A template marked Private content found cannot be listed until the secret is removed. `GMI_MAAS_API_KEY` is injected and is not one of those secrets.
14. Category: Code & Dev Tools. Paste the short description and the full description from [LISTING.md](LISTING.md). The short line is 109 characters. The full description is under 300 words and states that the user does not supply a credential.
15. Publish. The listing shows Under Review until it is approved. The docs say review runs on submit and is auto-approved if it passes.

People who deploy their own copy get the image, the port, and the names of the environment variables. They do not get your key. Their sandbox injects a new one.

## What was checked, and what was not

Checked against the live docs on 12 Dec 2026:

- [Register an agent](https://docs.gmicloud.ai/agentbox-marketplace/register-an-agent.md): register, launch, and publish are separate. The image must listen on the internal port (default 8080), stay up as an HTTP server that answers health checks, and bake its start command. The page says whatever `CMD` or `ENTRYPOINT` the Dockerfile declares is what runs, and Start Command is optional when one of those is set. The sample Dockerfile is `EXPOSE 8080` and `CMD ["python", "main.py"]`. Image URL may be GHCR. Use a real version tag. `GMI_MAAS_API_KEY` is injected. The documented client uses `https://api.gmi-serving.com/v1`.
- [Hermes on Agentbox](https://docs.gmicloud.ai/agentbox-guides/hermes-agent-on-agent-box.md): the sample image is `EXPOSE 8080` and `CMD ["python", "-m", "hermes.gateway"]`. It does not set `ENTRYPOINT`.
- [GMISWE/wickwood](https://github.com/GMISWE/wickwood) and [GMISWE/travel-planner](https://github.com/GMISWE/travel-planner): both Dockerfiles set `CMD` (`node server.js`, `python3 travel_planner.py`), `ENV PORT=8080`, and `EXPOSE 8080`. Neither sets `ENTRYPOINT`. Wickwood's comment says AgentBox routes external port 443 to internal port 8080.
- [Managing your deployment](https://docs.gmicloud.ai/agentbox-marketplace/managing-your-deployment.md) describes launch, monitor, and the sandbox terminal. It does not mention `/sbin/init` or envd.
- [List an agent](https://docs.gmicloud.ai/agentbox-marketplace/list-an-agent.md): one listing links to one template. Category includes Code & Dev Tools. Short description is at most 120 characters. Full description is Markdown, at most 300 words, and should state any credential the user must supply.
- [Handle long-running requests](https://docs.gmicloud.ai/agentbox-marketplace/handle-long-running-requests.md): return a job id and let the caller poll. The examples keep jobs in process memory. This server does the same, and also writes a copy under the sandbox temp directory. Deleting the sandbox deletes the jobs.
- [Quick start](https://docs.gmicloud.ai/quickstart.md): `POST /v1/chat/completions` with a bearer token.
- [`deepseek-ai/DeepSeek-V4-Pro`](https://docs.gmicloud.ai/model-quickstarts/text/deepseek-ai-deepseek-v4-pro.md) remains the vulnerability default. A sandbox call to it with `max_tokens` 5 returned HTTP 200, empty `content`, `finish_reason` `length`, and usage `prompt_tokens` 85, `completion_tokens` 5, `total_tokens` 90.
- The coder model page still shows [`Qwen/Qwen3-Coder-480B-A35B-Instruct-FP8`](https://docs.gmicloud.ai/model-quickstarts/text/qwen-qwen3-coder-480b-a35b-instruct-fp8.md). That id was not in the sandbox `GET /v1/models` list. The quality default is now `Qwen/Qwen3.8-Max`, which was on that list.
- Docker Hub returned HTTP 200 for `golang:1.22.12-alpine`, `rust:1.83.0-alpine`, and `alpine:3.21.3` when `v0.1.0` was published. `v0.1.0` then built on GitHub Actions.

Not confirmed:

- Whether Agentbox runs image `CMD`, image `ENTRYPOINT`, or only the template Start Command, and whether that field is exec'd or passed to a shell. The register page says whatever `CMD` or `ENTRYPOINT` the image declares is what runs, and that Start Command is optional when one of those is set. The sample Dockerfile and the Wickwood, travel-planner, and Hermes images set `CMD` only. None of the docs mention `/sbin/init` or envd. `v0.1.0` did not run `ENTRYPOINT`. `v0.1.1` set both, and a template Start Command of `/usr/local/bin/twin-scan` still left nothing on 8080 until the binary was started by hand as user `scanner`. `v0.1.2` drops `ENTRYPOINT`, sets `CMD` to `/usr/local/bin/start.sh`, and that script backgrounds the server when it is not PID 1. This image has not been launched in a new sandbox from here. If it still does not listen, the next thing to try is Start Command `sh -c '/usr/local/bin/start.sh'`, then read `/tmp/twin-scan.log`.
- The Cloudflare gateway in front of `api.gmi-serving.com`. A quality call on 2026-12-13 returned `http 524` after about 125 seconds (`latency_ms` 125223) with a non-JSON body `error code: 524`. A small `Qwen/Qwen3.8-Max` call with `max_tokens` 1024 in the same sandbox returned HTTP 200 in 5.97 seconds, with `content` and `reasoning_content`. The 524 is treated as the gateway cutting off a request that stayed idle, not as a bad key or model. Calls are now streamed and capped at 90 seconds. Whether GMI's stream always emits tokens before that cutoff is not confirmed.
- The health-check path. The register page says the process must answer health checks and does not name the URL. `GET /health` and `GET /` both return 200. The example agents use `/health`.
- Whether every streamed chunk includes `usage`. A missing usage object stays `usage_source` `absent`. Counts are not estimated.
- Whether every chat response includes `usage`. Missing fields stay `null` with `usage_source` `absent`. Aliases `input_tokens` and `output_tokens` are accepted. A total is not computed when the API omits it.
- Per-token prices. The pricing doc points at the console.
- How long listing review takes, beyond "auto-approved if it passes".
- That a browser page is required. The documented rule is a persistent HTTP server. The page is included because marketplace agents are described as browser-based.
