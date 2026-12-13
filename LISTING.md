# Agent Marketplace listing

Copy these fields into My Agents → List an agent, or a template's Listing ▾ → Publish. The limits below were checked against https://docs.gmicloud.ai/agentbox-marketplace/list-an-agent.md on 12 Dec 2026.

| Field | Value |
| --- | --- |
| Agent name | Twin Scan |
| Category | Code & Dev Tools |
| Publisher name | The name you want on the card. The console requires it and it is not copied from the template. |
| Tags | code-scanning, security, go, rust, code-quality |
| Model to display | Qwen3.8-Max (the form asks for one). The description names both models. |
| Documentation link | The public repository URL, once the repo is published. |

## Short description

120 characters is the maximum. This line is 109 characters:

```
Go reviews code quality and Rust triages vulnerabilities. Paste a public Git URL or a zip and get one report.
```

## Full description

300 words is the maximum. The text below is the listing body (220 words). Paste it as Markdown.

```markdown
Twin Scan is one Agentbox template with two agents in a single container.

The Go agent serves HTTP on port 8080. Paste a public HTTPS Git URL or upload a zip. The response is a job id. Poll until the report is ready. Size and file-count caps apply, and the scan times out instead of hanging. Quality checks cover long functions, deep nesting, empty error handlers, long lines, large files, TODO markers, and discarded errors. A GMI model reviews the excerpts.

The Rust agent is a second binary. Go sends it JSON and reads JSON back. It looks for secrets, command injection, SQL injection, unsafe deserialization, path traversal, weak cryptography, and a few risky dependencies. A second GMI model marks each finding real, false positive, or unsure, with a severity and a fix.

The report lists severity counts, files scanned, wall-clock time per agent, and token counts copied from each model response. Null means the response omitted that number. Mock mode uses no key, labels those calls mock, and does not invent counts.

No credential to supply. Agentbox injects GMI_MAAS_API_KEY when a model is attached. Optional text variables QUALITY_MODEL and VULN_MODEL override the defaults: Qwen/Qwen3.8-Max and deepseek-ai/DeepSeek-V4-Pro. Do not use an injected GMI_MODELS value. It can be an internal id.

This is a heuristic assistant, not a full static-analysis product.
```

## Template fields

These are not listing copy. They are the register-template values for this image.

| Field | Value |
| --- | --- |
| Image URL | `ghcr.io/adithyalearnings/twin-scan:v0.1.2` |
| Requires sign-in | Off. The package is public. |
| Start Command | `/usr/local/bin/start.sh` |
| If 8080 stays closed | `sh -c '/usr/local/bin/start.sh'` |
| Internal port | `8080` |
| `QUALITY_MODEL` | `Qwen/Qwen3.8-Max` (optional; this is the image default) |
| `VULN_MODEL` | `deepseek-ai/DeepSeek-V4-Pro` (optional; this is the image default) |
