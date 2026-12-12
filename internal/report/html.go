package report

import (
	"bytes"
	"fmt"
	"html/template"
)

var page = template.Must(template.New("report").Funcs(template.FuncMap{
	"tok": func(n *int) string {
		if n == nil {
			return "n/a"
		}
		return fmt.Sprintf("%d", *n)
	},
}).Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Twin Scan · {{.JobID}}</title>
<style>
  :root { color-scheme: light; }
  body { margin: 0; background: #efeae2; color: #1a1714; font: 16px/1.45 ui-sans-serif, system-ui, sans-serif; }
  main { max-width: 880px; margin: 0 auto; padding: 32px 20px 64px; }
  h1 { font-family: Georgia, "Iowan Old Style", serif; font-weight: 500; font-size: 34px; margin: 0 0 8px; }
  h2 { font-size: 15px; letter-spacing: 0.04em; text-transform: uppercase; margin: 28px 0 8px; }
  .meta { color: #6b645c; }
  table { border-collapse: collapse; width: 100%; background: #f7f4ef; }
  th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid #e0d9cf; vertical-align: top; }
  .num { text-align: right; font-variant-numeric: tabular-nums; }
  .finding { background: #f7f4ef; border: 1px solid #e0d9cf; padding: 12px 14px; margin: 8px 0; }
  .sev { font-family: ui-monospace, monospace; font-size: 12px; letter-spacing: 0.04em; }
  .critical, .high { color: #9c2f2f; }
  .medium { color: #8a4b12; }
  .low, .info { color: #2f6b4f; }
  pre { white-space: pre-wrap; background: #1a1714; color: #f4f1ea; padding: 10px; overflow: auto; }
  code { font-family: ui-monospace, monospace; font-size: 13px; }
  a { color: #b8431f; }
</style>
</head>
<body>
<main>
  <h1>Twin Scan</h1>
  <p class="meta">Job <code>{{.JobID}}</code> · {{.Status}}{{if .Mock}} · mock mode{{end}}{{if .Partial}} · partial{{end}}</p>
  <p>{{.Source.Kind}} {{if .Source.Name}}<code>{{.Source.Name}}</code>{{end}}</p>
  <h2>Run</h2>
  <table>
    <tr><th>Files scanned</th><td>quality {{.FilesScanned.Quality}}, vulnerability {{.FilesScanned.Vulnerability}}</td></tr>
    <tr><th>Bytes scanned</th><td class="num">{{.BytesScanned}}</td></tr>
    <tr><th>Wall clock</th><td>total {{.TimingMS.Total}} ms · fetch {{.TimingMS.Fetch}} ms · quality {{.TimingMS.QualityAgent}} ms · vulnerability {{.TimingMS.VulnerabilityAgent}} ms</td></tr>
    <tr><th>Token source</th><td><code>{{.TokenTotals.UsageSource}}</code> · api calls {{.TokenTotals.APICalls}}</td></tr>
    <tr><th>Prompt tokens</th><td class="num">{{tok .TokenTotals.PromptTokens}}</td></tr>
    <tr><th>Completion tokens</th><td class="num">{{tok .TokenTotals.CompletionTokens}}</td></tr>
    <tr><th>Total tokens</th><td class="num">{{tok .TokenTotals.TotalTokens}}</td></tr>
  </table>
  <h2>Model calls</h2>
  <table>
    <tr><th>Agent</th><th>Model</th><th>Source</th><th class="num">Prompt</th><th class="num">Completion</th><th class="num">Total</th><th class="num">ms</th></tr>
    {{range .ModelCalls}}
    <tr>
      <td>{{.Agent}}</td><td><code>{{.Model}}</code></td><td>{{.UsageSource}}{{if .Mock}} · mock{{end}}</td>
      <td class="num">{{tok .PromptTokens}}</td><td class="num">{{tok .CompletionTokens}}</td><td class="num">{{tok .TotalTokens}}</td>
      <td class="num">{{.LatencyMS}}</td>
    </tr>
    {{if .Error}}<tr><td colspan="7">{{.Error}}</td></tr>{{end}}
    {{end}}
  </table>
  <h2>Findings</h2>
  {{range .Findings}}
  <article class="finding">
    <div class="sev {{.Severity}}">{{.Severity}} · {{.Agent}}{{if .Rule}} · {{.Rule}}{{end}}{{if .Verdict}} · {{.Verdict}}{{end}}</div>
    <div>{{if .File}}<code>{{.File}}{{if .Line}}:{{.Line}}{{end}}</code>{{end}}</div>
    <p>{{.Message}}</p>
    {{if .Fix}}<p>Fix: {{.Fix}}</p>{{end}}
    {{if .Snippet}}<pre>{{.Snippet}}</pre>{{end}}
  </article>
  {{else}}
  <p>No findings.</p>
  {{end}}
  {{if .Errors}}<h2>Errors</h2><ul>{{range .Errors}}<li>{{.}}</li>{{end}}</ul>{{end}}
</main>
</body>
</html>`))

func HTML(r Report) (string, error) {
	var buf bytes.Buffer
	err := page.Execute(&buf, r)
	return buf.String(), err
}
