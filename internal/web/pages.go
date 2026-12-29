package web

import "html/template"

const (
	landingPage     = "landing"
	loginPage       = "login"
	signupPage      = "signup"
	dashboardPage   = "dashboard"
	newTargetPage   = "newtarget"
	targetPage      = "target"
	billingPage     = "billing"
	noticePage      = "notice"
	confirmPageName = "confirm"
	forgotPageName  = "forgot"
	resetPageName   = "reset"
)

var pages = template.Must(template.New("").Parse(`
{{define "layout_top"}}<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>TrustProof</title><style>
:root{--ink:#0f1720;--mut:#5b6b7a;--line:#e3e8ee;--bg:#f6f8fa;--card:#fff;--accent:#0b5fff;--ok:#0a7d33;--bad:#b00020;--warn:#8a6d00}
*{box-sizing:border-box}body{margin:0;font:15px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;color:var(--ink);background:var(--bg)}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
header{background:var(--card);border-bottom:1px solid var(--line)}
.wrap{max-width:860px;margin:0 auto;padding:0 20px}
.bar{display:flex;align-items:center;justify-content:space-between;height:58px}
.brand{font-weight:700;letter-spacing:.2px}.brand b{color:var(--accent)}
main{padding:28px 0 60px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:22px;margin:0 0 18px}
h1{font-size:24px;margin:.2em 0 .5em}h2{font-size:18px;margin:1.2em 0 .5em}
label{display:block;font-weight:600;margin:.8em 0 .25em;font-size:14px}
input,textarea{width:100%;padding:10px 12px;border:1px solid var(--line);border-radius:8px;font:inherit;background:#fff}
textarea{min-height:150px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px}
.btn{display:inline-block;background:var(--accent);color:#fff;border:0;border-radius:8px;padding:10px 16px;font:inherit;font-weight:600;cursor:pointer}
.btn.sec{background:#eef2f7;color:var(--ink)}.btn.ghost{background:transparent;color:var(--accent);padding:6px 0}
.mut{color:var(--mut)}.sm{font-size:13px}
.err{background:#fdecee;border:1px solid #f4c7cd;color:var(--bad);padding:10px 12px;border-radius:8px;margin:0 0 14px;font-size:14px}
.pill{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:700}
.pill.ok{background:#e6f4ea;color:var(--ok)}.pill.no{background:#fbe9ec;color:var(--bad)}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
table{width:100%;border-collapse:collapse;font-size:14px}td,th{text-align:left;padding:8px 6px;border-bottom:1px solid var(--line)}
code{background:#eef2f7;padding:1px 5px;border-radius:5px;font-size:13px}
.plans{display:grid;grid-template-columns:repeat(3,1fr);gap:14px}.plan{border:1px solid var(--line);border-radius:12px;padding:18px}
.plan h3{margin:.1em 0}.price{font-size:22px;font-weight:800}
input[type=checkbox]{width:auto}summary{cursor:pointer;color:var(--accent)}
.card{overflow-wrap:anywhere;overflow-x:auto}.card h2:first-child{margin-top:0}
@media(max-width:680px){.plans{grid-template-columns:1fr}.wrap{padding:0 14px}.bar{height:auto;min-height:58px;gap:10px;flex-wrap:wrap;padding:10px 0}.card{padding:16px}table{min-width:540px}.plan .btn{width:100%}}
</style></head><body>
<header><div class="wrap bar"><div class="brand">Trust<b>Proof</b></div><nav class="row sm">
{{if .User}}<a href="/">Dashboard</a><a href="/billing">Plan: {{.User.Plan}}</a>
<form method="post" action="/logout" style="margin:0"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="btn ghost">Sign out</button></form>
{{else}}<a href="/login">Sign in</a><a href="/signup">Sign up</a>{{end}}
</nav></div></header><main><div class="wrap">{{end}}
{{define "layout_bot"}}</div></main></body></html>{{end}}

{{define "landing"}}{{template "layout_top" .}}
<div class="card"><h1>Review access across customer accounts.</h1>
<p class="mut">TrustProof tests whether one tenant, role or user can reach another's data across your web app, API and AI-agent tools, then produces a signed, reproducible evidence bundle. Run it yourself and upload the signed result, or verify a target you own and let TrustProof scan it for you.</p>
<p class="row"><a class="btn" href="/signup">Create an account</a><a class="btn sec" href="/login">Sign in</a></p></div>
{{template "layout_bot" .}}{{end}}

{{define "login"}}{{template "layout_top" .}}
<div class="card"><h1>Sign in</h1>{{if .Error}}<div class="err">{{.Error}}</div>{{end}}
<form method="post" action="/login"><label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username" required>
<label>Password</label><input name="password" type="password" autocomplete="current-password" required>
<p><button class="btn">Sign in</button></p></form>
<p class="sm mut"><a href="/forgot">Forgot your password?</a> No account? <a href="/signup">Sign up</a>.</p></div>
{{template "layout_bot" .}}{{end}}

{{define "signup"}}{{template "layout_top" .}}
<div class="card"><h1>Create an account</h1><p class="mut">Start on Free. No payment card required. For a pilot, use the email address on your invitation.</p>{{if .Error}}<div class="err">{{.Error}}</div>{{end}}
<form method="post" action="/signup"><label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username" required>
<label for="new-password">Password <span class="mut sm">(at least 10 characters)</span></label>
<input id="new-password" name="password" type="password" autocomplete="new-password" minlength="10" required>
<p><button class="btn">Create account</button></p></form></div>
{{template "layout_bot" .}}{{end}}

{{define "notice"}}{{template "layout_top" .}}
<div class="card"><h1>{{.Title}}</h1><p>{{.Text}}</p>
{{if .Resend}}<form method="post" action="/confirm/resend"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="btn sec">Send a new link</button></form>{{end}}
{{if .Home}}<p><a class="btn" href="/">Continue</a></p>{{end}}</div>
{{template "layout_bot" .}}{{end}}

{{define "confirm"}}{{template "layout_top" .}}
<div class="card"><h1>Confirm your email</h1>
<form method="post" action="/confirm"><input type="hidden" name="token" value="{{.Token}}"><button class="btn">Confirm</button></form></div>
{{template "layout_bot" .}}{{end}}

{{define "forgot"}}{{template "layout_top" .}}
<div class="card"><h1>Forgot your password?</h1>
{{if .Mail}}<p class="mut">Enter your email and we will send you a link to choose a new one.</p>
<form method="post" action="/forgot"><label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username" required>
<p><button class="btn">Send the link</button></p></form>
{{else}}<p>This server cannot send email yet. Contact the person who runs it.</p>{{end}}</div>
{{template "layout_bot" .}}{{end}}

{{define "reset"}}{{template "layout_top" .}}
<div class="card"><h1>Choose a new password</h1>{{if .Error}}<div class="err">{{.Error}}</div>{{end}}
<form method="post" action="/reset"><input type="hidden" name="token" value="{{.Token}}">
<label>New password <span class="mut sm">(at least 10 characters)</span></label>
<input id="new-password" name="password" type="password" autocomplete="new-password" minlength="10" required>
<p><button class="btn">Save</button></p></form></div>
{{template "layout_bot" .}}{{end}}

{{define "dashboard"}}{{template "layout_top" .}}
{{if .Unconfirmed}}<div class="card">Confirm your email to add a target. We sent a link to {{.User.Email}}.
<form method="post" action="/confirm/resend"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="btn ghost">Send it again</button></form></div>{{end}}
<h1>Your targets</h1>
<section class="card" aria-label="Getting started">
<p class="sm mut">{{if .Pilot}}Private pilot &middot; {{end}}{{.User.Email}} &middot; {{.User.Plan}} plan</p>
{{if .Unconfirmed}}<h2>Step 1 of 3 &middot; Check your inbox</h2><p>Open the email link and confirm in your browser. Check spam or request a fresh link above.</p>
{{else if not .Targets}}<h2>Step 2 of 3 &middot; Add your first application</h2><p>Choose a staging environment you control. Have its address and access to your domain settings ready.</p>
<a class="btn" href="/targets/new">Add target</a>
{{else if not .Verified}}<h2>Step 3 of 3 &middot; Confirm ownership</h2><p>Open the target below to see its verification instructions. Ask your domain administrator for help if needed.</p>
{{else}}<h2>Setup complete</h2><p>Open a verified target to review reports. Treat incomplete results as unresolved.</p><a href="/targets/new">Add target</a>{{end}}
<p class="sm mut">For pilots, use synthetic records. Keep credentials and personal data out of reports. Agree on deletion dates with your coordinator before uploading.</p></section>
{{range .Targets}}<div class="card"><div class="row" style="justify-content:space-between">
<div><a href="/targets/{{.ID}}"><b>{{.Name}}</b></a><div class="sm mut">{{.BaseURL}}</div></div>
<div>{{if .Verified}}<span class="pill ok">verified</span>{{else}}<span class="pill no">unverified</span>{{end}}</div>
</div></div>{{end}}
{{template "layout_bot" .}}{{end}}

{{define "newtarget"}}{{template "layout_top" .}}
<div class="card"><h1>Add a target</h1>{{if .Error}}<div class="err">{{.Error}}</div>{{end}}
<form method="post" action="/targets"><input type="hidden" name="csrf" value="{{.CSRF}}"><label>Name</label><input name="name" placeholder="My app (staging)">
<label>Base URL</label><input name="base_url" type="url" placeholder="https://staging.example.com" required>
<p class="sm mut">You will prove you control this host before any server-side scan runs.</p>
<p><button class="btn">Add target</button></p></form></div>
{{template "layout_bot" .}}{{end}}

{{define "target"}}{{template "layout_top" .}}{{if .Running}}<meta http-equiv="refresh" content="5">{{end}}
<div class="row" style="justify-content:space-between"><div><h1 style="margin-bottom:0">{{.T.Name}}</h1>
<div class="sm mut">{{.T.BaseURL}}</div></div>
<div>{{if .T.Verified}}<span class="pill ok">verified</span>{{else}}<span class="pill no">unverified</span>{{end}}</div></div>

{{if not .T.Verified}}<div class="card"><h2>Verify ownership</h2>
{{if .VerifyError}}<div class="err">{{.VerifyError}}</div>{{end}}
<p class="sm">Publish this token on the target host, then verify:</p>
<p><code>{{.WellKnown}}</code></p><p>containing:</p><p><code>{{.T.VerifyTok}}</code></p>
<form method="post" action="/targets/{{.T.ID}}/verify"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="btn">Verify now</button></form></div>{{end}}

<div class="card"><h2>Upload a signed bundle</h2>
<p class="sm mut">Ran the CLI yourself? Upload the bundle it produced. The signature and every file hash are checked here before it is stored.</p>
{{if .UploadError}}<div class="err">{{.UploadError}}</div>{{end}}
<form method="post" action="/targets/{{.T.ID}}/upload" enctype="multipart/form-data"><input type="hidden" name="csrf" value="{{.CSRF}}">
<label class="sm">Choose every file in the report folder</label><input type="file" name="files" multiple required>
<p><button class="btn">Verify &amp; store</button></p></form></div>

{{if .Running}}<div class="card"><h2>Scan running</h2>{{if .ScanError}}<div class="err">{{.ScanError}}</div>{{end}}<p class="mut">This page updates by itself. You can close it, and the scan will carry on.</p></div>
{{else if .T.Verified}}<div class="card"><h2>Run a scan here</h2>
<p class="sm mut">TrustProof runs read-only authorization and posture tests from the server against this verified host. Edit this example to match your app, with short-lived test credentials written in it: ${...} variables, other hosts and client certificates work only in the CLI. Write tests also stay in the CLI.</p>
{{if .ScanError}}<div class="err">{{.ScanError}}</div>{{end}}
<form method="post" action="/targets/{{.T.ID}}/scan"><input type="hidden" name="csrf" value="{{.CSRF}}"><label>Policy (YAML)</label>
<textarea name="policy" required rows="24" spellcheck="false">{{.Policy}}</textarea>
<p><button class="btn">Run scan</button></p></form></div>
{{else}}<div class="card mut sm">Verify ownership to enable server-side scanning.</div>{{end}}

<div class="card"><h2>Reports</h2>
{{if not .Reports}}<p class="mut sm">No reports yet.</p>
{{else}}<table><tr><th>When</th><th>Source</th><th>Result</th><th>Findings</th><th>Signed</th><th></th></tr>
{{range .Reports}}<tr><td class="sm">{{.CreatedAt.Format "2006-01-02 15:04"}}</td><td class="sm">{{.Source}}</td>
<td>{{if eq .Result "passed"}}<span class="pill ok">passed</span>{{else if eq .Result "failed"}}<span class="pill no">failed</span>{{else}}<span class="pill">{{if eq .Result "error"}}could not run{{else}}{{.Result}}{{end}}</span>{{with .Problem}}<div class="sm mut">{{.}}</div>{{end}}{{end}}</td>
<td>{{.Findings}}</td><td class="sm">{{if .Signed}}{{.Signer}}{{else}}no{{end}}</td>
<td>{{if .HTMLPath}}<a href="/reports/{{.ID}}">View</a>{{end}}
{{if ne .Result "running"}}<details><summary>Remove</summary><form method="post" action="/reports/{{.ID}}/delete"><input type="hidden" name="csrf" value="{{$.CSRF}}"><p class="sm">Permanently remove this report and its files from active storage. Backup metadata and audit entries may remain.</p><label><input type="checkbox" name="confirm" value="yes" required> I understand</label><button class="btn">Delete report</button></form></details>{{end}}</td></tr>{{end}}</table>{{end}}</div>
{{template "layout_bot" .}}{{end}}

{{define "billing"}}{{template "layout_top" .}}
<h1>Plan &amp; billing</h1>{{if .Error}}<div class="err">{{.Error}}</div>{{end}}
{{if .TestMode}}<div class="card">Test billing only. Do not enter real payment details.</div>{{end}}
{{if .Pending}}<p role="status">Waiting for your subscription confirmation. Refresh this page in a moment. Do not pay again.</p>{{end}}
<p class="mut sm">You are on the <b>{{.User.Plan}}</b> plan.{{if and (not .Paystack) (not .Polar)}} Online billing is unavailable. Contact your pilot coordinator.{{end}}
{{if ne (print .User.Plan) "free"}}Paid until {{.User.PaidUntil.Format "2 Jan 2006"}}. {{if .User.PolarID}}{{if .User.PolarEnding}}Ends at the close of this period.{{else}}Renews automatically.{{end}}{{else if .User.Subscription}}It renews by itself. <a href="/billing/manage">Manage subscription</a>{{else}}It does not renew by itself.{{end}}{{end}}</p>
{{if and .Polar (eq (print .User.Plan) "free") (not .Pending)}}
{{if .User.PolarID}}<p role="status">Your billing period ended. Check your existing subscription before paying again.</p>
{{else if not .User.PolarUpdated.IsZero}}<p>If a renewal failed, use the link in Polar’s email to pay the outstanding invoice. Avoid starting a second subscription. Refresh this page after payment.</p>{{end}}
{{end}}
{{if and .Polar .User.PolarID}}<form method="post" action="/billing/polar/manage"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="btn">Manage Polar subscription</button></form>{{end}}
<div class="plans">
<div class="plan"><h3>Free</h3><div class="price">$0</div><p class="sm mut">{{(index .Limits "free").Targets}} target, {{(index .Limits "free").Scans}} scans/mo</p></div>
<div class="plan"><h3>Pro</h3><div class="price">$49<span class="sm mut">/mo</span></div>
<p class="sm mut">{{(index .Limits "pro").Targets}} targets, {{(index .Limits "pro").Scans}} scans/mo</p>
{{if and .Polar (eq (print .User.Plan) "free") (not .Pending) (not .User.PolarID)}}<form method="post" action="/billing/polar/checkout"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="plan" value="pro"><button class="btn">Try with Polar</button></form>{{else if and .Paystack (not .User.Subscription)}}<a class="btn" href="/billing/checkout?plan=pro">Continue with Paystack</a>{{end}}</div>
<div class="plan"><h3>Team</h3><div class="price">$199<span class="sm mut">/mo</span></div>
<p class="sm mut">{{(index .Limits "team").Targets}} targets, {{(index .Limits "team").Scans}} scans/mo</p>
{{if and .Polar (eq (print .User.Plan) "free") (not .Pending) (not .User.PolarID)}}<form method="post" action="/billing/polar/checkout"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="plan" value="team"><button class="btn">Try with Polar</button></form>{{else if and .Paystack (not .User.Subscription)}}<a class="btn" href="/billing/checkout?plan=team">Continue with Paystack</a>{{end}}</div>
</div>{{template "layout_bot" .}}{{end}}
`))

var _ = template.HTMLEscapeString
