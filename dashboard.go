package main

import (
	"html/template"
	"net/http"
)

var dash = template.Must(template.New("base").Parse(`{{define "head"}}<!doctype html>
<html lang="en"><meta charset="utf-8"><meta http-equiv="refresh" content="5">
<meta name="viewport" content="width=device-width"><title>neverwin</title>
<style>
body{font:16px/1.5 system-ui;margin:2rem auto;max-width:76rem;padding:0 1rem;background:#fff;color:#1b1f24}
.wrap{overflow-x:auto}table{width:100%;border-collapse:collapse}th,td{text-align:left;vertical-align:top;padding:.5rem;border-bottom:1px solid #ccc}
.n{font-variant-numeric:tabular-nums;white-space:nowrap}.long{max-width:26rem;overflow-wrap:anywhere}
a{color:#0b5cad}h2{margin-top:2rem}
@media(prefers-color-scheme:dark){body{background:#14171a;color:#e6e8ea}th,td{border-color:#3a4047}a{color:#7ab8f5}}
</style>{{end}}

{{define "targets"}}{{if .}}<div class="wrap"><table><tr><th>Attack<th>Page they tried<th>Times</tr>
{{range .}}<tr><td>{{.Kind}}<td class="long">{{.Path}}<td class="n">{{.Count}}</tr>
{{end}}</table></div>{{else}}<p>No direct attacks yet.</p>{{end}}{{end}}

{{define "home"}}{{template "head"}}<h1>Scoreboard</h1>
{{if .Sessions}}<div class="wrap"><table><tr><th>Lock<th>Time wasted<th>Requests<th>Address<th>Caught by<th>First request<th>User agent<th></tr>
{{range .Sessions}}<tr><td class="n">{{.Level}}<td class="n">{{.Wasted}}<td class="n">{{.Hits}}<td>{{.IP}}{{range .Linked}}<br>also {{.}}{{end}}<td>{{.Why}}<td class="long">{{.Bait}}<td class="long">{{.UserAgent}}<td><a href="/session/{{.ID}}">Replay</a></tr>
{{end}}</table></div>{{else}}<p>Nobody is playing yet.</p>{{end}}
<h2>What attackers are looking for</h2><p>Check these pages in your real app first.</p>
{{template "targets" .Targets}}</html>{{end}}

{{define "session"}}{{template "head"}}<p><a href="/">Scoreboard</a></p>
<h1>{{.S.IP}}</h1>
<p>Caught by {{.S.Why}}. Opened {{.S.Level}} locks and wasted {{.S.Wasted}} over {{.S.Hits}} requests. The lure changed {{.S.Changes}} times.</p>
{{if .S.Linked}}<p>Same attacker, other addresses: {{range $i, $a := .S.Linked}}{{if $i}}, {{end}}{{$a}}{{end}}</p>{{end}}
<h2>What they were looking for</h2>{{template "targets" .Targets}}
<h2>Timeline</h2>
<div class="wrap"><table><tr><th>Time<th>After<th>What<th>Detail</tr>
{{range .Events}}<tr><td class="n">{{.At.Format "15:04:05"}}<td class="n">{{.After}}<td>{{.Kind}}{{if gt .Count 1}} ×{{.Count}}{{end}}<td class="long">{{.Detail}}</tr>
{{end}}</table></div></html>{{end}}`))

// Dashboard is served on its own private address, never on the public one.
func Dashboard(t *Tracker) http.Handler {
	mux := http.NewServeMux()
	render := func(w http.ResponseWriter, name string, data any) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Referrer-Policy", "no-referrer")
		_ = dash.ExecuteTemplate(w, name, data)
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		render(w, "home", map[string]any{"Sessions": t.Top(100), "Targets": t.Targets("", 20)})
	})
	mux.HandleFunc("GET /session/{id}", func(w http.ResponseWriter, r *http.Request) {
		s, events, ok := t.Replay(r.PathValue("id"))
		if !ok {
			http.NotFound(w, r)
			return
		}
		render(w, "session", map[string]any{"S": s, "Events": events, "Targets": t.Targets(s.ID, 50)})
	})
	mux.HandleFunc("GET /api/sessions", func(w http.ResponseWriter, r *http.Request) { reply(w, 200, t.Top(1000)) })
	mux.HandleFunc("GET /api/targets", func(w http.ResponseWriter, r *http.Request) { reply(w, 200, t.Targets("", 200)) })
	mux.HandleFunc("GET /api/sessions/{id}", func(w http.ResponseWriter, r *http.Request) {
		s, events, ok := t.Replay(r.PathValue("id"))
		if !ok {
			reply(w, 404, map[string]any{"error": "no such session"})
			return
		}
		reply(w, 200, map[string]any{"session": s, "targets": t.Targets(s.ID, 50), "events": events})
	})
	return mux
}
