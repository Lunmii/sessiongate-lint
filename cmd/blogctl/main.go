// blogctl is the author-only publish switch for the SessionGate research blog.
//
//	go run ./cmd/blogctl -status
//	go run ./cmd/blogctl -on  sigv4-proxy-bypass-paths
//	go run ./cmd/blogctl -off sigv4-proxy-bypass-paths
//	go run ./cmd/blogctl -build
//	go run ./cmd/blogctl -serve          # local switch console on http://127.0.0.1:8787
package main

import (
	"flag"
	"fmt"
	"html"
	"net"
	"net/http"
	"os"
	"strings"
	"text/template"
	"time"

	"github.com/Lunmii/sessiongate-lint/internal/blog"
)

func main() {
	root := flag.String("root", ".", "Repository root")
	status := flag.Bool("status", false, "Print the ON/OFF state of every post")
	on := flag.String("on", "", "Publish the post with this slug (switch ON) and rebuild docs/")
	off := flag.String("off", "", "Unpublish the post with this slug (switch OFF) and rebuild docs/")
	build := flag.Bool("build", false, "Rebuild docs/ from blog/posts.json")
	serve := flag.Bool("serve", false, "Start the local author switch console")
	addr := flag.String("addr", "127.0.0.1:8787", "Listen address for -serve (loopback only)")
	flag.Parse()

	switch {
	case *on != "":
		must(blog.SetPublished(*root, *on, true))
		fmt.Printf("ON: %s published. Commit and push to make it live.\n", *on)
		printStatus(*root)
	case *off != "":
		must(blog.SetPublished(*root, *off, false))
		fmt.Printf("OFF: %s unpublished. Commit and push to take it down.\n", *off)
		printStatus(*root)
	case *build:
		must(blog.BuildSite(*root))
		fmt.Println("docs/ rebuilt.")
		printStatus(*root)
	case *serve:
		must(runStudio(*root, *addr))
	default:
		printStatus(*root)
		_ = status
	}
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "blogctl:", err)
		os.Exit(1)
	}
}

func printStatus(root string) {
	m, err := blog.LoadManifest(root)
	must(err)
	for _, p := range m.Posts {
		state := "OFF"
		if p.Published {
			state = "ON "
		}
		fmt.Printf("[%s] %-13s %-28s %s\n", state, p.DisplayDate, p.Slug, p.Title)
	}
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func allowedHost(h string) bool {
	host, _, err := net.SplitHostPort(h)
	if err != nil {
		host = h
	}
	return host == "127.0.0.1" || host == "localhost" || host == "[::1]" || host == "::1"
}

var studioTmpl = template.Must(template.New("studio").Funcs(template.FuncMap{"esc": html.EscapeString}).Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8" /><meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Blog switch (local)</title>
<style>
  body { margin:0; background:#09090B; color:#FAFAFA; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,sans-serif; }
  main { max-width:760px; margin:0 auto; padding:40px 20px; }
  h1 { font-size:24px; letter-spacing:-0.02em; margin:0 0 6px; }
  .sub { color:#A1A1AA; font-size:14px; margin:0 0 24px; }
  .row { display:flex; align-items:center; justify-content:space-between; gap:16px; background:#111114; border:1px solid rgba(255,255,255,0.08); border-radius:8px; padding:16px 18px; margin-bottom:12px; }
  .t { font-weight:600; font-size:15px; } .m { color:#71717A; font-size:12px; font-family:ui-monospace,Consolas,monospace; margin-top:4px; }
  .m a { color:#10B981; text-decoration:none; }
  form { margin:0; }
  button { cursor:pointer; border:0; border-radius:999px; width:64px; height:32px; position:relative; font-size:11px; font-weight:600; letter-spacing:0.04em; }
  button.on { background:#10B981; color:#04120C; text-align:left; padding-left:12px; }
  button.off { background:#3F3F46; color:#E4E4E7; text-align:right; padding-right:12px; }
  .note { color:#71717A; font-size:12px; margin-top:20px; line-height:1.6; }
  code { background:rgba(255,255,255,0.06); padding:1px 5px; border-radius:4px; }
</style></head>
<body><main>
<h1>Blog switch</h1>
<p class="sub">Only you can see this page (it listens on this computer only). ON publishes a post to the site, OFF takes it down.</p>
{{range .Posts}}<div class="row">
  <div><div class="t">#{{esc .Number}} {{esc .Title}}</div>
  <div class="m">{{esc .DisplayDate}} · {{esc .Slug}} · <a href="/preview/{{esc .Slug}}" target="_blank">Preview</a></div></div>
  <form method="post" action="/toggle"><input type="hidden" name="slug" value="{{esc .Slug}}" />
    <input type="hidden" name="to" value="{{if .Published}}off{{else}}on{{end}}" />
    <button class="{{if .Published}}on{{else}}off{{end}}" type="submit">{{if .Published}}ON{{else}}OFF{{end}}</button></form>
</div>{{end}}
<p class="note">Flipping a switch rebuilds the <code>docs/</code> folder on your computer. To make it live, commit and push the changes and merge the pull request.</p>
</main></body></html>`))

func runStudio(root, addr string) error {
	if !isLoopbackAddr(addr) {
		return fmt.Errorf("refusing to listen on %q: the switch console is loopback-only", addr)
	}
	mux := http.NewServeMux()

	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		if !allowedHost(r.Host) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		m, err := blog.LoadManifest(root)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = studioTmpl.Execute(w, m)
	})

	mux.HandleFunc("POST /toggle", func(w http.ResponseWriter, r *http.Request) {
		if !allowedHost(r.Host) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		slug := r.PostForm.Get("slug")
		to := strings.ToLower(r.PostForm.Get("to"))
		if to != "on" && to != "off" {
			http.Error(w, "bad value", http.StatusBadRequest)
			return
		}
		if err := blog.SetPublished(root, slug, to == "on"); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})

	mux.HandleFunc("GET /preview/{slug}", func(w http.ResponseWriter, r *http.Request) {
		if !allowedHost(r.Host) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		p, err := blog.SourcePath(root, r.PathValue("slug"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		raw, err := os.ReadFile(p) // #nosec G304 -- slug validated by blog.SourcePath
		if err != nil {
			http.NotFound(w, r)
			return
		}
		page := string(raw)
		if s, e := strings.Index(page, "<!-- SG_ADJACENT_NAV_START -->"), strings.Index(page, "<!-- SG_ADJACENT_NAV_END -->"); s >= 0 && e > s {
			page = page[:s] + page[e:]
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(page))
	})

	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	fmt.Printf("Blog switch console: http://%s  (Ctrl+C to stop)\n", addr)
	return srv.ListenAndServe()
}
