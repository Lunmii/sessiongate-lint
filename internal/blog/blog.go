// Package blog builds the public research pages (docs/) from a manifest in which each post
// has an author-controlled ON/OFF "published" switch. Posts that are OFF are removed from
// docs/blog/, the research hub, the subscribe page and the RSS feed.
package blog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"text/template"
)

const (
	siteBase      = "https://lunmii.github.io/sessiongate-lint"
	navStart      = "<!-- SG_ADJACENT_NAV_START -->"
	navEnd        = "<!-- SG_ADJACENT_NAV_END -->"
	manifestRel   = "blog/posts.json"
	postsRel      = "blog/posts"
	draftsRel     = "blog/private-drafts"
	docsBlogRel   = "docs/blog"
	feedCSSHref   = "./feed.css"
	feedXMLProlog = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<?xml-stylesheet type=\"text/css\" href=\"" + feedCSSHref + "\"?>\n"
)

var slugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,80}$`)

// PostMeta describes one post in blog/posts.json.
type PostMeta struct {
	Slug        string   `json:"slug"`
	Number      string   `json:"number"`
	Title       string   `json:"title"`
	Summary     string   `json:"summary"`
	DisplayDate string   `json:"display_date"`
	RFC822Date  string   `json:"rfc822_date"`
	Category    string   `json:"category"`
	IsNew       bool     `json:"is_new"`
	Pills       []string `json:"pills"`
	Published   bool     `json:"published"`
}

// Manifest is the author-controlled list of posts, newest first.
type Manifest struct {
	Posts []PostMeta `json:"posts"`
}

// LoadManifest reads and validates blog/posts.json.
func LoadManifest(root string) (*Manifest, error) {
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(manifestRel))) // #nosec G304 -- author-local path under repo root
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("blog: invalid %s: %w", manifestRel, err)
	}
	seen := map[string]bool{}
	for _, p := range m.Posts {
		if !slugPattern.MatchString(p.Slug) {
			return nil, fmt.Errorf("blog: invalid slug %q", p.Slug)
		}
		if seen[p.Slug] {
			return nil, fmt.Errorf("blog: duplicate slug %q", p.Slug)
		}
		seen[p.Slug] = true
	}
	return &m, nil
}

// SaveManifest writes blog/posts.json.
func SaveManifest(root string, m *Manifest) error {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return os.WriteFile(filepath.Join(root, filepath.FromSlash(manifestRel)), raw, 0o644) // #nosec G306 -- public site manifest
}

// SetPublished flips the switch for one post and rebuilds docs/.
func SetPublished(root, slug string, published bool) error {
	m, err := LoadManifest(root)
	if err != nil {
		return err
	}
	found := false
	for i := range m.Posts {
		if m.Posts[i].Slug == slug {
			m.Posts[i].Published = published
			found = true
		}
	}
	if !found {
		return fmt.Errorf("blog: unknown post %q", slug)
	}
	if err := SaveManifest(root, m); err != nil {
		return err
	}
	return BuildSite(root)
}

// SourcePath returns the master HTML for a post. A copy in blog/private-drafts/ (git-ignored)
// takes precedence so an unpublished post can stay off the public repository entirely.
func SourcePath(root, slug string) (string, error) {
	if !slugPattern.MatchString(slug) {
		return "", fmt.Errorf("blog: invalid slug %q", slug)
	}
	for _, dir := range []string{draftsRel, postsRel} {
		p := filepath.Join(root, filepath.FromSlash(dir), slug+".html")
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("blog: no source file for %q in %s or %s", slug, draftsRel, postsRel)
}

func escapeHTML(s string) string { return html.EscapeString(s) }

func escapeXML(s string) string {
	var b bytes.Buffer
	_ = xmlEscape(&b, s)
	return b.String()
}

func xmlEscape(b *bytes.Buffer, s string) error {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	_, err := b.WriteString(r.Replace(s))
	return err
}

func adjacentNav(live []PostMeta, i int) string {
	var b strings.Builder
	if i > 0 {
		n := live[i-1]
		fmt.Fprintf(&b, `<a href="./%s.html" class="block p-5 rounded-lg border border-emerald-500/20 bg-[#111114] hover:border-emerald-500/40 transition-colors">`+
			`<div class="text-xs font-mono uppercase tracking-wider text-emerald-400">Next in Research</div>`+
			`<div class="mt-1 text-sm font-semibold text-white">Post #%s · %s &rarr;</div></a>`,
			n.Slug, escapeHTML(n.Number), escapeHTML(n.Title))
	}
	if i+1 < len(live) {
		p := live[i+1]
		fmt.Fprintf(&b, `<a href="./%s.html" class="block p-5 rounded-lg border border-white/[0.08] bg-[#111114] hover:border-white/20 transition-colors">`+
			`<div class="text-xs font-mono uppercase tracking-wider text-zinc-500">Previous</div>`+
			`<div class="mt-1 text-sm font-semibold text-white">Post #%s · %s</div></a>`,
			p.Slug, escapeHTML(p.Number), escapeHTML(p.Title))
	}
	if b.Len() == 0 {
		return ""
	}
	return `<div class="mt-10 space-y-4">` + b.String() + `</div>`
}

func injectNav(src, nav string) (string, error) {
	s := strings.Index(src, navStart)
	e := strings.Index(src, navEnd)
	if s < 0 || e < 0 || e < s {
		return "", errors.New("blog: post source is missing the SG_ADJACENT_NAV markers")
	}
	return src[:s+len(navStart)] + "\n" + nav + "\n" + src[e:], nil
}

// BuildSite regenerates docs/ from the manifest and the master post sources.
func BuildSite(root string) error {
	m, err := LoadManifest(root)
	if err != nil {
		return err
	}
	var live []PostMeta
	for _, p := range m.Posts {
		if p.Published {
			live = append(live, p)
		}
	}

	if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(docsBlogRel)), 0o755); err != nil { // #nosec G301 -- public site dir
		return err
	}
	for _, p := range m.Posts {
		if p.Published {
			continue
		}
		out := filepath.Join(root, filepath.FromSlash(docsBlogRel), p.Slug+".html")
		if err := os.Remove(out); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	for i, p := range live {
		srcPath, err := SourcePath(root, p.Slug)
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(srcPath) // #nosec G304 -- slug validated against strict pattern
		if err != nil {
			return err
		}
		page, err := injectNav(string(raw), adjacentNav(live, i))
		if err != nil {
			return fmt.Errorf("%s: %w", p.Slug, err)
		}
		out := filepath.Join(root, filepath.FromSlash(docsBlogRel), p.Slug+".html")
		if err := os.WriteFile(out, []byte(page), 0o644); err != nil { // #nosec G306 -- public site page
			return err
		}
	}

	data := struct {
		Live    []PostMeta
		FeedURL string
	}{Live: live, FeedURL: siteBase + "/feed.xml"}

	if err := renderTo(filepath.Join(root, "docs", "blog.html"), hubTmpl, data); err != nil {
		return err
	}
	if err := renderTo(filepath.Join(root, "docs", "feed.html"), subscribeTmpl, data); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(root, "docs", "feed.xml"), []byte(buildFeedXML(live)), 0o644) // #nosec G306 -- public feed
}

func buildFeedXML(live []PostMeta) string {
	var b strings.Builder
	b.WriteString(feedXMLProlog)
	b.WriteString("<rss version=\"2.0\" xmlns:atom=\"http://www.w3.org/2005/Atom\">\n  <channel>\n")
	b.WriteString("    <title>SessionGate Engineering Research</title>\n")
	b.WriteString("    <link>" + siteBase + "/blog.html</link>\n")
	b.WriteString("    <description>Empirical AWS IAM benchmarks and build notes from SessionGate.</description>\n")
	b.WriteString("    <language>en</language>\n")
	b.WriteString("    <atom:link href=\"" + siteBase + "/feed.xml\" rel=\"self\" type=\"application/rss+xml\" />\n")
	for _, p := range live {
		link := siteBase + "/blog/" + p.Slug + ".html"
		b.WriteString("    <item>\n")
		b.WriteString("      <title>" + escapeXML(p.Title) + "</title>\n")
		b.WriteString("      <link>" + link + "</link>\n")
		b.WriteString("      <guid isPermaLink=\"true\">" + link + "</guid>\n")
		b.WriteString("      <pubDate>" + escapeXML(p.RFC822Date) + "</pubDate>\n")
		b.WriteString("      <description>" + escapeXML(p.Summary) + "</description>\n")
		b.WriteString("    </item>\n")
	}
	b.WriteString("  </channel>\n</rss>\n")
	return b.String()
}

func renderTo(path string, t *template.Template, data any) error {
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644) // #nosec G306 -- public site page
}

var funcs = template.FuncMap{"esc": escapeHTML}

const sharedHead = `<meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <link rel="alternate" type="application/rss+xml" title="SessionGate Engineering Research" href="./feed.xml" />
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet" />
  <script src="https://cdn.tailwindcss.com"></script>
  <script>
    tailwind.config = { theme: { extend: { fontFamily: {
      sans: ['Inter', '-apple-system', 'BlinkMacSystemFont', 'Segoe UI', 'sans-serif'],
      mono: ['JetBrains Mono', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'monospace'] } } } };
  </script>
  <style>
    :root { color-scheme: dark; }
    body { background-color: #09090B; color: #FAFAFA; font-feature-settings: "cv02", "cv03", "cv04", "cv11"; }
    .subtle-grid {
      background-image:
        linear-gradient(to right, rgba(255, 255, 255, 0.025) 1px, transparent 1px),
        linear-gradient(to bottom, rgba(255, 255, 255, 0.025) 1px, transparent 1px);
      background-size: 48px 48px;
    }
  </style>`

const sharedHeader = `<header class="sticky top-0 z-40 border-b border-white/[0.08] bg-[#09090B]/85 backdrop-blur-md">
    <div class="max-w-6xl mx-auto px-5 sm:px-6 h-16 flex items-center justify-between gap-6">
      <a href="./index.html" class="flex items-center gap-2.5 shrink-0">
        <svg width="24" height="24" viewBox="0 0 24 24" fill="none" aria-hidden="true">
          <rect x="2.25" y="2.25" width="19.5" height="19.5" rx="4.5" stroke="#E4E4E7" stroke-width="1.5"/>
          <path d="M8 8.5V15.5M16 8.5V15.5M8 12H16" stroke="#10B981" stroke-width="1.75" stroke-linecap="square"/>
        </svg>
        <span class="font-semibold tracking-tight text-[15px] text-white">SessionGate</span>
        <span class="hidden sm:inline-flex items-center px-2 py-0.5 text-[11px] font-mono text-zinc-400 border border-white/10 rounded bg-white/[0.03]">v0.1.2</span>
      </a>
      <nav class="hidden md:flex items-center gap-7 text-[13px] font-medium text-zinc-400">
        <a href="./index.html#benchmark" class="hover:text-white transition-colors">Benchmark</a>
        <a href="./index.html#architecture" class="hover:text-white transition-colors">Architecture</a>
        <a href="./index.html#controls" class="hover:text-white transition-colors">Security Controls</a>
        <a href="./blog.html" class="text-white">Research</a>
      </nav>
      <div class="flex items-center gap-2.5 text-[13px] shrink-0">
        <a href="https://github.com/Lunmii/sessiongate-lint" target="_blank" rel="noopener noreferrer"
           class="hidden sm:inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-white/10 text-zinc-300 hover:text-white hover:border-white/20 bg-white/[0.02] transition-colors font-medium">GitHub Action</a>
        <a href="./index.html#console"
           class="inline-flex items-center px-3.5 py-1.5 rounded-md bg-white text-zinc-950 font-medium hover:bg-zinc-200 transition-colors">Open Console</a>
      </div>
    </div>
  </header>`

const sharedFooter = `<footer class="bg-[#09090B]">
    <div class="max-w-6xl mx-auto px-5 sm:px-6 py-10 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 text-xs text-zinc-500">
      <div><span class="text-zinc-300 font-medium">SessionGate</span> · Zero-Trust AWS Credential Broker &amp; SigV4 Proxy</div>
      <div class="flex flex-wrap items-center gap-5 font-mono">
        <a href="./index.html" class="hover:text-zinc-300 transition-colors">Home</a>
        <a href="./feed.html" class="hover:text-zinc-300 transition-colors">RSS</a>
        <a href="https://github.com/Lunmii/sessiongate-lint" target="_blank" rel="noopener noreferrer" class="hover:text-zinc-300 transition-colors">GitHub Marketplace (v0.1.2)</a>
        <a href="mailto:lumii.dev@gmail.com" class="hover:text-zinc-300 transition-colors">lumii.dev@gmail.com</a>
      </div>
    </div>
  </footer>`

const cardTmpl = `{{define "card"}}<a href="./blog/{{.Slug}}.html" class="block p-6 rounded-lg border border-white/[0.08] bg-[#111114] hover:border-white/20 transition-colors">
          <div class="flex flex-wrap items-center gap-2 text-xs font-mono">
            {{if .IsNew}}<span class="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-400">NEW</span>{{end}}
            <span class="text-zinc-500">{{esc .DisplayDate}}</span>
            <span class="text-zinc-500">·</span>
            <span class="text-zinc-400 uppercase tracking-wider">{{esc .Category}}</span>
          </div>
          <h2 class="mt-3 text-xl font-semibold tracking-[-0.02em] text-white">{{esc .Title}}</h2>
          <p class="mt-2 text-sm text-zinc-400 leading-relaxed">{{esc .Summary}}</p>
          <div class="mt-4 flex flex-wrap gap-2 text-xs font-mono text-zinc-300">{{range .Pills}}
            <span class="px-2 py-1 rounded border border-white/10 bg-white/[0.03]">{{esc .}}</span>{{end}}
          </div>
        </a>{{end}}`

var hubTmpl = template.Must(template.New("hub").Funcs(funcs).Parse(cardTmpl + `<!DOCTYPE html>
<html lang="en" class="dark scroll-smooth">
<head>
  <title>Engineering Research | SessionGate</title>
  <meta name="description" content="Empirical AWS IAM benchmarks and build notes from SessionGate. Every post comes from a live AWS measurement or a real hardening problem found while building." />
  <link rel="canonical" href="https://lunmii.github.io/sessiongate-lint/blog.html" />
  ` + sharedHead + `
</head>
<body class="antialiased selection:bg-emerald-500/20 selection:text-emerald-200">
  ` + sharedHeader + `
  <main>
    <section class="relative subtle-grid border-b border-white/[0.08]">
      <div class="max-w-4xl mx-auto px-5 sm:px-6 pt-16 pb-14 sm:pt-20">
        <div class="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-white/10 bg-[#111114] text-xs font-mono text-zinc-300 mb-6">
          <span class="w-1.5 h-1.5 rounded-full bg-emerald-500"></span>
          <span>Engineering Research · AWS IAM &amp; Agent Containment</span>
        </div>
        <h1 class="text-3xl sm:text-4xl lg:text-[44px] font-semibold tracking-[-0.03em] leading-[1.1] text-white">
          Empirical AWS IAM benchmarks and build notes.
        </h1>
        <p class="mt-5 text-base sm:text-lg text-zinc-400 leading-relaxed max-w-3xl">
          Every post comes from a live AWS measurement or a real hardening problem we hit while building SessionGate. Numbers where we have them, and the caveats where we do not.
        </p>
        <div class="mt-7 flex flex-wrap gap-3">
          <a href="./feed.html" class="inline-flex items-center gap-2 px-4 py-2 rounded-md border border-white/15 bg-[#111114] text-sm text-zinc-200 font-medium hover:border-white/30 hover:text-white transition-colors">Subscribe / RSS</a>
          <button id="copy-rss-inline" type="button" class="inline-flex items-center gap-2 px-4 py-2 rounded-md border border-white/15 bg-[#111114] text-sm text-zinc-200 font-medium hover:border-white/30 hover:text-white transition-colors">Copy RSS URL</button>
        </div>
      </div>
    </section>

    <section class="border-b border-white/[0.08]">
      <div class="max-w-4xl mx-auto px-5 sm:px-6 py-14 space-y-5">
        {{range .Live}}{{template "card" .}}
        {{else}}<p class="text-sm text-zinc-400">First post coming soon.</p>{{end}}
        <div class="p-6 rounded-lg border border-dashed border-white/15 bg-transparent">
          <div class="text-xs font-mono uppercase tracking-wider text-zinc-500">Up next in the lab</div>
          <p class="mt-2 text-sm text-zinc-400 leading-relaxed">
            Does the warm-cache window repeat on DynamoDB, CloudWatch Logs and EC2? We are re-running the eu-north-1 probe across more services, including a test that revokes by session tag instead of by user id.
          </p>
        </div>
      </div>
    </section>
  </main>
  ` + sharedFooter + `
  <script>
    (function () {
      var b = document.getElementById("copy-rss-inline");
      if (!b) return;
      var url = "{{.FeedURL}}";
      b.addEventListener("click", function () {
        function done() { b.textContent = "Copied \u2713"; setTimeout(function () { b.textContent = "Copy RSS URL"; }, 2000); }
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(url).then(done, function () { window.prompt("Copy this:", url); });
        } else { window.prompt("Copy this:", url); }
      });
    })();
  </script>
</body>
</html>
`))

var subscribeTmpl = template.Must(template.New("subscribe").Funcs(funcs).Parse(cardTmpl + `<!DOCTYPE html>
<html lang="en" class="dark scroll-smooth">
<head>
  <title>Subscribe | SessionGate Engineering Research</title>
  <meta name="description" content="Subscribe to SessionGate Engineering Research via RSS, Slack, Feedly or Inoreader. No account or browser extension required." />
  <link rel="canonical" href="https://lunmii.github.io/sessiongate-lint/feed.html" />
  ` + sharedHead + `
</head>
<body class="antialiased selection:bg-emerald-500/20 selection:text-emerald-200">
  ` + sharedHeader + `
  <main>
    <section class="relative subtle-grid border-b border-white/[0.08]">
      <div class="max-w-4xl mx-auto px-5 sm:px-6 pt-16 pb-14 sm:pt-20">
        <a href="./blog.html" class="inline-block mb-5 text-xs font-mono text-zinc-400 hover:text-white transition-colors">&larr; Back to Engineering Research</a>
        <div class="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-white/10 bg-[#111114] text-xs font-mono text-zinc-300 mb-6">
          <span class="w-1.5 h-1.5 rounded-full bg-emerald-500"></span>
          <span>RSS 2.0 Web Feed · No Account Required</span>
        </div>
        <h1 class="text-3xl sm:text-4xl lg:text-[44px] font-semibold tracking-[-0.03em] leading-[1.1] text-white">
          Subscribe to SessionGate Engineering Research.
        </h1>
        <p class="mt-5 text-base sm:text-lg text-zinc-400 leading-relaxed max-w-3xl">
          Follow new AWS IAM benchmarks and SigV4 proxy hardening notes in Slack or your favorite RSS reader. No browser extension needed.
        </p>

        <div class="mt-8 p-5 rounded-lg border border-white/[0.08] bg-[#111114]">
          <div class="text-xs font-mono uppercase tracking-wider text-zinc-500">RSS feed URL</div>
          <div class="mt-3 flex flex-col sm:flex-row gap-3">
            <input id="feed-url" readonly value="{{.FeedURL}}"
                   class="flex-1 px-3 py-2.5 rounded-md bg-[#09090B] border border-white/10 text-zinc-200 font-mono text-xs focus:outline-none focus:border-white/30" />
            <button id="copy-rss-btn" type="button"
                    class="px-4 py-2.5 rounded-md bg-white text-zinc-950 text-sm font-medium hover:bg-zinc-200 transition-colors">Copy Feed URL</button>
          </div>
          <div class="mt-4 flex flex-wrap gap-3 text-sm">
            <button id="copy-slack-btn" type="button"
                    class="px-3.5 py-2 rounded-md border border-white/15 bg-[#09090B] text-zinc-200 font-medium hover:border-white/30 hover:text-white transition-colors">Copy Slack Command</button>
            <a href="https://feedly.com/i/subscription/feed%2Fhttps%3A%2F%2Flunmii.github.io%2Fsessiongate-lint%2Ffeed.xml" target="_blank" rel="noopener noreferrer"
               class="px-3.5 py-2 rounded-md border border-white/15 bg-[#09090B] text-zinc-200 font-medium hover:border-white/30 hover:text-white transition-colors">Open in Feedly &nearr;</a>
            <a href="https://www.inoreader.com/?add_feed=https%3A%2F%2Flunmii.github.io%2Fsessiongate-lint%2Ffeed.xml" target="_blank" rel="noopener noreferrer"
               class="px-3.5 py-2 rounded-md border border-white/15 bg-[#09090B] text-zinc-200 font-medium hover:border-white/30 hover:text-white transition-colors">Open in Inoreader &nearr;</a>
          </div>
        </div>
      </div>
    </section>

    <section class="border-b border-white/[0.08]">
      <div class="max-w-4xl mx-auto px-5 sm:px-6 py-14 space-y-5">
        <div class="text-xs font-mono uppercase tracking-wider text-zinc-500">In the feed</div>
        {{range .Live}}{{template "card" .}}
        {{else}}<p class="text-sm text-zinc-400">First post coming soon.</p>{{end}}
      </div>
    </section>
  </main>
  ` + sharedFooter + `
  <script>
    (function () {
      function wire(id, text, doneLabel) {
        var btn = document.getElementById(id);
        if (!btn) return;
        var original = btn.textContent;
        btn.addEventListener("click", function () {
          function done() { btn.textContent = doneLabel; setTimeout(function () { btn.textContent = original; }, 2000); }
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text).then(done, function () { window.prompt("Copy this:", text); });
          } else { window.prompt("Copy this:", text); }
        });
      }
      var url = "{{.FeedURL}}";
      wire("copy-rss-btn", url, "Copied \u2713");
      wire("copy-slack-btn", "/feed subscribe " + url, "Slack Command Copied \u2713");
    })();
  </script>
</body>
</html>
`))
