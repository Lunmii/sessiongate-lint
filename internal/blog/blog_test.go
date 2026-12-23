package blog

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testMarkers = "<html><body>post\n<!-- SG_ADJACENT_NAV_START -->\n<!-- SG_ADJACENT_NAV_END -->\n</body></html>"

func day(s string) time.Time {
	d, err := time.Parse("2006-01-02", s)
	if err != nil {
		panic(err)
	}
	return d
}

func setup(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"blog/posts", "docs/blog"} {
		if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(d)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range []string{"newer-post", "older-post"} {
		if err := os.WriteFile(filepath.Join(root, "blog", "posts", s+".html"), []byte(testMarkers), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	m := &Manifest{Posts: []PostMeta{
		{Slug: "newer-post", Number: "02", Title: "Newer & better <post>", Summary: "n", PublishDate: "2026-12-27", DisplayDate: "Dec 27, 2026", RFC822Date: "Sun, 27 Dec 2026 08:00:00 +0000", Category: "c", Enabled: true},
		{Slug: "older-post", Number: "01", Title: "Older post", Summary: "o", PublishDate: "2026-12-22", DisplayDate: "Dec 22, 2026", RFC822Date: "Tue, 22 Dec 2026 08:00:00 +0000", Category: "c", Enabled: true},
	}}
	if err := SaveManifest(root, m); err != nil {
		t.Fatal(err)
	}
	return root
}

func read(t *testing.T, root, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(b)
}

func exists(root, rel string) bool {
	_, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel)))
	return err == nil
}

func TestFuturePostIsHiddenAndOnlyTeased(t *testing.T) {
	root := setup(t)
	if err := BuildSiteAt(root, day("2026-12-23")); err != nil {
		t.Fatal(err)
	}
	if exists(root, "docs/blog/newer-post.html") {
		t.Fatal("future post must not exist in docs/blog")
	}
	if !exists(root, "docs/blog/older-post.html") {
		t.Fatal("past post must be live")
	}
	for _, f := range []string{"docs/feed.xml", "docs/blog/older-post.html"} {
		if strings.Contains(read(t, root, f), "newer-post") {
			t.Errorf("%s must not mention the future post", f)
		}
	}
	hub := read(t, root, "docs/blog.html")
	if strings.Contains(hub, "newer-post") {
		t.Error("hub must not link to the future post")
	}
	if !strings.Contains(hub, "Next Article") || !strings.Contains(hub, "Dec 27, 2026") || !strings.Contains(hub, "Newer &amp; better &lt;post&gt;") {
		t.Error("hub must show only the title and drop date under Next Article")
	}
	feed := read(t, root, "docs/feed.xml")
	if !strings.Contains(feed, `<?xml-stylesheet type="text/xsl" href="./feed.xsl"?>`) {
		t.Error("feed must reference the XSL stylesheet")
	}
	var parsed struct {
		Channel struct {
			Items []struct {
				Title string `xml:"title"`
			} `xml:"item"`
		} `xml:"channel"`
	}
	if err := xml.Unmarshal([]byte(feed), &parsed); err != nil || len(parsed.Channel.Items) != 1 {
		t.Fatalf("feed must be valid XML with one item, err=%v items=%d", err, len(parsed.Channel.Items))
	}
	if exists(root, "docs/feed.html") {
		t.Error("docs/feed.html must not be generated")
	}
}

func TestPostDropsAutomaticallyOnItsDate(t *testing.T) {
	root := setup(t)
	if err := BuildSiteAt(root, day("2026-12-23")); err != nil {
		t.Fatal(err)
	}
	if err := BuildSiteAt(root, day("2026-12-27")); err != nil {
		t.Fatal(err)
	}
	if !exists(root, "docs/blog/newer-post.html") {
		t.Fatal("post must go live on its publish date")
	}
	for _, f := range []string{"docs/blog.html", "docs/feed.xml"} {
		if !strings.Contains(read(t, root, f), "newer-post") {
			t.Errorf("%s must list the post on its publish date", f)
		}
	}
	if strings.Contains(read(t, root, "docs/blog.html"), "Next Article") {
		t.Error("Next Article box must disappear when nothing is scheduled")
	}
	if !strings.Contains(read(t, root, "docs/blog/older-post.html"), "Next in Research") {
		t.Error("older post must link to the newer post once live")
	}
}

func TestManualDisableOverridesDateAndSlugsAreValidated(t *testing.T) {
	root := setup(t)
	if err := BuildSiteAt(root, day("2026-12-28")); err != nil {
		t.Fatal(err)
	}
	if err := SetEnabled(root, "newer-post", false); err != nil {
		t.Fatal(err)
	}
	if exists(root, "docs/blog/newer-post.html") || strings.Contains(read(t, root, "docs/feed.xml"), "newer-post") {
		t.Fatal("disabled post must be pulled even after its date")
	}
	if _, err := SourcePath(root, "../secrets"); err == nil {
		t.Error("path traversal slug must be rejected")
	}
	if err := SetEnabled(root, "does-not-exist", true); err == nil {
		t.Error("unknown slug must error")
	}
}
