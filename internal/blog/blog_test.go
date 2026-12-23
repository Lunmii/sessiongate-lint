package blog

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testMarkers = "<html><body>post\n<!-- SG_ADJACENT_NAV_START -->\n<!-- SG_ADJACENT_NAV_END -->\n</body></html>"

func setup(t *testing.T, publishedSecond bool) string {
	t.Helper()
	root := t.TempDir()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(root, "blog", "posts"), 0o755))
	must(os.MkdirAll(filepath.Join(root, "docs", "blog"), 0o755))
	must(os.WriteFile(filepath.Join(root, "blog", "posts", "newer-post.html"), []byte(testMarkers), 0o644))
	must(os.WriteFile(filepath.Join(root, "blog", "posts", "older-post.html"), []byte(testMarkers), 0o644))
	m := &Manifest{Posts: []PostMeta{
		{Slug: "newer-post", Number: "02", Title: "Newer & better <post>", Summary: "n", DisplayDate: "Dec 27, 2026", RFC822Date: "Sun, 27 Dec 2026 08:00:00 +0000", Category: "c", Published: publishedSecond},
		{Slug: "older-post", Number: "01", Title: "Older post", Summary: "o", DisplayDate: "Dec 22, 2026", RFC822Date: "Tue, 22 Dec 2026 08:00:00 +0000", Category: "c", Published: true},
	}}
	must(SaveManifest(root, m))
	must(BuildSite(root))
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

func TestSwitchOffHidesPostEverywhere(t *testing.T) {
	root := setup(t, false)

	if exists(root, "docs/blog/newer-post.html") {
		t.Fatal("unpublished post must not exist in docs/blog")
	}
	if !exists(root, "docs/blog/older-post.html") {
		t.Fatal("published post must exist")
	}
	for _, f := range []string{"docs/blog.html", "docs/feed.html", "docs/feed.xml", "docs/blog/older-post.html"} {
		if strings.Contains(read(t, root, f), "newer-post") {
			t.Errorf("%s must not mention the unpublished post", f)
		}
	}

	feed := read(t, root, "docs/feed.xml")
	if !strings.HasPrefix(feed, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<?xml-stylesheet type=\"text/css\" href=\"./feed.css\"?>") {
		t.Errorf("feed.xml must start with the CSS stylesheet instruction, got %q", feed[:80])
	}
	var parsed struct {
		Channel struct {
			Items []struct {
				Title string `xml:"title"`
			} `xml:"item"`
		} `xml:"channel"`
	}
	if err := xml.Unmarshal([]byte(feed), &parsed); err != nil {
		t.Fatalf("feed.xml is not valid XML: %v", err)
	}
	if len(parsed.Channel.Items) != 1 || parsed.Channel.Items[0].Title != "Older post" {
		t.Errorf("unexpected feed items: %+v", parsed.Channel.Items)
	}
}

func TestSwitchOnPublishesAndLinksNeighbours(t *testing.T) {
	root := setup(t, false)

	if err := SetPublished(root, "newer-post", true); err != nil {
		t.Fatal(err)
	}
	if !exists(root, "docs/blog/newer-post.html") {
		t.Fatal("post must be published after switching ON")
	}
	for _, f := range []string{"docs/blog.html", "docs/feed.html", "docs/feed.xml"} {
		if !strings.Contains(read(t, root, f), "newer-post") {
			t.Errorf("%s must list the published post", f)
		}
	}
	if !strings.Contains(read(t, root, "docs/blog/older-post.html"), "Next in Research") {
		t.Error("older post must link to the newer post when it is ON")
	}
	if !strings.Contains(read(t, root, "docs/blog/newer-post.html"), "Previous") {
		t.Error("newer post must link back to the older post")
	}
	feed := read(t, root, "docs/feed.xml")
	if !strings.Contains(feed, "Newer &amp; better &lt;post&gt;") {
		t.Error("feed titles must be XML-escaped")
	}

	if err := SetPublished(root, "newer-post", false); err != nil {
		t.Fatal(err)
	}
	if exists(root, "docs/blog/newer-post.html") {
		t.Fatal("post must be removed after switching OFF")
	}
	for _, f := range []string{"docs/blog.html", "docs/feed.html", "docs/feed.xml", "docs/blog/older-post.html"} {
		if strings.Contains(read(t, root, f), "newer-post") {
			t.Errorf("%s must no longer mention the post after switching OFF", f)
		}
	}
}

func TestPrivateDraftTakesPrecedenceAndSlugsAreValidated(t *testing.T) {
	root := setup(t, false)
	if err := os.MkdirAll(filepath.Join(root, "blog", "private-drafts"), 0o755); err != nil {
		t.Fatal(err)
	}
	draft := strings.Replace(testMarkers, "post", "PRIVATE-DRAFT", 1)
	if err := os.WriteFile(filepath.Join(root, "blog", "private-drafts", "newer-post.html"), []byte(draft), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := SetPublished(root, "newer-post", true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(t, root, "docs/blog/newer-post.html"), "PRIVATE-DRAFT") {
		t.Error("private draft must take precedence over blog/posts")
	}

	if _, err := SourcePath(root, "../secrets"); err == nil {
		t.Error("path traversal slug must be rejected")
	}
	if err := SetPublished(root, "does-not-exist", true); err == nil {
		t.Error("unknown slug must error")
	}
}
