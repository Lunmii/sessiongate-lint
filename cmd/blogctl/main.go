// blogctl rebuilds the public research pages. Posts go live automatically on their
// publish_date (UTC); a scheduled GitHub Action runs this every day.
//
//	go run ./cmd/blogctl -build                   # rebuild docs/ as of now
//	go run ./cmd/blogctl -build -date 2026-12-27  # preview what the site looks like on a date
//	go run ./cmd/blogctl -status
//	go run ./cmd/blogctl -disable <slug>          # manual override: pull a post
//	go run ./cmd/blogctl -enable  <slug>
package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/Lunmii/sessiongate-lint/internal/blog"
)

func main() {
	root := flag.String("root", ".", "Repository root")
	build := flag.Bool("build", false, "Rebuild docs/ from blog/posts.json")
	date := flag.String("date", "", "Build as of this UTC date (YYYY-MM-DD) instead of today")
	enable := flag.String("enable", "", "Re-enable a post (manual override)")
	disable := flag.String("disable", "", "Disable a post even after its publish date (manual override)")
	flag.Parse()

	now := time.Now().UTC()
	if *date != "" {
		d, err := time.Parse("2006-01-02", *date)
		must(err)
		now = d
	}

	switch {
	case *enable != "":
		must(blog.SetEnabled(*root, *enable, true))
	case *disable != "":
		must(blog.SetEnabled(*root, *disable, false))
	case *build:
		must(blog.BuildSiteAt(*root, now))
	}

	m, err := blog.LoadManifest(*root)
	must(err)
	today := now.Format("2006-01-02")
	for _, p := range m.Posts {
		state := "LIVE    "
		switch {
		case !p.Enabled:
			state = "DISABLED"
		case p.PublishDate > today:
			state = "SCHEDULED"
		}
		fmt.Printf("[%-9s] %s  %-28s %s\n", state, p.PublishDate, p.Slug, p.Title)
	}
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "blogctl:", err)
		os.Exit(1)
	}
}
