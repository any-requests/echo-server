package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// GitHub repository badge.
//
// The console shows a "star us on GitHub" badge in the header. The star count
// is fetched from the public GitHub API and cached process-wide for 30 minutes:
// GitHub's unauthenticated limit is 60 requests/hour per IP, and a console that
// reloaded the count on every page view would burn it instantly (and be rude to
// the API besides). On any failure the last successful value is served, so the
// badge keeps rendering a stale-but-correct number instead of dropping out.

const (
	// githubCacheTTL is the minimum interval between upstream refreshes.
	githubCacheTTL = 30 * time.Minute
	// githubAPITimeout bounds one GitHub API call. The endpoint is not on the
	// echo path, but a hung request would pile up console handlers.
	githubAPITimeout = 5 * time.Second
	// defaultGitHubRepo is what the badge links to when the operator has not
	// set github_repo.
	defaultGitHubRepo = "any-requests/echo-server"
)

// githubStarState is the process-wide cache. A single mutex covers it: the
// critical section is a field read, and the slow upstream call happens outside
// the lock (see githubStars). `starsRepo` names the repository the cached
// `stars` belong to; `attemptRepo` names the repository the last attempt was
// for. Tracking both stops a repo switch from serving the previous repo's
// star count for the full TTL: the window only applies to the repo the cached
// answer actually belongs to.
var githubStarState = struct {
	sync.Mutex
	starsRepo   string
	attemptRepo string
	stars       int
	ok          bool      // a successful upstream answer has been stored
	fetchedAt   time.Time // when the last successful fetch happened
	attemptAt   time.Time // when the last attempt (success or failure) happened
}{}

// githubRepo returns the configured owner/name, falling back to the built-in.
func githubRepo() string {
	if v := strings.TrimSpace(GetConfig("github_repo")); v != "" {
		return v
	}
	return defaultGitHubRepo
}

// validGitHubRepo rejects values that could escape into the API URL.
func validGitHubRepo(s string) bool {
	if s == "" || len(s) > 100 {
		return false
	}
	parts := strings.Split(s, "/")
	if len(parts) != 2 {
		return false
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return false
		}
		for _, r := range p {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
				r == '-' || r == '_' || r == '.') {
				return false
			}
		}
	}
	return true
}

// githubStars fetches stargazers_count for repo, honoring the 30-minute cache.
// It never returns an error to the caller: a failed fetch yields the previous
// value for the SAME repo (when one exists) and ok=false so the UI can mark it
// stale; a failure for a newly configured repo yields ok=false with zero stars
// rather than another repo's count.
func githubStars() (stars int, fetchedAt time.Time, ok bool) {
	repo := githubRepo()

	githubStarState.Lock()
	// Inside the cache window for this repo: serve what is stored, whether the
	// last attempt succeeded or failed. A different repo than the one the
	// cached stars belong to misses the window and triggers a fetch.
	if !githubStarState.attemptAt.IsZero() && time.Since(githubStarState.attemptAt) < githubCacheTTL &&
		githubStarState.attemptRepo == repo {
		s, at, good := githubStarState.stars, githubStarState.fetchedAt, githubStarState.ok
		githubStarState.Unlock()
		return s, at, good
	}
	// Mark the attempt before releasing the lock: concurrent console requests
	// then see "a fetch is in flight / recently attempted" and read the cached
	// value instead of firing a second upstream call.
	githubStarState.attemptAt = time.Now()
	githubStarState.attemptRepo = repo
	githubStarState.Unlock()

	s, at, good := fetchGitHubStars(repo)
	githubStarState.Lock()
	defer githubStarState.Unlock()
	if good {
		// Another request may have stored a newer answer for this repo while
		// this fetch was in flight; do not overwrite it with an older one.
		if githubStarState.ok && githubStarState.starsRepo == repo && at.Before(githubStarState.fetchedAt) {
			return githubStarState.stars, githubStarState.fetchedAt, true
		}
		githubStarState.starsRepo = repo
		githubStarState.stars = s
		githubStarState.fetchedAt = at
		githubStarState.ok = true
		return s, at, true
	}
	// The fetch failed. Keep a previous value only when it belongs to this same
	// repo; never hand back another repo's star count.
	if githubStarState.ok && githubStarState.starsRepo == repo {
		return githubStarState.stars, githubStarState.fetchedAt, true
	}
	return 0, time.Time{}, false
}

// fetchGitHubStars performs one upstream call.
func fetchGitHubStars(repo string) (int, time.Time, bool) {
	if !validGitHubRepo(repo) {
		return 0, time.Time{}, false
	}
	client := &http.Client{Timeout: githubAPITimeout}
	req, err := http.NewRequest(http.MethodGet, "https://api.github.com/repos/"+repo, nil)
	if err != nil {
		return 0, time.Time{}, false
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "echo-server-github-badge")
	resp, err := client.Do(req)
	if err != nil {
		return 0, time.Time{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, time.Time{}, false
	}
	var doc struct {
		Stars    int    `json:"stargazers_count"`
		FullName string `json:"full_name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return 0, time.Time{}, false
	}
	if doc.Stars < 0 {
		return 0, time.Time{}, false
	}
	return doc.Stars, time.Now().UTC(), true
}

// githubPublicBadgeHandler serves the badge to pages that are visible before
// login (the login and first-run setup screens). It returns only the repository
// link the operator configured — never the star count, and it never triggers an
// upstream GitHub call.
//
// Stars are deliberately excluded: GitHub's unauthenticated API limit is 60
// requests/hour per egress IP and the cache is process-wide, so letting
// anonymous visitors drive that counter would let them exhaust the budget that
// every logged-in user's badge shares. The logged-in badge keeps its stars from
// /api/github; the login page shows same link without a count.
func githubPublicBadgeHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	repo := githubRepo()
	if !validGitHubRepo(repo) {
		repo = defaultGitHubRepo
	}
	// site_name lets the pre-login screens show the operator's chosen name;
	// it is a display string the login page would show anyway, never a secret.
	writeJSON(w, map[string]any{
		"repo":      repo,
		"url":       "https://github.com/" + repo,
		"site_name": GetConfig("site_name"),
	})
}

// githubBadgeHandler serves the badge state to the console. It is not on the
// echo path and never exposes anything the console could not already read.
func githubBadgeHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	repo := githubRepo()
	stars, at, ok := githubStars()
	out := map[string]any{
		"repo":   repo,
		"url":    "https://github.com/" + repo,
		"stars":  stars,
		"cached": ok,
	}
	if ok {
		out["fetched_at"] = at.Format(time.RFC3339)
	}
	if !validGitHubRepo(repo) {
		out["error"] = fmt.Sprintf("github_repo %q is not a valid owner/name", repo)
	}
	writeJSON(w, out)
}
