import React, { useEffect, useState } from 'react';
import { Tooltip } from 'antd';
import { GithubOutlined, StarFilled } from '@ant-design/icons';

interface BadgeState {
  repo: string;
  url: string;
  stars: number;
  cached: boolean;
  fetched_at?: string;
}

// Module-level cache: the star count is fetched at most once per half hour
// per browser, even across page switches and reloads inside that window.
// The server also caches for 30 minutes, so both layers agree on the cadence.
const CACHE_KEY = 'echo_github_badge';
const CACHE_TTL_MS = 30 * 60 * 1000;

const readCache = (): { state: BadgeState; at: number } | null => {
  try {
    const raw = localStorage.getItem(CACHE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as { state: BadgeState; at: number };
    if (!parsed?.state?.repo || typeof parsed.at !== 'number') return null;
    return parsed;
  } catch {
    return null;
  }
};

const writeCache = (state: BadgeState) => {
  try {
    localStorage.setItem(CACHE_KEY, JSON.stringify({ state, at: Date.now() }));
  } catch {
    /* storage disabled: the badge just refetches */
  }
};

const formatStars = (n: number): string => (n >= 1000 ? `${(n / 1000).toFixed(1).replace(/\.0$/, '')}k` : String(n));

interface Props {
  // Optional: the login and first-run screens render the badge before a session
  // exists. Without a token the badge links via the public endpoint and shows
  // no star count.
  token?: string;
}

// GitHub repo badge, shown on every page. Logged in, it is a star counter
// fetched from /api/github (cached 30 min). Before login there is no session,
// so it falls back to /api/public/github, which returns just the link and never
// spends the shared GitHub API budget. Either way the repo URL always renders,
// so the badge is present even if both fetches fail.
const GitHubBadge: React.FC<Props> = ({ token }) => {
  const [state, setState] = useState<BadgeState | null>(() => {
    const hit = readCache();
    return hit && Date.now() - hit.at < CACHE_TTL_MS ? hit.state : null;
  });

  useEffect(() => {
    let cancelled = false;
    const endpoint = token ? '/api/github' : '/api/public/github';
    const headers: Record<string, string> = token ? { Authorization: 'Bearer ' + token } : {};

    if (token) {
      const cached = readCache();
      if (cached && Date.now() - cached.at < CACHE_TTL_MS) {
        setState(cached.state);
        return;
      }
    }
    fetch(endpoint, { headers })
      .then(res => (res.ok ? res.json() : null))
      .then((data: BadgeState | null) => {
        if (cancelled || !data?.repo) return;
        // Keep the previous star count when the upstream fetch failed, so a
        // rate-limited GitHub does not blank the badge.
        setState(prev => (data.cached || !prev ? data : { ...prev, url: data.url, repo: data.repo }));
        if (data.cached) writeCache(data);
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [token]);

  const repo = state?.repo || 'crawler-requests/echo-server';
  const url = state?.url || `https://github.com/${repo}`;
  const hasStars = !!state?.cached;

  return (
    <Tooltip title={`${repo} · 在 GitHub 上查看源码、提 issue 或点个 star`}>
      <a
        className="github-badge"
        href={url}
        target="_blank"
        rel="noopener noreferrer"
        aria-label={`GitHub: ${repo}`}
      >
        <GithubOutlined className="github-badge-icon" style={{ fontSize: 15 }} />
        {hasStars && (
          <span className="github-badge-stars">
            <StarFilled style={{ fontSize: 12 }} />
            {formatStars(state!.stars)}
          </span>
        )}
      </a>
    </Tooltip>
  );
};

export default GitHubBadge;
