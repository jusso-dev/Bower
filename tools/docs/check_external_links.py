"""Check external HTTP(S) links in the built documentation site using only the stdlib."""

from __future__ import annotations

import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
import ipaddress
from pathlib import Path
import sys
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

# Keep URLs out of the User-Agent: some government WAFs (cyber.gov.au) silently drop
# requests whose User-Agent contains one, which surfaces as a read timeout.
USER_AGENT = "Bower-Docs-Link-Checker/1.0 (jusso-dev/Bower)"

REPO_ROOT = Path(__file__).resolve().parents[2]
# Links into this repository on the default branch, and into the published site itself,
# are verified against the checkout and build output instead of over HTTP. GitHub
# rate-limits the hundreds of edit/blob links the site carries (HTTP 429).
OWN_REPO_PREFIX = "https://github.com/jusso-dev/Bower/"
OWN_REPO_FILE_VIEWS = ("blob", "tree", "edit", "raw")
OWN_REPO_BRANCH = "main"
OWN_SITE_PREFIX = "https://jusso-dev.github.io/Bower/"

SKIPPED_EXACT_HOSTS = frozenset({
    "localhost",
    "example.com",
    "example.org",
    "example.net",
    "example.edu",
    "example.gov",
    "example.gov.au",
})

SKIPPED_HOST_SUFFIXES = (
    ".example",
    ".example.com",
    ".example.org",
    ".example.net",
    ".example.gov.au",
    ".invalid",
    ".localhost",
    ".local",
    ".internal",
    ".test",
    ".lan",
    ".corp",
)

# RFC 5737 / RFC 3849 documentation ranges and non-routable IP spaces.
DOCUMENTATION_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)

RATE_LIMITED_STATUS = 429
RETRYABLE_STATUSES = frozenset({408, RATE_LIMITED_STATUS, 500, 502, 503, 504})
HEAD_FALLBACK_STATUSES = frozenset({400, 403, 405, 501})


class _ExternalLinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for name, value in attrs:
            if name in ("href", "src") and value:
                self.links.append(value)


def is_skipped_url(url: str, ignore_prefixes: tuple[str, ...] = ()) -> bool:
    if any(url.startswith(prefix) for prefix in ignore_prefixes):
        return True
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return True
    if any(token in url for token in ("<", ">", "{", "}", "%3C", "%3E", "%7B", "%7D")):
        return True
    host = parsed.hostname.lower().rstrip(".")
    if host in SKIPPED_EXACT_HOSTS or any(host.endswith(suffix) for suffix in SKIPPED_HOST_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or any(ip in net for net in DOCUMENTATION_NETS)
    ):
        return True
    return False


class _SafeRedirectHandler(HTTPRedirectHandler):
    """Reject redirects to private, loopback, example, or otherwise skipped destinations."""

    def __init__(self, ignore_prefixes: tuple[str, ...] = ()) -> None:
        super().__init__()
        self._ignore_prefixes = ignore_prefixes

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urljoin(req.full_url, newurl)
        if is_skipped_url(resolved, ignore_prefixes=self._ignore_prefixes):
            raise URLError(f"redirect to disallowed destination: {resolved}")
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def make_safe_opener(ignore_prefixes: tuple[str, ...] = ()):
    opener = build_opener(_SafeRedirectHandler(ignore_prefixes=ignore_prefixes))

    def _open(req: Request, timeout: float = 15.0):
        return opener.open(req, timeout=timeout)

    return _open


def normalise_probe_url(url: str) -> str:
    parsed = urlsplit(url)
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, parsed.query, ""))


def resolve_locally(url: str, site_root: Path, repo_root: Path) -> bool | None:
    """Return whether ``url`` resolves to a local file, or None when it must be probed over HTTP."""
    path = unquote(urlsplit(url).path)
    if url.startswith(OWN_SITE_PREFIX):
        # GitHub Pages serves files only: a directory without index.html is a 404.
        rel = path[len(urlsplit(OWN_SITE_PREFIX).path):].strip("/")
        base = site_root / rel
        candidates = [base / "index.html"]
        if rel:
            candidates += [base, base.with_name(base.name + ".html")]
        return any(candidate.is_file() for candidate in candidates)
    if url.startswith(OWN_REPO_PREFIX):
        parts = path[len(urlsplit(OWN_REPO_PREFIX).path):].split("/")
        if len(parts) >= 3 and parts[0] in OWN_REPO_FILE_VIEWS and parts[1] == OWN_REPO_BRANCH:
            # tree/ links name directories, so any existing path counts.
            return (repo_root / "/".join(part for part in parts[2:] if part)).exists()
    return None


def collect_external_links(
    root: Path,
    ignore_prefixes: tuple[str, ...] = (),
) -> dict[str, list[str]]:
    root = root.resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Built site directory does not exist: {root}")
    urls: dict[str, set[str]] = defaultdict(set)
    for html_path in sorted(root.rglob("*.html")):
        parser = _ExternalLinkParser()
        parser.feed(html_path.read_text(encoding="utf-8", errors="replace"))
        rel = html_path.relative_to(root).as_posix()
        for raw in parser.links:
            parsed = urlsplit(raw)
            if parsed.scheme not in ("http", "https"):
                continue
            probe_url = normalise_probe_url(raw)
            if is_skipped_url(probe_url, ignore_prefixes=ignore_prefixes):
                continue
            urls[probe_url].add(rel)
    return {url: sorted(pages) for url, pages in sorted(urls.items())}


def load_ignore_prefixes(path: Path | None) -> tuple[str, ...]:
    if path is None or not path.exists():
        return ()
    prefixes: list[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        entry = raw.strip()
        if not entry or entry.startswith("#"):
            continue
        prefixes.append(entry)
    return tuple(prefixes)


def parse_retry_after(headers, *, now: datetime | None = None) -> float | None:
    if headers is None:
        return None
    raw = headers.get("Retry-After")
    if not raw:
        return None
    value = raw.strip()
    if value.isdigit():
        return float(int(value))
    try:
        target = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if target.tzinfo is None:
        target = target.replace(tzinfo=timezone.utc)
    current = now or datetime.now(timezone.utc)
    return max(0.0, (target - current).total_seconds())


def _retry_delay(headers, attempt: int, *, now: datetime | None = None) -> tuple[float, bool]:
    explicit = parse_retry_after(headers, now=now)
    if explicit is not None:
        return explicit, True
    return min(2.0 * (attempt + 1), 10.0), False


def probe_url(
    url: str,
    *,
    timeout: float = 15.0,
    retries: int = 2,
    max_retry_wait: float = 60.0,
    opener=None,
    host_locks: dict[str, threading.Lock] | None = None,
    per_host_delay: float = 0.0,
    sleep_fn=time.sleep,
) -> tuple[bool, str]:
    open_fn = opener if opener is not None else make_safe_opener()
    host = (urlsplit(url).hostname or "").lower()
    lock = host_locks.get(host) if host_locks is not None else None

    def _request(method: str) -> int:
        req = Request(url, method=method, headers={"User-Agent": USER_AGENT})
        if lock is not None:
            with lock:
                if per_host_delay > 0:
                    sleep_fn(per_host_delay)
                with open_fn(req, timeout=timeout) as response:
                    return getattr(response, "status", response.getcode())
        with open_fn(req, timeout=timeout) as response:
            return getattr(response, "status", response.getcode())

    last_error = ""
    for attempt in range(retries + 1):
        delay, from_header = _retry_delay(None, attempt)
        try:
            status = _request("HEAD")
            if 200 <= status < 400:
                return True, f"HTTP {status}"
            last_error = f"HTTP {status}"
        except HTTPError as err:
            code = err.code
            delay, from_header = _retry_delay(err.headers, attempt)
            err.close()
            if code in HEAD_FALLBACK_STATUSES:
                try:
                    status = _request("GET")
                    if 200 <= status < 400:
                        return True, f"HTTP {status} (GET)"
                    last_error = f"HTTP {status} (GET)"
                except HTTPError as get_err:
                    get_code = get_err.code
                    delay, from_header = _retry_delay(get_err.headers, attempt)
                    get_err.close()
                    last_error = f"HTTP {get_code}"
                    if get_code not in RETRYABLE_STATUSES:
                        return False, last_error
                except (URLError, TimeoutError, OSError) as get_err:
                    last_error = str(get_err)
            elif code in RETRYABLE_STATUSES:
                last_error = f"HTTP {code}"
            else:
                return False, f"HTTP {code}"
        except (URLError, TimeoutError, OSError) as err:
            last_error = str(err)

        if attempt < retries:
            if from_header and delay > max_retry_wait:
                return False, f"{last_error} (deferred: Retry-After {delay:.0f}s exceeds {max_retry_wait:.0f}s budget)"
            sleep_fn(delay)
    return False, last_error


def check_site(
    root: Path,
    *,
    ignore_prefixes: tuple[str, ...] = (),
    timeout: float = 15.0,
    retries: int = 2,
    max_retry_wait: float = 60.0,
    workers: int = 8,
    per_host_delay: float = 0.05,
    dry_run: bool = False,
    opener=None,
    repo_root: Path = REPO_ROOT,
) -> tuple[int, list[tuple[str, str, list[str]]], list[tuple[str, str, list[str]]]]:
    """Return (total, failures, rate_limited).

    ``rate_limited`` holds links the host kept answering with HTTP 429. Throttling says
    nothing about whether the link resolves, so callers report these without failing.
    """
    links = collect_external_links(root, ignore_prefixes=ignore_prefixes)
    if dry_run:
        return len(links), [], []

    failures: list[tuple[str, str, list[str]]] = []
    rate_limited: list[tuple[str, str, list[str]]] = []
    remote: dict[str, list[str]] = {}
    site_root = root.resolve()
    for url, pages in links.items():
        resolved = resolve_locally(url, site_root, repo_root)
        if resolved is None:
            remote[url] = pages
        elif not resolved:
            failures.append((url, "not found in the checkout or built site", pages))

    open_fn = opener if opener is not None else make_safe_opener(ignore_prefixes=ignore_prefixes)
    host_locks = {
        (urlsplit(url).hostname or "").lower(): threading.Lock()
        for url in remote
    }
    with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
        futures = {
            executor.submit(
                probe_url,
                url,
                timeout=timeout,
                retries=retries,
                max_retry_wait=max_retry_wait,
                opener=open_fn,
                host_locks=host_locks,
                per_host_delay=per_host_delay,
            ): (url, pages)
            for url, pages in remote.items()
        }
        for future in as_completed(futures):
            url, pages = futures[future]
            ok, detail = future.result()
            if ok:
                continue
            if detail.startswith(f"HTTP {RATE_LIMITED_STATUS}"):
                rate_limited.append((url, detail, pages))
            else:
                failures.append((url, detail, pages))
    failures.sort(key=lambda item: item[0])
    rate_limited.sort(key=lambda item: item[0])
    return len(links), failures, rate_limited


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("site_dir", nargs="?", type=Path, default=Path("website/build"))
    parser.add_argument("--ignore-file", type=Path, default=None)
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--retries", type=int, default=2)
    parser.add_argument("--max-retry-wait", type=float, default=60.0)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    ignore_prefixes = load_ignore_prefixes(args.ignore_file)
    try:
        total, failures, rate_limited = check_site(
            args.site_dir,
            ignore_prefixes=ignore_prefixes,
            timeout=args.timeout,
            retries=args.retries,
            max_retry_wait=args.max_retry_wait,
            workers=args.workers,
            dry_run=args.dry_run,
        )
    except FileNotFoundError as err:
        print(str(err), file=sys.stderr)
        return 1
    if args.dry_run:
        print(f"Discovered {total} unique external URL(s) in {args.site_dir}.")
        return 0
    for label, entries in (("RATE-LIMITED", rate_limited), ("BROKEN", failures)):
        for url, detail, pages in entries:
            sample = ", ".join(pages[:3])
            extra = f" (+{len(pages) - 3} more)" if len(pages) > 3 else ""
            print(f"{label} {url} ({detail}) — referenced from {sample}{extra}", file=sys.stderr)
    if rate_limited:
        print(f"{len(rate_limited)} external URL(s) stayed rate-limited and were not verified.", file=sys.stderr)
    if failures:
        print(f"{len(failures)} of {total} external URL(s) failed.", file=sys.stderr)
        return 1
    print(f"Checked {total} unique external URL(s) in {args.site_dir}: none broken.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
