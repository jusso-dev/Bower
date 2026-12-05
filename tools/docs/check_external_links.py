"""Check external HTTP(S) links in the built documentation site using only the stdlib."""

from __future__ import annotations

import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from html.parser import HTMLParser
import ipaddress
from pathlib import Path
import sys
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit, urlunsplit
from urllib.request import Request, urlopen

USER_AGENT = "Bower-Docs-Link-Checker/1.0 (+https://github.com/jusso-dev/Bower)"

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

RETRYABLE_STATUSES = frozenset({408, 429, 500, 502, 503, 504})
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


def normalise_probe_url(url: str) -> str:
    parsed = urlsplit(url)
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, parsed.query, ""))


def collect_external_links(
    root: Path,
    ignore_prefixes: tuple[str, ...] = (),
) -> dict[str, list[str]]:
    root = root.resolve()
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


def _retry_delay(headers, attempt: int) -> float:
    if headers is not None:
        raw = headers.get("Retry-After")
        if raw and raw.strip().isdigit():
            return min(float(int(raw.strip())), 15.0)
    return min(2.0 * (attempt + 1), 10.0)


def probe_url(
    url: str,
    *,
    timeout: float = 15.0,
    retries: int = 2,
    opener=urlopen,
    host_locks: dict[str, threading.Lock] | None = None,
    per_host_delay: float = 0.0,
) -> tuple[bool, str]:
    host = (urlsplit(url).hostname or "").lower()
    lock = host_locks.get(host) if host_locks is not None else None

    def _request(method: str) -> int:
        req = Request(url, method=method, headers={"User-Agent": USER_AGENT})
        if lock is not None:
            with lock:
                if per_host_delay > 0:
                    time.sleep(per_host_delay)
                with opener(req, timeout=timeout) as response:
                    return getattr(response, "status", response.getcode())
        with opener(req, timeout=timeout) as response:
            return getattr(response, "status", response.getcode())

    last_error = ""
    for attempt in range(retries + 1):
        delay = _retry_delay(None, attempt)
        try:
            status = _request("HEAD")
            if 200 <= status < 400:
                return True, f"HTTP {status}"
            last_error = f"HTTP {status}"
        except HTTPError as err:
            code = err.code
            delay = _retry_delay(err.headers, attempt)
            err.close()
            if code in HEAD_FALLBACK_STATUSES:
                try:
                    status = _request("GET")
                    if 200 <= status < 400:
                        return True, f"HTTP {status} (GET)"
                    last_error = f"HTTP {status} (GET)"
                except HTTPError as get_err:
                    get_code = get_err.code
                    delay = _retry_delay(get_err.headers, attempt)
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
            time.sleep(delay)
    return False, last_error


def check_site(
    root: Path,
    *,
    ignore_prefixes: tuple[str, ...] = (),
    timeout: float = 15.0,
    retries: int = 2,
    workers: int = 8,
    per_host_delay: float = 0.05,
    dry_run: bool = False,
    opener=urlopen,
) -> tuple[int, list[tuple[str, str, list[str]]]]:
    links = collect_external_links(root, ignore_prefixes=ignore_prefixes)
    if dry_run:
        return len(links), []

    host_locks = {
        (urlsplit(url).hostname or "").lower(): threading.Lock()
        for url in links
    }
    failures: list[tuple[str, str, list[str]]] = []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
        futures = {
            executor.submit(
                probe_url,
                url,
                timeout=timeout,
                retries=retries,
                opener=opener,
                host_locks=host_locks,
                per_host_delay=per_host_delay,
            ): (url, pages)
            for url, pages in links.items()
        }
        for future in as_completed(futures):
            url, pages = futures[future]
            ok, detail = future.result()
            if not ok:
                failures.append((url, detail, pages))
    failures.sort(key=lambda item: item[0])
    return len(links), failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("site_dir", nargs="?", type=Path, default=Path("website/build"))
    parser.add_argument("--ignore-file", type=Path, default=None)
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--retries", type=int, default=1)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    ignore_prefixes = load_ignore_prefixes(args.ignore_file)
    total, failures = check_site(
        args.site_dir,
        ignore_prefixes=ignore_prefixes,
        timeout=args.timeout,
        retries=args.retries,
        workers=args.workers,
        dry_run=args.dry_run,
    )
    if args.dry_run:
        print(f"Discovered {total} unique external URL(s) in {args.site_dir}.")
        return 0
    if failures:
        for url, detail, pages in failures:
            sample = ", ".join(pages[:3])
            extra = f" (+{len(pages) - 3} more)" if len(pages) > 3 else ""
            print(f"BROKEN {url} ({detail}) — referenced from {sample}{extra}", file=sys.stderr)
        print(f"{len(failures)} of {total} external URL(s) failed.", file=sys.stderr)
        return 1
    print(f"Checked {total} unique external URL(s) in {args.site_dir}: all reachable.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
