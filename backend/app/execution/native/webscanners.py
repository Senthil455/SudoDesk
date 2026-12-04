"""Built-in web assessment engines (WhatWeb, Nikto, ZAP baseline, Nuclei).

Each engine performs real HTTP requests and reports only what it actually
observed, so the tools work without any guest binaries or Docker images.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from app.execution.context import ExecutionContext, ToolExecutionError, ToolResult, finding
from app.execution.native.websurface import _client, _request

MAX_BODY = 512 * 1024
GENERATOR_RE = re.compile(r"<meta[^>]+name=[\"']generator[\"'][^>]*content=[\"']([^\"']{1,120})[\"']", re.I)
TITLE_RE = re.compile(r"<title[^>]*>(.{0,200}?)</title>", re.I | re.S)
SCRIPT_RE = re.compile(r"<script[^>]+src=[\"']([^\"']{1,300})[\"']", re.I)
LINK_RE = re.compile(r"<link[^>]+href=[\"']([^\"']{1,300})[\"']", re.I)
LINK_HREF_RE = re.compile(r"<a[^>]+href=[\"']([^\"'#]{1,300})[\"']", re.I)
ANALYTICS_RE = re.compile(r"\b(UA-\d{4,10}-\d{1,4}|G-[A-Z0-9]{6,12})\b")

JQUERY_VERSION_RE = re.compile(r"jquery[.-]?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js", re.I)
BOOTSTRAP_VERSION_RE = re.compile(r"bootstrap[.-]?(\d+\.\d+(?:\.\d+)?)", re.I)

COOKIE_TECH = {
    "phpsessid": "PHP",
    "jsessionid": "Java",
    "asp.net_sessionid": "ASP.NET",
    "laravel_session": "Laravel",
    "csrftoken": "Django",
    "connect.sid": "Express",
    "wordpress_logged_in": "WordPress",
}

BODY_TECH: list[tuple[str, str, str]] = [
    ("wp-content", "WordPress", "asset path /wp-content/"),
    ("wp-includes", "WordPress", "asset path /wp-includes/"),
    ("drupal.settings", "Drupal", "Drupal.settings JavaScript object"),
    ("/sites/default/files", "Drupal", "asset path /sites/default/files"),
    ("content=\"joomla", "Joomla", "Joomla generator meta tag"),
    ("/media/jui/", "Joomla", "asset path /media/jui/"),
    ("cdn.shopify.com", "Shopify", "Shopify CDN asset"),
    ("_next/static", "Next.js", "asset path /_next/static"),
    ("__next_data__", "Next.js", "Next.js data payload"),
    ("ng-version=", "Angular", "Angular root attribute"),
    ("data-reactroot", "React", "React root attribute"),
    ("react-dom", "React", "React bundle reference"),
    ("data-v-", "Vue.js", "Vue scoped style attribute"),
    ("vue.js", "Vue.js", "Vue.js bundle reference"),
    ("/static/admin/js/", "Django", "Django admin asset"),
    ("csrfmiddlewaretoken", "Django", "Django CSRF form field"),
    ("magento", "Magento", "Magento asset reference"),
    ("/skin/frontend/", "Magento", "Magento skin path"),
    ("__viewstate", "ASP.NET", "ASP.NET ViewState field"),
    ("cdn.jsdelivr.net/npm/", "CDN (jsDelivr)", "jsDelivr asset reference"),
]

HEADER_TECH: list[tuple[str, str]] = [
    ("x-drupal-cache", "Drupal"),
    ("x-drupal-dynamic-cache", "Drupal"),
    ("x-generator", "Generator header"),
    ("x-shopify-stage", "Shopify"),
    ("x-vercel-id", "Vercel"),
    ("x-amz-cf-id", "Amazon CloudFront"),
    ("cf-ray", "Cloudflare"),
    ("x-aspnet-version", "ASP.NET"),
    ("x-powered-by", "Application framework"),
    ("x-runtime", "Ruby on Rails"),
    ("x-rack-cache", "Ruby (Rack)"),
    ("x-served-by", "Fastly/Varnish"),
    ("via", "Proxy/CDN"),
]


def _server_product(value: str) -> tuple[str, str | None]:
    lowered = value.lower()
    version_match = re.search(r"(\d+\.\d+(?:\.\d+)?)", value)
    version = version_match.group(1) if version_match else None
    for name in (
        "nginx",
        "apache",
        "openresty",
        "iis",
        "gunicorn",
        "uvicorn",
        "caddy",
        "lighttpd",
        "tomcat",
        "jetty",
        "werkzeug",
        "express",
        "kestrel",
    ):
        if name in lowered:
            pretty = {"iis": "Microsoft IIS", "gunicorn": "Gunicorn", "uvicorn": "Uvicorn"}.get(name, name.title())
            return pretty, version
    return value.split("/")[0][:60] or "Unknown server", version


def fingerprint(headers: httpx.Headers, body: bytes, cookies: list[str]) -> list[dict[str, Any]]:
    text = body.decode("utf-8", errors="replace")
    found: dict[str, dict[str, Any]] = {}

    def add(name: str, category: str, evidence: str, version: str | None = None) -> None:
        if not name:
            return
        entry = found.setdefault(name, {"name": name[:80], "category": category, "version": version, "evidence": []})
        if version and not entry.get("version"):
            entry["version"] = version
        if evidence and evidence not in entry["evidence"] and len(entry["evidence"]) < 3:
            entry["evidence"].append(evidence[:120])

    server = headers.get("server", "")
    if server:
        product, version = _server_product(server)
        add(product, "server", f"Server: {server[:100]}", version)
    for header, label in HEADER_TECH:
        if header in headers:
            add(label, "framework", f"{header}: {headers[header][:100]}", None)
    powered = headers.get("x-powered-by", "")
    if powered:
        add(powered.split("/")[0][:60] or "Framework", "language", f"X-Powered-By: {powered[:100]}")

    generator = GENERATOR_RE.search(text)
    if generator:
        value = generator.group(1).strip()
        add(value.split()[0][:60], "cms", f"meta generator: {value[:100]}", None)
    for marker, name, evidence in BODY_TECH:
        if marker in text.lower():
            add(name, "framework", evidence)
    for src in SCRIPT_RE.findall(text)[:80]:
        jquery = JQUERY_VERSION_RE.search(src)
        if jquery:
            add("jQuery", "library", src[:100], jquery.group(1))
        bootstrap = BOOTSTRAP_VERSION_RE.search(src)
        if bootstrap:
            add("Bootstrap", "library", src[:100], bootstrap.group(1))
        for marker, name, evidence in BODY_TECH:
            if marker in src.lower():
                add(name, "framework", evidence)
    for href in LINK_RE.findall(text)[:80]:
        bootstrap = BOOTSTRAP_VERSION_RE.search(href)
        if bootstrap:
            add("Bootstrap", "library", href[:100], bootstrap.group(1))
    for cookie in cookies:
        cookie_name = cookie.split("=", 1)[0].strip().lower()
        if cookie_name in COOKIE_TECH:
            add(COOKIE_TECH[cookie_name], "framework", f"cookie {cookie_name}")
    analytics = ANALYTICS_RE.search(text)
    if analytics:
        add("Google Analytics", "analytics", f"tracking id {analytics.group(1)}")
    title = TITLE_RE.search(text)
    if title:
        cleaned = re.sub(r"\s+", " ", title.group(1)).strip()
        if cleaned:
            add("HTML title", "metadata", cleaned[:100])
    return list(found.values())[:40]


async def whatweb_scan(ctx: ExecutionContext) -> ToolResult:
    url = str(ctx.params["url"])
    await ctx.log("info", "Fetching the target and fingerprinting technologies in-process")
    async with _client() as client:
        status, headers, body = await _request(ctx, client, "GET", url, max_bytes=MAX_BODY)
    cookies = headers.get_list("set-cookie")
    technologies = fingerprint(headers, body, cookies)
    findings: list[dict] = []
    for tech in technologies:
        if tech["category"] == "server" and tech.get("version"):
            findings.append(
                finding(
                    f"Server version disclosed ({tech['name']})",
                    "low",
                    f"{tech['name']} {tech['version']} was identified from the Server header.",
                    "Suppress or normalize version banners at the reverse proxy.",
                    evidence=tech["evidence"][0] if tech["evidence"] else None,
                )
            )
    for tech in technologies:
        if tech["name"] == "jQuery" and tech.get("version"):
            major = tech["version"].split(".")[0]
            if major.isdigit() and int(major) < 3:
                findings.append(
                    finding(
                        f"Outdated jQuery {tech['version']}",
                        "medium",
                        "The page loads a jQuery 1.x/2.x build with known DOM XSS fixes missing.",
                        "Upgrade jQuery to a supported 3.x release.",
                        evidence=tech["evidence"][0] if tech["evidence"] else None,
                    )
                )
    lines = [
        f"Technology fingerprint for {url}",
        f"HTTP status: {status}",
        f"Technologies: {len(technologies)}",
        "",
    ]
    for tech in technologies:
        version = f" {tech['version']}" if tech.get("version") else ""
        evidence = f"  ({'; '.join(tech['evidence'])})" if tech["evidence"] else ""
        lines.append(f"  {tech['name']}{version} [{tech['category']}]{evidence}")
    if not technologies:
        lines.append("  (no known technology markers matched)")
    lines += [
        "",
        "Fingerprinting uses response headers, cookies and the first 512 KB of the page.",
        "It is passive: no extra endpoints are requested and nothing is exploited.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "url": url,
            "status": status,
            "engine": "built-in fingerprint",
            "technologies": technologies,
            "count": len(technologies),
        },
        findings=findings,
        metadata={"engine": "built-in fingerprint"},
    )


# ----------------------------------------------------------------------- Nikto

NIKTO_FILES = [
    "/.git/config",
    "/.env",
    "/.svn/entries",
    "/.DS_Store",
    "/backup.zip",
    "/backup.sql",
    "/phpinfo.php",
    "/server-status",
    "/admin/",
    "/web.config",
    "/db.sql",
    "/.htpasswd",
]

CONTENT_CHECKS: list[tuple[str, list[bytes], str, str]] = [
    ("Exposed environment file", [b"APP_KEY=", b"DB_PASSWORD=", b"SECRET_KEY="], "high", "The .env file is readable and appears to contain secrets."),
    ("Exposed Git repository", [b"[core]", b"repositoryformatversion"], "high", "The .git directory is served and reveals source history."),
    ("phpinfo() disclosure", [b"<title>phpinfo()", b"PHP Version =>"], "high", "The phpinfo page discloses server configuration."),
    ("Apache server-status exposed", [b"Apache Server Status", b"Server uptime:"], "medium", "mod_status output is publicly reachable."),
    ("Exposed backup archive", [b"PK\x03\x04"], "high", "A backup archive is downloadable from the web root."),
    ("Exposed SQL dump", [b"INSERT INTO", b"CREATE TABLE"], "high", "A database dump is downloadable from the web root."),
    ("Basic authentication file exposed", [b":"], "medium", "The .htpasswd file is readable."),
    ("macOS metadata file exposed", [b"Bud1"], "low", "A .DS_Store file reveals directory structure."),
]


def _detail_matches(path: str, body: bytes) -> tuple[str, str, str] | None:
    lowered = path.lower()
    for title, markers, severity, description in CONTENT_CHECKS:
        if any(marker in body for marker in markers):
            return title, severity, description
    if "web.config" in lowered and b"<configuration" in body:
        return "IIS configuration exposed", "high", "The web.config file is readable and may contain connection strings."
    return None


async def nikto_scan(ctx: ExecutionContext) -> ToolResult:
    url = str(ctx.params["url"])
    tuning = str(ctx.params.get("tuning", "1"))
    if tuning not in {"1", "2", "3"}:
        raise ToolExecutionError("Invalid Nikto tuning profile")
    parsed = urlsplit(url)
    base = urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))
    findings: list[dict] = []
    observations: list[str] = []
    await ctx.log("info", f"Running built-in web server checks with tuning {tuning}")

    async with _client() as client:
        status, headers, body = await _request(ctx, client, "GET", base + "/", max_bytes=MAX_BODY)
        server = headers.get("server", "")
        powered = headers.get("x-powered-by", "")
        observations.append(f"GET / -> {status}" + (f" (Server: {server[:80]})" if server else ""))
        if tuning in {"2", "3"}:
            if tuning == "2":
                try:
                    options_status, options_headers, _ = await _request(
                        ctx, client, "OPTIONS", base + "/", max_bytes=0
                    )
                except ToolExecutionError as exc:
                    observations.append(f"OPTIONS probe failed: {exc}")
                else:
                    allow = options_headers.get("allow", "")
                    observations.append(f"OPTIONS / -> {options_status} Allow: {allow or '(none)'}")
                    for method in ("TRACE", "PUT", "DELETE", "PROPFIND"):
                        if method in allow.upper():
                            findings.append(
                                finding(
                                    f"Risky HTTP method advertised: {method}",
                                    "medium" if method in {"PUT", "DELETE", "PROPFIND"} else "low",
                                    f"The Allow header advertises {method}.",
                                    "Disable unused HTTP methods at the web server or reverse proxy.",
                                    evidence=f"Allow: {allow[:200]}",
                                )
                            )
            for cookie in headers.get_list("set-cookie"):
                cookie_l = cookie.lower()
                name = cookie.split("=", 1)[0].strip()[:60]
                if "httponly" not in cookie_l or "secure" not in cookie_l or "samesite" not in cookie_l:
                    findings.append(
                        finding(
                            f"Cookie '{name}' missing security attributes",
                            "medium",
                            "One or more of Secure, HttpOnly or SameSite is absent.",
                            "Set Secure, HttpOnly and SameSite on session cookies.",
                        )
                    )
            missing = [
                header
                for header in ("content-security-policy", "x-content-type-options", "referrer-policy")
                if header not in headers
            ]
            if missing:
                findings.append(
                    finding(
                        "Missing browser hardening headers",
                        "low",
                        "The response omits: " + ", ".join(missing),
                        "Add CSP, X-Content-Type-Options and Referrer-Policy response headers.",
                    )
                )
        if tuning in {"1", "3"}:
            detail_requests = 0
            for path in NIKTO_FILES:
                if detail_requests >= (8 if tuning == "1" else 4):
                    break
                detail_requests += 1
                try:
                    path_status, path_headers, path_body = await _request(
                        ctx, client, "GET", base + path, max_bytes=256 * 1024
                    )
                except ToolExecutionError:
                    continue
                observations.append(f"GET {path} -> {path_status}")
                if path_status >= 400:
                    continue
                match = _detail_matches(path, path_body)
                if match:
                    title, severity, description = match
                    findings.append(
                        finding(
                            title,
                            severity,
                            f"{description} It was returned by {base}{path} with HTTP {path_status}.",
                            "Remove the file from the web root and restrict access at the reverse proxy.",
                            evidence=f"{base}{path} -> {path_status}",
                        )
                    )
        if tuning == "3":
            title = TITLE_RE.search(body.decode("utf-8", errors="replace"))
            if title:
                page_title = re.sub(r"\s+", " ", title.group(1)).strip()[:120]
                observations.append(f"Page title: {page_title}")
            if powered:
                observations.append(f"X-Powered-By: {powered[:100]}")
                findings.append(
                    finding(
                        "Technology disclosed via X-Powered-By",
                        "low",
                        f"The X-Powered-By header reports {powered[:80]}.",
                        "Disable the X-Powered-By header.",
                    )
                )
            if server and any(ch.isdigit() for ch in server):
                findings.append(
                    finding(
                        "Server version disclosed",
                        "low",
                        f"The Server header reports {server[:100]}.",
                        "Suppress version information in server banners.",
                    )
                )
            if "Index of /" in body.decode("utf-8", errors="replace")[:5000]:
                findings.append(
                    finding(
                        "Directory listing enabled",
                        "medium",
                        "The document root lists directory contents.",
                        "Disable automatic directory indexes.",
                    )
                )

    lines = [f"Web server assessment for {base} (tuning {tuning})", ""]
    lines += [f"  {item}" for item in observations]
    lines += [f"  [{(item['severity'] or 'info').upper()}] {item['title']}" for item in findings]
    lines += [
        "",
        "Checks use a bounded, fixed request list and report only observed evidence.",
        "This is not a full Nikto database run; no exploit payloads are sent.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "url": url,
            "tuning": tuning,
            "engine": "built-in web checks",
            "requests": len(observations),
            "items": len(findings),
            "observations": observations,
        },
        findings=findings,
    )


# ------------------------------------------------------------------ ZAP baseline

CSRF_HINTS = ("csrf", "authenticity_token", "_token", "__requestverificationtoken")
MIXED_CONTENT_RE = re.compile(r"(?:src|href)=[\"'](http://[^\"']{4,300})[\"']", re.I)
COMMENT_RE = re.compile(r"<!--(.{0,400}?)-->", re.S)

ZAP_PATHS = [
    ("/.git/HEAD", b"ref: refs/", "Git metadata exposed", "high"),
    ("/.env", b"=", "Environment file exposed", "high"),
    ("/.svn/entries", b"dir", "Subversion metadata exposed", "medium"),
    ("/server-status", b"Apache Server Status", "Server status page exposed", "medium"),
    ("/phpinfo.php", b"phpinfo()", "phpinfo page exposed", "high"),
]


async def zap_baseline_scan(ctx: ExecutionContext) -> ToolResult:
    url = str(ctx.params["url"])
    parsed = urlsplit(url)
    base = urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))
    await ctx.log("info", "Running the built-in passive baseline plus limited active checks")
    alerts: list[dict[str, str]] = []
    crawled: list[str] = []

    def alert(name: str, severity: str, description: str, evidence: str | None = None) -> None:
        alerts.append(
            {"name": name[:200], "severity": severity, "description": description[:600], "evidence": (evidence or "")[:300]}
        )

    async with _client() as client:
        status, headers, body = await _request(ctx, client, "GET", url, max_bytes=MAX_BODY)
        crawled.append(url)
        text = body.decode("utf-8", errors="replace")
        is_https = parsed.scheme == "https"

        for header, label, severity in (
            ("content-security-policy", "Content Security Policy (CSP) header not set", "medium"),
            ("x-content-type-options", "Anti-MIME-sniffing header not set", "low"),
            ("referrer-policy", "Referrer-Policy header not set", "low"),
            ("permissions-policy", "Permissions-Policy header not set", "low"),
        ):
            if header not in headers:
                alert(label, severity, f"The response did not include {header}.", f"GET {url}")
        if is_https and "strict-transport-security" not in headers:
            alert("HSTS header not set", "medium", "Strict-Transport-Security is missing on an HTTPS response.")
        if "x-frame-options" not in headers and "frame-ancestors" not in headers.get("content-security-policy", "").lower():
            alert(
                "Missing anti-clickjacking header",
                "medium",
                "Neither X-Frame-Options nor a CSP frame-ancestors directive was observed.",
            )
        for cookie in headers.get_list("set-cookie"):
            cookie_l = cookie.lower()
            name = cookie.split("=", 1)[0].strip()[:60]
            if "httponly" not in cookie_l:
                alert("Cookie without HttpOnly flag", "medium", f"Cookie '{name}' is readable by JavaScript.")
            if "secure" not in cookie_l and is_https:
                alert("Cookie without Secure flag", "medium", f"Cookie '{name}' can be sent over HTTP.")
            if "samesite" not in cookie_l:
                alert("Cookie without SameSite attribute", "low", f"Cookie '{name}' has no SameSite policy.")
        if "server" in headers and any(ch.isdigit() for ch in headers["server"]):
            alert("Server leaks version information", "low", f"Server header: {headers['server'][:100]}")
        if "x-powered-by" in headers:
            alert("X-Powered-By information leak", "low", f"X-Powered-By: {headers['x-powered-by'][:100]}")
        if is_https:
            mixed = MIXED_CONTENT_RE.findall(text)
            if mixed:
                alert("Mixed content loaded over HTTP", "medium", f"{len(mixed)} insecure resource reference(s) found.", mixed[0])
        forms = re.findall(r"<form[^>]*>(.*?)</form>", text, re.I | re.S)
        for index, form in enumerate(forms[:10], start=1):
            inner = form.lower()
            if not any(hint in inner for hint in CSRF_HINTS):
                alert(
                    "Form without anti-CSRF token",
                    "medium",
                    f"Form #{index} on the page has no recognised CSRF token field.",
                )
        for comment in COMMENT_RE.findall(text)[:10]:
            lowered = comment.lower()
            if any(marker in lowered for marker in ("password", "todo", "fixme", "api_key", "internal")):
                alert(
                    "Suspicious HTML comment",
                    "low",
                    "An HTML comment contains development or credential-related text.",
                    comment.strip()[:200],
                )
        technologies = fingerprint(headers, body, headers.get_list("set-cookie"))
        if technologies:
            alert(
                "Technology fingerprinted",
                "info",
                "Detected: " + ", ".join(item["name"] for item in technologies[:8]),
            )

        # Bounded spider: same-origin links from the landing page only.
        links: list[str] = []
        for href in LINK_HREF_RE.findall(text):
            absolute = urljoin(url, href)
            if urlsplit(absolute).netloc == parsed.netloc and absolute not in links and absolute not in crawled:
                links.append(absolute)
            if len(links) >= 8:
                break
        for link in links:
            try:
                link_status, link_headers, link_body = await _request(ctx, client, "GET", link, max_bytes=MAX_BODY)
            except ToolExecutionError:
                continue
            crawled.append(link)
            if link_status >= 500:
                alert("Server error response", "low", f"HTTP {link_status} returned by {link}")
            link_text = link_body.decode("utf-8", errors="replace")
            if "Index of /" in link_text[:3000]:
                alert("Directory browsing enabled", "medium", f"Directory listing at {link}")
            if "content-security-policy" not in link_headers:
                alert("Content Security Policy (CSP) header not set", "low", f"No CSP on {link}")

        # Limited active checks on well-known exposure paths.
        for path, marker, name, severity in ZAP_PATHS:
            try:
                path_status, _, path_body = await _request(ctx, client, "GET", base + path, max_bytes=64 * 1024)
            except ToolExecutionError:
                continue
            if path_status == 200 and marker in path_body:
                alert(name, severity, f"{base}{path} is reachable and returned matching content.", f"{base}{path}")

    findings = [
        finding(
            item["name"],
            item["severity"],
            item["description"],
            "Review the alert and remediate the underlying configuration or code issue.",
            evidence=item["evidence"] or None,
        )
        for item in alerts
        if item["severity"] in {"high", "medium", "low"}
    ]
    by_severity = {level: sum(1 for item in alerts if item["severity"] == level) for level in ("high", "medium", "low", "info")}
    lines = [
        f"ZAP-compatible baseline results for {url}",
        f"Pages fetched: {len(crawled)}",
        f"Alerts: {len(alerts)}",
        f"By severity: {by_severity}",
        "",
        "Alerts:",
    ]
    lines += [f"  [{item['severity'].upper()}] {item['name']} — {item['description'].split('.')[0][:120]}" for item in alerts[:100]]
    lines += [
        "",
        "The baseline is passive-first with a bounded same-origin crawl and a few exposure",
        "checks. It is not an authenticated assessment and does not prove absence of issues.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "url": url,
            "status": status,
            "alert_count": len(alerts),
            "by_severity": by_severity,
            "alerts": alerts[:200],
            "pages": crawled,
        },
        findings=findings[:200],
        metadata={"engine": "built-in baseline scanner"},
    )


# ---------------------------------------------------------------------- Nuclei

NUCLEI_CHECKS: dict[str, list[tuple[str, str, list[bytes], str, str]]] = {
    "exposures": [
        ("git/config", "/.git/config", [b"[core]", b"repositoryformatversion"], "high", "Git repository exposed"),
        ("dot-env", "/.env", [b"APP_KEY=", b"DB_PASSWORD=", b"SECRET_KEY=", b"AWS_ACCESS_KEY_ID"], "high", "Environment file exposed"),
        ("svn/entries", "/.svn/entries", [b"dir\n", b"12\n"], "medium", "Subversion metadata exposed"),
        ("backup-zip", "/backup.zip", [b"PK\x03\x04"], "high", "Backup archive exposed"),
        ("ds-store", "/.DS_Store", [b"Bud1"], "low", "macOS metadata file exposed"),
        ("phpinfo", "/phpinfo.php", [b"phpinfo()", b"PHP Version =>"], "high", "phpinfo page exposed"),
        ("aws-credentials", "/.aws/credentials", [b"aws_access_key_id"], "high", "AWS credentials file exposed"),
        ("docker-compose", "/docker-compose.yml", [b"services:", b"image:"], "medium", "Deployment manifest exposed"),
    ],
    "misconfiguration": [
        ("directory-listing", "/", [b"Index of /"], "medium", "Directory listing enabled"),
        ("server-status", "/server-status", [b"Apache Server Status"], "medium", "Server status page exposed"),
        ("actuator-env", "/actuator/env", [b"\"activeProfiles\"", b"systemProperties"], "high", "Spring Actuator environment exposed"),
        ("debug-traceback", "/nonexistent-debug-check", [b"Traceback (most recent call last)", b"Stack trace"], "medium", "Verbose error page discloses a stack trace"),
        ("iis-shortname", "/", [b"~1"], "info", "IIS short-name pattern observed"),
    ],
}

TECH_PROFILE_PATHS = ["/", "/robots.txt", "/sitemap.xml"]


async def nuclei_scan(ctx: ExecutionContext) -> ToolResult:
    url = str(ctx.params["url"])
    profile = str(ctx.params.get("profile", "exposures"))
    if profile not in {"exposures", "misconfiguration", "technologies"}:
        raise ToolExecutionError("Unsupported Nuclei profile")
    parsed = urlsplit(url)
    base = urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))
    matches: list[dict[str, Any]] = []
    findings: list[dict] = []
    await ctx.log("info", f"Running built-in '{profile}' template checks against the authorized URL")

    async with _client() as client:
        if profile == "technologies":
            status, headers, body = await _request(ctx, client, "GET", url, max_bytes=MAX_BODY)
            for tech in fingerprint(headers, body, headers.get_list("set-cookie")):
                matches.append(
                    {
                        "template": f"tech-detect:{tech['name'].lower().replace(' ', '-')}",
                        "name": tech["name"],
                        "severity": "info",
                        "matched_at": url,
                        "version": tech.get("version"),
                    }
                )
                findings.append(
                    finding(
                        f"Technology detected: {tech['name']}",
                        "info",
                        f"{tech['name']} was fingerprinted from the response"
                        + (f" (version {tech['version']})" if tech.get("version") else "")
                        + ".",
                        "Confirm the version is supported and patched, and remove unnecessary version disclosure.",
                        evidence="; ".join(tech["evidence"])[:200] or None,
                    )
                )
        else:
            for template, path, markers, severity, name in NUCLEI_CHECKS[profile]:
                target = base + path
                try:
                    status, headers, body = await _request(ctx, client, "GET", target, max_bytes=128 * 1024)
                except ToolExecutionError as exc:
                    await ctx.log("debug", f"{template}: request failed ({exc})")
                    continue
                if status >= 400 or not any(marker in body for marker in markers):
                    continue
                matches.append(
                    {"template": template, "name": name, "severity": severity, "matched_at": target}
                )
                findings.append(
                    finding(
                        name,
                        severity,
                        f"The check '{template}' matched {target} with HTTP {status}.",
                        "Remove the exposed artifact or restrict it at the reverse proxy.",
                        evidence=f"{target} -> {status}",
                    )
                )
            if profile == "misconfiguration":
                status, headers, _ = await _request(ctx, client, "GET", url, max_bytes=0)
                if "trace" in headers.get("allow", "").lower():
                    matches.append(
                        {"template": "trace-method", "name": "HTTP TRACE enabled", "severity": "medium", "matched_at": url}
                    )
                    findings.append(
                        finding(
                            "HTTP TRACE enabled",
                            "medium",
                            "The server advertises the TRACE method.",
                            "Disable TRACE at the server or proxy.",
                        )
                    )

    by_severity = {
        severity: sum(1 for item in matches if item["severity"] == severity)
        for severity in ("critical", "high", "medium", "low", "info")
    }
    lines = [
        f"Built-in template checks for {url} (profile: {profile})",
        f"Matches: {len(matches)}",
        f"By severity: {by_severity}",
        "",
    ]
    lines += [f"  [{item['severity'].upper()}] {item['name']} — {item['matched_at']}" for item in matches[:100]]
    if not matches:
        lines.append("  (no checks matched)")
    lines += [
        "",
        "Checks are implemented in-process and only report evidence observed in responses.",
        "No templates are downloaded, no fuzzing payloads are sent and no callbacks are used.",
    ]
    ctx.output.add("\n".join(lines) + "\n")
    return ToolResult(
        summary={
            "url": url,
            "profile": profile,
            "engine": "built-in checks",
            "matches": len(matches),
            "by_severity": by_severity,
            "results": matches[:200],
        },
        findings=findings[:200],
        metadata={"engine": "built-in checks"},
    )
