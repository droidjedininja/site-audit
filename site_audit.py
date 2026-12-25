#!/usr/bin/env python3
"""Site Audit checks exported website HTML and saved HTTP response headers offline.

It flags insecure form submissions and resource URLs, missing security headers,
and cookie settings that need review.
"""

import argparse
import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path


class HTMLAudit(HTMLParser):
    def __init__(self, report, https):
        super().__init__()
        self.report = report
        self.https = https
        self.form_method = None

    def handle_starttag(self, tag, attributes):
        attrs = dict(reversed(attributes))
        line, _ = self.getpos()
        if tag == "form":
            self.form_method = (attrs.get("method") or "get").lower()
        if tag == "input" and (attrs.get("type") or "").lower() == "password":
            if self.form_method not in {None, "post", "dialog"}:
                self.report("PASSWORD_GET", "Use POST to keep passwords out of URLs.", line)

        if self.https:
            attribute = {"script": "src", "iframe": "src", "form": "action"}.get(tag)
            if tag == "link" and "stylesheet" in (attrs.get("rel") or "").lower().split():
                attribute = "href"
            if attribute and (attrs.get(attribute) or "").strip().lower().startswith("http://"):
                self.report("INSECURE_URL", f"Use HTTPS for this {tag} element.", line)

    def handle_endtag(self, tag):
        if tag == "form":
            self.form_method = None


def has_frame_ancestors(policies):
    for header in policies:
        for policy in header.split(","):
            for directive in policy.split(";"):
                words = directive.split()
                if words and words[0].lower() == "frame-ancestors":
                    if words[1:] and "*" not in words[1:]:
                        return True
                    break
    return False


def parse_response_headers(contents):
    blocks = re.split(r"\n[ \t]*\n", contents.strip().replace("\r\n", "\n"))
    status_line = re.compile(r"HTTP/\d+(?:\.\d+)?[ \t]+\d{3}(?:[ \t].*)?")
    lines = blocks[0].splitlines()
    has_status = bool(lines and status_line.fullmatch(lines[0]))
    if has_status:
        for block in blocks[1:]:
            next_lines = block.lstrip("\n").splitlines()
            if not next_lines or not status_line.fullmatch(next_lines[0]):
                break
            lines = next_lines
        lines = lines[1:]

    headers = {}
    for line in lines:
        name, separator, value = line.partition(":")
        if not separator or not name.strip():
            raise ValueError("expected HTTP response headers")
        headers.setdefault(name.strip().lower(), []).append(value.strip())

    if not headers and not has_status:
        raise ValueError("expected HTTP response headers")
    return headers


def audit_headers(contents, report, https):
    headers = parse_response_headers(contents)
    if not any(headers.get("content-security-policy", [])):
        report("CSP_MISSING", "Set an enforced Content-Security-Policy for this HTML response.")
    if "nosniff" not in [value.lower() for value in headers.get("x-content-type-options", [])]:
        report("NOSNIFF_MISSING", "Set X-Content-Type-Options to nosniff.")
    frame_options = {
        option.strip().upper()
        for header in headers.get("x-frame-options", [])
        for option in header.split(",")
    }
    if frame_options not in ({"DENY"}, {"SAMEORIGIN"}) and not has_frame_ancestors(
        headers.get("content-security-policy", [])
    ):
        report("FRAMING_REVIEW", "Review framing protection. Set CSP frame-ancestors or a valid X-Frame-Options value.")
    if https:
        hsts = headers.get("strict-transport-security", [""])[0]
        if not hsts:
            report("HSTS_MISSING", "Review Strict-Transport-Security for this HTTPS deployment.")
        else:
            max_ages = []
            for directive in hsts.split(";"):
                name, _, value = directive.partition("=")
                if name.strip().lower() == "max-age":
                    max_ages.append(value.strip())
            if len(max_ages) != 1 or not re.fullmatch(r'[0-9]+|"[0-9]+"', max_ages[0]):
                report("HSTS_INVALID", "Set exactly one HSTS max-age directive with a valid number of seconds.")
            elif not max_ages[0].strip('"').strip("0"):
                report("HSTS_DISABLED", "Use a positive HSTS max-age to enable the policy.")
    for number, cookie in enumerate(headers.get("set-cookie", []), start=1):
        flags = {}
        for field in cookie.split(";")[1:]:
            name, _, value = field.partition("=")
            flags[name.strip().lower()] = value.strip().lower()
        same_site = flags.get("samesite")
        if (https or same_site == "none") and "secure" not in flags:
            report("COOKIE_SECURE_MISSING", f"Review the Secure flag on Set-Cookie header {number}.")
        if "httponly" not in flags:
            report("COOKIE_HTTPONLY_REVIEW", f"Use HttpOnly on Set-Cookie header {number} if scripts do not need access.")
        if same_site is None:
            report("COOKIE_SAMESITE_REVIEW", f"Choose an explicit SameSite policy for Set-Cookie header {number}.")
        elif same_site not in {"strict", "lax", "none"}:
            report("COOKIE_SAMESITE_INVALID", f"Use Strict, Lax, or None for SameSite on Set-Cookie header {number}.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("html", nargs="*", type=Path, help="local HTML files or directories")
    parser.add_argument("--headers", type=Path, action="append", default=[],
                        help="saved headers from an HTML response or redirect chain, repeatable")
    parser.add_argument("--https", action="store_true", help="enable HTTPS-specific checks")
    parser.add_argument("--json", action="store_true", help="emit JSON findings")
    args = parser.parse_args()
    findings = []
    path = None

    def report(rule, message, line=None):
        findings.append(dict(file=str(path), line=line, rule=rule, message=message))

    try:
        files = set()
        for entry in args.html:
            if entry.is_dir():
                files.update(path for path in entry.rglob("*")
                             if path.suffix.lower() in {".html", ".htm"} and path.is_file())
            else:
                files.add(entry)
        if not files and not args.headers:
            parser.error("provide local HTML or saved response headers")
        for path in sorted(files):
            audit = HTMLAudit(report, args.https)
            audit.feed(path.read_text(encoding="utf-8-sig", errors="replace"))
            audit.close()
        for path in args.headers:
            audit_headers(path.read_text(encoding="utf-8-sig", errors="replace"), report, args.https)
    except (OSError, ValueError) as error:
        print(f"{path}: {error}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(findings, indent=2))
    else:
        for finding in findings:
            location = finding["file"]
            if finding["line"] is not None:
                location += f':{finding["line"]}'
            print(f'{location} [{finding["rule"]}] {finding["message"]}')
        print(
            f"Checked {len(files)} HTML file(s) and {len(args.headers)} saved response(s). "
            f"{len(findings)} finding(s)."
        )
    return int(bool(findings))


if __name__ == "__main__":
    sys.exit(main())
