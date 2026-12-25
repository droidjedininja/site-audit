# Site Audit

<img src="assets/site-audit-logo.png" alt="Site Audit logo" width="144">

Site Audit is an offline command-line tool that checks exported website HTML and saved HTTP response headers for common security issues. It uses Python 3 and the standard library.

## Run locally

From the repository directory, run `python3 site_audit.py --help` to see the available options. Pass an HTML file or the folder containing your site's generated HTML. Use `--https` if the site is deployed over HTTPS.

```bash
python3 site_audit.py ./dist --https
```

Site Audit checks `.html` and `.htm` files recursively when given a directory. To review headers too, pass a text file containing the headers from an HTML response. If the file contains consecutive HTTP responses, such as a redirect chain, the audit uses the final response. Repeat `--headers` for additional files.

```bash
python3 site_audit.py ./dist --https --headers home-headers.txt
```

## Checks and results

- HTML checks flag password fields inside forms that use GET. With `--https`, they also flag HTTP script sources, iframe sources, stylesheet links, and form actions.
- Response checks flag missing Content Security Policy and `X-Content-Type-Options: nosniff`, and flag cookies without `HttpOnly` for review. With `--https`, they also flag missing HSTS, missing or invalid HSTS `max-age`, zero HSTS `max-age`, and cookies without the `Secure` flag.
- Cookie checks flag missing or invalid `SameSite` settings and require `Secure` for cookies that specify `SameSite=None`, even without `--https`.
- The framing check looks for `X-Frame-Options` set consistently to `DENY` or `SAMEORIGIN`, or an enforced CSP `frame-ancestors` directive with a nonempty source list and no bare wildcard. It checks the directive's presence and basic shape.

Text output shows the audit counts and each finding's location and suggested fix. Add `--json` to emit a JSON array of findings.

| Exit code | Meaning |
| --- | --- |
| `0` | Audit completed without findings |
| `1` | Audit completed with findings |
| `2` | Invalid arguments or an input error |

Coverage depends on the files you provide. For pages rendered by JavaScript, supply saved rendered HTML if you want to check the generated markup.

Copyright © 2026 digitaldefensehq. All rights reserved.
