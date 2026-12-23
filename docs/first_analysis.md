# Your First Analysis

This page walks through a real analysis, section by section: what `humble` checks, what it prints and why each part deserves your attention.

## Running it

Once `humble` is <a href="https://github.com/rfc-st/humble/#installation--update-source-code" target="_blank">installed</a>, a first analysis takes one command:

```console
(Linux)   $ python3 humble.py -u https://google.com -r -o txt
(Windows) $ py humble.py -u https://google.com -r -o txt
```

- `-u`: the URL to analyze.
- `-r`: print the HTTP response headers along with a detailed analysis.
- `-o txt`: save the analysis to a text file; without it the analysis is printed, in color, in the console.

The blocks below are that file, from an analysis made on December 22, 2026. Your results will differ, since servers change their headers over time. The cookie values are shortened to `[...]`; everything else is as `humble` wrote it.

**Note:** `humble` is strict on purpose, and you may not agree with every finding. Read each one as something to review: whether the risk is non-existent, potential or real depends on the URL, its exposure and its environment.

## 0. Info

```text
'humble' (HTTP Headers Analyzer)
https://github.com/rfc-st/humble | v.2026-12-22
```

```text
[0. Info]

 Date       : 2026/12/22 - 21:34:44
 URL        : https://google.com
 Final URL  : https://www.google.com/ (1 redirect)
 Final IP   : 142.251.152.119
 Final Code : 200
 Note       : The final URL redirect was analyzed; use the '-df' parameter to change this behavior.
 File       : humble_https_google.com_20261222_213444_en.txt
```

- **What it checks**: nothing yet; this section records the context of the analysis.
- **What it shows**: the version of `humble`, the date, the URL requested, the URL finally analyzed after following redirects, its IP address and HTTP status code, and the name of the exported file.
- **Why it matters**: the findings apply to the final URL only (here `https://www.google.com/`, one redirect away from the one requested); use `-df` to analyze the exact URL instead. Check the status code too: an error page usually sends different headers than the real one.

## HTTP Response Headers

```text
[HTTP Response Headers]

 Accept-CH: Sec-CH-Prefers-Color-Scheme, Downlink, RTT, Sec-CH-UA-Form-Factors, Sec-CH-UA-Platform, Sec-CH-UA-Platform-Version, Sec-CH-UA-Full-Version, Sec-CH-UA-Arch, Sec-CH-UA-Model, Sec-CH-UA-Bitness, Sec-CH-UA-Full-Version-List, Sec-CH-UA-WoW64
 Alt-Svc: h3=":443"; ma=2592000,h3-29=":443"; ma=2592000
 Cache-Control: private, max-age=0
 Content-Encoding: br
 Content-Length: 82505
 Content-Security-Policy-Report-Only: object-src 'none';base-uri 'self';script-src 'nonce-onj2Frl595S0GsHhRKXEsA' 'strict-dynamic' 'report-sample' 'unsafe-eval' 'unsafe-inline' https: http:;report-uri https://csp.withgoogle.com/csp/gws/other-hp
 Content-Type: text/html; charset=UTF-8
 Cross-Origin-Opener-Policy: same-origin-allow-popups; report-to="gws"
 Date: Tue, 22 Dec 2026 20:34:44 GMT
 Expires: -1
 Link: </shared_dict/homepage/9f7d10e7bc6e5a44611ebe8ea275d679996ca49515a190831332f37ea253b4c9.dict>; rel="compression-dictionary"
 P3P: CP="This is not a P3P policy! See g.co/p3phelp for more info."
 Permissions-Policy: unload=()
 Report-To: {"group":"gws","max_age":2592000,"endpoints":[{"url":"https://csp.withgoogle.com/csp/report-to/gws/other"}]}
 Server: gws
 Set-Cookie: SEARCH_SAMESITE=[...]; expires=Sun, 20-Jun-2027 20:34:44 GMT; path=/; domain=.google.com; SameSite=strict, AEC=[...]; expires=Sun, 20-Jun-2027 20:34:44 GMT; path=/; domain=.google.com; Secure; HttpOnly; SameSite=lax, __Secure-ENID=[...]; expires=Sat, 22-Jan-2028 12:53:02 GMT; path=/; domain=.google.com; Secure; HttpOnly; SameSite=lax
 Strict-Transport-Security: max-age=31536000
 X-Frame-Options: SAMEORIGIN
 X-XSS-Protection: 0
```

- **What it checks**: nothing; it is printed because of the `-r` parameter.
- **What it shows**: every header the server sent, with its value.
- **Why it matters**: this is the evidence. Every finding in the following sections can be traced back to one of these lines, which is what the person who has to fix it will ask for.

## 1. Enabled HTTP Security Headers

```text
[1. Enabled HTTP Security Headers]

 Cache-Control: private, max-age=0
 Content-Security-Policy-Report-Only: object-src 'none';base-uri 'self';script-src 'nonce-onj2Frl595S0GsHhRKXEsA' 'strict-dynamic' 'report-sample' 'unsafe-eval' 'unsafe-inline' https: http:;report-uri https://csp.withgoogle.com/csp/gws/other-hp
 Content-Type: text/html; charset=UTF-8
 Cross-Origin-Opener-Policy: same-origin-allow-popups; report-to="gws"
 P3P: CP="This is not a P3P policy! See g.co/p3phelp for more info."
 (*) Permissions-Policy: unload=()
 Report-To: {"group":"gws","max_age":2592000,"endpoints":[{"url":"https://csp.withgoogle.com/csp/report-to/gws/other"}]}
 Set-Cookie: SEARCH_SAMESITE=[...]; expires=Sun, 20-Jun-2027 20:34:44 GMT; path=/; domain=.google.com; SameSite=strict, AEC=[...]; expires=Sun, 20-Jun-2027 20:34:44 GMT; path=/; domain=.google.com; Secure; HttpOnly; SameSite=lax, __Secure-ENID=[...]; expires=Sat, 22-Jan-2028 12:53:02 GMT; path=/; domain=.google.com; Secure; HttpOnly; SameSite=lax
 Strict-Transport-Security: max-age=31536000
 X-Frame-Options: SAMEORIGIN
 X-XSS-Protection: 0
```

- **What it checks**: which of the headers received are related to security, according to <a href="https://github.com/rfc-st/humble/blob/master/additional/security.txt" target="_blank">this list</a>.
- **What it shows**: those headers and their values; `(*)` marks an experimental header or directive.
- **Why it matters**: this is what the site already does to protect its visitors. "Enabled" only means the header is present: whether its value is a good one is decided in section 4. `P3P` and `Report-To`, for instance, are listed here and reported there as deprecated.

## 2. Missing HTTP Security Headers

```text
[2. Missing HTTP Security Headers]

 Clear-Site-Data
 Clears browsing data (cookies, storage, cache) associated with the requesting website.
 Ref: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Clear-Site-Data

 Cross-Origin-Embedder-Policy
 Prevents documents and workers from loading non-same-origin requests unless allowed.
 Ref: https://mdn.io/Cross-Origin-Embedder-Policy

 Cross-Origin-Resource-Policy
 Protect servers against certain cross-origin or cross-site embedding of the returned source.
 Ref: https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Cross-Origin_Resource_Policy

 Content-Security-Policy
 Detect and mitigate Cross Site Scripting (XSS) and data injection attacks, among others.
 Ref: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy

 Integrity-Policy
 Blocks certain resource types without Subresource Integrity metadata.
 Ref: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Integrity-Policy

 (*) NEL
 Enables web applications to declare a reporting policy to report errors.
 Ref: https://scotthelme.co.uk/network-error-logging-deep-dive/

 Referrer-Policy
 Controls how much referrer information should be included with requests.
 Ref: https://scotthelme.co.uk/a-new-security-header-referrer-policy/

 X-Content-Type-Options
 Indicate that MIME types in the "Content-Type" headers should be followed.
 Ref: https://mdn.io/X-Content-Type-Options

 X-Permitted-Cross-Domain-Policies
 Limit which data external resources (e.g. Adobe Flash/PDF documents), can access on the domain.
 Ref: https://secure-headers-project.owasp.org/response-headers/
```

- **What it checks**: whether the response includes the security headers of <a href="https://github.com/rfc-st/humble/blob/master/additional/missing.txt" target="_blank">this list</a>.
- **What it shows**: each missing header, a one-line description of what it does and a reference to learn more about it.
- **Why it matters**: each entry is a protection the site is not using. They do not all weigh the same: `Content-Security-Policy` is the main defense against Cross Site Scripting, and it is missing here because the site sends `Content-Security-Policy-Report-Only`, which reports violations without blocking them. The `-g` parameter prints guidelines to enable these headers on popular frameworks, servers and services.

## 3. Fingerprint HTTP Response Headers

```text
[3. Fingerprint HTTP Response Headers]

 These headers can expose IPs, hostnames, software or their versions:

 Server (Generic HTTP Server/Content Delivery Network)
 Value: 'gws'
```

- **What it checks**: headers and values that reveal the software behind the site, according to <a href="https://github.com/rfc-st/humble/blob/master/additional/fingerprint.txt" target="_blank">this list</a>.
- **What it shows**: the header, the kind of technology it reveals (in parentheses) and its value.
- **Why it matters**: a product name, and above all a version, tells an attacker which known vulnerabilities to try first. Here `Server: gws` names Google's web server without a version; the less a response says about what runs behind it, the better.

## 4. Deprecated HTTP Response Headers/Protocols and Insecure Values

```text
[4. Deprecated HTTP Response Headers/Protocols and Insecure Values]

 The following headers/protocols are deprecated or their values may be considered unsafe:

 Accept-CH (Deprecated Values)
 These values are deprecated: 'sec-ch-ua-full-version'
 Ref: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Accept-CH

 Cache-Control (Recommended Values)
 Enable 'no-store' if there are sensitive data in the URL analyzed.
 Ref: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cache-Control

 Content-Security-Policy-Report-Only (Ignored Directives)
 Avoid deprecated or ignored directives: 'report-uri'
 Ref: https://mdn.io/Content-Security-Policy-Report-Only

 Content-Security-Policy-Report-Only (Ignored Header)
 Use 'report-to' exclusively to report policy violations.
 Ref: https://mdn.io/Content-Security-Policy-Report-Only

 Expires (Ignored Header)
 Header ignored by the directives 'max-age' or 's-maxage' in the header that controls the cache.
 Ref: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Expires

 P3P (Deprecated Header)
 This header is deprecated. Use cookies, consents and regulations (e.g. GDPR) instead.
 Ref: https://webhint.io/docs/user-guide/hints/hint-no-p3p/

 Report-To (Deprecated Header)
 This header is deprecated. Use instead "Reporting-Endpoints".
 Ref: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Report-To

 Set-Cookie (Insecure Attributes)
 Review the cookie 'SEARCH_SAMESITE'.
 'Secure' and 'HttpOnly' must be set on any cookie associated with sensitive data.
 Ref: https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie

 Strict-Transport-Security (Recommended Values)
 Add 'includeSubDomains' and 'max-age' (with 31536000 -one year- as minimum).
 Ref: https://www.getpagespeed.com/server-setup/security/nginx-hsts
 Ref: https://mdn.io/Strict-Transport-Security
```

- **What it checks**: the headers the site does send: whether the header, its protocol or its directives are deprecated or ignored by browsers, and whether its values are insecure or lack the recommended ones, according to <a href="https://github.com/rfc-st/humble/blob/master/additional/insecure.txt" target="_blank">this list</a>.
- **What it shows**: for each finding, the header and the kind of problem (in parentheses), what to review or change, and one or more references.
- **Why it matters**: a deprecated or ignored header protects nothing while looking as if it did, and an insecure value weakens a protection the site believes it has. Two findings of this analysis as examples:
    - `Set-Cookie (Insecure Attributes)`: the cookie `SEARCH_SAMESITE` is sent without `Secure` and `HttpOnly`, unlike the other two cookies of that header. Whether that is a problem depends on what the cookie stores.
    - `Strict-Transport-Security (Recommended Values)`: `max-age` is one year, as recommended, but `includeSubDomains` is absent, so the subdomains are not covered.

## 5. Empty HTTP Response Headers Values

```text
[5. Empty HTTP Response Headers Values]

 Empty HTTP headers (and are therefore considered disabled):

 Nothing to report, all seems OK!
```

- **What it checks**: whether any header was sent with an empty value.
- **What it shows**: the names of those headers, or `Nothing to report, all seems OK!`, as in this analysis.
- **Why it matters**: an empty header is considered disabled. It usually points to a configuration mistake: the header was meant to be set and its value got lost on the way.

## 6. Browser Compatibility for Enabled HTTP Security Headers

```text
[6. Browser Compatibility for Enabled HTTP Security Headers]

 Only for the headers in section 1; deprecated ones and those not in 'Can I Use' are excluded.

 Cache-Control: https://caniuse.com/mdn-http_headers_cache-control
 Content-Security-Policy-Report-Only: https://caniuse.com/?search=Content-Security-Policy-Report-Only
 Content-Type: https://caniuse.com/mdn-http_headers_content-type
 Cross-Origin-Opener-Policy: https://caniuse.com/mdn-http_headers_cross-origin-opener-policy
 Permissions-Policy: https://caniuse.com/mdn-http_headers_permissions-policy
 Set-Cookie: https://caniuse.com/mdn-http_headers_set-cookie
 Strict-Transport-Security: https://caniuse.com/?search=Strict-Transport-Security
 X-Frame-Options: https://caniuse.com/mdn-http_headers_x-frame-options
```

- **What it checks**: nothing about the site.
- **What it shows**: a link to <a href="https://caniuse.com/" target="_blank">Can I use</a> for each header of section 1; the deprecated ones and those not covered by that site are left out.
- **Why it matters**: a security header only protects the visitors whose browser supports it. These links show which browsers, and since which version, before you rely on a header.

## 7. Analysis Results

```text
[7. Analysis Results]

 Done in 0.34 seconds! (changes with respect to the last analysis in parentheses)

 Enabled headers:              11 (No changes)

 Missing headers:               9 (No changes)
 Fingerprint headers:           1 (No changes)
 Deprecated/Insecure headers:   9 (No changes)
 Empty headers:                 0 (No changes)
 Findings to review:           19 (No changes)

 Analysis Grade:               D (Review 'Deprecated/Insecure headers')

 '(*)' meaning:                Experimental HTTP response directive or header
 '(*)' ref:                    https://mdn.io/Experimental_deprecated_obsolete
 '(Not available)' meaning:    The history file, analysis_h.txt, could not be accessed
```

- **What it checks**: the grade of the analysis. The first condition that applies, from the top, sets it:

    | Grade | Condition |
    | ----- | --------- |
    | E | No enabled headers (section 1). |
    | D | One or more deprecated/insecure headers (section 4). |
    | C | One or more missing headers (section 2). |
    | B | One or more fingerprint headers (section 3). |
    | A | None of the above, but one or more empty headers (section 5). |
    | A+ | None of the above, and no empty headers either. |

- **What it shows**: the time taken, the totals of each section and, in parentheses, the change since the previous analysis of the same URL (`First Analysis` if there is none): `humble` saves each analysis in the file `analysis_h.txt`. `Findings to review` adds up the four kinds of findings (9 + 1 + 9 + 0 = 19). The last lines explain the symbols used in the analysis.
- **Why it matters**: the totals let you measure progress from one analysis to the next, and the grade tells you where to start. This analysis gets a D because of section 4: once those nine findings were solved, the nine missing headers would make it a C. The `-grd` parameter prints these checks along with advice to improve the grade.

## What next?

- `-b` prints a brief analysis, with the overall findings only.
- `-l es` prints the analysis in Spanish.
- `-o` exports it to other formats, such as HTML, JSON or PDF.
- `-s` skips the headers you decide not to review.
- `-a` prints statistics of the analyses performed against a URL.

All the parameters, with examples, are in the <a href="https://github.com/rfc-st/humble/#usage" target="_blank">Usage</a> section of the repository.

And a last piece of advice: do not get obsessed with the grade. Keep a security posture as strong as the URL requires, and keep it documented and up to date.
<br />
<br />
<aside class="md-source-file">
<span class="md-source-file__fact">
Last updated on
<span class="git-revision-date-localized-plugin git-revision-date-localized-plugin-datetime"><em>December 23, 2026</em></span>
</span>
</aside>