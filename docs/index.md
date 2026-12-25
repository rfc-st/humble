# humble.py
Welcome to **humble.py** documentation!

## What is *humble.py*?
It is a humble, and **fast**, security-oriented HTTP response headers analyzer.

It is the result of many weekends, in my **spare time** (for six years, and hopefully for many more), dedicated to questioning, studying, researching, and programming on standards, exploits, regulations, and vulnerabilities; learning and reading countless articles related to HTTP response headers and their security.

It started as a small personal project, with no intention of becoming important. Over time, it was accepted into <a href="https://pkg.kali.org/pkg/humble" target="_blank">Kali Linux</a>, has been referenced in blogs and social media and has been used as a basis and reference for final degree projects.

Requires Python <a href="https://www.python.org/downloads/" target="_blank">3.11</a> or higher along with a few <a href="https://github.com/rfc-st/humble/blob/master/requirements.txt" target="_blank">dependencies</a> and <a href="https://testssl.sh/" target="_blank">testssl.sh</a> (if you want to analyze obsolete SSL/TLS protocols and vulnerabilities of a URL).

## What does it offer?
In my experience, HTTP response headers are consistently overlooked in security audits. Yet after several years in cybersecurity, I've seen firsthand how proper header configuration can prevent serious vulnerabilities and avoid problems before they escalate.

**humble.py** delivers quick, honest security analysis of HTTP response headers, identifying configuration deficiencies while providing actionable technical references and best practices.

You have nothing to lose by trying it; are you up for it? :).

And, if I may, a word of advice: use the information provided by this tool wisely. I believe there is *far* more merit in helping others, learning and teaching than in attacking, harming or taking advantage. Please, do not just be a <a href="https://en.wikipedia.org/wiki/Script_kiddie" target="_blank">Script kiddie</a>: if this really interests you, learn, research and become a Security Analyst!

## Who Made It?
Rafa *'Bluesman'* Faura Cucalón; you can read about me on <a href="https://www.linkedin.com/in/rafaelfaura/" target="_blank">LinkedIn</a>.

## Features
- Covers 66 <a href="https://github.com/rfc-st/humble/#checks" target="_blank">enabled</a> security-related HTTP response headers.
- 15 <a href="https://github.com/rfc-st/humble/#checks" target="_blank">checks</a> for missing security-related HTTP response headers.
- 1294 <a href="https://github.com/rfc-st/humble/#checks" target="_blank">checks</a> for fingerprinting through HTTP response headers.
- 190 <a href="https://github.com/rfc-st/humble/#checks" target="_blank">checks</a> for deprecated HTTP response headers/protocols or with insecure/wrong values.
- 33 <a href="https://github.com/rfc-st/humble/blob/master/additional/insecure.txt#L57-L89" target="_blank">checks</a> related to Content Security Policy <a href="https://www.w3.org/TR/CSP3/" target="_blank">Level 3</a>.
- Can check for compliance with the OWASP <a href="https://secure-headers-project.owasp.org/best-practices/#configuration-proposal" target="_blank">Secure Headers Project</a> Best Practices.
- Can exclude specific HTTP response headers from the analysis.
- Can analyze <a href="https://curl.se/docs/manpage.html#-D" target="_blank">raw response</a> and <a href="https://webperfwg.org/specs/HAR/Overview.html" target="_blank">HAR</a> files.
- Can export analysis to CSV, CSS3/HTML5, JSON, MD, PDF, TXT, XLSX, XML and with a custom filename/path.
- Can check for outdated SSL/TLS protocols and vulnerabilities: requires <a href="https://testssl.sh/" target="_blank">testssl.sh</a>.
- Can provide brief and detailed analysis along with HTTP response headers.
- Can use proxies for the analysis.
- Allows specifying custom HTTP request headers.
- Can output only analysis summary, totals and grade as JSON; suitable for <a href="https://www.redhat.com/en/topics/devops/what-is-ci-cd" target="_blank">CI/CD</a>.
- Prints browser support for enabled HTTP security headers, with data from <a href="https://caniuse.com/" target="_blank">Can I use</a>.
- Highlights <a href="https://developer.mozilla.org/en-US/docs/MDN/Writing_guidelines/Experimental_deprecated_obsolete" target="_blank">experimental</a> headers in each analysis.
- Provides hundreds of relevant links to security resources, standards and technical blogs based on each analysis.
- Supports displaying analysis, messages, and most errors in English or Spanish.
- Saves each analysis, highlighting improvements or deficiencies compared to the previous one.
- Can display analysis statistics for a specific URL or across all of them.
- Can display fingerprint statistics for a specific term or the Top 20.
- Can display guidelines for enabling security HTTP response headers on popular frameworks, servers, and services.
- <a href="https://github.com/rfc-st/humble/#ai-skill" target="_blank">AI</a>-driven security triage and remediation guidance.
- Includes over 210 <a href="https://github.com/rfc-st/humble/#unit-tests" target="_blank">unit tests</a> to help verify it works correctly in your environment; requires <a href="https://pypi.org/project/pytest/" target="_blank">pytest</a> and <a href="https://pypi.org/project/pytest-cov/">pytest-cov</a>.
- Code regularly audited with several quality, style and security <a href="https://github.com/rfc-st/humble/?tab=readme-ov-file#quality-style-and-security-tools" target="_blank">tools</a>.<br />
- Tested, one by one, on thousands of URLs.
- First tested on Docker 26.1, Kali Linux 2021.1, macOS 14.2.1 and Windows 10 20H2.
- <a href="https://github.com/rfc-st/humble/blob/master/additional/fingerprint.txt" target="_blank">Almost</a> all the <a href="https://github.com/rfc-st/humble/blob/master/additional/owasp_best_practices.txt" target="_blank">code</a> available under one of the most permissive licenses: <a href="https://github.com/rfc-st/humble/blob/master/LICENSE" target="_blank">MIT</a>.
- Developed in my spare time over the last six years; feel free to integrate it into your projects. <b>No strings attached!</b>.
- And <a href="https://github.com/rfc-st/humble#features" target="_blank">more</a>!

## How can I test it?
- Start by taking a look at its <a href="https://github.com/rfc-st/humble/" target="_blank">repository</a>.
- And its documentation on its <a href="https://humble.readthedocs.io/en/latest/references.html" target="_blank">classes and functions</a> and its <a href="https://humble.readthedocs.io/en/latest/regex.html" target="_blank">regular expressions</a>.
- Follow a real analysis, explained section by section, in <a href="https://humble.readthedocs.io/en/latest/first_analysis.html" target="_blank">Your First Analysis</a>.
- Then, if you think it could be useful, <a href="https://github.com/rfc-st/humble/?tab=readme-ov-file#unit-tests" target="_blank">run</a> the <a href="https://humble.readthedocs.io/en/latest/unit_tests.html" target="_blank">unit tests</a> to check compatibility with your environment.

Whatever you decide about **humble.py**, thank you for your time!

## Notes
About <a href="https://github.com/nocomplexity/codeaudit" target="_blank">codeaudit</a>, <a href="https://github.com/opengrep/opengrep" target="_blank">opengrep</a>, <a href="https://marketplace.visualstudio.com/items?itemName=sourcery.sourcery" target="_blank">Sourcery</a> and <a href="https://github.com/jendrikseipp/vulture" target="_blank">vulture</a> checks:

Inline comments are used to suppress certain tool-generated checks; the docstring for the associated class or function can provide additional information about them. You can identify them in the code by searching for:

* `# false-positive` (codeaudit)
* `# nosemgrep` (opengrep)
* `# noqa` (several)
* `# sourcery skip` (Sourcery)

In the file <a href="https://github.com/rfc-st/humble/blob/master/pyproject.toml">pyproject.toml</a> you can review the specific exceptions to the ruff <a href="https://docs.astral.sh/ruff/rules/">rules</a> along with the reasons for doing so.

## Last but not least
To those who maintain some essential tools for developing and testing **humble.py**, and to everyone who has contributed ideas, suggestions, or reported bugs: <a href="https://github.com/rfc-st/humble/?tab=readme-ov-file#acknowledgements" target="_blank">thank you</a>!

And a special greeting to Alba, Aleix, Alejandro (x3), Álvaro, Ana, Carlos (x3), David (x3), Eduardo, Eloy, Fernando, Gabriel, Íñigo, Joanna, Juan Carlos, Juan, Julián, Julio, Iván, Lourdes, Luis Joaquín, María Antonia, Marta, Miguel, Miguel Ángel (x2), Montse, Naiara, Pablo, Sergio, Ricardo, and Rubén!
<br />
<br />
<aside class="md-source-file">
<span class="md-source-file__fact">
Last updated on
<span class="git-revision-date-localized-plugin git-revision-date-localized-plugin-datetime"><em>December 25, 2026</em></span>
</span>
</aside>