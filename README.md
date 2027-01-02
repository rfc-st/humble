<h1><p align="center">humble</p></h1>
<h4><p align="center">A humble, and fast, security-oriented HTTP headers analyzer</p></h4>
<br />

<p align=center>
<a target="_blank" href="https://devguide.python.org/versions/" title="Minimum Python version required to run this tool"><img src="https://img.shields.io/badge/Python-%3E%3D3.11-blue?labelColor=343b41"></a>
<a target="_blank" href="LICENSE" title="License of this tool"><img src="https://img.shields.io/badge/License-MIT-blue.svg?labelColor=343b41"></a>
<a target="_blank" href="https://github.com/rfc-st/humble/releases" title="Latest release of this tool"><img src="https://img.shields.io/github/v/release/rfc-st/humble?display_name=release&label=Latest%20Release&labelColor=343b41"></a>
<a target="_blank" href="https://github.com/rfc-st/humble/commits/master" title="Latest commit of this tool"><img src="https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fgithub.com%2Frfc-st%2Fhumble%2Fcommits%2Fmaster.atom&query=substring%28%2F%2F%2A%5Blocal-name%28%29%3D%27updated%27%5D%2C1%2C10%29&label=Latest%20Commit&labelColor=343b41&color=blue"></a>
<a target="_blank" href="https://pkg.kali.org/pkg/humble" title="Official tool in Kali Linux"><img src="https://img.shields.io/badge/Kali%20Linux-Tool-blue?labelColor=343b41"></a><br />
<a target="_blank" href="#" title="Featured on:"><img src="https://img.shields.io/badge/Featured%20on:-343b41"></a>
<a target="_blank" href="https://artemis-scanner.readthedocs.io/en/latest/search.html?q=humble&check_keywords=yes&area=default" title="Artemis vulnerability scanner"><img src="https://img.shields.io/badge/Artemis-blue"></a>
<a target="_blank" href="https://blog.csdn.net/gitblog_01072/article/details/141745712" title="Chinese Software Developer Network"><img src="https://img.shields.io/badge/CSDN-blue"></a>
<a target="_blank" href="https://docs.defectdojo.com/supported_tools/parsers/file/humble/" title="Importing and parsing 'humble' results in DefectDojo"><img src="https://img.shields.io/badge/DefectDojo-blue"></a>
<a target="_blank" href="https://hacktricks.wiki/en/network-services-pentesting/pentesting-web/special-http-headers.html" title="HackTricks"><img src="https://img.shields.io/badge/HackTricks-blue"></a>
<a target="_blank" href="https://www.linux-magazin.de/ausgaben/2022/11/tooltipps/" title="Linux Magazin"><img src="https://img.shields.io/badge/Linux%20Magazin-blue"></a>
<a target="_blank" href="https://merginit.com/blog/18082025-http-security-header-checker-tools" title="MerginIT"><img src="https://img.shields.io/badge/MerginIT-blue"></a>
<a target="_blank" href="https://secure-headers-project.owasp.org/technical-resources/#analysis-tools" title="OWASP Secure Headers Project"><img src="https://img.shields.io/badge/OWASP-blue"></a>
<a target="_blank" href="https://qiita.com/prograti/items/8eea5d60056f6df0d160#humble" title="Security Tools in Kali Linux"><img src="https://img.shields.io/badge/Qiita-blue"></a>
<a target="_blank" href="https://undercodetesting.com/humble-http-headers-analyzer-the-security-tool-that-exposes-your-websites-hidden-weaknesses-in-seconds-video/" title="Undercode Testing"><img src="https://img.shields.io/badge/Undercode%20Testing-blue"></a>
<br />
<a target="_blank" href="https://github.com/rfc-st/humble/actions/workflows/coverage.yml" title="Code coverage with pytest-cov"><img src="https://img.shields.io/badge/coverage-statements%2099%25%20%7C%20branches%2099%25-32bd50?labelColor=343b41"></a>
<a target="_blank" href="https://github.com/rfc-st/humble/?tab=readme-ov-file#ai-assisted-review" title="How AI is used to review this tool"><img src="https://img.shields.io/badge/AI--review-Claude%20Fable%205.2-blue?labelColor=343b41"></a>
<a target="_blank" href="https://www.bestpractices.dev/projects/9543" title="Analysis of OpenSSF best practices"><img src="https://www.bestpractices.dev/projects/9543/badge"></a>
<a target="_blank" href="https://cybertoolchain.io/tools/humble/" title="Tracked by Cyber Toolchain"><img src="https://img.shields.io/badge/Tracked%20by-Cyber%20Toolchain-blue?labelColor=343b41"></a>
<a target="_blank" href="https://github.com/rfc-st/humble/actions/workflows/bandit-security-scan.yml" title="Vulnerability analysis with Bandit"><img src="https://github.com/rfc-st/humble/actions/workflows/bandit-security-scan.yml/badge.svg"></a>
<a target="_blank" href="https://github.com/rfc-st/humble/actions/workflows/codeql-analysis.yml?query=workflow%3ACodeQL" title="Vulnerability analysis with CodeQL"><img src="https://github.com/rfc-st/humble/workflows/CodeQL/badge.svg"></a>
<a target="_blank" href="https://humble.readthedocs.io/en/latest/" title="Status of documentation in 'Read The Docs'"><img src="https://img.shields.io/readthedocs/humble?label=Documentation&labelColor=343b41"></a>
<a target="_blank" href="https://github.com/rfc-st/humble/actions/workflows/unit-tests.yml?query=is%3Asuccess+branch%3Amaster" title="Unit tests run with Python 3.11"><img src="https://github.com/rfc-st/humble/actions/workflows/unit-tests.yml/badge.svg?branch=master"></a>
<a target="_blank" href="https://github.com/rfc-st/humble/actions/workflows/vulture.yml" title="Dead Code analysis with vulture"><img src="https://img.shields.io/github/actions/workflow/status/rfc-st/humble/vulture.yml?branch=master&label=vulture&labelColor=343b41"></a><br />
<br />
<br />
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_fast.PNG" alt="A quick analysis with 'humble'!">
<br />
<br />
<i>"千里之行，始於足下 - 老子"</i>
<br />
<i>("A journey of a thousand miles begins with a single step. - Lao Tzu")</i>
<br />
<br />
<i>"And if you don't keep your feet, there's no knowing where you might be swept off to. - Bilbo Baggins"</i>
<br />
<br />

## Quick start

```bash
# Docker (no local Python setup required)
$ docker run --rm ghcr.io/rfc-st/humble:dev -u https://google.com

# Kali Linux
$ sudo apt install humble
$ humble -u https://google.com
```

From source code, or for more options: [Docker](#installation--maintenance-docker), [Kali Linux](#installation--update-kali-linux), [Source code](#installation--update-source-code) and [Usage](#usage).

### Table of contents

[Quick start](#quick-start)<br />
[Features](#features)<br />
[Quality and security](#quality-and-security)<br />
[Screenshots](#screenshots)<br />
[Installation & update (Source code)](#installation--update-source-code)<br />
[Installation & maintenance (Docker)](#installation--maintenance-docker)<br />
[Installation & update (Kali Linux)](#installation--update-kali-linux)<br />
[Usage](#usage)<br />
[Connections, credentials and files](#connections-credentials-and-files)<br />
[Advanced usage (Linux)](#advanced-usage-linux)<br />
[Unit tests](#unit-tests)<br />
[Global skip file](#global-humbleskip)<br />
[AI skill: security debrief of an analysis](#ai-skill)<br />
[Quality, style and security tools](#quality-style-and-security-tools)<br />
[AI-assisted review of the code](#ai-assisted-review)<br />
[Checks](#checks)<br />
[Guidelines included](#guidelines-included-to-enable-security-http-headers)<br />
[Further reading](#further-reading)<br />
[Contribute](#contribute)<br />
[Acknowledgements](#acknowledgements)<br />
[License](#license)<br />
<br />

## Features

:heavy_check_mark: Covers 66 [enabled](#checks) security-related HTTP response headers.<br />
:heavy_check_mark: 15 [checks](#checks) for missing security-related HTTP response headers (the ones I consider essential).<br />
:heavy_check_mark: 1305 [checks](#checks) for fingerprinting through HTTP response headers.<br />
:heavy_check_mark: 192 [checks](#checks) for deprecated HTTP response headers/protocols or with insecure/wrong values.<br />
:heavy_check_mark: 33 [checks](https://github.com/rfc-st/humble/blob/master/additional/insecure.txt#L57-L89) related to Content Security Policy [Level 3](https://www.w3.org/TR/CSP3/).<br />
:heavy_check_mark: Can check for compliance with the OWASP <a href="https://secure-headers-project.owasp.org/best-practices/#configuration-proposal" target="_blank">Secure Headers Project</a> Best Practices.<br />
:heavy_check_mark: Can exclude specific HTTP response headers from the analysis.<br />
:heavy_check_mark: Can analyze <a href="https://curl.se/docs/manpage.html#-D" target="_blank">raw response</a> and <a href="https://webperfwg.org/specs/HAR/Overview.html" target="_blank">HAR</a> files.<br />
:heavy_check_mark: Can export analysis to CSV, CSS3/HTML5, JSON, MD, PDF, TXT, XLSX, XML and with a custom filename/path.<br />
:heavy_check_mark: Can check for outdated SSL/TLS protocols and vulnerabilities: requires the **amazing** <a href="https://testssl.sh/" target="_blank">testssl.sh</a>.<br />
:heavy_check_mark: Can provide brief and detailed analysis along with HTTP response headers.<br />
:heavy_check_mark: Can use proxies for the analysis.<br />
:heavy_check_mark: Allows specifying custom HTTP request headers.<br />
:heavy_check_mark: Can output only analysis summary, totals and grade as JSON; suitable for <a href="https://www.redhat.com/en/topics/devops/what-is-ci-cd" target="_blank">CI/CD</a>.<br />
:heavy_check_mark: Prints browser support for enabled HTTP security headers, with data from <a href="https://caniuse.com/" target="_blank">Can I use</a>.<br />
:heavy_check_mark: Highlights <a href="https://developer.mozilla.org/en-US/docs/MDN/Writing_guidelines/Experimental_deprecated_obsolete" target="_blank">experimental</a> headers in each analysis.<br />
:heavy_check_mark: Provides hundreds of relevant links to security resources, standards and technical blogs based on each analysis.<br />
:heavy_check_mark: Supports displaying analysis, messages, and most errors in English or Spanish.<br />
:heavy_check_mark: Saves each analysis, highlighting improvements or deficiencies compared to the previous one.<br />
:heavy_check_mark: Can display analysis statistics for a specific URL or across all of them.<br />
:heavy_check_mark: Can display fingerprint statistics for a specific term or the Top 20.<br />
:heavy_check_mark: Can display [guidelines](#guidelines-included-to-enable-security-http-headers) for enabling security HTTP response headers on popular frameworks, servers, and services.<br />
:heavy_check_mark: Can exclude HTTP response headers across all analyses via the [humble.skip](#global-humbleskip) file.<br />
:heavy_check_mark: [AI](#ai-skill)-driven security triage and remediation guidance.<br />

## Quality and security

:heavy_check_mark: Includes over 230 [unit tests](#unit-tests) to help verify it works correctly in your environment; requires <a href="https://pypi.org/project/pytest/" target="_blank">pytest</a> and <a href="https://pypi.org/project/pytest-cov/">pytest-cov</a>.<br />
:heavy_check_mark: Classes, functions and regular expressions documented at <a href="https://humble.readthedocs.io/en/latest/" target="_blank">Read the Docs</a>.<br />
:heavy_check_mark: Code regularly audited with several quality, style and security [tools](#quality-style-and-security-tools).<br />
:heavy_check_mark: Tested, one by one, on thousands of URLs.<br />
:heavy_check_mark: First tested on Docker 26.1, Kali Linux 2021.1, macOS 14.2.1 and Windows 10 20H2.<br />
:heavy_check_mark: <a href="https://github.com/rfc-st/humble/blob/master/additional/fingerprint.txt" target="_blank">Almost</a> all the <a href="https://github.com/rfc-st/humble/blob/master/additional/owasp_best_practices.txt" target="_blank">code</a> available under one of the most permissive licenses: <a href="https://github.com/rfc-st/humble/blob/master/LICENSE" target="_blank">MIT</a>.<br />
:heavy_check_mark: Regularly <a href="https://github.com/rfc-st/humble/commits/master" target="_blank">updated</a>.<br />
:heavy_check_mark: Minimal <a href="https://github.com/rfc-st/humble/blob/master/requirements.txt" target="_blank">dependencies</a> required.<br />
:heavy_check_mark: Developed in my spare time since 2020; feel free to integrate it into your projects. <b>No strings attached!</b>.<br />
:heavy_check_mark: And <a href="https://github.com/rfc-st/humble/blob/master/screenshots/humble_IA_6.jpg">with</a> <a href="https://github.com/rfc-st/humble/blob/master/screenshots/humble_IA.PNG">the</a> <a href="https://github.com/rfc-st/humble/blob/master/screenshots/humble_IA_4.JPG">approval</a> <a href="https://github.com/rfc-st/humble/blob/master/screenshots/humble_IA_2.JPG">of</a> several AI :smile:!<br />

## Screenshots

.: (Windows) - Brief analysis.<br />
<p></p>
<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_b.PNG" alt="(Windows) - Brief analysis">
</p>
<br />
.: (Linux) - Brief analysis along with HTTP response headers.<br />
<p></p>
<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_br.PNG" alt="(Linux) - Brief analysis along with HTTP response headers">
</p>
<br />
.: (Linux) - Detailed analysis, in Spanish.<br />
<p></p>
<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble.PNG" alt="(Linux) - Detailed analysis in Spanish">
</p>
<br />
<details>
<summary><b>More analysis options</b> (7 screenshots)</summary>
<br />
.: (Linux) - Analysis of a raw response file. <a href="https://github.com/rfc-st/humble/raw/master/samples/github_input_file.txt">Example.</a><br />
<br />

> **Tip:** <a target="_blank" href="https://curl.se/docs/manpage.html#-D">Generating</a> a raw response file requires curl <a target="_blank" href="https://curl.se/ch/8.16.0.html">8.16</a> or higher:
> ```bash
> curl --dump-header github_input_file.txt https://github.com --out-null -s
> ```

<p></p>

<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_input.PNG" alt="(Linux) - Analysis of a raw response file">
</p>

<br />
.: (Linux) - SSL/TLS checks.<br />
<p></p>

> **Tip:** <a target="_blank" href="https://testssl.sh/doc/testssl.1.html">testssl.sh</a> options used:
>
> - `-f`: checks robust forward secrecy key exchange
> - `-g`: checks several server implementation bugs
> - `-p`: checks the availability of SSL/TLS protocols
> - `-U`: tests all vulnerabilities, like Heartbleed, ROBOT and sweet32
> - `-s`: tests lists of cipher suites/categories by strength
> - `-S`: displays the server's default picks and certificate info
> - `--hints`: (available in the future) give hints how to fix a finding

<p></p>
<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_encryption_s.PNG" alt="(Linux) - SSL/TLS checks (requires https://testssl.sh/ and Linux/Unix client)">
</p>
<br />
.: (Linux) - Custom HTTP request header.<br />
<p></p>
<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_request_header.PNG" alt="(Linux) - Custom HTTP request header">
</p>
<br />
.: (Linux) - Compliance with OWASP <a href="https://secure-headers-project.owasp.org/best-practices/#configuration-proposal" target="_blank">'Secure Headers Project'</a> best practices.
<p></p>
<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_compliance_owasp.PNG" alt="(Linux) - Compliance with OWASP 'Secure Headers Project' best practices">
</p>
<br />
.: (Linux) - JSON summary of the analysis, suitable for <a href="https://www.redhat.com/en/topics/devops/what-is-ci-cd" target="_blank">CI/CD</a>.<br />
<p></p>
<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_cicd.PNG" alt="(Linux) - JSON summary for CI/CD">
</p>
<br />
.: (Linux) - List of HTTP fingerprint headers based on a specific term.<br />
<p></p>
<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_fng.jpg" alt="(Linux) - List of HTTP fingerprint headers based on a specific term">
</p>
<br />
.: (Windows) - Guidelines for enabling security HTTP response headers.<br />
<p></p>
<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_guidelines.JPG" alt="(Windows) - Guidelines for enabling security HTTP response headers">
</p>
<br />
</details>

<details>
<summary><b>Exports</b> (7 screenshots)</summary>
<br />
.: (Linux) - Brief analysis saved as CSV. <a href="https://github.com/rfc-st/humble/raw/master/samples/humble_https_facebook.com_20261224_211041_en.csv">Example.</a><br />
<p></p>
<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_csv_s.PNG" alt="(Linux) - Brief analysis saved as CSV">
</p>
<br />
.: (Linux) - Detailed analysis saved as PDF. <a href="https://github.com/rfc-st/humble/raw/master/samples/humble_https_en.wikipedia.org_20261224_221520_en.pdf">Example.</a><br />
<p></p>
<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_pdf_s.PNG" alt="(Linux) - Detailed analysis saved as PDF">
</p>
<br />
.: (Linux) - Detailed analysis saved as HTML. <a href="https://htmlpreview.github.io/?https://github.com/rfc-st/humble/blob/master/samples/humble_https_en.wikipedia.org_20261224_212007_en.html">Example.</a><br />
<p></p>
<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_html_s.PNG" alt="(Linux) - Detailed analysis saved as HTML">
</p>
<br />
.: (Linux) - Detailed analysis saved as JSON. <a href="https://github.com/rfc-st/humble/raw/master/samples/humble_https_google.com_20261224_212554_en.json">Example.</a><br />
<p></p>
<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_json_s.PNG" alt="(Linux) - Detailed analysis saved as JSON">
</p>
<br />
.: (Linux) - Detailed analysis saved as XLSX. <a href="https://github.com/rfc-st/humble/raw/master/samples/humble_https_google.com_20261224_211734_en.xlsx">Example.</a><br />
<p></p>
<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_xlsx_s.PNG" alt="(Linux) - Detailed analysis saved as XLSX">
</p>
<br />
.: (Linux) - Detailed analysis saved as XML. <a href="https://github.com/rfc-st/humble/raw/master/samples/humble_https_en.wikipedia.org_20261224_212258_en.xml">Example.</a><br />
<p></p>
<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_xml_s.PNG" alt="(Linux) - Detailed analysis saved as XML">
</p>
<br />
.: (Linux) - Detailed analysis saved as Markdown. <a href="https://github.com/rfc-st/humble/blob/master/samples/humble_https_google.com_20261224_211337_en.md">Example.</a><br />
<p></p>
<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_md_s.PNG" alt="(Linux) - Detailed analysis saved as Markdown">
</p>
<br />
</details>

<details>
<summary><b>History, statistics and updates</b> (4 screenshots)</summary>
<br />
.: (Linux) - Analysis history file: Date, URL, Enabled, Missing, Fingerprint, Deprecated/Insecure, Empty headers & Total warnings (the four previous totals).<br />
<p></p>
<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_ah.PNG" alt="(Linux) - Analysis history file: Date, URL, Enabled, Missing, Fingerprint, Deprecated/Insecure, Empty headers & Total warnings (the four previous totals)">
</p>
<br />
.: (Linux) - Statistics of the analysis performed against a specific URL.<br />
<p></p>
<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_analytics.jpg" alt="(Linux) - Statistics of the analysis performed against a specific URL">
</p>
<br />
.: (Linux) - Statistics of the analysis performed against all URLs, in Spanish.<br />
<p></p>
<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_global_analytics.jpg" alt="(Linux) - Statistics of the analysis performed against all URLs in Spanish">
</p>
<br />
.: (Linux) - All possible messages when checking for updates: version up to date, recent but older, not recent, or an error reaching GitHub.<br />
<p></p>
<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_update.PNG" alt="(Linux) - All possible messages when checking for updates: version up to date, recent but older, not recent, or an error reaching GitHub">
</p>
<br />

</details>

## Installation & update (Source code)

> [!NOTE]
> Python 3.11 or higher is required.

```bash
# Install python3 and python3-pip:
# (Windows) https://www.python.org/downloads/windows/
# (Linux) if not available, install them: e.g. Synaptic, apt, dnf, yum ...
# (Linux) Debian-based distributions also need 'python3-venv' to set up the virtual environment
# (macOS) https://www.python.org/downloads/macos/

# Install Git:
# (Windows) https://git-scm.com/download/win
# (Linux) https://git-scm.com/download/linux
# (macOS) https://git-scm.com/download/mac
```

```bash
# Linux / macOS

# Set up a virtual environment
# Download 'humble' and its dependencies
# '/home/bluesman/humble_venv' is an example path for the virtual environment; on macOS use one under '/Users'
$ python3 -m venv /home/bluesman/humble_venv
$ source /home/bluesman/humble_venv/bin/activate
$ cd /home/bluesman/humble_venv/
$ git clone https://github.com/rfc-st/humble.git
$ cd humble
$ pip3 install -r requirements.txt

# (Optional) The unit tests need two more dependencies: see the 'Unit tests' section

# Analyze! :)
$ python3 humble.py -u https://google.com

# Good practice: deactivate the virtual environment after you have finished using 'humble'
$ deactivate

# Activate the virtual environment to analyze again with 'humble'
$ cd /home/bluesman/humble_venv/
$ source /home/bluesman/humble_venv/bin/activate
$ cd humble

# Updating 'humble' (weekly): activate the virtual environment and from the 'humble' folder
$ git pull
$ pip3 install -r requirements.txt

# Updating 'humble' (Release): activate the virtual environment, download the latest source code file
# and decompress it in the 'humble' folder, overwriting files
# https://github.com/rfc-st/humble/releases
$ pip3 install -r requirements.txt
```

```bash
# Windows (Command Prompt)

# Set up a virtual environment
# Download 'humble' and its dependencies
# 'C:\humble_venv' is an example path for the virtual environment
$ py -m venv C:\humble_venv
$ C:\humble_venv\Scripts\activate
$ cd C:\humble_venv
$ git clone https://github.com/rfc-st/humble.git
$ cd humble
$ pip install -r requirements.txt

# (Optional) The unit tests need two more dependencies: see the 'Unit tests' section

# Analyze! :)
$ py humble.py -u https://google.com

# Good practice: deactivate the virtual environment after you have finished using 'humble'
$ deactivate

# Activate the virtual environment to analyze again with 'humble'
$ C:\humble_venv\Scripts\activate
$ cd C:\humble_venv\humble

# Updating 'humble' (weekly): activate the virtual environment and from the 'humble' folder
$ git pull
$ pip install -r requirements.txt

# Updating 'humble' (Release): activate the virtual environment, download the latest source code file
# and decompress it in the 'humble' folder, overwriting files
# https://github.com/rfc-st/humble/releases
$ pip install -r requirements.txt
```

## Installation & maintenance (Docker)

> [!NOTE]
> Python 3.11 will be used to [build](https://github.com/rfc-st/humble/blob/master/Dockerfile) the image.

```bash
# Install Docker and ensure it is running:
# E.g. (Linux): https://www.kali.org/docs/containers/installing-docker-on-kali/
# E.g. (macOS): https://docs.docker.com/desktop/setup/install/mac-install/
# E.g. (Windows): https://docs.docker.com/desktop/setup/install/windows-install/

# Clone the repository or download the latest release
$ git clone https://github.com/rfc-st/humble.git
# https://github.com/rfc-st/humble/releases

# Build the Docker image inside the 'humble' folder, using the latest Release of 'humble' as the TAG (e.g. 1.72)
# https://github.com/rfc-st/humble/releases (On Windows, this may require running the terminal with admin privileges)
$ cd humble
$ docker build -t humble:1.72 .

# Run the analysis specifying the above TAG, along with the specific options for 'humble':
# '-it' allocates a pseudo-TTY to keep text output clean and formatted.
# '--rm' automatically cleans up and removes the container after it exits.

# (Linux / macOS / Windows)
# E.g. Brief analysis of a URL
$ docker run -it --rm humble:1.72 -u https://google.com -b

# E.g. Detailed analysis of a URL
$ docker run -it --rm humble:1.72 -u https://google.com

# (Optional) Clean up and remove the old image when upgrading:
$ docker rmi humble:1.72
```
Or if you'd prefer a faster way:

.: Just analyze a URL without exporting results (Universal)
```bash
$ docker run --rm ghcr.io/rfc-st/humble:dev -u https://google.com
```
.: Analyze a URL and export results (saved in your current folder: '/out' is its name inside the container)

```bash
# Linux / macOS
$ docker run --rm -v $(pwd):/out ghcr.io/rfc-st/humble:dev -u https://google.com -o pdf -op /out
```

```bash
# Windows (PowerShell)
$ docker run --rm -v ${PWD}:/out ghcr.io/rfc-st/humble:dev -u https://google.com -o pdf -op /out
```

```bash
# Windows (Command Prompt)
$ docker run --rm -v %cd%:/out ghcr.io/rfc-st/humble:dev -u https://google.com -o pdf -op /out
```

## Installation & update (Kali Linux)

> [!NOTE]
> Python 3.11 or higher is required.

```bash
# Verify that the output contains 'Homepage: https://github.com/rfc-st/humble'
$ apt show humble

# Install 'humble'
$ sudo apt install humble

# Analyze! :)
$ humble -u https://google.com

# Updating 'humble' (monthly)
$ sudo apt update
$ sudo apt install --only-upgrade humble
```

## Usage

```console
(Windows) $ py humble.py
(Linux)   $ python3 humble.py
(macOS)   $ python3 humble.py

usage: humble.py [-h] [-a] [-b] [-c] [-cicd [GRADE]] [-df] [-e [TESTSSL_PATH ...]] [-f [FINGERPRINT_TERM]] [-g [GUIDE_TERM]] [-grd] [-H REQUEST_HEADER] [-if INPUT_FILE]
                 [-l {es}] [-lic] [-o {all,csv,html,json,md,pdf,txt,xlsx,xml}] [-of OUTPUT_FILE] [-op OUTPUT_PATH] [-p PROXY] [-r] [-s [SKIP_HEADERS ...]] [-u URL]
                 [-ua USER_AGENT] [-v]

'humble' (HTTP Headers Analyzer) | https://github.com/rfc-st/humble | v.2027-01-01

options:
  -h, --help                                  show this help message and exit
  -a                                          Print statistics of the performed analysis; if the '-u' parameter is omitted they will be global
  -b                                          Print overall findings; if omitted detailed ones will be printed
  -c                                          Checks URL response HTTP headers for compliance with OWASP 'Secure Headers Project' best practices
  -cicd [GRADE]                               Print analysis for CI/CD processing; optionally, set the minimum required GRADE (E, D, C, B, A, A+)
  -df                                         Do not follow redirects; if omitted the last redirection will be the one analyzed
  -e [TESTSSL_PATH ...]                       Print only TLS/SSL checks; requires the PATH of testssl (https://testssl.sh/); add 'yes' to skip the confirmation prompt
  -f [FINGERPRINT_TERM]                       Print fingerprint statistics; if 'FINGERPRINT_TERM' (E.g., 'Google') is omitted the top 20 results will be printed
  -g [GUIDE_TERM]                             Print guidelines for enabling security HTTP response headers; add 'GUIDE_TERM' (E.g., 'Tomcat') or 'list' for their titles
  -grd                                        Print the checks to grade an analysis, along with advice for improvement
  -H REQUEST_HEADER                           Adds REQUEST_HEADER to the request; must be in double quotes and can be used multiple times, e.g. -H "Host: example.com"
  -if INPUT_FILE                              Analyzes 'INPUT_FILE': curl's '--dump-header' file or HTTP Archive (HAR) file; requires the '-u' parameter
  -l {es}                                     Defines the language for displaying analysis, errors and messages; if omitted, will be printed in English
  -lic                                        Print the license for 'humble', along with permissions, limitations and conditions
  -o {all,csv,html,json,md,pdf,txt,xlsx,xml}  Export the analysis to the specified formats (separated by spaces); 'all' will export to all formats
  -of OUTPUT_FILE                             Exports analysis to 'OUTPUT_FILE'; if omitted the default filename of the parameter '-o' will be used
  -op OUTPUT_PATH                             Exports analysis to 'OUTPUT_PATH' (absolute or relative); if omitted the current directory will be used
  -p PROXY                                    Use a proxy for the analysis. E.g., 'http://127.0.0.1:8080'. If no port is specified '8080' will be used
  -r                                          Print HTTP response headers and a detailed analysis; '-b' parameter will take priority
  -s [SKIP_HEADERS ...]                       Skips 'deprecated/insecure' and 'missing' checks for the indicated 'SKIP_HEADERS' (separated by spaces)
  -u URL                                      Scheme, host and port to analyze. E.g., https://google.com or https://google.com:443
  -ua USER_AGENT                              User-Agent ID from 'additional/user_agents.txt' file to use. '0' will print all and '1' is the default
  -v, --version                               Checks for updates at https://github.com/rfc-st/humble

examples:
  -u URL -b                                   Analyzes the URL and prints overall findings
  -u URL -b -o csv                            Analyzes the URL and exports overall findings to CSV format
  -u URL -cicd A                              Analyzes the URL and prints CI/CD results, warning if they do not reach an 'A' grade
  -u URL -if headers.txt                      Analyzes the HTTP response headers stored in the 'headers.txt' file
  -u URL -l es                                Analyzes the URL and prints (in Spanish) detailed findings
  -u URL -o pdf                               Analyzes the URL and exports detailed findings to PDF format
  -u URL -o html -of test                     Analyzes the URL and exports detailed findings to HTML format and 'test' filename
  -u URL -o html json                         Analyzes the URL and exports detailed findings to HTML and JSON formats
  -u URL -o pdf -op D:/Tests                  Analyzes the URL and exports detailed findings to PDF format and 'D:/Tests' path
  -u URL -p http://127.0.0.1:8080             Analyzes the URL using 'http://127.0.0.1:8080' as the proxy
  -u URL -r                                   Analyzes the URL and prints detailed findings along with HTTP response headers
  -u URL -s ETag NEL                          Analyzes the URL and skips 'deprecated/insecure' and 'missing' checks for 'ETag' and 'NEL' headers
  -u URL -ua 4                                Analyzes the URL using the fourth User-Agent of 'additional/user_agents.txt' file
  -u URL -a                                   Print statistics of the analysis performed against the URL
  -a -l es                                    Print statistics (in Spanish) of the analysis performed against all URLs
  -f Google                                   Print HTTP fingerprint headers related to the term 'Google'

want to contribute?:
  How to                                      https://github.com/rfc-st/humble/blob/master/CONTRIBUTING.md
  Acknowledgements                            https://github.com/rfc-st/humble/#acknowledgements
  References, regex and unit tests            https://humble.readthedocs.io
```

## Connections, credentials and files

- **Connections:** *humble* only connects to the analyzed URL and to the ones it redirects to (through your proxy, with `-p`), and to GitHub when checking for updates (`-v`); `-e` runs testssl.sh, a separate tool that makes its own connections. *humble* sends no telemetry, waits up to 15 seconds for a response and reads at most 64 KB of its body, to look for `<meta http-equiv>` tags.
- **Credentials:** the request headers added with `-H` that are credentials (`Authorization`, `Cookie`) or look like them (e.g. `X-Api-Key`) require an HTTPS URL with a valid certificate, are never sent to another host after a redirect and are shown as `****` in the analysis and its exports. Credentials inside the URL (`https://user:password@...`) are refused, those stored in a netrc file are ignored and those of a proxy (`-p`) are also shown as `****`. The parameters of the URL that look like credentials (e.g. `?token=...`) are sent as typed, but shown and stored as `****`.
- **Files:** each analysis adds a line to the `analysis_h.txt` file, in the folder from which *humble* is run, with its date, its URL (as typed, except for the parameters shown as `****`) and its totals. The exports contain that URL and, with `-r`, every HTTP response header in full: review them before sharing.

> [!IMPORTANT]
> **Certificates:** by design, *humble* does not validate the certificate of the analyzed URL, so that sites with self-signed, expired or mismatched certificates (e.g. development environments) can also be analyzed. The only exception is an analysis with credentials, as described above.

## Advanced usage (Linux)

<details>
<summary><b>Advanced usage examples</b> (7 screenshots)</summary>
<br />

.: Show only the deprecated headers/protocols and insecure values.<br />

```
$ python3 humble.py -u https://en.wikipedia.org/ | sed -n '/\[4/,/^\[5/ { /^\[5/!p }' | sed '$d' | sed $'1i \n'
```

<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_adv_linux_3.jpg" alt="Show only the deprecated headers/protocols and insecure values (Linux)">
</p>
<br />

.: Check for HTTP client errors (4XX).<br />

```
$ python3 humble.py -u https://www.google.com/404 | grep -A1 -B5 'Note : \|Nota : ' --color=never
```

<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_adv_linux_4.jpg" alt="Check for HTTP client errors (4XX) (Linux)">
</p>
<br />

.: Analyze multiple URLs and save the results as PDFs; thanks <a href="https://www.linkedin.com/in/eduardo-boronat/">Eduardo</a> for this example!<br />

```
$ datasets=('https://facebook.com' 'https://github.com' 'https://www.spacex.com'); for dataset in "${datasets[@]}"; do python3 humble.py -u "$dataset" -o pdf; done
```

<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_adv_linux_5.jpg" alt="Analyze multiple URLs and save the results as PDFs">
</p>
<br />

.: Show only the grade of an analysis.<br />

```
$ python3 humble.py -u https://en.wikipedia.org -b | awk -F': +' '/Analysis Grade/ {print "\n" $2}'
```

<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_adv_linux_6.jpg" alt="Show only the grade of an analysis">
</p>
<br />

.: Show all the findings of a single header, with their details and references.<br />

```
$ python3 humble.py -u https://en.wikipedia.org | awk -v RS= -v ORS='\n\n' 'BEGIN {printf "\n"} /Content-Security-Policy \(/'
```

<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_adv_linux_7.jpg" alt="Show all the findings of a single header, with their details and references">
</p>
<br />

.: Count the deprecated/insecure findings per header.<br />

```
$ python3 humble.py -u https://google.com -b | sed -n '/^\[4\./,/^\[5\./p' | grep -oE '[A-Za-z0-9-]+ \(' | tr -d ' (' | sort | uniq -c | sort -rn | sed $'1i \n'
```

<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_adv_linux_8.jpg" alt="Count the deprecated/insecure findings per header">
</p>
<br />

.: List the missing headers in a single line, separated by commas.<br />

```
$ python3 humble.py -u https://en.wikipedia.org -b | sed -n '/^\[2\./,/^\[3\./p' | grep -v '^\[' | sed '/^$/d; s/^ (\*)//; s/^ //' | paste -sd, - | sed $'1i \n'
```

<p align="center">
<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_adv_linux_9.jpg" alt="List the missing headers in a single line, separated by commas">
</p>
<br />
</details>


## Unit tests
> [!IMPORTANT]
> Before running unit tests and code coverage ensure that the following domains are accessible and that you have permission to create and delete files and folders in the *tests* folder:
> - https://en.wikipedia.org
> - https://github.com
> - https://google.com
> - https://microsoft.com

.: Install the dependencies of the unit tests (only needed once).<br />
```
$ cd <humble dir>
(Linux)   $ pip3 install -r requirements-test.txt
(Windows) $ pip install -r requirements-test.txt
```

.: (Linux) - All tests passed successfully (showing all messages in English).<br />
```
$ cd <humble dir>
$ cd tests
(Linux)   $ python test_humble.py -l en
(Windows) $ py test_humble.py -l en
```

<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_tests_ok.PNG" alt="(Linux) - All tests passed successfully">

.: (Linux) - Code coverage (slightly lower on Windows, where the testssl.sh tests are skipped: they require a Unix environment).<br />
```
$ cd <humble dir>
$ cd tests
$ pytest test_humble.py --cov-config=.coveragerc --cov=.. --cov-branch --cov-report=html --tb=no -rA -q -v -W ignore -p no:cacheprovider
$ cd humble_coverage_report
Open the index.html file in a browser.
```

<img src="https://github.com/rfc-st/humble/blob/master/screenshots/humble_code_coverage.PNG" alt="(Linux) - Code coverage">

> [!IMPORTANT]
> After reviewing the code coverage, you can delete the following items from the *tests* directory **keeping the rest**:
>
> - *humble_coverage_report* folder
> - *.coverage* file

> [!TIP]
> Parameters used in <a target="_blank" href="https://docs.pytest.org/en/stable/reference/reference.html">pytest</a> and <a target="_blank" href="https://pytest-cov.readthedocs.io/en/latest/config.html">pytest-cov</a>:
>
> - `--cov-config=.coveragerc`: Specifies the coverage configuration file
> - `--cov=..`: Specifies what code to measure coverage for
> - `--cov-branch`: Enables branch coverage
> - `--cov-report=html`: Defines the coverage report format
> - `--tb=no`: Does not show tracebacks for failed tests
> - `-rA`: Shows all extra test summary info
> - `-q`: Quiet mode (during the analysis)
> - `-v`: Verbose mode (after the analysis)
> - `-W ignore`: Ignores all warnings during test execution
> - `-p no:cacheprovider`: Prevents creation of `.pytest_cache`

## Global humble.skip

If you need to persistently exclude certain HTTP response headers from being analyzed across **all** analyses, without specifying the `-s` parameter every time, you can adjust the provided [`humble.skip`](https://github.com/rfc-st/humble/blob/master/humble.skip) file.

## AI skill

**Skill:** [`humble-header-analyst`](https://github.com/rfc-st/humble/blob/master/humble-header-analyst/SKILL.md)

**Purpose:** Expert-level parsing and remediation of *humble* HTTP security-header reports - triaging and fixing missing, deprecated, insecure, duplicated, empty, fingerprinting or AI-directed (prompt-injection) headers, and explaining security-header grades. Every header value in the report is treated as untrusted data.

> [!NOTE]
> Review the analysis before sharing it with an external AI service: with `-r` it contains every HTTP response header in full, including `Set-Cookie` values and any internal host names revealed by the server.

Turn the comprehensive analysis generated by *humble* into a senior-level security debrief. Use it in two ways:

### Option 1 - Any chat interface (manual)

Works in any chat interface (e.g. ChatGPT, Gemini, Claude):

1. Paste the contents of [SKILL.md](https://raw.githubusercontent.com/rfc-st/humble/master/humble-header-analyst/SKILL.md) into your chat (or save it as the instructions of a custom assistant or project).
2. Run an analysis with *humble*, including response headers, exported to an English `.txt` file. E.g. `python3 humble.py -u <URL> -o txt -r`
3. Feed the resulting `.txt` analysis file to your AI.

### Option 2 - Agent workflows

**skills CLI** (open agent skills ecosystem; installs into Claude Code, Codex, Cursor, and 70+ agents):
```bash
$ npx skills add rfc-st/humble
```
**Codex prompt:**
> Install the `humble-header-analyst` skill from https://raw.githubusercontent.com/rfc-st/humble/master/humble-header-analyst/SKILL.md - read it first, install only the files this workspace needs, and summarize any required setup before using it.

**Claude Code prompt:**
> Add `humble-header-analyst` as a Claude Code skill from https://raw.githubusercontent.com/rfc-st/humble/master/humble-header-analyst/SKILL.md - read it first and save it unchanged as `.claude/skills/humble-header-analyst/SKILL.md`.

**Cursor prompt:**
> Turn the `humble-header-analyst` skill from https://raw.githubusercontent.com/rfc-st/humble/master/humble-header-analyst/SKILL.md into a reusable Cursor project rule or agent instruction. Preserve the core workflow and keep the rule scoped to relevant tasks.

### Example output

Once you've completed the steps above, *humble*'s raw analysis:

<img src="https://raw.githubusercontent.com/rfc-st/humble/master/screenshots/ai_1.PNG" alt="Full analysis of https://google.com">

becomes a structured security debrief (tested on Claude Fable 5.2):

<img src="https://raw.githubusercontent.com/rfc-st/humble/master/screenshots/ai_2.PNG" alt="AI-debrief (Claude Fable 5.2)">

## Quality, style and security tools

*humble* has the following workflows enabled:

- <a href="https://github.com/PyCQA/bandit-action" target="_blank">Bandit</a>, <a href="https://codeql.github.com/" target="_blank">CodeQL</a>, <a href="https://docs.github.com/en/code-security/tutorials/secure-your-dependencies/dependabot-quickstart-guide" target="_blank">Dependabot</a> and <a href="https://github.com/jendrikseipp/vulture" target="_blank">vulture.</a>

It is also reviewed with the following extensions in Visual Studio Code:

- <a href="https://marketplace.visualstudio.com/items?itemName=charliermarsh.ruff" target="_blank">Ruff</a>, <a href="https://marketplace.visualstudio.com/items?itemName=SonarSource.sonarlint-vscode" target="_blank">SonarQube for IDE</a> and <a href="https://marketplace.visualstudio.com/items?itemName=sourcery.sourcery" target="_blank">Sourcery.</a>

And is regularly audited manually using the following tools (for each of them, I indicate how I use them):

- <a href="https://github.com/PyCQA/bandit" target="_blank">Bandit</a>: `bandit -r /home/bluesman/humble/humble.py --severity-level high`
- <a href="https://github.com/nocomplexity/codeaudit" target="_blank">Codeaudit</a>: `codeaudit filescan humble.py --n`
- <a href="https://github.com/rohaquinlop/complexipy" target="_blank">Complexipy</a>: `complexipy . --exclude /home/bluesman/humble/tests`
- <a href="https://github.com/opengrep/opengrep" target="_blank">opengrep</a>: `opengrep scan --taint-intrafile --config /home/bluesman/opengrep-rules/python humble.py`
- <a href="https://github.com/pypa/pip-audit" target="_blank">pip-audit</a>: `pip-audit -r requirements.txt -r requirements-test.txt`
- <a href="https://github.com/joerick/pyinstrument" target="_blank">pyinstrument</a>: `python -m pyinstrument -r html humble.py -u https://google.com`
- <a href="https://github.com/rubik/radon" target="_blank">radon</a>: `radon cc humble.py -s -a`
- <a href="https://github.com/dosisod/refurb" target="_blank">Refurb</a>: `refurb humble.py --python-version 3.11`
- <a href="https://github.com/koalaman/shellcheck" target="_blank">ShellCheck</a>: `shellcheck internal/releases.sh internal/audit.sh`
- <a href="https://github.com/sourcery-ai/sourcery" target="_blank">Sourcery</a>: `sourcery review --config sourcery-security.yaml --verbose humble.py`
- <a href="https://github.com/netromdk/vermin" target="_blank">vermin</a>: `vermin -t=3.11- --eval-annotations --backport argparse --backport ipaddress --backport typing --no-parse-comments humble.py`
- <a href="https://github.com/jendrikseipp/vulture" target="_blank">vulture</a>: `vulture --min-confidence 60 humble.py`
- <a href="https://github.com/zizmorcore/zizmor" target="_blank">zizmor</a>: `zizmor --no-progress --persona pedantic --gh-token "$(gh auth token)" .`

<a href="https://htmlpreview.github.io/?https://github.com/rfc-st/humble/blob/master/samples/20270101_1843_audit-report.html">Example</a> of one of these audits.

## AI-assisted review

I have maintained *humble* on my own since <a href="https://github.com/rfc-st/humble/commit/471d157531ca725655989647074baed03e4ad9d9" target="_blank">2020</a>. In the summer of 2026 I started reviewing it in working sessions with an AI model, Claude Fable 5 (and its subsequent models), because I wanted a second reviewer that would question my code as hard as I do.

**Is *humble* vibe-coded?:** the response from Claude Fable 5, following our sessions: _No. Vibe coding is accepting code you have not read. What I saw in these sessions is the opposite: every suggestion I made was read line by line, questioned, measured and tested before it was accepted, and many were sent back or rejected. More than once the author caught my mistakes because he knows how his tool behaves better than I do. *humble* existed for years before I saw a line of it, and it is still his code: I was a reviewer he argued with, not the one writing the tool_.

**What I asked it for:** to find errors in the logic, the functions and the code, and to find security bugs, both in *humble* itself and in the files it exports.

**What I challenged it on:** everything. We held very demanding sessions, during which I would ask for and insist on the reasons and rationale behind every suggestion. I would only approve a change, including the code it wrote, once the figures, results, tests and underlying reasoning convinced me. It has been wrong more than once and I caught it; other times I rejected an idea, went to read the specification, and had to admit it was right. Some proposals I turned down for good because they go against what *humble* is: for example, it will never get a mode that makes mass scanning easier.

I have held sessions dedicated exclusively to questioning and testing the complexity, ease of understanding, and quality of the functions as well as the associated code.

**What I learned from it:** that my exports were rebuilt from printed text and could be fooled by what a server sends; that hostile input should be rejected, not cleaned up; and that a claim about the code is worth nothing until it has been measured.

And that it has been a valuable ally, and that my ignorance (or the flame that ignites my curiosity) must keep asking questions, just as it does :).

**Some examples of what we have achieved together:**

- Security fixes: <a href="https://github.com/rfc-st/humble/commit/a933d84" target="_blank">a933d84</a> (the HTML export wrote server-supplied header values as markup) and <a href="https://github.com/rfc-st/humble/commit/a7b2741" target="_blank">a7b2741</a> (only web addresses become links in the PDF and HTML exports).
- More honest results: <a href="https://github.com/rfc-st/humble/commit/cc2a2da" target="_blank">cc2a2da</a> (empty headers were reported as enabled) and several checks that reported things that were not true.
- Exports that no longer lose data: <a href="https://github.com/rfc-st/humble/commit/332faa9" target="_blank">332faa9</a>.
- Less code, more unit tests, and new checks, without adding a single dependency.

**What this is not:** there is not a single commit or pull request in this repository that was generated or approved solely by an AI. This is also not a certificate: a review like this means fewer bugs, not zero, and the responsibility for *humble* is mine.

## Checks

Each analysis of *humble* reviews the HTTP response headers of a URL in five ways:

- **Enabled headers:** the security-related headers present in the response; check <a href="https://github.com/rfc-st/humble/blob/master/additional/security.txt">this</a> file.
- **Missing headers:** the security-related headers that are absent and that I consider essential; check <a href="https://github.com/rfc-st/humble/blob/master/additional/missing.txt">this</a> file.
- **Fingerprint headers:** the headers that can expose IPs, hostnames, software or their versions; check <a href="https://github.com/rfc-st/humble/blob/master/additional/fingerprint.txt">this</a> file.
- **Deprecated headers/protocols and insecure values:** the headers or protocols that are deprecated, and the values that may be considered unsafe; check <a href="https://github.com/rfc-st/humble/blob/master/additional/insecure.txt">this</a> file.
- **Empty values:** any HTTP response header sent without a value, which is therefore considered disabled.

> [!NOTE]
> _humble_ tries to be **strict** in checking both HTTP response headers and their values; some of these headers may be <a href="https://developer.mozilla.org/en-US/docs/MDN/Writing_guidelines/Experimental_deprecated_obsolete">experimental</a> and you may not agree with all the results after an analysis.
> 
> And that's **OK**! :smiley: You should **never** blindly trust the results of security tools: there should be further work to decide whether the risk is non-existent, potential or real depending on the analyzed URL (its exposure, environment, etc).

## Guidelines included to enable security HTTP headers
* Amazon Web Services (AWS), Angular, Apache HTTP Server, Apache Tomcat, ASP.NET Core, Caddy, Cloudflare, Django, Envoy, Flask, Google Cloud (GCP), HAProxy, LiteSpeed Web Server, Microsoft Azure, Microsoft Internet Information Services (IIS), Netlify, Next.js, Nginx, Node.js, PHP Frameworks, Ruby on Rails, Spring, Traefik Proxy, Vercel and WordPress.

## Further reading
* Web browsers' experimental features, roadmaps, technology previews and trials:<br />
<a href="https://chromestatus.com/roadmap">Google Chrome</a>, <a href="https://developer.microsoft.com/en-us/microsoft-edge/origin-trials/trials">Microsoft Edge</a>, <a href="https://wiki.mozilla.org/Origin_Trials">Mozilla Firefox</a>, <a href="https://blogs.opera.com/desktop/category/developer-2/">Opera</a> and <a href="https://webkit.org/blog/">Safari</a><br />

* Similar tools on GitHub:<br />
<a href="https://github.com/search?q=http+headers+analyze">'HTTP Headers Analyze'</a>, <a href="https://github.com/search?q=http+headers+secure">'HTTP Headers Secure'</a>, <a href="https://github.com/search?q=http+headers+security">'HTTP Headers Security'</a> and <a href="https://secure-headers-project.owasp.org/technical-resources/#analysis-tools">OWASP Secure Headers Project</a><br />

* References and standards:<br />
<a href="https://caniuse.com/">Can I use?</a>, <a href="https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers">Mozilla Developer Network</a> and <a href="https://www.w3.org/TR/">World Wide Web Consortium</a><br />

* Additional information:<br />
<a href="https://webtechsurvey.com/common-response-headers">Common response headers</a>, <a href="https://securityheaders.com/">Security Headers (HTTP response header analyzer)</a> and <a href="https://scotthelme.co.uk/">Scott Helme (Security Researcher)</a><br />

## Contribute
* Read <a href="https://github.com/rfc-st/humble/blob/master/CONTRIBUTING.md">this</a> first!
* Report a <a href="https://github.com/rfc-st/humble/issues/new?assignees=&labels=&template=bug_report.md&title=">Bug</a>.
* Create a <a href="https://github.com/rfc-st/humble/issues/new?assignees=&labels=&template=feature_request.md&title=">Feature request</a>.
* Report a <a href="https://github.com/rfc-st/humble/security/policy">Security Vulnerability</a>.
* Send me your suggestions: rafael.fcucalon@gmail.com
* Or use that email to tell me about integrations of this tool into other tools!
* And to recommend some good Blues to me! :sunglasses:

Thanks for downloading _humble_, for trying it and for your time!

## Acknowledgements
* All the authors/teams of these quality, style and security [tools](#quality-style-and-security-tools): you rock :metal:!
* <a href="https://github.com/1nabillion">1nabillion</a> for <a href="https://github.com/rfc-st/humble/issues/31">this</a>.
* <a href="https://stackoverflow.com/users/8665970/aniket-navlur">Aniket Navlur</a> for <a href="https://stackoverflow.com/questions/19596750/is-there-a-way-to-clear-your-printed-text-in-python/52590238#52590238">this</a> gem.
* <a href="https://github.com/Azathothas">Azathothas</a> for reporting <a href="https://github.com/rfc-st/humble/issues/4">this</a> bug.
* <a href="https://github.com/bulaktm">bulaktm</a> for <a href="https://github.com/rfc-st/humble/issues/5">this</a> suggestion.
* <a href="https://github.com/confuciussayuhm">confuciussayuhm</a> for <a href="https://github.com/rfc-st/humble/pull/23">this</a> suggestion.
* <a href="https://github.com/cr4zyfish">cr4zyfish</a> for some of <a href="https://github.com/rfc-st/humble/issues/19">these</a> suggestions.
* <a href="https://github.com/dajiaohuang">dajiaohuang</a> for <a href="https://github.com/rfc-st/humble/issues/64">this</a> and <a href="https://github.com/rfc-st/humble/issues/65">this</a>.
* <a href="https://parrotsec.org/team/">danterolle</a> for <a href="https://github.com/rfc-st/humble/commit/88a4e5e930083801b0ea2f4ab5f51730f72c9ebf">this</a>.
* <a href="https://www.linkedin.com/in/david-boronat/">David</a> for believing in the usefulness of this tool.
* <a href="https://www.linkedin.com/in/eduardo-boronat/">Eduardo</a> for the first Demo and the example <i>"(Linux) - Analyze multiple URLs and save the results as PDFs"</i>.
* <a href="https://github.com/gl4nce">gl4nce</a> for <a href="https://github.com/rfc-st/humble/issues/6">this</a> suggestion.
* İDRİS BUDAK for reporting the need for <a href="https://github.com/rfc-st/humble/commit/f85dd7811859fd2e403a0ecd848b21db20949841">this</a> check.
* <a href="https://github.com/ilLuSion-007">ilLuSion-007</a> for <a href="https://github.com/rfc-st/humble/pull/32">this</a>.
* <a href="https://github.com/javelinsoft">javelinsoft</a> for <a href="https://github.com/rfc-st/humble/commit/1f50e7109411b5b15c9a75ccb7760a8f16db7c65">this</a>.
* <a href="https://github.com/JingHao-Leon">JingHao-Leon</a> for <a href="https://github.com/rfc-st/humble/issues/66">this</a>.
* <a href="https://www.linkedin.com/in/jdelamo/">Julio</a> for testing on macOS and for <a href="https://github.com/rfc-st/humble/commit/e5f16f51dbb8b8e7d5d4b41797055899f399a69b">this</a> suggestion.
* <a href="https://github.com/kazet">kazet</a> for <a href="https://github.com/rfc-st/humble/pull/18">this</a> suggestion.
* <a href="https://github.com/manuel-sommer">manuel-sommer</a> for <a href="https://github.com/rfc-st/humble/issues/8">this</a>, <a href="https://github.com/rfc-st/humble/issues/10">this</a> and <a href="https://github.com/rfc-st/humble/issues/13">this</a>!
* <a href="https://github.com/mfabbri">mfabbri</a> for <a href="https://github.com/rfc-st/humble/issues/25">this</a>.
* <a href="https://github.com/mgrottenthaler">mgrottenthaler</a> for <a href="https://github.com/rfc-st/humble/issues/27">this</a>, <a href="https://github.com/rfc-st/humble/issues/33">this</a> and <a href="https://github.com/rfc-st/humble/issues/41">this!</a>.
* MichaelMVS for <a href="https://github.com/rfc-st/humble/commit/5af86d1">this</a>.
* <a href="https://github.com/MikeAnast">MikeAnast</a> for <a href="https://github.com/rfc-st/humble/pull/22">several</a> suggestions.
* <a href="https://github.com/multipartninja">multipartninja</a> for <a href="https://github.com/rfc-st/humble/issues/35">this</a> and <a href="https://github.com/rfc-st/humble/issues/36">this</a>.
* <a href="https://github.com/n1j0">n1j0</a> for <a href="https://github.com/rfc-st/humble/issues/50">this</a> and <a href="https://github.com/rfc-st/humble/issues/41">this</a>.
* <a href="https://github.com/n3bojs4">n3bojs4</a>, <a href="https://github.com/ehlewis">ehlewis</a> and <a href="https://github.com/dkadev">dkadev</a> for <a href="https://github.com/rfc-st/humble/issues/7">this</a> and <a href="https://github.com/rfc-st/humble/pull/16">this</a>.
* <a href="https://www.kali.org/about-us/">Sophie Brun</a> for keeping 'humble' updated in <a href="https://pkg.kali.org/pkg/humble">Kali Linux</a> and for <a href="https://github.com/rfc-st/humble/commit/88a4e5e930083801b0ea2f4ab5f51730f72c9ebf">this</a>.
* <a href="https://github.com/stanley101music">stanley101music</a> for <a href="https://github.com/rfc-st/humble/issues/14">this</a>, <a href="https://github.com/rfc-st/humble/issues/15">this</a> and <a href="https://github.com/rfc-st/humble/issues/17">this</a>!
* <a href="https://github.com/sujeito-operator">sujeito-operator</a> for <a href="https://github.com/rfc-st/humble/pull/61">this</a>.
* <a href="https://github.com/vincentcox">vincentcox</a> for <a href="https://github.com/rfc-st/humble/issues/19#issuecomment-2466643368">this</a> and <a href="https://github.com/rfc-st/humble/pull/24">this</a>.

## License

MIT © 2020-2027 Rafa 'Bluesman' Faura (rafael.fcucalon@gmail.com)<br/>
Original Creator - Rafa 'Bluesman' Faura (rafael.fcucalon@gmail.com)
