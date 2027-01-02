#!/usr/bin/env python3
"""Classes, Functions and unit tests of `test_humble.py`."""

# 'humble' (HTTP Headers Analyzer)
# https://humble.readthedocs.io/
# https://github.com/rfc-st/humble/
#
# MIT License
#
# Copyright (c) 2020-2027 Rafa 'Bluesman' Faura (rafael.fcucalon@gmail.com)
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in
# all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

# Standard Library imports
import importlib.util
import re
import shutil
import subprocess
import sys
from argparse import ArgumentParser, RawDescriptionHelpFormatter
from contextlib import suppress
from datetime import date, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from os import environ, fsync
from pathlib import Path
from platform import system
from threading import Thread
from time import sleep
from typing import NamedTuple
from unittest.mock import MagicMock, call, patch
from zipfile import ZipFile
from zlib import decompress

# Third-Party imports
import pytest
from requests import Request
from requests.adapters import HTTPAdapter
from requests.exceptions import RequestException
from requests.utils import get_netrc_auth

ASSERT_STR = ["error", "Error"]
EXTENDED_TAGS = ["[test_python_version]", "[test_missing_arguments]",
                 "[test_skip_file]", "[test_proxy_wrong]",
                 "[test_response_headers_none]", "[test_url_long_label]",
                 "[test_cache_no_store]", "[test_case_insensitive_values]",
                 "[test_csp_fallback_present]", "[test_csp_tokens]",
                 "[test_csp_keywords]", "[test_csp_base64url_nonce]",
                 "[test_permissions_format]", "[test_permissions_values]",
                 "[test_secure_session_values]", "[test_cors_origin]",
                 "[test_unreliable_analysis]", "[test_export_csv_brackets]",
                 "[test_export_json_brackets]", "[test_empty_headers]",
                 "[test_export_json_no_security_headers]",
                 "[test_export_json_no_findings]",
                 "[test_browser_compatibility_excluded]",
                 "[test_sanitize_header_value]",
                 "[test_strip_response_headers_sanitized]",
                 "[test_testssl_command]", "[test_testssl_command_declined]",
                 "[test_testssl_command_no_stdin]",
                 "[test_testssl_command_accepted]",
                 "[test_testssl_analysis]", "[test_helper_functions]",
                 "[test_csp_report_only]", "[test_permissions_report_only]",
                 "[test_request_unhandled_exception]", "[test_csp_meta]",
                 "[test_downgrade_note]", "[test_export_md_hostile]",
                 "[test_export_xlsx_hostile]", "[test_export_xlsx_long_value]",
                 "[test_export_html_info]", "[test_export_pdf_info]",
                 "[test_export_txt_info]", "[test_export_path_kept]",
                 "[test_export_filename]", "[test_export_html_scheme]",
                 "[test_export_pdf_markers]", "[test_credentials_downgrade]",
                 "[test_credentials_cookie_redirect]", "[test_netrc_ignored]",
                 "[test_request_headers_redirect]",
                 "[test_request_headers_masked]", "[test_clean_values]",
                 "[test_uncommon_values]", "[test_uncommon_values_http]",
                 "[test_meta_values]", "[test_brief_findings]",
                 "[test_permissions_features]",
                 "[test_history_input_errors]", "[test_request_timeout]",
                 "[test_export_html_titles]", "[test_csp_bypasses]",
                 "[test_csp_bypasses_eval]", "[test_csp_semicolon]",
                 "[test_meta_ignored]", "[test_report_to_nel]",
                 "[test_input_file_no_status]", "[test_input_file_body]",
                 "[test_security_guidelines_zero]", "[test_export_html_dark]",
                 "[test_export_html_main]"]
HUMBLE_TESTS_DIR = Path(__file__).parent
HUMBLE_TEMP_HISTORY = HUMBLE_TESTS_DIR / "analysis_h.txt"
HUMBLE_TEMP_PREFIX = "humble_"
HUMBLE_TEST_FILES = {
    "CORNER_CASES": "headers_test_corner_cases.txt",
    "ALL_HEADERS": "headers_test_all.txt",
    "BODY": "headers_test_body.txt",
    "BRACKETS": "headers_test_brackets.txt",
    "MARKDOWN": "headers_test_markdown.txt",
    "PERFECT_CASE": "headers_test_perfect_case.txt",
    "PERFECT_GRADE": "headers_test_grade_perfect.txt",
    "GRADE_A": "headers_test_grade_a.txt",
    "GRADE_B": "headers_test_grade_b.txt",
    "GRADE_C": "headers_test_grade_c.txt",
    "GRADE_D": "headers_test_grade_d.txt",
    "HAR_ENTRIES": "headers_test_entries.har",
    "BRIEF_FINDINGS": "headers_test_brief_findings.txt",
    "CHALLENGE": "headers_test_challenge.txt",
    "CLEAN_VALUES": "headers_test_clean_values.txt",
    "CLIENT_ERROR": "client_error_test.txt",
    "CLOUDFLARE": "headers_test_cloudflare.txt",
    "COOKIE_PARTITIONED": "headers_test_cookie_partitioned.txt",
    "CSP_BASE64_NONCE": "headers_test_csp_base64_nonce.txt",
    "CSP_BASE64URL_NONCE": "headers_test_csp_base64url_nonce.txt",
    "CSP_BYPASSES": "headers_test_csp_bypasses.txt",
    "CSP_BYPASSES_EVAL": "headers_test_csp_bypasses_eval.txt",
    "CSP_HASH": "headers_test_csp_hash.txt",
    "CSP_HEX_NONCE": "headers_test_csp_hex_nonce.txt",
    "CSP_STRICT_DYNAMIC": "headers_test_csp_strict_dynamic.txt",
    "CSP_KEYWORDS": "headers_test_csp_keywords.txt",
    "CSP_SEMICOLON": "headers_test_csp_semicolon.txt",
    "CSP_TOKENS": "headers_test_csp_tokens.txt",
    "CORS_ORIGIN": "headers_test_cors_origin.txt",
    "CSP_UNSAFE_INLINE": "headers_test_csp_unsafe_inline.txt",
    "EMPTY": "headers_test_empty.txt",
    "INTEGRITY_POLICY": "headers_test_integrity_policy.txt",
    "PERMISSIONS_FEATURES": "headers_test_permissions_features.txt",
    "PERMISSIONS_FORMAT": "headers_test_permissions_format.txt",
    "PERMISSIONS_VALUES": "headers_test_permissions_values.txt",
    "SECURE_SESSION": "headers_test_secure_session.txt",
    "SECURE_SESSION_FORMAT": "headers_test_secure_session_format.txt",
    "NO_HEADERS": "headers_test_none.txt",
    "NO_VARY_SEARCH": "headers_test_no_vary_search.txt",
    "NO_SEC_HEADERS": "headers_test_nonesecurity.txt",
    "NO_STATUS": "headers_test_no_status.txt",
    "NONEXISTENT": "headers_test_nonexistent.txt",
    "PERFECT_OWASP": "headers_test_perfect_owasp.txt",
    "REDIRECTS": "headers_test_redirects.txt",
    "REPORT_ONLY": "headers_test_report_only.txt",
    "REPORT_TO_NEL": "headers_test_report_to_nel.txt",
    "UNCOMMON_VALUES": "headers_test_uncommon_values.txt",
    "UNCOMMON_VALUES_HTTP": "headers_test_uncommon_values_http.txt",
    "UNICODE": "headers_test_unicode.txt",
    "VERBOSE": "headers_test_verbose.txt",
}
CSP_FALLBACK_MISSING = ("child-src", "connect-src", "img-src", "object-src",
                        "worker-src")
IGNORED_SCENARIOS = {
    "test_cicd_error",
    "test_file_access_errors",
    "test_testssl_error",
    "test_updates_error",
    "test_outdated_humble",
    "test_newer_humble",
    "test_unsupported_python_version",
}
PATHS = {
    k: (HUMBLE_TESTS_DIR / v).resolve() for k, v in HUMBLE_TEST_FILES.items()
}
HUMBLE_DESC = "Basic unit tests for 'humble' (HTTP Headers Analyzer)"
HUMBLE_PROJECT_ROOT = HUMBLE_TESTS_DIR.parent.resolve()
HUMBLE_INPUT_DIR = HUMBLE_PROJECT_ROOT / "samples"
HUMBLE_INPUT_FILE = (HUMBLE_INPUT_DIR / "github_input_file.txt").resolve()
HUMBLE_HAR_FILE = (HUMBLE_INPUT_DIR / "github_edited.har").resolve()
HUMBLE_HAR_EMPTY_FILE = (HUMBLE_INPUT_DIR / "github_empty.har").resolve()
HUMBLE_HAR_MALFORMED_FILE = (
    HUMBLE_INPUT_DIR / "github_malformed.har"
).resolve()
HUMBLE_INPUT_TRAVERSAL = "../../../humbleinputtraversal/"
HUMBLE_L10N_DIR = HUMBLE_PROJECT_ROOT / "l10n"
HUMBLE_L10N_FILE = ("details.txt", "details_es.txt")
HUMBLE_MAIN_FILE = (HUMBLE_PROJECT_ROOT / "humble.py").resolve()
HUMBLE_OUTPUT_PATHS = ("home/tests/test",
                       "non_existent_path_for_humble/39332524")
HUMBLE_WRONG_TESTSSL_DIR = "/dev/"
PYTEST_CACHE_DIRS = [
    HUMBLE_TESTS_DIR / ".pytest_cache",
    HUMBLE_TESTS_DIR / "__pycache__",
    HUMBLE_PROJECT_ROOT / ".pytest_cache",
    HUMBLE_PROJECT_ROOT / "__pycache__",
]
TESTSSL_SKIP = pytest.mark.skipif(
    system().lower() == "windows",
    reason="testssl.sh requires a Unix environment (Cygwin, MSYS2 or WSL)")

META_BODY = (
    b'<html><head><meta name="description" content="A <script> and a <!--">'
    b'<meta http-equiv="Content-Security-Policy" content="'
    b"default-src 'self' https://sandbox.example.com; frame-ancestors 'none'; "
    b'report-uri /csp">'
    b'<meta http-equiv="Content-Security-Policy-Report-Only" '
    b'content="default-src *">'
    b'<meta http-equiv="Content-Type" content="text/html; charset=latin1">'
    b'<meta http-equiv="Strict-Transport-Security" content="max-age=31536000">'
    b'<meta http-equiv="X-Frame-Options" content="DENY">'
    b'<!-- <meta http-equiv="Content-Security-Policy" content="sandbox"> -->'
    b"<script>var tag = '<meta http-equiv=\"Content-Security-Policy\" "
    b"content=\"sandbox\">';</script>"
    b'<meta http-equiv="X-UA-Compatible" content="IE=7"></head></html>'
)

# Raw responses of a hostile or broken server, served by '/hostile/<name>'
HOSTILE_RESPONSES = {
    "body": b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
            b"Content-Length: 200000000\r\n\r\n"
            + b'<meta http-equiv="x" ' * 3500,
    "charset-nul": b"HTTP/1.1 200 OK\r\nContent-Type: text/html; "
                   b'charset="\x00"\r\nContent-Length: 2\r\n\r\nOK',
    "charset-unknown": b"HTTP/1.1 200 OK\r\nContent-Type: text/html; "
                       b"charset=humble\r\nContent-Length: 2\r\n\r\nOK",
    "content-length": b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n"
                      b"Content-Length: 2\r\n\r\nOK",
    "gzip": b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n"
            b"Content-Length: 6\r\n\r\nhumble",
    "location": b"HTTP/1.1 302 Found\r\nLocation: file:///etc/passwd\r\n"
                b"Connection: close\r\nContent-Length: 0\r\n\r\n",
    "location-bytes": b"HTTP/1.1 302 Found\r\nLocation: /hostile/\xff\r\n"
                      b"Connection: close\r\nContent-Length: 0\r\n\r\n",
    "links": b"HTTP/1.1 200 OK\r\nexternal: \\\\evil.example\\humble\r\n"
             b"mailto: humble@evil.example\r\n=1+1: humble\r\n"
             b"Content-Length: 0\r\n\r\n",
    "loop": b"HTTP/1.1 302 Found\r\nLocation: /hostile/loop\r\n"
            b"Connection: close\r\nContent-Length: 0\r\n\r\n",
    "status": b"HTTP/1.1 999 Humble\r\nContent-Length: 0\r\n\r\n",
    "status-line": b"humble\r\n\r\n",
    "values": b"HTTP/1.1 200 OK\r\nServer: \x1b[2J\x1b[31mhumble\x07\r\n"
              b"Access-Control-Max-Age: \xb2\r\n"
              b"Content-Security-Policy: " + b"default-src " * 3000 + b"\r\n"
              b"Strict-Transport-Security: max-age=" + b"9" * 5000 + b"\r\n"
              b"Content-Length: 0\r\n\r\n",
}


class _LocalStatusHandler(BaseHTTPRequestHandler):
    """Serve '/status/<code>' paths returning that HTTP status code.

    '/meta/<code>' paths also return an HTML body with '<meta http-equiv>'
    tags and '/hostile/<name>' ones the raw bytes of `HOSTILE_RESPONSES`.
    """

    def do_GET(self):
        """Reply with the status code encoded in the request path."""
        if self.path.startswith("/hostile/"):
            self.wfile.write(HOSTILE_RESPONSES[self.path.rsplit("/", 1)[-1]])
            return
        status_code = int(self.path.rsplit("/", 1)[-1])
        self.send_response(status_code)
        self.send_header("Content-Type", "text/html")
        user_agent = self.headers.get("User-Agent", "")
        user_agent = user_agent.replace("\r", "").replace("\n", "")
        self.send_header("X-Request-User-Agent", user_agent)
        self.end_headers()
        if self.command == "GET" and self.path.startswith("/meta/"):
            self.wfile.write(META_BODY)

    def do_HEAD(self):
        """Reply to HEAD requests exactly as GET ones."""
        self.do_GET()

    def log_message(self, *_):
        """Silence request logging during test runs."""


# For external URLs in server-error unit tests
LOCAL_SERVER = ThreadingHTTPServer(("127.0.0.1", 0), _LocalStatusHandler)
LOCAL_SERVER_URL = f"http://127.0.0.1:{LOCAL_SERVER.server_address[1]}"
Thread(target=LOCAL_SERVER.serve_forever, daemon=True).start()


# URLs to use in unit tests
TEST_URLS = ("https://github.com/rfc-st/humble",
             "https://httpbin.org/status/403", "https://github.com",
             "http://github.com", "https://humbletestresponseheaders.com",
             "https://en.wikipedia.org/", "https://microsoft.com",
             "http://127.0.0.1:65535", "https://tass.ru/",
             "https://google.com", "http://10.255.255.1", # NOSONAR
             "ftp://google.com", "https://\u0442\u0435\u0441\u0442.ru",
             "http://nonexistenturl.com", "google.com", "https://",
             "https://google.com:443g")

REQUIRED_PYTHON_VERSION = (3, 11)

# Definition of unit tests; for each item:
#
# - Key: The name of the unit test:
#
#        Matches an entry in the files 'details.txt' and 'details_es.txt' in
#        '../l10n/' path to print its description.
#
# - Value: A tuple containing the command-line arguments for the test and the
#          expected string output.
TEST_CFGS = {
    "test_help": (["-h"], "want to contribute?"),
    "test_all_headers": (["-u", TEST_URLS[2], "-if", PATHS["ALL_HEADERS"]],
                         "Input "),
    "test_unsafe_all_headers": (
        ["-u", TEST_URLS[3], "-if", PATHS["ALL_HEADERS"]],
        "Content-Security-Policy-Report-Only (Ignored Header)"),
    "test_grade_perfect_headers": (["-u", TEST_URLS[4], "-if",
                                    PATHS["PERFECT_GRADE"]], "A+ ("),
    "test_grade_a_headers": (["-u", TEST_URLS[4], "-if", PATHS["GRADE_A"]],
                             "A ("),
    "test_grade_b_headers": (["-u", TEST_URLS[4], "-if", PATHS["GRADE_B"]],
                             "B ("),
    "test_grade_c_headers": (["-u", TEST_URLS[4], "-if", PATHS["GRADE_C"]],
                             "C ("),
    "test_grade_d_headers": (["-u", TEST_URLS[4], "-if", PATHS["GRADE_D"]],
                             "D ("),
    "test_grade_e_headers": (["-u", TEST_URLS[4], "-if",
                              PATHS["NO_SEC_HEADERS"]], "E ("),
    "test_brief_analysis": (["-u", TEST_URLS[9], "-b"], "Analysis Grade:"),
    "test_browser_compatibility": (
        ["-u", TEST_URLS[2], "-if", PATHS["ALL_HEADERS"]],
        "Set-Cookie: https://caniuse.com/mdn-http_headers_set-cookie"),
    "test_cicd_analysis": (["-u", TEST_URLS[9], "-cicd"], "Analysis Grade"),
    "test_cache_values": (["-u", TEST_URLS[2], "-if", PATHS["ALL_HEADERS"]],
                          "Cache-Control (Recommended Values)"),
    "test_cicd_error": (["-u", TEST_URLS[9], "cicd"], "Error"),
    "test_cicd_grade_error": (["-u", TEST_URLS[9], "-cicd", "g"], "Error"),
    "test_cicd_grade_pass": (["-u", TEST_URLS[9], "-cicd", "E"], "meets"),
    "test_cicd_grade_fail": (["-u", TEST_URLS[9], "-cicd", "A+"],
                             "does not meet"),
    "test_cicd_grade_e": (["-u", TEST_URLS[4], "-if",
                           PATHS["NO_SEC_HEADERS"], "-cicd", "E"], "meets"),
    "test_cicd_notes": (["-u", TEST_URLS[2], "-if", PATHS["CHALLENGE"],
                         "-cicd"], "Forbidden"),
    "test_challenge_response": (["-u", TEST_URLS[2], "-if",
                                 PATHS["CHALLENGE"]], "challenge page"),
    "test_client_error_response": (["-u", TEST_URLS[1], "-if",
                                    PATHS["CLIENT_ERROR"]], "HTTP code"),
    "test_client_unsupported_error": (["-u", f"{LOCAL_SERVER_URL}/status/432"],
                                      "HTTP code"),
    "test_cloudflare_response": (["-u", TEST_URLS[2], "-if",
                                  PATHS["CLOUDFLARE"]], "through Cloudflare"),
    "test_connection_allowlist": (
        ["-u", TEST_URLS[2], "-if", PATHS["ALL_HEADERS"]],
        "Connection-Allowlist (Incorrect Format)"),
    "test_connection_allowlist_report": (
        ["-u", TEST_URLS[2], "-if", PATHS["ALL_HEADERS"]],
        "Connection-Allowlist-Report-Only (Ignored Header)"),
    "test_connection_allowlist_report_format": (
        ["-u", TEST_URLS[2], "-if", PATHS["CORNER_CASES"]],
        "Connection-Allowlist-Report-Only (Incorrect Format)"),
    "test_connection_allowlist_ignored": (
        ["-u", TEST_URLS[2], "-if", PATHS["CORNER_CASES"]],
        "Connection-Allowlist (Ignored Values)"),
    "test_connection_allowlist_values": (
        ["-u", TEST_URLS[2], "-if", PATHS["CORNER_CASES"]],
        "Connection-Allowlist (Too Permissive Value)"),
    "test_cookie_partitioned": (
        ["-u", TEST_URLS[2], "-if", PATHS["COOKIE_PARTITIONED"]],
        "Set-Cookie (Missing Attribute)"),
    "test_corner_cases": (["-u", TEST_URLS[2], "-if", PATHS["CORNER_CASES"]],
                          "Analysis Grade"),
    "test_corner_cases_brief": (["-u", TEST_URLS[2], "-if",
                                 PATHS["CORNER_CASES"], "-b"],
                                 "Analysis Grade"),
    "test_csp_base64_nonce": (["-u", TEST_URLS[2], "-if",
                               PATHS["CSP_BASE64_NONCE"]], "Analysis Grade"),
    "test_csp_fallback_missing": (["-u", TEST_URLS[2], "-if",
                                   PATHS["CSP_HEX_NONCE"]],
                                  "found as fallback"),
    "test_csp_hash": (["-u", TEST_URLS[2], "-if", PATHS["CSP_HASH"]],
                      "Content-Security-Policy (Incorrect Hash)"),
    "test_csp_hex_nonce": (["-u", TEST_URLS[2], "-if", PATHS["CSP_HEX_NONCE"]],
                           "Analysis Grade"),
    "test_csp_strict_dynamic": (["-u", TEST_URLS[2], "-if",
                                 PATHS["CSP_STRICT_DYNAMIC"]],
                                "Review the directive 'img-src'."),
    "test_csp_unsafe_inline": (["-u", TEST_URLS[2], "-if",
                                PATHS["CSP_UNSAFE_INLINE"]],
                               "Review the directive 'script-src'."),
    "test_detailed_analysis": (["-u", TEST_URLS[9]], "Analysis Grade:"),
    "test_export_all": (["-u", TEST_URLS[9], "-o", "all"], "Exported"),
    "test_export_all_brief": (["-u", TEST_URLS[9], "-o", "all", "-b"],
                              "Exported"),
    "test_export_all_responses": (["-u", TEST_URLS[9], "-o", "all", "-r"],
                                  "Exported"),
    "test_export_csv": (["-u", TEST_URLS[9], "-o", "csv"], "Analysis"),
    "test_export_extension": (["-u", TEST_URLS[9], "-o", "html", "-of",
                               ".html"], "Error:"),
    "test_export_html": (["-u", TEST_URLS[9], "-o", "html", "-r"], "Analysis"),
    "test_export_html_brief": (["-u", TEST_URLS[9], "-o", "html", "-b"],
                               "Analysis"),
    "test_export_html_csp": (["-u", TEST_URLS[2], "-o", "html", "-r"],
                             "Analysis"),
    "test_export_html_empty_headers": (["-u", TEST_URLS[9], "-if",
                                       PATHS["GRADE_D"], "-o", "html"],
                                       "Analysis"),
    "test_export_html_no_security_headers": (["-u", TEST_URLS[9], "-if",
                                             PATHS["NO_SEC_HEADERS"], "-o",
                                             "html"], "Analysis"),
    "test_export_json": (["-u", TEST_URLS[9], "-o", "json", "-r"], "Analysis"),
    "test_export_json_brief": (["-u", TEST_URLS[9], "-o", "json", "-b"],
                               "Analysis"),
    "test_export_json_empty_headers": (["-u", TEST_URLS[9], "-if",
                                        PATHS["GRADE_D"], "-o", "json"],
                                       "Analysis"),
    "test_export_json_l10n": (["-u", TEST_URLS[9], "-o", "json", "-l", "es"],
                              "Análisis"),
    "test_export_md": (["-u", TEST_URLS[9], "-o", "md", "-r"], "Analysis"),
    "test_export_md_brief": (["-u", TEST_URLS[9], "-o", "md", "-b", "-l",
                              "es"], "Análisis"),
    "test_export_multiple_formats": (["-u", TEST_URLS[9], "-o", "html", "json"],
                                     "requested"),
    "test_export_no_security_headers": (["-u", TEST_URLS[9], "-if",
                                         PATHS["NO_SEC_HEADERS"], "-o", "txt"],
                                        "Analysis"),
    "test_export_pdf": (["-u", TEST_URLS[9], "-o", "pdf"], "Analysis"),
    "test_export_pdf_color": (["-u", TEST_URLS[9], "-if",
                               PATHS["PERFECT_GRADE"], "-o", "pdf", "-b"],
                              "Analysis"),
    "test_export_pdf_empty_headers": (["-u", TEST_URLS[9], "-if",
                                       PATHS["GRADE_D"], "-o", "pdf"],
                                      "Analysis"),
    "test_export_pdf_no_security_headers": (["-u", TEST_URLS[9], "-if",
                                             PATHS["NO_SEC_HEADERS"], "-o",
                                             "pdf"], "Analysis"),
    "test_export_pdf_response_headers": (["-u", TEST_URLS[9], "-o", "pdf",
                                          "-r"], "Analysis"),
    "test_export_xlsx": (["-u", TEST_URLS[9], "-o", "xlsx"], "Analysis"),
    "test_export_xml": (["-u", TEST_URLS[9], "-o", "xml", "-r"], "Analysis"),
    "test_export_xml_brief": (["-u", TEST_URLS[9], "-o", "xml", "-b"],
                              "Analysis"),
    "test_fingerprint_groups": (["-f"], "Top 20 groups"),
    "test_fingerprint_term": (["-f", "Google"], "Headers related to"),
    "test_fingerprint_term_no_results": (["-f", "TestingHumble"], "quote"),
    "test_file_access_errors": ([], "Error"),
    "test_global_statistics": (["-a"], "Empty headers"),
    "test_har_file": (["-u", TEST_URLS[2], "-if", HUMBLE_HAR_FILE],
                        "Input "),
    "test_har_entry": (["-u", TEST_URLS[2], "-if", PATHS["HAR_ENTRIES"]],
                       "Code  : 200"),
    "test_har_empty_file": (["-u", TEST_URLS[2], "-if", HUMBLE_HAR_EMPTY_FILE],
                        "Error:"),
    "test_har_malformed_file": (["-u", TEST_URLS[2], "-if",
                                 HUMBLE_HAR_MALFORMED_FILE], "Error:"),
    "test_hostile_body": (["-u", f"{LOCAL_SERVER_URL}/hostile/body"],
                          "Analysis Grade:"),
    "test_hostile_charset_nul": (
        ["-u", f"{LOCAL_SERVER_URL}/hostile/charset-nul"], "Analysis Grade:"),
    "test_hostile_charset_unknown": (
        ["-u", f"{LOCAL_SERVER_URL}/hostile/charset-unknown"],
        "Analysis Grade:"),
    "test_hostile_content_length": (
        ["-u", f"{LOCAL_SERVER_URL}/hostile/content-length"],
        "no valid HTTP response"),
    "test_hostile_gzip": (["-u", f"{LOCAL_SERVER_URL}/hostile/gzip"],
                          "Failed to decode"),
    "test_hostile_location": (["-u", f"{LOCAL_SERVER_URL}/hostile/location"],
                              "invalid or unsupported"),
    "test_hostile_location_bytes": (
        ["-u", f"{LOCAL_SERVER_URL}/hostile/location-bytes"],
        "no valid HTTP response"),
    "test_hostile_loop": (["-u", f"{LOCAL_SERVER_URL}/hostile/loop"],
                          "Too many redirects"),
    "test_hostile_status": (["-u", f"{LOCAL_SERVER_URL}/hostile/status"],
                            "Analysis Grade:"),
    "test_hostile_status_line": (
        ["-u", f"{LOCAL_SERVER_URL}/hostile/status-line"],
        "no valid HTTP response"),
    "test_hostile_values": (["-u", f"{LOCAL_SERVER_URL}/hostile/values"],
                            "Analysis Grade:"),
    "test_http_exception": (["-u", TEST_URLS[11]], "scheme"),
    "test_input_file": (["-u", TEST_URLS[2], "-if", HUMBLE_INPUT_FILE],
                        "Input "),
    "test_input_file_redirects": (["-u", TEST_URLS[2], "-if",
                                   PATHS["REDIRECTS"]], "Code  : 200"),
    "test_input_file_nonexistent": (["-u", TEST_URLS[2], "-if",
                                     PATHS["NONEXISTENT"]], "found"),
    "test_input_file_verbose": (["-u", TEST_URLS[2], "-if",
                                 PATHS["VERBOSE"]], "X-Frame-Options: DENY"),
    "test_input_traversal": (["-u", TEST_URLS[9], "-op",
                              HUMBLE_INPUT_TRAVERSAL], "wrong:"),
    "test_integrity_policy_ignored": (
        ["-u", TEST_URLS[2], "-if", PATHS["INTEGRITY_POLICY"]],
        "Integrity-Policy (Ignored Values)"),
    "test_integrity_policy_report_format": (
        ["-u", TEST_URLS[2], "-if", PATHS["INTEGRITY_POLICY"]],
        "Integrity-Policy-Report-Only (Incorrect Format)"),
    "test_invalid_output_path": (["-u", TEST_URLS[9], "-o", "csv", "-op",
                                  HUMBLE_MAIN_FILE], "Error:"),
    "test_l10n_analysis": (["-u", TEST_URLS[9], "-l", "es"],
                           "Advertencias a revisar"),
    "test_l10n_grades": (["-grd", "-l", "es"], "No te obsesiones"),
    "test_license": (["-lic"], "copyright"),
    "test_missing_output_format": (["-u", TEST_URLS[9], "-op",
                                    HUMBLE_OUTPUT_PATHS[0]], "Error:"),
    "test_newer_humble": ([], "humble"),
    "test_no_headers": (["-u", TEST_URLS[4], "-if", PATHS["NO_HEADERS"]],
                        "contain"),
    "test_no_security_headers": (["-u", TEST_URLS[4], "-if",
                                  PATHS["NO_SEC_HEADERS"]], "are present"),
    "test_no_vary_search_format": (
        ["-u", TEST_URLS[2], "-if", PATHS["CORNER_CASES"]],
        "No-Vary-Search (Incorrect Format)"),
    "test_no_vary_search_ignored": (
        ["-u", TEST_URLS[2], "-if", PATHS["NO_VARY_SEARCH"]],
        "No-Vary-Search (Ignored Header)"),
    "test_non_existent_output_path": (["-u", TEST_URLS[9], "-o", "txt", "-op",
                                       HUMBLE_OUTPUT_PATHS[1]], "Error:"),
    "test_outdated_humble": ([], "humble"),
    "test_owasp_compliance": (["-u", TEST_URLS[9], "-c"],
                              "non-recommended values"),
    "test_owasp_compliance_info": (["-u", TEST_URLS[9], "-c", "-if",
                                    PATHS["PERFECT_OWASP"], "-l", "es"],
                                   "  Nota  : Usa"),
    "test_owasp_missing_values": (["-u", TEST_URLS[9], "-c", "-if",
                                   PATHS["NO_SEC_HEADERS"]],
                                  "X-Frame-Options: deny"),
    "test_owasp_perfect_compliance": (["-u", TEST_URLS[9], "-c", "-if",
                                       PATHS["PERFECT_OWASP"]], "Nothing"),
    "test_proxy_analysis": (["-u", f"{LOCAL_SERVER_URL}/status/200", "-p",
                             LOCAL_SERVER_URL], "proxy specified"),
    "test_proxy_unreachable": (["-u", TEST_URLS[9], "-p", TEST_URLS[7]],
                               "reachable"),
    "test_redirects": (["-u", TEST_URLS[9], "-df"], "Analysis Grade:"),
    "test_incomplete_request_headers": (
        ["-u", TEST_URLS[9], "-H", "Cache-Control:"], "malformed"),
    "test_malformed_request_headers": (
        ["-u", TEST_URLS[9], "-H", "Cache-Control no-cache"], "malformed"),
    "test_credentials_http": (
        ["-u", f"{LOCAL_SERVER_URL}/status/200", "-H",
         "Authorization: Bearer token"], "cleartext"),
    "test_proxy_credentials": (
        ["-u", f"{LOCAL_SERVER_URL}/status/200", "-p",
         f"http://user:pass@{LOCAL_SERVER_URL.removeprefix('http://')}"],
        "****:****@"),
    "test_request_exception": (["-u", TEST_URLS[10]], "Request", 25),
    "test_request_headers": (
        ["-u", TEST_URLS[9], "-H", "Cache-Control: no-cache", "-H",
         "If-Modified-Since: Wed, 21 Oct 2020 00:00:00 GMT"],
        "Analysis Grade:",
    ),
    "test_request_useragent": (
        ["-u", f"{LOCAL_SERVER_URL}/status/200", "-H",
         "User-Agent: humble-test", "-r"],
        "X-Request-User-Agent: humble-test",
    ),
    "test_request_useragent_error": (
        ["-u", TEST_URLS[9], "-ua", "2", "-H", "User-Agent: humble-test"],
        "not both",
    ),
    "test_request_invalid_header": (
        ["-u", TEST_URLS[9], "-H", ""], "least"),
    "test_request_control_chars": (
        ["-u", TEST_URLS[9], "-H", "humble: a\rb"], "malformed"),
    "test_request_non_ascii": (["-u", TEST_URLS[9], "-H", "X-Test: caf\u00e9"],
                               "malformed"),
    "test_response_headers": (["-u", TEST_URLS[9], "-r"],
                              "HTTP Response Headers"),
    "test_russian_block": (["-u", TEST_URLS[8]], "withdraws"),
    "test_russian_block_unicode": (["-u", TEST_URLS[12]], "withdraws"),
    "test_secure_session_format": (
        ["-u", TEST_URLS[2], "-if", PATHS["SECURE_SESSION_FORMAT"]],
        "Secure-Session-Registration (Incorrect Format)"),
    "test_security_guidelines": (["-g"], "headers-in-wordpress"),
    "test_security_guidelines_list": (["-g", "list"], "-g tomcat"),
    "test_security_guidelines_term": (["-g", "tomcat"],
                                      "HTTP_Header_Security_Filter"),
    "test_security_guidelines_acronym": (["-g", "iis"], "(IIS)]"),
    "test_server_error_response": (["-u", f"{LOCAL_SERVER_URL}/status/502"],
                                   "Server"),
    "test_server_error_unusual": (["-u", f"{LOCAL_SERVER_URL}/status/529"],
                                  "Server"),
    "test_server_error_cdn": (["-u", f"{LOCAL_SERVER_URL}/status/520"],
                              "Server"),
    "test_tls_handshake": (["-u", LOCAL_SERVER_URL.replace("http:", "https:")],
                           "handshake"),
    "test_skipped_headers": (["-u", TEST_URLS[9], "-s", "ETAG", "NEL"],
                             "expressly excluded"),
    "test_speculation_rules_ignored": (
        ["-u", TEST_URLS[2], "-if", PATHS["CORNER_CASES"]],
        "Speculation-Rules (Ignored Values)"),
    "test_supports_loading_mode_ignored": (
        ["-u", TEST_URLS[2], "-if", PATHS["CORNER_CASES"]],
        "Supports-Loading-Mode (Ignored Values)"),
    "test_testssl_error": ([], "Error"),
    "test_testssl_nopath": (["-u", TEST_URLS[9], "-e"], "requires"),
    "test_testssl_value": (["-u", TEST_URLS[9], "-e", str(HUMBLE_TESTS_DIR),
                            "no"], "'yes'"),
    "test_unicode_error": (["-u", TEST_URLS[9], "-if", PATHS["UNICODE"]],
                           "unicode"),
    "test_unsupported_header": (["-u", TEST_URLS[9], "-s", "testhumbleheader"],
                                "testhumbleheader"),
    "test_unsupported_python_version": ([], "humble"),
    "test_updates": (["-v"], ("Keeping your security tools",
                             "Check for updates at")),
    "test_updates_error": (["-v"], "error"),
    "test_url_empty": (["-u", ""], "not valid"),
    "test_url_userinfo": (["-u", "https://user:secret@example.com/"],
                          "Credentials"),
    "test_url_malformed": (["-u", TEST_URLS[16]], "Error"),
    "test_url_masked": (["-u", "https://example.com/?page=2&token=humble",
                         "-if", PATHS["ALL_HEADERS"]], "?page=2&token=****"),
    "test_url_statistics": (["-u", TEST_URLS[5], "-if", PATHS["ALL_HEADERS"],
                             "-a"], "Empty headers"),
    "test_url_insufficient_statistics": (["-u", TEST_URLS[6], "-if",
                                          PATHS["ALL_HEADERS"], "-a"],
                                         "reliable"),
    "test_url_non_existent_statistics": (["-u", TEST_URLS[13], "-a"], "Error:"),
    "test_user_agent": (["-u", TEST_URLS[9], "-ua", "4"],
                        "Selected the User-Agent"),
    "test_user_agent_list": (["-ua", "0"], "source: "),
    "test_user_agent_only": (["-ua", "4"], "requires"),
    "test_user_agent_twice": (["-u", TEST_URLS[9], "-ua", "1", "-ua", "2"],
                              "only accepts one value"),
    "test_user_agent_wrong": (["-u", TEST_URLS[9], "-ua", "999999"],
                              "available"),
    "test_valid_output_path": (["-u", TEST_URLS[9], "-o", "csv", "-op", "."],
                               "saved"),
    "test_testssl_uri_no_scheme": (["-u", TEST_URLS[14], "-e",
                                    HUMBLE_WRONG_TESTSSL_DIR], "scheme"),
    "test_testssl_uri_invalid_scheme": (["-u", TEST_URLS[11], "-e",
                                         HUMBLE_WRONG_TESTSSL_DIR],
                                        "unsupported"),
    "test_testssl_uri_no_host": (["-u", TEST_URLS[15], "-e",
                                  HUMBLE_WRONG_TESTSSL_DIR], "not valid"),
    "test_wrong_testssl": (["-u", TEST_URLS[9], "-e",
                            HUMBLE_WRONG_TESTSSL_DIR], "not found"),
}

TESTSSL_CMD = ["/non_existant_home_for_humble_test/testssl.sh", "-f", "-g",
               "-p", "-U", "-s", "-S", "--hints", "https://google.com"]

SANITIZE_CASES = {
    "PHP\x1b[2K\x1b[32m[OK]\x1b[0m": "PHP\\x1b[2K\\x1b[32m[OK]\\x1b[0m",
    "nginx\x9b31m": "nginx\\x9b31m",
    "abc\u202edef": "abc\\u202edef",
    "max-age=31536000; includeSubDomains":
        "max-age=31536000; includeSubDomains",
    "café 日本語": "café 日本語",
}
HOSTILE_HEADERS = {
    "X-Powered-By": "PHP\x1b[2K\x1b[1A[OK] Nothing to report!\x1b[0m",
    "Server\x9b31m": "nginx",
    "Content-Type": "text/html; charset=utf-8",
    "Permissions-Policy": "geolocation=()  , camera=()",
}
SANITIZED_HEADERS = {
    "X-Powered-By": "PHP\\x1b[2K\\x1b[1A[OK] Nothing to report!\\x1b[0m",
    "Server\\x9b31m": "nginx",
    "Content-Type": "text/html; charset=utf-8",
    "Permissions-Policy": "geolocation=() , camera=()",
}


def test_request_unhandled_exception(capsys):
    """Verify the type of an unhandled request exception is displayed."""
    with suppress(SystemExit):
        _spec.loader.exec_module(humble_module)
    humble_module.l10n_main, humble_module.args = l10n_main, args
    humble_module.l10n_map = l10n_map
    with pytest.raises(SystemExit) as wrapped_exit:
        humble_module.process_requests_exception(RequestException())
    assert wrapped_exit.value.code == 1
    assert "RequestException" in capsys.readouterr().out


# Function, arguments and expected result for `test_helper_functions`
HELPER_CASES = (
    ("build_cicd_info", (["humble", "Note: a", "Note: b", "Note: c"],),
     {"Note": ["a", "b", "c"]}),
    ("calculate_trends", ([3, 3, 3, 3, 3],), "Stable"),
    ("calculate_trends", ([1, 2, 3, 4, 5],), "Worsening"),
    ("conall_parse", ('("https://a.com"), ("https://b.com")',),
     (["https://a.com"], {"": ""}, ['("https://b.com")'])),
    ("cors_valid_origin", ("https://a.com:8443",), True),
    ("cors_valid_origin", ("https://a.com/",), False),
    ("cors_valid_origin", ("https://*.a.com",), False),
    ("cors_valid_origin", ("https://[a.com",), False),
    ("count_insecure_hops", (["https://a.com", "https://www.a.com"],), 0),
    ("count_insecure_hops", (["https://a.com", "http://a.com",
                              "https://a.com"],), 1),
    ("count_insecure_hops", (["https://a.com", "http://a.com"],), 1),
    ("count_insecure_hops", (["https://a.com", "http://a.com", "http://b.com",
                              "https://b.com"],), 2),
    ("count_insecure_hops", (["http://a.com", "https://a.com"],), 0),
    ("count_insecure_hops", (["http://a.com", "https://a.com",
                              "http://a.com"],), 1),
    ("credential_request", ({"X-Api-Key": "value"},), True),
    ("credential_request", ({"X-Custom": "b" * 19 + "2"},), True),
    ("credential_request", ({"cookie": "a=b"},), True),
    ("credential_request", ({"Origin": "https://a.com",
                             "User-Agent": "a" * 19 + "1"},), False),
    ("csp_valid_hash", ("sha256", "hum=ble"), False),
    ("csp_valid_hash", ("sha256", "hümble"), False),
    ("csp_valid_hash",
     ("SHA256", "LXEWQrcmsEQBYnyp-6wy9chTD7GQPMTbAiWHF5IaSIE"), True),
    ("decrease_html_spacing", ("humble",), "humble"),
    ("format_md_info", ("Ref: https://a.com/b",), "- [Ref](https://a.com/b)"),
    ("format_md_info", ("humble",), "\nhumble\n"),
    ("format_md_link", ("https://a.com/(b)", "Ref"),
     "Ref: https&#58;//a.com/(b)"),
    ("get_analysis_ip", (f"http://{'a' * 64}.test/",), None),
    ("get_skipped_unsupported_headers", (["x\x1b]0;h"], set(), []),
     (["x\\x1b]0;h"], [])),
    ("mask_proxy_credentials", ("http://user:pass@a.com:8080",),
     "http://****:****@a.com:8080"),
    ("mask_proxy_credentials", ("http://user@a.com:8080",),
     "http://****@a.com:8080"),
    ("mask_proxy_credentials", ("http://a.com:8080",), "http://a.com:8080"),
    ("mask_url_credentials", ("https://a.com/b?page=2&token=c#d",),
     "https://a.com/b?page=2&token=****#d"),
    ("mask_url_credentials", (f"https://a.com/b;jsessionid=c?id={'1' * 20}",),
     "https://a.com/b;jsessionid=****?id=****"),
    ("mask_url_credentials", ("https://a.com/b?page=2&lang=es#d",),
     "https://a.com/b?page=2&lang=es#d"),
    ("permissions_allowed", ('"https://a.com"',), True),
    ("permissions_allowed", ('"a.com"',), False),
    ("permissions_allowlist", ("(self; p=a *)",), ["self", "*"]),
    ("permissions_mask", ('a=(b "c"), d="e;f"',), 'a=______), d=____"'),
    ("permissions_strip_params", ("self; report-to=endpoint",), "self"),
    ("permissions_valid_item", ('"https://a.com"',), True),
    ("permissions_valid_item", ("?1",), True),
    ("permissions_valid_item", ("5",), False),
    ("sanitize_header_value", ("(humble_sec_style)a: b",),
     "(humble-sec_style)a: b"),
    ("sanitize_header_value", ("(humble_pdf_style)a",), "(humble-pdf_style)a"),
    ("sanitize_header_value", ("(humble_style)a",), "(humble_style)a"),
    ("valid_analysis_line", ("humble",), False),
    ("valid_analysis_line", ("humble ; humble ; 1 ; 2 ; 3 ; 4 ; 5 ; 6",),
     False),
)

# Required to access and mock internal functions in 'humble.py'
_spec = importlib.util.spec_from_file_location("humble", HUMBLE_MAIN_FILE)
humble_module = importlib.util.module_from_spec(_spec)


class _Args:
    """Provides a default language to ensure messages load during testing."""

    lang = None


class PythonVersion(NamedTuple):
    """Python version fields for `test_unsupported_python_version`."""

    major: int
    minor: int


def get_detail(id_mode, *, replace=False):
    """Print a message, optionally removing newlines."""
    if match := next(
        (i for i, ln in enumerate(l10n_main) if ln.startswith(id_mode)),
        None,
    ):
        next_ln = l10n_main[match + 1]
        return next_ln.replace("\n", "") if replace else next_ln
    return None


def get_l10n_content():
    """Assign the lookup file to handle localized messages and errors."""
    if args.lang == "en":
        l10n_file = HUMBLE_L10N_FILE[0]
    elif args.lang == "es":
        l10n_file = HUMBLE_L10N_FILE[1]
    l10n_path = HUMBLE_TESTS_DIR / HUMBLE_L10N_DIR / l10n_file
    with l10n_path.open(encoding="utf-8") as l10n_content:
        return l10n_content.readlines()


def get_l10n_map(l10n_lines):
    """Map each l10n ID to the index of its descriptive text."""
    return {ln.strip(): i + 1 for i, ln in enumerate(l10n_lines)
            if ln.startswith("[")}


def print_results():
    """Show the description of each unit test.

    Descriptions are retrieved via `get_detail` function using tags derived
    from `TEST_CFGS` keys plus extended ones for complex standalone unit tests.

    Tags correspond to entries in the following localization files:

    - `<HUMBLE_PROJECT_ROOT>/l10n/details.txt`
    - `<HUMBLE_PROJECT_ROOT>/l10n/details_es.txt`
    """
    print()
    dynamic_tags = [f"[{key}]" for key in TEST_CFGS]
    all_tags = dynamic_tags + EXTENDED_TAGS
    descriptions = [(tag, get_detail(tag, replace=True)) for tag in all_tags]
    max_len = max(len(tag.strip("[]")) for tag in all_tags)
    for tag, detail in descriptions:
        label = tag.strip("[]").ljust(max_len + 1)
        print(f"{label}:{detail}")
    print()


def run_test(args, expected_text, timeout=15):
    """Run unit test and check for expected console output."""
    test_args = [TEST_URLS[9] if a is None else a for a in args]

    try:
        result = subprocess.run(
            [sys.executable, HUMBLE_MAIN_FILE, *test_args],
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
            env={**environ, "PYTHONIOENCODING": "utf-8"},
            check=False,
        )
        output = result.stdout + result.stderr
    except subprocess.TimeoutExpired:
        pytest.fail(get_detail("[test_timeout]", replace=True))
    parse_expected_text(output, expected_text)


def parse_expected_text(output, expected_text):
    """Validate output against expected results after each test."""
    exp_msg = get_detail("[test_expected]", replace=True)
    not_found_msg = get_detail("[test_notfound]", replace=True)
    if isinstance(expected_text, list | tuple | set):
        if all(e not in output for e in expected_text):
            pytest.fail(f"{exp_msg} {expected_text} {not_found_msg}")
        return
    if expected_text not in output:
        pytest.fail(f"{exp_msg} '{expected_text}' {not_found_msg}")


def make_scenario_test(cfg_key):
    """Build a standalone test function for a `TEST_CFGS` scenario.

    Each scenario becomes a real test named after its key, so pytest reports
    it as `test_humble.py::test_x`. Scenarios with dedicated functions
    (`IGNORED_SCENARIOS`) are excluded to avoid duplicate runs; those related
    to testssl are skipped on Windows: they require a Unix environment.
    """
    def scenario_test():
        run_test(*TEST_CFGS[cfg_key])
    scenario_test.__name__ = cfg_key
    scenario_test.__doc__ = f"Execute the '{cfg_key}' scenario of TEST_CFGS."
    return (TESTSSL_SKIP(scenario_test) if "testssl" in cfg_key
            else scenario_test)


for scenario_key in TEST_CFGS:
    if scenario_key not in IGNORED_SCENARIOS:
        globals()[scenario_key] = make_scenario_test(scenario_key)


def test_cicd_error(capsys):
    """Verify an error is displayed in CI/CD results."""
    with suppress(SystemExit):
        _spec.loader.exec_module(humble_module)
    humble_module.l10n_main = l10n_main
    humble_module.l10n_map = l10n_map
    humble_module.args = args
    with (
        patch.object(humble_module, "parse_cicd_sections",
                     side_effect=Exception),
        patch.object(humble_module, "get_detail", return_value=ASSERT_STR[1]),
    ):
        with pytest.raises(SystemExit) as wrapped_exit:
            humble_module.print_cicd_totals("any_file.tmp")
        assert wrapped_exit.value.code == 1
    captured = capsys.readouterr()
    assert ASSERT_STR[0] in captured.out.lower()
    with pytest.raises(SystemExit) as wrapped_exit:
        humble_module.validate_cicd_grade("A", "A", {})
    assert wrapped_exit.value.code == 1
    assert get_detail("[cicd_no_grade]", replace=True) in \
        capsys.readouterr().out


def set_testssl_env(tmp_path):
    """Prepare an isolated environment for `testssl_command` tests."""
    if system().lower() == "windows":
        pytest.skip("testssl unit tests skipped on Windows")
    with suppress(SystemExit):
        _spec.loader.exec_module(humble_module)
    humble_module.l10n_main, humble_module.args = l10n_main, args
    humble_module.l10n_map = l10n_map
    fake_testssl = tmp_path / humble_module.TESTSSL_FILE[0]
    fake_testssl.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_testssl.chmod(0o755)
    return fake_testssl


def test_testssl_command(capsys, tmp_path):
    """Verify accepting the terms builds and runs the `-e` analysis."""
    fake_testssl = set_testssl_env(tmp_path)
    with (
        patch("builtins.input", return_value="Y"),
        patch.object(humble_module, "delete_lines"),
        patch.object(humble_module, "testssl_analysis") as mock_run,
        pytest.raises(SystemExit) as wrapped_exit,
    ):
        humble_module.testssl_command(str(tmp_path), TEST_URLS[9],
                                      accepted=False)
    assert wrapped_exit.value.code == 0
    mock_run.assert_called_once_with(
        [fake_testssl, *humble_module.TESTSSL_OPTIONS, TEST_URLS[9]])
    assert str(fake_testssl) in capsys.readouterr().out
    with pytest.raises(SystemExit):
        humble_module.testssl_command(str(fake_testssl), TEST_URLS[9],
                                      accepted=True)
    with pytest.raises(SystemExit):
        humble_module.testssl_command(str(tmp_path), f"{TEST_URLS[9]} -h",
                                      accepted=True)
    output = capsys.readouterr().out
    assert get_detail("[notestssl_path]", replace=True) in output
    assert get_detail("[e_url]", replace=True) in output


def test_testssl_command_declined(tmp_path):
    """Verify declining the terms exits without running the analysis."""
    set_testssl_env(tmp_path)
    with (
        patch("builtins.input", return_value="n"),
        patch.object(humble_module, "testssl_analysis") as mock_run,
        pytest.raises(SystemExit) as wrapped_exit,
    ):
        humble_module.testssl_command(str(tmp_path), TEST_URLS[9],
                                      accepted=False)
    assert wrapped_exit.value.code == 0
    mock_run.assert_not_called()


def test_testssl_command_no_stdin(tmp_path):
    """Verify a closed stdin at the terms prompt is treated as declining."""
    set_testssl_env(tmp_path)
    with (
        patch("builtins.input", side_effect=EOFError),
        patch.object(humble_module, "testssl_analysis") as mock_run,
        pytest.raises(SystemExit) as wrapped_exit,
    ):
        humble_module.testssl_command(str(tmp_path), TEST_URLS[9],
                                      accepted=False)
    assert wrapped_exit.value.code == 0
    mock_run.assert_not_called()


def test_testssl_command_accepted(capsys, tmp_path):
    """Verify the 'yes' value of `-e` runs the analysis without prompting."""
    fake_testssl = set_testssl_env(tmp_path)
    with (
        patch("builtins.input", side_effect=AssertionError),
        patch.object(humble_module, "testssl_analysis") as mock_run,
        pytest.raises(SystemExit) as wrapped_exit,
    ):
        humble_module.testssl_command(str(tmp_path), TEST_URLS[9],
                                      accepted=True)
    assert wrapped_exit.value.code == 0
    mock_run.assert_called_once_with(
        [fake_testssl, *humble_module.TESTSSL_OPTIONS, TEST_URLS[9]])
    assert str(fake_testssl) in capsys.readouterr().out


def test_testssl_analysis(capsys):
    """Verify the streamed `testssl.sh` output stops upon completion.

    The mocked process emits a result with the word 'Done', as sent by a
    server, and then the closing line; the loop must print up to the
    closing line, terminate the process and never read past it.
    """
    with suppress(SystemExit):
        _spec.loader.exec_module(humble_module)
    humble_module.l10n_main, humble_module.args = l10n_main, args
    humble_module.l10n_map = l10n_map
    mock_process = MagicMock()
    mock_process.stdout.readline.side_effect = [
        ' BREACH (CVE-2013-3587) "Done" HTTP compression detected.\n',
        " POODLE, SSL (CVE-2014-3566) not vulnerable (OK)\n",
        "\x1b[7m Done 2027-01-02 18:56:18 [  41s] -->> 127.0.0.1:443\n",
        "never printed\n", ""]
    with patch.object(humble_module, "Popen") as mock_popen:
        mock_popen.return_value.__enter__.return_value = mock_process
        humble_module.testssl_analysis(TESTSSL_CMD)
    mock_process.terminate.assert_called_once()
    output = capsys.readouterr().out
    assert "POODLE" in output
    assert "-->>" in output
    assert "never printed" not in output


def test_file_access_errors(capsys):
    """Verify an error is displayed related to file access.

    Test whether the export or history files cannot be accessed or created.
    """
    with suppress(SystemExit):
        _spec.loader.exec_module(humble_module)
    humble_module.l10n_main, humble_module.args = l10n_main, args
    humble_module.l10n_map = l10n_map
    with patch("pathlib.Path.open", side_effect=OSError), \
         patch.object(humble_module, "delete_lines"):
        _, res = humble_module.validate_file_access("f.txt", context="history")
        assert res[0] in ("Not available", "No disponible")
        with patch.object(humble_module, "get_detail",
                          return_value=HUMBLE_TEMP_HISTORY):
            humble_module.validate_file_access("f.txt", context="basic")
            out = capsys.readouterr().out.lower()
            assert str(HUMBLE_TEMP_HISTORY).lower() in out
        with patch.object(humble_module, "get_detail",
                          return_value=ASSERT_STR[1]):
            with pytest.raises(SystemExit) as wrapped_exit:
                humble_module.validate_file_access("f.txt", context="export")
            assert wrapped_exit.value.code == 1
            assert ASSERT_STR[0] in capsys.readouterr().out.lower()


def test_history_input_errors(capsys, tmp_path):
    """Verify an error is displayed related to the history and input files.

    Test whether the input file cannot be read and whether the history file
    cannot be accessed, is missing or has no analysis.
    """
    with suppress(SystemExit):
        _spec.loader.exec_module(humble_module)
    humble_module.l10n_main, humble_module.args = l10n_main, args
    humble_module.l10n_map = l10n_map
    with patch("pathlib.Path.open", side_effect=OSError):
        assert humble_module.save_analysis_results(0) == ("Not available",) * 6
        with pytest.raises(SystemExit):
            humble_module.analyze_input_file(HUMBLE_INPUT_FILE)
    with patch.object(humble_module, "URL", TEST_URLS[9], create=True), \
            pytest.raises(SystemExit):
        humble_module.check_analysis(tmp_path / "analysis_h.txt")
    with pytest.raises(SystemExit):
        humble_module.extract_global_metrics(["humble"])
    output = capsys.readouterr().out
    assert get_detail("[args_inputaccess]", replace=True) in output
    assert get_detail("[no_analysis]", replace=True) in output
    assert get_detail("[no_global_analysis]", replace=True) in output


def test_testssl_error(capsys):
    """Verify an error is displayed for TLS/SSL check exceptions."""
    humble_module.l10n_main = l10n_main
    humble_module.l10n_map = l10n_map
    humble_module.args = args
    with patch.object(humble_module, "Popen", side_effect=OSError):
        with pytest.raises(SystemExit) as wrapped_exit:
            humble_module.testssl_analysis(TESTSSL_CMD)
        assert wrapped_exit.value.code == 1
    captured = capsys.readouterr()
    assert ASSERT_STR[0] in captured.out.lower()


def test_outdated_humble(capsys):
    """Verify an error is displayed related to outdated versions.

    Test whether the local version of `humble.py` is more than 30 days older
    than the GitHub version.
    """
    with suppress(SystemExit):
        _spec.loader.exec_module(humble_module)
    humble_module.l10n_main = l10n_main
    humble_module.l10n_map = l10n_map
    humble_module.args = args
    mock_github_version = date(2026, 3, 6)
    mock_local_version = date(2026, 1, 1)
    mock_days_diff = (mock_github_version - mock_local_version).days
    humble_module.check_updates_diff(mock_days_diff, mock_github_version,
                                     mock_local_version)
    captured = capsys.readouterr()
    assert mock_github_version.isoformat() in captured.out
    assert "not recent: 64 days older" in captured.out


def test_newer_humble(capsys):
    """Verify a notice is displayed related to newer versions.

    Test whether the local version of `humble.py` is up to 30 days older than
    the GitHub version.
    """
    with suppress(SystemExit):
        _spec.loader.exec_module(humble_module)
    humble_module.l10n_main = l10n_main
    humble_module.l10n_map = l10n_map
    humble_module.args = args
    mock_github_version = date(2026, 1, 11)
    mock_local_version = date(2026, 1, 1)
    mock_days_diff = (mock_github_version - mock_local_version).days
    humble_module.check_updates_diff(mock_days_diff, mock_github_version,
                                     mock_local_version)
    captured = capsys.readouterr()
    assert "recent, but 10 days older" in captured.out
    humble_module.check_updates_diff(1, mock_github_version,
                                     mock_local_version)
    assert "recent, but 1 day older" in capsys.readouterr().out


def test_python_version():
    """Returns an error message related to Python version.

    Test whether the current Python version does not meet the minimum
    requirement.
    """
    assert sys.version_info[:2] >= REQUIRED_PYTHON_VERSION, (
        f"{get_detail('[test_pythonm]', replace=True)} "
        f"{sys.version_info.major}.{sys.version_info.minor}")


def test_unsupported_python_version(capsys):
    """Verify an error is displayed related to Python version.

    Test whether the Python version is below the minimum supported version.
    """
    mocked_python_version = PythonVersion(3, 10)
    with suppress(SystemExit):
        _spec.loader.exec_module(humble_module)
    humble_module.l10n_main = l10n_main
    humble_module.l10n_map = l10n_map
    humble_module.args = args
    with patch("sys.version_info", mocked_python_version):
        with pytest.raises(SystemExit) as wrapped_exit:
            humble_module.check_python_version()
        assert wrapped_exit.value.code == 1
    captured = capsys.readouterr()
    assert "humble" in captured.out.lower()


def test_updates_error(capsys):
    """Verify the local version and an error if the update check fails.

    Either the request fails or its response has no version date.
    """
    with suppress(SystemExit):
        _spec.loader.exec_module(humble_module)
    humble_module.l10n_main = l10n_main
    humble_module.l10n_map = l10n_map
    humble_module.args = args
    with patch("requests.get",
               side_effect=(RequestException, MagicMock(text="humble"))):
        with pytest.raises(SystemExit) as wrapped_exit:
            humble_module.check_updates(date(2026, 1, 1))
        assert wrapped_exit.value.code == 1
        request_failed = capsys.readouterr().out
        with pytest.raises(SystemExit):
            humble_module.check_updates(date(2026, 1, 1))
    assert request_failed == capsys.readouterr().out
    assert "2026-01-01" in request_failed
    assert ASSERT_STR[0] in request_failed.lower()


def test_missing_arguments():
    """Consolidates multiple checks for missing required arguments.

    Test multiple missing argument scenarios within a single unit test.
    """
    expected = ["Error:", "error:", "TXT", "HTML", "Analysis"]
    run_test(["-H", "Cache-Control: no-cache"], expected)
    run_test(["-if", "humble_test.txt", "-r"], expected)
    run_test(["-if", "humble_test.txt"], expected)
    run_test(["-l", "es"], expected)
    run_test(["-of", "humble_test.txt"], expected)
    run_test(["-of", "humble_test.html", "-o", "html", "-u", TEST_URLS[9]],
             expected)
    run_test(["-b"], expected)
    run_test(["-s"], expected)


def test_url_long_label():
    """Verify a host label over 63 characters is reported as an invalid URL."""
    run_test(["-u", f"http://{'a' * 64}.com/"], "not valid")
    run_test(["-u", f"https://{'a' * 64}.com/"], "not valid")


def test_proxy_wrong():
    """Consolidate invalid host and port checks of the `-p` option."""
    run_test(["-u", TEST_URLS[9], "-p", "https://"], "Invalid proxy format")
    run_test(["-u", TEST_URLS[9], "-p", "http://[::1"], "Invalid proxy format")
    run_test(["-u", TEST_URLS[9], "-p", "http://127.0.0.1:test"],
             "Invalid proxy port")
    run_test(["-u", TEST_URLS[9], "-p", f"http://{'a' * 64}.test:8080"],
             "Proxy not reachable")


def test_skip_file(tmp_path, monkeypatch):
    """Verify 'humble.skip' parsing and the exclusion of its headers.

    Uses a modified copy of the file in a temporary directory; the
    original bundled 'humble.skip' is never modified.
    """
    with suppress(SystemExit):
        _spec.loader.exec_module(humble_module)
    humble_module.l10n_main, humble_module.args = l10n_main, args
    humble_module.l10n_map = l10n_map
    monkeypatch.chdir(tmp_path)
    assert humble_module.check_skip_file() == []
    skip_file = tmp_path / "humble.skip"
    skip_file.mkdir()
    assert humble_module.check_skip_file() == []
    skip_file.rmdir()
    skip_file.write_bytes(b"\xff\xfeVary")
    assert humble_module.check_skip_file() == ["\ufffd\ufffdVary"]
    skip_content = (HUMBLE_PROJECT_ROOT / "humble.skip").read_text(
        encoding="utf-8").replace("# Vary", "Vary").replace(
        "# X-XSS-Protection", "X-XSS-Protection")
    skip_file.write_text(skip_content, encoding="utf-8")
    assert humble_module.check_skip_file() == ["Vary", "X-XSS-Protection"]
    run_test(["-u", TEST_URLS[5]], "excluded from this analysis")


def test_response_headers_none(capsys):
    """Verify the error shown when an analysis receives no response headers."""
    with suppress(SystemExit):
        _spec.loader.exec_module(humble_module)
    humble_module.l10n_main, humble_module.args = l10n_main, args
    humble_module.l10n_map = l10n_map
    args.output = None
    humble_module.headers = {}
    humble_module.print_response_headers()
    expected = get_detail("[no_enb_headers]", replace=True).strip()
    assert expected in capsys.readouterr().out


def test_unreliable_analysis(capsys):
    """Verify the warning shown when a URL responds slowly."""
    with suppress(SystemExit):
        _spec.loader.exec_module(humble_module)
    humble_module.l10n_main, humble_module.args = l10n_main, args
    humble_module.l10n_map = l10n_map

    def slow_request(*_):
        sleep(0.6)
        return (MagicMock(), None)
    with patch.object(humble_module, "REQ_TIMEOUT", 2.0), \
            patch.object(humble_module, "REQ_WARNING", 1.7), \
            patch.object(humble_module, "make_http_request",
                         side_effect=slow_request), \
            patch.object(humble_module,
                         "process_http_response") as mock_process:
        humble_module.process_http_request(None, {})
    expected = get_detail("[unreliable_analysis]", replace=True).strip()
    assert expected in capsys.readouterr().out
    assert mock_process.call_args[0][2] is True


def test_request_timeout(capsys):
    """Verify the error shown when a URL does not respond in time.

    Including the note and the extra cleared lines of an unreliable analysis.
    """
    with suppress(SystemExit):
        _spec.loader.exec_module(humble_module)
    humble_module.l10n_main, humble_module.args = l10n_main, args
    humble_module.l10n_map = l10n_map
    with patch.object(humble_module, "status_code", 200, create=True), \
            patch.object(args, "redirects", new=False, create=True):
        humble_module.print_extra_info(unreliable=True)
    with patch.object(args, "cicd", None, create=True), \
            patch("sys.stdout") as mock_stdout:
        humble_module.delete_lines(unreliable=True)
    assert mock_stdout.write.mock_calls == \
        [call(humble_module.DELETED_LINES)] * 2
    with patch.object(humble_module, "REQ_TIMEOUT", 0.2), \
            patch.object(humble_module, "REQ_WARNING", 0.1), \
            patch.object(humble_module, "Thread"), \
            patch.object(args, "cicd", "", create=True), \
            pytest.raises(SystemExit):
        humble_module.process_http_request(None, {})
    output = capsys.readouterr().out
    assert get_detail("[unreliable_analysis_note]", replace=True) in output
    assert get_detail("[e_timeout]", replace=True) in output


def test_cache_no_store():
    """Verify 'no-store' alone satisfies the 'Cache-Control' values check."""
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         PATHS["PERFECT_OWASP"]],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "Analysis Grade" in output
    assert "Cache-Control (Recommended Values)" not in output


def test_case_insensitive_values():
    """Verify legal but capitalized header values raise no findings."""
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         PATHS["PERFECT_CASE"]],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "A+ (" in output
    assert "Deprecated/Insecure headers:   0" in output


def test_csp_fallback_present():
    """Verify fallback directives are not reported if 'default-src' exists."""
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         PATHS["ALL_HEADERS"]],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "('base-uri' Directive Missing)" in output
    assert "found as fallback" not in output
    assert all(f"('{directive}' Directive Missing)" not in output
               for directive in CSP_FALLBACK_MISSING)


def test_csp_tokens():
    """Verify CSP checks match whole values, not substrings of hosts."""
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         PATHS["CSP_TOKENS"]],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "(Unsafe Eval)" in output
    assert "Review the directive 'script-src'." in output
    assert "(Deprecated Directives)" not in output
    assert "(Insecure Schemes)" not in output
    assert "(Unsafe Directive)" not in output


def test_csp_keywords():
    """Verify CSP keywords are matched case-insensitively and quoted."""
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         PATHS["CSP_KEYWORDS"]],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "(Unsafe Eval)" in output
    assert "(Unsafe Nonce)" in output
    assert "(Unquoted Keywords)" in output
    assert "'self', 'strict-dynamic'" in output
    assert "(Unknown Directive)" not in output
    assert "('default-src' Directive Missing)" not in output


def test_csp_semicolon():
    """Verify directive names used as values are reported.

    Those directives lack the ';' before them, so they are not applied: none
    of their own findings is printed. Hosts and paths that only contain a
    directive name are not reported, nor are the directives that follow a
    comma, as they start another policy.
    """
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         PATHS["CSP_SEMICOLON"]],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "(Missing Semicolon)" in output
    assert ("'block-all-mixed-content', 'object-src', "
            "'upgrade-insecure-requests'\n") in output
    assert "(Deprecated Directives)" not in output
    assert "(Unsafe Directive)" not in output


def test_csp_base64url_nonce(tmp_path):
    """Verify base64url nonces are checked against their minimum length.

    CSP3 accepts the base64url alphabet for nonces, so those shorter than 128
    bits must be reported as unsafe and those long enough must not.
    """
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         PATHS["CSP_BASE64URL_NONCE"]],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "(Unsafe Nonce)" in output
    assert "'rDZYa_FJZkZITL-0'" in output
    long_nonce = "f_NFD3FHL4xcol-s11ViqzDJTSIjTTOt"
    long_input = tmp_path / "headers_test_csp_base64url_nonce_long.txt"
    long_input.write_text(
        "HTTP/2 200\ncontent-security-policy: script-src "
        f"'nonce-{long_nonce}'\n",
        encoding="utf-8",
    )
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         str(long_input)],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "(Unsafe Nonce)" not in output


def test_csp_bypasses():
    """Verify the script sources with known bypasses are reported.

    An exact and a wildcard host of 'script-src' are; a source with a path, a
    host that needs 'unsafe-eval', an unlisted one and the one of
    'connect-src' are not.
    """
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         PATHS["CSP_BYPASSES"]],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "(Known Bypasses)" in output
    assert ("'https://*.googleapis.com', "
            "'https://cdnjs.cloudflare.com'\n") in output
    assert "jquery.min.js'" not in output
    assert "'https://www.googletagmanager.com'" not in output


def test_csp_bypasses_eval(tmp_path):
    """Verify the scope of the known bypasses of 'Content-Security-Policy'.

    A host that needs 'unsafe-eval' is reported with it, also in 'default-src'
    when 'script-src' is missing; with 'strict-dynamic' nothing is reported.
    """
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         PATHS["CSP_BYPASSES_EVAL"]],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "(Known Bypasses)" in output
    assert "'https://www.googletagmanager.com'\n" in output
    strict_input = tmp_path / "headers_test_csp_bypasses_strict.txt"
    strict_input.write_text(
        "HTTP/2 200\ncontent-security-policy: script-src "
        "'nonce-f_NFD3FHL4xcol-s11ViqzDJTSIjTTOt' 'strict-dynamic' "
        "https://cdnjs.cloudflare.com\n",
        encoding="utf-8",
    )
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         str(strict_input)],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "(Known Bypasses)" not in output


def get_response_info(insecure_hops, capsys):
    """Print the response info with `insecure_hops` hops and return it."""
    humble_module.insecure_hops = insecure_hops
    humble_module.print_response_info()
    return capsys.readouterr().out


def test_downgrade_note(capsys):
    """Verify the note about HTTPS to HTTP downgrades in the redirect chain."""
    with suppress(SystemExit):
        _spec.loader.exec_module(humble_module)
    humble_module.l10n_main, humble_module.args = l10n_main, args
    humble_module.l10n_map = l10n_map
    humble_module.final_url = "http://127.0.0.1/"
    humble_module.redirect_count, humble_module.status_code = 2, 200
    assert "1 request was sent unencrypted" in get_response_info(1, capsys)
    assert "2 requests were sent unencrypted" in get_response_info(2, capsys)
    assert "sent unencrypted" not in get_response_info(0, capsys)


def test_csp_meta():
    """Verify the 'Content-Security-Policy' checks of the response body.

    The tags inside an HTML comment and a script, with 'sandbox', are not
    analyzed; '<script>' and '<!--' inside an attribute hide no tag.
    """
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u",
         f"{LOCAL_SERVER_URL}/meta/200"],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "Content-Security-Policy (Ignored Directives" in output
    assert "'frame-ancestors', 'report-uri'" in output
    assert "'sandbox'" not in output
    assert "Content-Security-Policy-Report-Only (Ignored Header" in output


def test_csp_report_only():
    """Verify 'Content-Security-Policy-Report-Only' directives are tokens."""
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         PATHS["REPORT_ONLY"]],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "Content-Security-Policy-Report-Only (Ignored Header)" not in output
    assert "'report-uri'" in output
    assert "'plugin-types'" not in output
    assert "'sandbox'" not in output


def test_permissions_report_only():
    """Verify 'Permissions-Policy-Report-Only' features are tokens."""
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         PATHS["REPORT_ONLY"]],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "Permissions-Policy-Report-Only (Ignored Directives)" in output
    assert "'browsing-topics'" in output
    assert "'attribution-reporting'" not in output
    assert "'document-domain'" not in output


def test_cors_origin():
    """Verify an invalid 'Access-Control-Allow-Origin' value is reported."""
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         PATHS["CORS_ORIGIN"]],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "Access-Control-Allow-Origin (Invalid Value)" in output
    assert "(Unsafe Values)" not in output


def test_permissions_format():
    """Verify an invalid 'Permissions-Policy' is reported and not analyzed.

    Including a 'Permissions-Policy-Report-Only' and a 'Speculation-Rules'
    with an invalid parameter.
    """
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         PATHS["PERMISSIONS_FORMAT"]],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "Permissions-Policy (Incorrect Format)" in output
    assert "Permissions-Policy-Report-Only (Incorrect Format)" in output
    assert "(Too Permissive Value)" not in output
    assert """: '"/rules/prefetch.json";=a'\n""" in output


def test_secure_session_values():
    """Verify ignored entries and unsupported algorithms of DBSC registration.

    The first, valid entry of the fixture and the 'none' algorithm are not
    reported.
    """
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         PATHS["SECURE_SESSION"]],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert (""": '(PS256);path="/alt"', 'ES256;path="/bare"', """
            """'(RS256);challenge="c2"', """
            """'(ES256 none);path="/p";challenge=c3'\n""") in output
    assert "'none': 'PS256'\n" in output
    assert "(Incorrect Format)" not in output


def test_permissions_values():
    """Verify unknown, duplicated, ignored and broad 'Permissions-Policy'."""
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         PATHS["PERMISSIONS_VALUES"]],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "Permissions-Policy (Unknown Features)" in output
    assert "ignored by browsers: 'camara'" in output
    assert "only one declaration applies: 'geolocation'" in output
    assert "other values are ignored in: 'camera', 'microphone'" in output
    assert "including iframes: 'geolocation'" in output
    assert "Permissions-Policy-Report-Only (Incorrect Format)" in output
    assert "Permissions-Policy (Incorrect Format)" not in output
    assert "(Deprecated Features)" not in output


def test_permissions_features():
    """Verify client hints are known and retired features are deprecated."""
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         PATHS["PERMISSIONS_FEATURES"]],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "Permissions-Policy (Unknown Features)" not in output
    assert "features: 'interest-cohort', 'shared-storage', 'vr'" in output


def test_export_csv_brackets(tmp_path):
    """Verify a CSV export keeps the headers after a value containing '['."""
    run_test(["-u", TEST_URLS[2], "-if", PATHS["BRACKETS"], "-o", "csv",
              "-op", tmp_path, "-of", "humble_brackets"], "saved")
    content = (tmp_path / "humble_brackets.csv").read_text(encoding="utf-8")
    assert '[{""url"":""https://example.com/r""}]}' in content
    assert "X-Content-Type-Options: nosniff" in content


def test_export_json_brackets(tmp_path):
    """Verify a JSON export keeps a value ending in ']' and a quoted one."""
    run_test(["-u", TEST_URLS[2], "-if", PATHS["BRACKETS"], "-o", "json",
              "-op", tmp_path, "-of", "humble_brackets"], "saved")
    content = (tmp_path / "humble_brackets.json").read_text(encoding="utf-8")
    assert '"Value": "prefs=[1,2]"' in content
    assert '"[1,2]": [' not in content
    assert '"Value": "\\"nginx\\""' in content


def test_export_xlsx_hostile(tmp_path):
    """Verify a XLSX export keeps link-like and formula-like headers inert."""
    run_test(["-u", f"{LOCAL_SERVER_URL}/hostile/links", "-r", "-o", "xlsx",
              "-op", tmp_path, "-of", "humble_links"], "saved")
    with ZipFile(tmp_path / "humble_links.xlsx") as xlsx:
        sheet = xlsx.read("xl/worksheets/sheet1.xml")
        strings = xlsx.read("xl/sharedStrings.xml").decode()
    assert b"<hyperlink" not in sheet
    assert b"<f>" not in sheet
    assert "external: \\\\evil.example" in strings
    assert "mailto: humble@evil.example" in strings


def test_export_xlsx_long_value(tmp_path):
    """Verify a XLSX export cuts a value longer than a cell can hold."""
    headers = tmp_path / "headers.txt"
    headers.write_text(f"HTTP/2 200\nserver: {'a' * 140000}\n",
                       encoding="utf-8")
    run_test(["-u", TEST_URLS[2], "-if", headers, "-o", "xlsx", "-op",
              tmp_path, "-of", "humble_long"], "saved")
    with ZipFile(tmp_path / "humble_long.xlsx") as xlsx:
        strings = xlsx.read("xl/sharedStrings.xml").decode()
    assert "a" * 32700 in strings
    assert "a" * 32768 not in strings


def test_export_html_info(tmp_path):
    """Verify a HTML export aligns and links the '[0. Info]' section."""
    run_test(["-u", f"{LOCAL_SERVER_URL}/status/403", "-l", "es", "-o", "html",
              "-op", tmp_path, "-of", "humble_info"], "exportado")
    content = (tmp_path / "humble_info.html").read_text(encoding="utf-8")
    assert f' URL    : <a href="{LOCAL_SERVER_URL}/status/403">' in content
    assert ' Ref    : <a href="https://developer.mozilla.org/' in content
    assert " Código : 403" in content


def test_export_pdf_info(tmp_path):
    """Verify a PDF export aligns and links the '[0. Info]' section."""
    run_test(["-u", f"{LOCAL_SERVER_URL}/status/403", "-l", "es", "-o", "pdf",
              "-op", tmp_path, "-of", "humble_info"], "exportado")
    content = (tmp_path / "humble_info.pdf").read_bytes()
    text = b"".join(map(decompress, re.findall(
        rb"stream\n(.*?)\nendstream", content, re.DOTALL)))
    assert b" URL    : " in text
    assert b" Ref    : https://developer.mozilla.org/" in text
    assert f"/URI ({LOCAL_SERVER_URL}/status/403)".encode() in content
    assert b"/Reference/Status/403)" in content


def test_export_txt_info(tmp_path):
    """Verify a TXT export aligns the '[0. Info]' section, alone or not."""
    common = ["-u", f"{LOCAL_SERVER_URL}/status/403", "-l", "es", "-op",
              tmp_path, "-of"]
    run_test([*common, "humble_info", "-o", "txt"], "exportado")
    run_test([*common, "humble_infos", "-o", "txt", "json"], "exportados")
    single = (tmp_path / "humble_info.txt").read_text(encoding="utf-8")
    multi = (tmp_path / "humble_infos.txt").read_text(encoding="utf-8")
    source = (tmp_path / "humble_infos.json").read_text(encoding="utf-8")
    assert f" URL    : {LOCAL_SERVER_URL}/status/403" in single
    assert " Ref    : https://developer.mozilla.org/" in single
    assert " Código : 403" in multi
    assert '"Código": "403"' in source


def test_export_path_kept(tmp_path):
    """Verify `-op` keeps a file named as its former path check."""
    kept = tmp_path / "check_path_permissions"
    kept.write_text("humble", encoding="utf-8")
    run_test(["-u", TEST_URLS[2], "-if", PATHS["ALL_HEADERS"], "-o", "txt",
              "-op", tmp_path], "Analysis saved")
    assert kept.read_text(encoding="utf-8") == "humble"


def test_export_filename(tmp_path):
    """Verify the export file name drops path characters taken from the URL."""
    run_test(["-u", "http://127.0.0.1\\..\\..\\humble", "-if",
              PATHS["ALL_HEADERS"], "-o", "txt", "-op", tmp_path],
             "Analysis saved")
    assert list(tmp_path.glob("humble_http_127.0.0.1_.._.._humble*.txt"))


def test_export_html_scheme(tmp_path):
    """Verify a HTML export only links 'http' and 'https' URLs."""
    run_test(["-u", "javascript:alert(1)", "-if", PATHS["ALL_HEADERS"], "-o",
              "html", "-op", tmp_path, "-of", "humble_scheme"],
             "Analysis saved")
    content = (tmp_path / "humble_scheme.html").read_text(encoding="utf-8")
    assert "javascript:alert(1)" in content
    assert 'href="javascript:' not in content


def test_export_html_titles(tmp_path):
    """Verify a HTML export highlights each check, not its description."""
    run_test(["-u", TEST_URLS[2], "-if", PATHS["SECURE_SESSION"], "-o", "html",
              "-op", tmp_path, "-of", "humble_titles"], "saved")
    content = (tmp_path / "humble_titles.html").read_text(encoding="utf-8")
    assert '<span class="ko"> (*) Secure-Session-Registration (' in content
    assert '<span class="ko"> The following' not in content


def test_export_html_dark(tmp_path):
    """Verify a HTML export has a dark color scheme for screens."""
    run_test(["-u", TEST_URLS[2], "-if", PATHS["SECURE_SESSION"], "-o", "html",
              "-op", tmp_path, "-of", "humble_dark"], "saved")
    content = (tmp_path / "humble_dark.html").read_text(encoding="utf-8")
    assert "@media screen and (prefers-color-scheme: dark)" in content


def test_export_html_main(tmp_path):
    """Verify a HTML export holds all its content in a main landmark."""
    run_test(["-u", TEST_URLS[2], "-if", PATHS["SECURE_SESSION"], "-o", "html",
              "-op", tmp_path, "-of", "humble_main"], "saved")
    content = (tmp_path / "humble_main.html").read_text(encoding="utf-8")
    assert "</head><body><main><pre>" in content
    assert content.endswith("</main></body></html>")


def test_export_pdf_markers(tmp_path):
    """Verify a PDF export keeps a header value that imitates a link inert.

    And that it only links 'http' and 'https' URLs.
    """
    headers = tmp_path / "headers.txt"
    headers.write_text("HTTP/2 200\nreferrer-policy: no-referrer Ref: "
                       "https://humble.test/\n", encoding="utf-8")
    run_test(["-u", TEST_URLS[2], "-if", headers, "-o", "pdf", "-op", tmp_path,
              "-of", "humble_markers"], "saved")
    content = (tmp_path / "humble_markers.pdf").read_bytes()
    text = b"".join(map(decompress, re.findall(
        rb"stream\n(.*?)\nendstream", content, re.DOTALL)))
    assert b"humble.test" not in content
    assert b"humble_sec_style" not in text
    run_test(["-u", "javascript:alert(1)", "-if", PATHS["ALL_HEADERS"], "-o",
              "pdf", "-op", tmp_path, "-of", "humble_scheme"], "saved")
    content = (tmp_path / "humble_scheme.pdf").read_bytes()
    assert b"/URI (javascript" not in content


def test_export_md_hostile(tmp_path):
    """Verify a Markdown export keeps hostile header values inert."""
    run_test(["-u", TEST_URLS[2], "-if", PATHS["MARKDOWN"], "-o", "md",
              "-op", tmp_path, "-of", "humble_markdown"], "saved")
    content = (tmp_path / "humble_markdown.md").read_text(encoding="utf-8")
    prose = "\n".join(line for line in content.splitlines()
                      if not line.startswith("    "))
    prose = re.sub(r"`+[^`\n]+`+", "", prose)
    links = re.findall(r"(?<!\\)\[[^\]]*\]\(([^)]*)\)", prose)
    assert "<" not in prose
    assert "Review the cookie '&lt;img src'" in prose
    assert "'http&#58;'" in prose
    assert links
    assert all(link.startswith("https://") for link in links)
    assert "evil" not in "".join(links)
    assert "    Set-Cookie: <img src=x onerror=alert(1)>=1; path=/" in content


def test_empty_headers():
    """Verify empty headers are treated as not sent, except in section 5."""
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         PATHS["EMPTY"]],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "Enabled headers:               3" in output
    assert "Fingerprint headers:           0" in output
    assert "Empty headers:                 2" in output
    assert "Strict-Transport-Security (" not in output


def test_export_json_no_security_headers(tmp_path):
    """Verify a JSON export keeps the 'no headers' message as plain text."""
    run_test(["-u", TEST_URLS[2], "-if", PATHS["NO_SEC_HEADERS"], "-o", "json",
              "-op", tmp_path, "-of", "humble_nosec"], "saved")
    content = (tmp_path / "humble_nosec.json").read_text(encoding="utf-8")
    assert '"No HTTP security headers are present."' in content
    assert '"Header": "No HTTP security headers' not in content


def test_export_json_no_findings(tmp_path):
    """Verify a JSON export keeps the message of sections without findings."""
    run_test(["-u", TEST_URLS[2], "-if", PATHS["PERFECT_GRADE"], "-o", "json",
              "-op", tmp_path, "-of", "humble_perfect"], "saved")
    content = (tmp_path / "humble_perfect.json").read_text(encoding="utf-8")
    assert '"Nothing to report, all seems OK!"' in content
    assert '": []' not in content


def test_browser_compatibility_excluded():
    """Verify deprecated or not enabled headers get no 'Can I Use' link."""
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         PATHS["ALL_HEADERS"]],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "Only for the headers in section 1;" in output
    assert "X-Frame-Options: https://caniuse.com/" in output
    assert "X-XSS-Protection: https://caniuse.com/" not in output
    assert "Expect-CT: https://caniuse.com/" not in output
    assert "Expires: https://caniuse.com/" not in output


@pytest.fixture(scope="module")
def sanitize():
    """Load `sanitize_header_value` from the humble module once."""
    with suppress(SystemExit):
        _spec.loader.exec_module(humble_module)
    return humble_module.sanitize_header_value


def test_sanitize_header_value():
    """Verify control and format characters are neutralized."""
    with suppress(SystemExit):
        _spec.loader.exec_module(humble_module)
    sanitize = humble_module.sanitize_header_value
    assert {raw: sanitize(raw) for raw in SANITIZE_CASES} == SANITIZE_CASES


def test_strip_response_headers_sanitized():
    """Verify hostile response headers are neutralized at ingestion."""
    with suppress(SystemExit):
        _spec.loader.exec_module(humble_module)
    mock_response = MagicMock()
    mock_response.headers = HOSTILE_HEADERS
    stripped = humble_module.strip_response_headers(mock_response)
    assert dict(stripped) == SANITIZED_HEADERS
    assert all(k.isprintable() and v.isprintable()
               for k, v in stripped.items())


def test_helper_functions():
    """Verify helper functions handle unusual or malformed values."""
    with suppress(SystemExit):
        _spec.loader.exec_module(humble_module)
    humble_module.l10n_main, humble_module.args = l10n_main, args
    humble_module.l10n_map = l10n_map
    results = tuple((name, values, getattr(humble_module, name)(*values))
                    for name, values, _ in HELPER_CASES)
    assert results == HELPER_CASES


def test_credentials_downgrade():
    """Verify TLS is verified and HTTP redirects refused with credentials."""
    with suppress(SystemExit):
        _spec.loader.exec_module(humble_module)
    session = humble_module.build_http_session(with_credentials=True)
    assert type(session.get_adapter("https://example.com/")) is HTTPAdapter
    request = Request("GET", "http://example.com/").prepare()
    with pytest.raises(humble_module.CredentialsDowngradeError):
        session.rebuild_auth(request, MagicMock())


def test_credentials_cookie_redirect():
    """Verify the 'Cookie' header follows same-host redirects only."""
    with suppress(SystemExit):
        _spec.loader.exec_module(humble_module)
    session = humble_module.build_credentials_session()
    response = MagicMock()
    response.request = Request("GET", "https://example.com/",
                               headers={"Cookie": "session=1"}).prepare()
    same_host = Request("GET", "https://example.com/final").prepare()
    other_host = Request("GET", "https://other.example/").prepare()
    session.rebuild_auth(same_host, response)
    session.rebuild_auth(other_host, response)
    assert same_host.headers.get("Cookie") == "session=1"
    assert "Cookie" not in other_host.headers


def test_netrc_ignored(tmp_path, monkeypatch):
    """Verify credentials stored in a netrc file are never sent."""
    (tmp_path / ".netrc").write_text(
        "machine example.com login test password test\n", encoding="utf8")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.delenv("NETRC", raising=False)
    with suppress(SystemExit):
        _spec.loader.exec_module(humble_module)
    assert get_netrc_auth("https://example.com/") is None


def test_request_headers_redirect():
    """Verify request headers that look like credentials keep their host."""
    with suppress(SystemExit):
        _spec.loader.exec_module(humble_module)
    session = humble_module.build_credentials_session()
    headers = {"Origin": "https://a.example", "User-Agent": "a" * 19 + "1",
               "X-Api-Key": "value", "X-Custom": "b" * 19 + "2"}
    response = MagicMock()
    response.request = Request("GET", "https://example.com/").prepare()
    same_host = Request("GET", "https://example.com/final",
                        headers=headers).prepare()
    other_host = Request("GET", "https://other.example/",
                         headers=headers).prepare()
    session.rebuild_auth(same_host, response)
    session.rebuild_auth(other_host, response)
    assert list(same_host.headers) == list(headers)
    assert list(other_host.headers) == ["Origin", "User-Agent"]


def test_request_headers_masked(capsys):
    """Verify request headers with credentials are masked in the analysis."""
    with suppress(SystemExit):
        _spec.loader.exec_module(humble_module)
    humble_module.l10n_main, humble_module.args = l10n_main, args
    humble_module.l10n_map = l10n_map
    humble_module.print_request_headers(
        {"Authorization": "Bearer secret", "Cookie": "sid=secret",
         "X-Api-Key": "secret", "Origin": "https://a.example"})
    output = capsys.readouterr().out
    assert "secret" not in output
    assert "'Origin': 'https://a.example'" in output


def test_clean_values():
    """Verify legal values of several headers raise no findings."""
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         PATHS["CLEAN_VALUES"]],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "Deprecated/Insecure headers:   0" in output


def test_uncommon_values():
    """Verify findings of rarely seen header values are reported."""
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         PATHS["UNCOMMON_VALUES"]],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "Attribution-Reporting-Register-Source (Deprecated" in output
    assert "Attribution-Reporting-Register-Trigger (Deprecated" in output
    assert "Content-Security-Policy (No Valid Directives)" in output
    assert "Content-Security-Policy (Incorrect Values)" in output
    assert "Content-Security-Policy (Unsafe Functionality)" in output
    assert "Set-Cookie (Invalid Prefixes)" in output
    assert "Strict-Transport-Security (Required Values)" in output


def test_uncommon_values_http():
    """Verify findings of rarely seen header values in an analysis via HTTP.

    The cookie of the fixture lacks 'Secure', so it must not be reported as
    sent through an insecure scheme.
    """
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[3], "-if",
         PATHS["UNCOMMON_VALUES_HTTP"]],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "Proxy-Authenticate (Unsafe Value)" in output
    assert "Strict-Dynamic (Incorrect Header)" in output
    assert "Set-Cookie (Insecure Scheme)" not in output


def test_meta_values():
    """Verify the 'Content-Type' and 'X-UA-Compatible' checks of the body."""
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u",
         f"{LOCAL_SERVER_URL}/meta/200"],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "Content-Type (Incorrect Value - Response body)" in output
    assert "X-UA-Compatible (Incorrect Value - Response body)" in output


def test_meta_ignored():
    """Verify the headers that browsers ignore in the response body.

    No check of the response body is reported for a header skipped via the
    '-s' option.
    """
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u",
         f"{LOCAL_SERVER_URL}/meta/200"],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "Strict-Transport-Security (Ignored Header - Response" in output
    assert "X-Frame-Options (Ignored Header - Response body)" in output
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u",
         f"{LOCAL_SERVER_URL}/meta/200", "-s", "X-Frame-Options",
         "Content-Security-Policy", "Content-Type", "X-UA-Compatible"],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "Strict-Transport-Security (Ignored Header - Response" in output
    assert "X-Frame-Options (Ignored Header - Response body)" not in output
    assert "Content-Security-Policy (Ignored Directives" not in output
    assert "(Incorrect Value - Response body)" not in output


def test_report_to_nel():
    """Verify 'Report-To' is not reported as deprecated when 'NEL' needs it.

    It is still reported when 'NEL' names no group through 'report_to'.
    """
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         PATHS["REPORT_TO_NEL"]],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "Analysis Grade" in output
    assert "Report-To (Deprecated Header)" not in output
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         PATHS["ALL_HEADERS"]],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "NEL (Missing Directives)" in output
    assert "Report-To (Deprecated Header)" in output


def test_input_file_no_status():
    """Verify an input file without a status line is read as a header list.

    Its first header is kept, its notes are ignored and no status code is
    reported, as the file does not provide one.
    """
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         PATHS["NO_STATUS"]],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "Access-Control-Max-Age: 600" in output
    assert "X-Frame-Options: DENY" in output
    assert "Code  :" not in output
    assert "Hardening Notes" not in output


def test_input_file_body():
    """Verify the body of a response in an input file is not parsed."""
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         PATHS["BODY"]],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "X-Frame-Options: DENY" in output
    assert "Empty-In-Body" not in output
    assert "not-a-header" not in output


def test_security_guidelines_zero():
    """Verify a notice and a tip are displayed for a term without guidelines.

    The titles of the guidelines are not displayed: 'list' is the term for it.
    """
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-g", "zzz"],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "'zzz'." in output
    assert "'-g list'" in output
    assert "Apache Tomcat" not in output


def test_brief_findings():
    """Verify a brief analysis reports findings without their details."""
    result = subprocess.run(
        [sys.executable, HUMBLE_MAIN_FILE, "-u", TEST_URLS[2], "-if",
         PATHS["BRIEF_FINDINGS"], "-b"],
        capture_output=True,
        text=True,
        timeout=15,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output = result.stdout + result.stderr
    assert "X-Frame-Options" in output
    assert "Content-Security-Policy (Incorrect Hash)" in output
    assert "Content-Security-Policy (Insecure Schemes)" in output
    assert "Content-Security-Policy (Unsafe Nonce)" in output
    assert "Set-Cookie (Invalid Prefixes)" in output
    assert "X-XSS-Protection (Unsafe Value)" in output
    assert "Review the " not in output


def delete_export_files(extension, ko_msg):
    """Remove temporary files from export unit tests."""
    msgs = []
    for export_file in HUMBLE_TESTS_DIR.iterdir():
        name = export_file.name.lower()
        if not (name.startswith(HUMBLE_TEMP_PREFIX)
                and name.endswith(extension)):
            continue
        try:
            export_file.unlink()
        except OSError as cleanup_err:
            msgs.append((get_detail(ko_msg, replace=True),
                         f"({type(cleanup_err).__name__}) {export_file}"))
    return msgs


def delete_pytest_caches(dir_path):
    """Remove `PYTEST_CACHE_DIRS` items following the run of unit tests."""
    msgs = []
    path_obj = Path(dir_path)
    if path_obj.is_dir():
        try:
            shutil.rmtree(path_obj)
        except OSError as rmtree_err:
            error_detail = get_detail("[test_fcache]", replace=True)
            msgs.append((error_detail,
                         f"({type(rmtree_err).__name__}) {path_obj}"))
    return msgs


def set_temp_content(current_time):
    """Define the files and folders to be purged upon completion of tests."""
    info_msgs = [(get_detail("[test_tests]", replace=True), current_time)]
    delete_extensions = [
        (".csv", "[test_fcsv]"),
        (".txt", "[test_ftxt]"),
        (".html", "[test_fhtml]"),
        (".json", "[test_fjson]"),
        (".json", "[test_fjson_brief]"),
        (".pdf", "[test_fpdf]"),
        (".xlsx", "[test_fxlsx]"),
        (".xml", "[test_fxml]"),
        (".md", "[test_fmd]"),
    ]
    for extension, ko_msg in delete_extensions:
        info_msgs.extend(delete_export_files(extension, ko_msg))
    for cache_dir in PYTEST_CACHE_DIRS:
        info_msgs.extend(delete_pytest_caches(cache_dir))
    return info_msgs


def delete_temp_content():
    """Remove the files and folders after all tests have been run."""
    current_time = datetime.now().astimezone().strftime("%Y/%m/%d - %H:%M:%S")
    info_msgs = set_temp_content(current_time)
    error_msgs = [(msg, val) for msg, val in info_msgs
                  if msg.startswith("Failed")]
    info_msgs = [(msg, val) for msg, val in info_msgs
                 if not msg.startswith("Failed")]
    max_msg_len = len(get_detail("[test_tests]", replace=True))
    for message, value in error_msgs:
        print(f"[ERROR] {message.ljust(max_msg_len + 1)}: {value}")
    if error_msgs:
        print()
    for message, value in info_msgs:
        print(f"[INFO] {message.ljust(max_msg_len + 1)}: {value}")


def cleanup_analysis_history():
    """Truncate the test analysis history file.

    After all unit tests complete, retaining only the first twenty-five lines to
    ensure file size stability while preserving data required for testing.
    """
    original_lines = []
    with suppress(Exception), \
         HUMBLE_TEMP_HISTORY.open(encoding="utf-8") as history_file:
        original_lines.extend(next(history_file) for _ in range(25))
    if not original_lines:
        return
    with suppress(Exception), \
         HUMBLE_TEMP_HISTORY.open("w", encoding="utf-8") as original_file:
        original_file.writelines(original_lines)
        original_file.flush()
        fsync(original_file.fileno())


local_version = date.fromisoformat("2027-01-02")
parser = ArgumentParser(
    formatter_class=lambda prog: RawDescriptionHelpFormatter(
        prog, max_help_position=34,
    ),
    description=(
        f"{HUMBLE_DESC} | {TEST_URLS[0]} | v.{local_version}"
    ),
)

parser.add_argument("-l", dest="lang", choices=["en", "es"], help="Defines the\
 language for displaying errors and messages")

args = _Args()
l10n_main = []
l10n_map = {}


@pytest.fixture(scope="session", autouse=True)  # noqa: V103
def delete_temp_coverage():
    """Set up session globals and clean up temporary files after testing."""
    args.lang = "en"
    l10n_main[:] = get_l10n_content()
    l10n_map.update(get_l10n_map(l10n_main))
    yield
    LOCAL_SERVER.shutdown()
    cleanup_analysis_history()
    delete_temp_content()


if __name__ == "__main__":
    import io

    args = parser.parse_args(args=None if sys.argv[1:] else ["--help"])
    l10n_main = get_l10n_content()
    captured_output = io.StringIO()
    with patch("sys.stdout", captured_output):
        code = pytest.main([__file__, "--tb=no", "-rA", "-q", "-v", "-p",
                            "no:cacheprovider"])
    print(captured_output.getvalue(), end="")
    print_results()
    delete_temp_content()
    for cache_dir in PYTEST_CACHE_DIRS:
        delete_pytest_caches(cache_dir)
    sys.exit(code)
