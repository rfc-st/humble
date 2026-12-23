# Unit Tests

In ideal conditions, the entire unit test <a href="https://github.com/rfc-st/humble/#unit-tests" target="_blank">suite</a> is expected to complete in about a minute. Several tests rely on a loopback-only HTTP server that the suite starts automatically on an ephemeral port: no configuration is required, and those tests need no external network access. The rest need the domains listed in the previous link to be reachable.
<br/>
<br/>
The suite combines two kinds of unit tests:
<br/>

- **Scenario tests**: defined in the `TEST_CFGS` dictionary and executed as real `humble.py` processes via `run_test`, validating the console output of full command-line invocations. `make_scenario_test` turns each one into a standalone test named after its key.
- **Dedicated test functions**: standalone tests (e.g. `test_testssl_command`, `test_response_headers_none`) for cases requiring mocks, fixtures or direct access to `humble.py` internals, loaded in-process as `humble_module`.

Each `TEST_CFGS` entry uses the following structure:
<br/>

- **Key**: The name of the unit test.
- **Value**: A tuple containing the command-line arguments for the test and the expected console output.

Scenario keys already covered by a dedicated test function are listed in `IGNORED_SCENARIOS` and are not turned into scenario tests, avoiding duplicate runs. The tests related to `testssl.sh` are skipped on Windows: they require a Unix environment.
<br/>
<br/>
Unit test descriptions are retrieved via `print_results` and `get_detail` functions, using tags derived from `TEST_CFGS` keys plus the `EXTENDED_TAGS` entries for dedicated test functions. Tags correspond to entries in the following localization files:
<br/>

- `<HUMBLE_PROJECT_ROOT>/l10n/details.txt`
- `<HUMBLE_PROJECT_ROOT>/l10n/details_es.txt`

<br/>
::: test_humble
<br />
<aside class="md-source-file">
<span class="md-source-file__fact">
Last updated on
<span class="git-revision-date-localized-plugin git-revision-date-localized-plugin-datetime"><em>December 23, 2026</em></span>
</span>
</aside>