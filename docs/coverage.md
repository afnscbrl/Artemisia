# Code Read coverage

The **Code Read** tab is a *file-level* review/test map, not a line-coverage
tool. It answers two questions for the source tree:

- which testable files has the session actually read?
- which testable files are cited by recorded findings, mapped endpoint handlers
  or input source-to-sink flows (the code that was tested/assessed)?

Line counts are displayed for context only; they do not drive the percentages.

## Read and tested

- **READ**: any successful `Read` tool call on the file, regardless of
  `offset`/`limit`. `Grep`, `Glob` and shell reads do not count.
- **TESTED**: at least one recorded finding, endpoint handler or input flow
  step cites the file (`file:line`). A finding only needs to cite one location
  in the file; the whole file is marked tested for this metric.
- Read events persist per session in `coverage.jsonl` and survive resume. The
  tested side is derived from `findings.jsonl`, `endpoints.jsonl` and
  `inputs.jsonl`.

## Non-testable files

The denominator excludes files that are not expected to be attacked:

- tests, testdata, fixtures, mocks, specs/e2e and testing utilities
  (`*_test.go`, `test_*.py`, `*.test.*`, `*.spec.*`, `_spec.rb`, `mock_*.go`,
  `tests/`, `__tests__/`, `testdata/`, `fixtures/`, `cypress/`, ...);
- generated code (`*_generated.*`, `*.pb.go`, `*.g.dart`, `@generated`, Go
  "Code generated ... DO NOT EDIT" headers);
- docs and vendored/third-party trees;
- minified assets and source maps (`*.min.*`, `*.map`).

Project-specific exclusions are repeatable globs. They are matched against the
slash-relative path and the file name; `**` crosses directories, `*` stays in
one segment and `?` matches one non-separator character:

```bash
./artemisia --coverage-exclude 'internal/migrations/**' \
            --coverage-exclude '*_gen.go' \
            --coverage-exclude 'web/vendor/**' ...
```

`ARTEMISIA_COVERAGE_EXCLUDE` accepts a comma-separated list and
`coverage_exclude` in `artemisia.json` accepts an array.

The excluded count is shown in the tab and in the planner's Codebase coverage
block. Excluded files never block an exhaustive run from finishing.

## Planner behavior

`--auto` exhaustive runs use the same file-level snapshot. The planner cannot
mark the goal done while a testable source file is unread; the coverage block
lists the unread and untested testable files (capped for prompt size), plus the
excluded count. A file that cannot be attacked should be noted in the planner's
facts, and an operator can remove it from the denominator with
`--coverage-exclude` when the exclusion is structural (generated/config/fixture
code).
