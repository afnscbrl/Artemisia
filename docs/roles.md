# Authenticated roles, sessions and replay (greybox)

Artemisia keeps named identities for one engagement in `roles.json` under the
session directory (mode 0600). A role bundles request headers, variables and a
cookie jar. Secrets are used by tools but are never echoed back by
`ManageSession` or `HttpRequest`.

## Create roles

```
ManageSession action=set role=userA headers={"Authorization":"Bearer ..."} vars={"tenant":"101"}
ManageSession action=set role=userB headers={"Authorization":"Bearer ..."} vars={"tenant":"202"}
```

Set a variable on a role, or globally when `role` is empty:

```
ManageSession action=var role=userA name=object_id value=123
ManageSession action=var name=csrf value=...
```

`ManageSession action=list` returns role names, header names, variable names and
cookie counts only. `action=delete` removes a role and its jar;
`action=clear_cookies` empties one jar.

## Use a role

```
HttpRequest url=https://app.example.test/api/users/123 role=userA
```

The request receives the role headers, the persisted cookie jar and
`{{variable}}` expansion in URL, headers and body. `Set-Cookie` responses update
the jar and are persisted for the next request or session resume.

## Capture tokens and CSRF values

`extract` maps a variable name to a source. The values are saved into the role
(or global when the request has no role) and are not printed:

```json
{
  "url": "https://app.example.test/login",
  "method": "POST",
  "role": "userA",
  "body": "user=a&pass=...",
  "extract": {
    "token": {"from": "json", "path": "access_token"},
    "csrf":  {"from": "regex", "pattern": "name=\"csrf\" value=\"([^\"]+)\""}
  }
}
```

Sources: `header` (name), `cookie` (name), `json` (dot path, array indexes
allowed), `regex` (pattern + optional group; group defaults to the first
capture), `body` (whole body). Then chain the value:

```
HttpRequest url=https://app.example.test/api/me role=userA headers={"Authorization":"Bearer {{token}}"}
```

If an extraction target is missing, the tool reports an extract error and does
not save a partial set.

## Authorization diff

`ReplayAcross` sends the same request once per role and returns status, length,
body SHA-256, redirect target, saved exchange path and an optional body preview:

```json
{
  "method": "GET",
  "url": "https://app.example.test/api/invoices/9001",
  "roles": ["userA", "userB"],
  "include_body": false
}
```

Instead of writing the request again, pass `exchange` with the path saved by
`HttpRequest` (the `<full exchange: ...>` line). `ReplayAcross` parses the saved
request, strips the original `Authorization`/`Cookie`/`Host`/`Content-Length`
headers and replays it under each role, so the role's credentials and cookie jar
are the ones being compared.

A different status or body hash is a lead, not a finding. Confirm that the
difference is an authorization boundary (not personalization, caching or a
different tenant) and record `vulnclass`/CWE, `proof_basis=executed`,
request/response, and `second_role=true` in `RecordFinding`.

## Notes and limits

- Roles are engagement data, not target data. Keep the session directory on an
  encrypted disk and remove it after the engagement.
- The role jar is per role and per session; `roles.json` is the only persisted
  state and is loaded on resume.
- Header values are written to request evidence files; the redaction work for
  captures is tracked separately.
- For browser flows, authenticate with the Playwright skill directly; do not
  paste long-lived credentials into prompts unless the engagement requires it.
