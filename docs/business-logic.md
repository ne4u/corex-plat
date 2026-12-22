# Business-logic rules

Business-logic rules stop a signed-in user from opening someone else's
records by changing an ID, for example `/invoice.php?user=1002` sent by user
1001. This is broken object-level authorization (BOLA, also called IDOR). A
WAF signature cannot see it, because the request itself is well formed.

A rule compares an ID in the request with a claim of the caller's verified
JWT. The rules live under **Business Logic** and work on every HTTP listener,
for JSON APIs and for classic web apps served over FastCGI/PHP. They do not
need API Armor schemas or discovery.

## Before you start

The comparison needs a token that coreX has verified:

1. Turn on **API Armor** and opt in the listener or backend.
2. Add an **auth policy** of type JWT for it. A shared-secret policy reads
   the secret from a policy-agent environment variable whose name must start
   with `API_ARMOR_JWT_`.
3. If the app keeps the token in a cookie instead of sending an
   `Authorization` header, enter the cookie name in the policy
   (**Cookie that may carry the token**). When a request has both and they
   differ, authentication fails.

A policy whose failure action is `log_only` is enough. A forged or expired
token then passes API Armor, but its claims are not used.

The rule list shows a warning for listeners where no JWT is verified.

Apps that only have a server-side session (`PHPSESSID`) and no JWT are not
covered yet, because nothing in the request says who the user is.

## Writing a rule

| Field | Meaning |
| --- | --- |
| Path | The endpoint, without the query string. `:name` is one variable segment; `*` at the end matches everything below. |
| Methods | None selected means all except `OPTIONS`. `GET` includes `HEAD`. |
| Only when | Fields that must have a given value, for apps that route by parameter (`index.php?page=invoice`). |
| ID to check | Where the ID is. If the request has several, each must match. |
| JWT claim | `sub`, a custom claim such as `user_id`, or a nested one such as `org.id`. If the claim is a list, any entry may match. |
| When there is no verified claim | A violation by default. If you skip the check instead, leaving out the token is enough to get past the rule. |
| Values that are always allowed | Aliases such as `me` or `self`. |
| Exempt requests | A security-rule expression, such as `auth.claim["role"] = "support"`. Response and `risk.*` fields are not available. |
| Action | Log, Challenge (CAPTCHA) or Block. Only Block protects the record: see below. |

Challenge does not stop a user who changes an ID. It proves that a person is
there, not that the record is theirs, and anyone who has already solved a
CAPTCHA on the site gets through without seeing another one. Use it only to
slow scripts down while you test a rule.

A request without any of the IDs is not checked. IDs can come from:

| Source | Reads |
| --- | --- |
| Query, form or cookie field | The query string, the body and cookies, like PHP's `$_REQUEST`. If an unrelated cookie has the same name as the field, choose Query field and Form or JSON field instead. |
| Query field | The query string |
| Form or JSON field | URL-encoded, multipart and JSON bodies. A nested JSON value is written `user[id]`. |
| Path parameter | A `:name` from the path |
| Cookie | The `Cookie` header |

### Examples

A REST API where users may only read their own profile:

- Path `/users/:id`, ID to check: path parameter `id`, claim `sub`,
  always allowed `me`.

A PHP app with one front controller:

- Path `/index.php`, only when `page` = `invoice`, ID to check: query, form or
  cookie field `customer_id`, claim `customer_id`.

A multi-tenant app that keeps the tenant in a cookie:

- Path `/*`, ID to check: cookie `tenant`, claim `tenant_id`.

## Rolling out

New rules log only. Apply the configuration, use the app as usual, and look at
**Recent hits**. Add aliases or exemptions for legitimate traffic, then switch
the action to Block and apply again.

In log mode, identical hits (same rule, user and ID) within a minute are
stored once; **+N similar** shows how many were left out before that entry.
Events are kept for 30 days.

## How requests are read

Rules run after API Armor and agent governance, and before risk scoring,
security rules, rate limits and the WAF. An `allow` security rule therefore
does not switch them off.

The matcher reads a request the way common app servers do, so that a different
spelling of the same request does not slip past:

- Paths are matched after decoding, without regard to case. `/`,
  `/index.php` and `/index.html` are the same page, and `/invoice.php/x` is
  `/invoice.php`.
- `user.id` and `user id` count as `user_id`, and `id[]` counts as `id`.
- When a field is sent more than once, every value is checked.
- A JSON body is read even if the request declares another content type. In a
  JSON array, each entry is checked.

A malformed body can hide whether an ID was sent. Such a request counts as a
violation ("Request could not be read"). A condition under **Only when** that
cannot be read counts as met, so that a malformed body does not switch the
rule off.

If the ID may be in the body, listeners in scope (for a rule limited to
backends, those that route to one of them) read request bodies before passing
them on, as they already do for API Armor and the WAF. On those
listeners the proxy answers `413` to any body over 1 MB, on every path. If an
app takes larger uploads, serve them from a listener without these features.

## API

| Endpoint | Purpose |
| --- | --- |
| `GET`, `POST /api/v1/business-logic/rules` | List and create rules |
| `PUT`, `DELETE /api/v1/business-logic/rules/{id}` | Replace and delete a rule. `PUT` needs every field. |
| `GET /api/v1/business-logic/events` | Hits, newest first. Filters: `rule_id`, `identity`, `unique_id`, `action`, `since`, `limit` |

The same operations are available as MCP tools, for example
`list_business_logic_rules`.
