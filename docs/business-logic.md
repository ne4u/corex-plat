# Business-logic rules

Business-logic rules stop a signed-in user from opening someone else's
records by changing an ID, for example `/invoice.php?user=1002` sent by user
1001. This is broken object-level authorization (BOLA, also called IDOR). A
WAF signature cannot see it, because the request itself is well formed. The
rules also stop users who collect records in bulk or try out IDs.

Rules live under **Business Logic** and work on every HTTP listener, for JSON
APIs and for classic web apps served over FastCGI/PHP. They do not need API
Armor schemas or discovery. There are four types:

| Type | The request passes when | coreX knows the user from |
| --- | --- | --- |
| ID must match a JWT claim | the ID equals a claim | a verified JWT |
| ID must match the login username | the ID equals the name typed at login | the app's login form and session cookie |
| Limited number of IDs per user | the user has asked for no more different IDs than allowed, and has not been refused too many | either of these |
| Steps must come first | the listed steps were done before, in order and in time | either of these, or the client IP address |

The first two need an ID that belongs to a user, such as a username or a
customer number that is also in the token. Often a record only has a number of
its own, for example `/order.php?id=5012`, and coreX cannot know whose it is.
Limit the number of IDs per user for those.

## Before you start

### Apps with tokens

A claim needs a token that coreX has verified:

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

### Apps with a session cookie

Describe the app's login form once, under **Logins**. coreX then watches it and
remembers which user each session cookie belongs to.

| Field | Meaning |
| --- | --- |
| Path, Methods, Only when | The request that logs in, for example `POST /login.php`. |
| Username field | The form, JSON or query field with the user's name. Without it, coreX knows that a session is logged in, but not as whom. That is enough for a login step, not for comparing IDs. |
| Session cookie | For example `PHPSESSID`. |
| Status of a successful login | `302, 303` by default. For a JSON API it is often `200`. |
| Redirect after a successful login | A redirect back to the login page counts as a failure. Fill this in only if a failed login redirects somewhere else, or a successful one returns to the login page. |
| Remember a login for | One day by default, counted from the last request a rule checked. Use at least the time the app keeps users signed in. |

**Last successful login** shows whether the settings are right. If a login
works in the app but not in the list, the list says what was missing: the
success status or redirect, the username field, or the cookie. After a change
to these settings, only logins that agents saw with the new settings count, so
apply the configuration and log in once.

If the login request holds more than one name, coreX cannot tell which one the
app used, and the session counts as logged in without a name. That includes a
cookie with the name of the username field and another value, because PHP's
`$_REQUEST` may prefer the cookie.

The cookie alone proves nothing. A session counts only after coreX has seen a
login succeed with it, so an invented cookie is "not logged in". If the app
gives out a new cookie during the session, as Laravel does, coreX follows it.
Logins behind another cookie, such as "remember me", skip the form. Those users
count as not logged in until they use it.

coreX learns about a login from the response, so it must be able to see one.
Not visible are responses to `HEAD`, responses with status 204 or 304, streamed
responses, and responses that declare a length over 1 MB. The same applies to
request steps and to refusals.

## Writing a rule

| Field | Meaning |
| --- | --- |
| Rule type | See the table above. |
| Path | The endpoint, without the query string. `:name` is one variable segment; `*` at the end matches everything below. |
| Methods | None selected means all except `OPTIONS`. `GET` includes `HEAD`. |
| Only when | Fields that must have a given value, for apps that route by parameter (`index.php?page=invoice`). |
| ID to check | Where the ID is. If the request has several, each must match. |
| Logins | The logins that count. |
| JWT claim | `sub`, a custom claim such as `user_id`, or a nested one such as `org.id`. If the claim is a list, any entry may match. |
| When there is no verified claim, or the user is not logged in | A violation by default. If you skip the check instead, leaving out the token or cookie is enough to get past the rule. A login that showed no clear username is always a violation. |
| Ignore upper and lower case | Off by default. Many apps accept any spelling at login, so a user who types `Alice` would be refused, or even banned, when asking for the records of `alice`. Turn it on for such apps. Leave it off if the app treats the two as different users: otherwise someone could register `Alice` to read the records of `alice`. |
| Values that are always allowed | Aliases such as `me` or `self`. |
| Exempt requests | A security-rule expression, such as `auth.claim["role"] = "support"`. Response, `risk.*`, `bola.*` and `sequence.*` fields are not available. |
| Action | Log, Challenge (CAPTCHA) or Block. Only Block protects the record: see below. |
| When Valkey does not answer | See [When Valkey is down](#when-valkey-is-down). |
| Ban the user for | Optional, for blocking rules that check IDs. A user who asked for someone else's record, or for too many, is kept away from everything the rule's listeners and backends serve, in every session, until the time is up. |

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

### Limits per user

A rule of type **Limited number of IDs per user** counts the different IDs a
user asks for at its path. Asking for the same ID again is free, and so is
another spelling of it in upper or lower case.

| Field | Meaning |
| --- | --- |
| Recognize users by | A login or a verified JWT. Requests from anyone else are not counted, so make sure that the app itself requires sign-in there. If the login has no username field, coreX counts per session, and logging in again starts a new count. |
| Time window | One minute to one day. It starts with the user's first ID. When it ends, the count starts over. |
| Different IDs allowed | Up to 10,000; 0 means no limit. |
| Refused IDs allowed | The same for IDs that the app refused. Someone who tries out IDs is refused far more often than someone who follows links, so this limit can be much lower. |
| Status of a refusal | `401, 403, 404` by default. |
| Redirect after a refusal | For apps that send the user to another page instead, for example `/error.php?code=403`. |
| Text on a refusal page | For apps that show "Access denied" with status 200. coreX searches the first 256 KB of the page. Upper and lower case do not matter for the letters A to Z. |

One of the three signs is enough to count as refused. Refusals are counted from
the response, which has two consequences:

- Responses that coreX cannot see do not count, whatever their status. These are
  responses to `HEAD`, streamed responses and responses over 1 MB.
- A user who sends several requests at once can be refused that many more times
  before the rule applies.

Set a limit on different IDs as well. It is counted from the request, so neither
applies to it.

A user who goes over a limit breaks the rule with every request for an ID at
this path until the window ends, also for IDs they have opened before. Requests
without an ID are not affected. A refusal counts from the next request on. The
count belongs to the user, so logging in again, or from another address, does
not reset it. Neither does lifting a ban. To let someone continue sooner, raise
the limit or add an exemption.

Support staff may open hundreds of records a day. Give them a higher limit in a
rule of their own, and exempt them from the general one.

### Steps

A rule of type **Steps must come first** protects its path until one to five
steps have been done, in this order. The first step can be:

| Step | Done when |
| --- | --- |
| Login | one of the selected logins succeeded in this session |
| Token age | the verified JWT is young enough. `auth_time` is when the user signed in at the identity provider. `iat` is when the token was issued, so a refresh renews it. |
| Request | a request got one of the listed response statuses |

All later steps are requests. Each step has its own time limit, which runs until
the next step, or until the protected page after the last one. Doing a step
again restarts its time.

Steps belong to the login session or to the token's user. Without a login or
token step, coreX follows the client IP address (the `/64` network for IPv6).
Users behind one address then share their progress, so do not use such a rule
to protect personal data.

A step may be on another backend than the protected page, but not on a listener
outside the rule. When you change the steps of a rule, users start over.

### Examples

A PHP app with server-side sessions, where users may only open their own
invoices:

- Login `POST /login.php`, username field `user`, session cookie `PHPSESSID`.
- Rule of type "ID must match the login username", path `/invoice.php`, ID to
  check: query field `user`.

The same app, for orders that only have a number:

- Rule of type "Limited number of IDs per user", path `/order.php`, ID to
  check: query field `id`, users recognized by login, 100 different IDs and 20
  refused ones in one hour, text on a refusal page `Access denied`.

Customer data only within 15 minutes of a login and a one-time code:

- Rule of type "Steps must come first", path `/customers/*`, step 1: login,
  30 minutes. Step 2: `POST /otp`, status `302`, 15 minutes.

An app that signs in at an identity provider, with a fresh sign-in for payouts:

- Rule of type "Steps must come first", path `/payouts`, step 1: token age,
  `auth_time`, 10 minutes.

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

coreX cannot know about logins from before the configuration was applied. Leave
rules that use logins on Log for as long as the app keeps users signed in.
Otherwise, everyone who is already signed in is blocked.

For limits, watch **Recent hits** for at least a week, including busy days such
as the end of a month, and set the limits above what your users normally need.

In log mode, identical hits (same rule, user and ID) within a minute are
stored once; **+N similar** shows how many were left out before that entry.
Whatever the action, a user who is over a limit is stored once per time window,
and a banned user once per minute, by each policy agent that sees them.
Events are kept for 30 days.

## In security rules and risk scoring

| Field | Value |
| --- | --- |
| `bola.flagged` | True when the request breaks a rule that checks IDs |
| `bola.distinct_objects` | How many different IDs the user has asked for. If several rules with such a limit cover the request, the highest count. It stops at one more than the limit. |
| `sequence.violated` | True when a required step is missing or too long ago |

Rules on Log set these fields too. You can therefore leave a rule on Log and add
its result to the risk score, for example 40 points for `bola.flagged`.

## Rate limits per user

Rate limits and rate-based WAF rules can count by **Logged-in user**. This uses
the same logins, so a user with several sessions or addresses has one counter.
Requests without a login are counted by source IP.

## What is stored

Logins, steps and counts are kept in Valkey, where all policy agents share them.
Every entry expires. Session cookies are stored only as hashes, and usernames are
encrypted with a key that is derived from the cookie. Hashes of usernames,
addresses and record IDs use a key that comes from the `SECRET_KEY` of coreX and
is not in Valkey, so a copy of Valkey cannot be searched for known names either.
Changing `SECRET_KEY` ends bans and starts per-user counts over. Events in coreX
do show the username, for example `login:alice`, and the requested ID.

At most 200 logins per user are kept, the newest ones.

A limit needs memory in Valkey for every user who is active within its time
window. Measured with 100,000 users: 20 MB when each asks for 10 different IDs,
and 100 MB for 100. Sets of more than 512 IDs take far more room, about 4 GB for
100,000 users with 1,000 IDs each, so keep the limit at 500 or below if you have
many users. No more than one ID over the limit is stored.

### When Valkey is down

Each agent also remembers the logins, steps and IDs it has seen itself, and adds
them to Valkey when it is back. A login or step that it has not seen itself
cannot be looked up. **When Valkey does not answer** then decides: let the
request through (the default) or treat it as a violation. A request waits at
most about 10 ms for Valkey.

Limits keep working, but each agent counts only what it sees itself. IDs counted
in the meantime are added to the shared count with the user's next requests to
the same agent.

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
A login with a username field has the same effect on its listeners.

Listeners in scope of a login, of a rule with request steps or of a limit on
refused IDs hold each response until the agent has seen it, as they already do
for the WAF. The login or refusal is therefore on record before the client can
send its next request. Two side effects matter for downloads: a `Range` request
gets the whole file, so interrupted downloads and video seeking start over, and
the response starts a little later. Responses that declare more than 1 MB start
without delay. Streamed responses, such as server-sent events, are not affected.

## API

| Endpoint | Purpose |
| --- | --- |
| `GET`, `POST /api/v1/business-logic/rules` | List and create rules |
| `PUT`, `DELETE /api/v1/business-logic/rules/{id}` | Replace and delete a rule. `PUT` needs every field. |
| `GET`, `POST /api/v1/business-logic/logins` | List and create logins |
| `PUT`, `DELETE /api/v1/business-logic/logins/{id}` | Replace and delete a login. Refused with `409` while a rule depends on it. |
| `GET /api/v1/business-logic/events` | Hits, newest first. Filters: `rule_id`, `identity`, `unique_id`, `action`, `since`, `limit` |

The same operations are available as MCP tools, for example
`list_business_logic_rules`.
