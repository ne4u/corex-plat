# Business-logic rules

Business-logic rules stop a signed-in user from opening someone else's
records by changing an ID, for example `/invoice.php?user=1002` sent by user
1001. This is broken object-level authorization (BOLA, also called IDOR). A
WAF signature cannot see it, because the request itself is well formed. The
rules also stop users who collect records in bulk, try out IDs or open records
that the app never offered them.

Rules live under **Business Logic** and work on every HTTP listener, for JSON
APIs and for classic web apps served over FastCGI/PHP. They do not need API
Armor schemas or discovery, but discovery can
[suggest pages to protect](#finding-pages-to-protect). There are five types:

| Type | The request passes when | coreX knows the user from |
| --- | --- | --- |
| ID must match a JWT claim | the ID equals a claim | a verified JWT |
| ID must match the login username | the ID equals the name typed at login | the app's login form and session cookie |
| Limited number of IDs per user | the user has asked for no more different IDs than allowed, and has not been refused too many | either of these |
| ID must have been shown to the user | a page of the app has shown this user the ID, in a link, a form or a redirect | the app's login form and session cookie |
| Steps must come first | the listed steps were done before, in order and in time | either of these, or the client IP address |

The first two need an ID that belongs to a user, such as a username or a
customer number that is also in the token. Often a record only has a number of
its own, for example `/order.php?id=5012`, and coreX cannot know whose it is.
Two types work without an owner. Limiting the number of IDs per user stops scans,
in any kind of app. Requiring that the ID was shown to the user notices the first
changed number, in apps that build their HTML pages on the server.

The page has four tabs:

| Tab | Shows |
| --- | --- |
| Rules | The rules, where they apply, and what is wrong with them |
| Logins | The login forms of your apps, and the rules that use them |
| Pages without a rule | [Suggestions](#finding-pages-to-protect) from API Discovery |
| Recent hits | The requests that broke a rule, by rule, action and user |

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

Describe the app's login form once, under **Logins**, or with **Add login** while you
write a rule. coreX then watches it and remembers which user each session cookie
belongs to. While a rule uses a login, it cannot be deleted, and it cannot be turned off
as long as the rule is on.

| Field | Meaning |
| --- | --- |
| Path, Methods, Only when | The request that logs in, for example `POST /login.php`. |
| Username field | The form, JSON or query field with the user's name. Without it, coreX knows that a session is logged in, but not as whom. That is enough for a login step, not for comparing IDs. |
| Session cookie | For example `PHPSESSID`. |
| Status of a successful login | `302, 303` by default. For a JSON API it is often `200`. |
| Redirect after a successful login | A redirect back to the login page counts as a failure. Fill this in only if a failed login redirects somewhere else, or a successful one returns to the login page. |
| Remember a login for | One day by default, counted from the last request a rule checked. Use at least the time the app keeps users signed in. |

**App** fills in what is usual for a known app. Compare it with your own login
form, because many installations change these settings. For all of them, the
status of a successful login is 302 or 303.

| App | Path | Username field | Session cookie |
| --- | --- | --- | --- |
| ASP.NET Core Identity | `/Identity/Account/Login` | `Input.Email` | `.AspNetCore.Identity.Application` |
| Django | `/accounts/login` | `username` | `sessionid` |
| Drupal | `/user/login` | `name` | `SSESS` and a hash, or `SESS` and a hash without HTTPS |
| Laravel | `/login` | `email` | the app's name and `_session` or `-session`, for example `laravel_session` |
| PHP | `/login.php` | `username` | `PHPSESSID` |
| Ruby on Rails with Devise | `/users/sign_in` | `user[email]` | `_`, the app's name and `_session` |
| Symfony | `/login` | `_username` | `PHPSESSID` |
| WordPress | `/wp-login.php` | `log` | `wordpress_logged_in_` and a hash |

Where the name of the cookie depends on the installation, copy it from the
cookies in your browser after you have logged in.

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
request steps, to refusals and to pages that show IDs.

## Finding pages to protect

**Pages without a rule** lists pages and API calls that take an ID no rule looks
at, the busiest first. **Add rule** opens a new rule for one of them: a limit on
the number of IDs per user, on Log. Change its type if another one fits better.

The list comes from **API Discovery**, which is off by default. Turn it on under
**API Armor**. With the scope **API Armor traffic only** it sees only the listeners
and backends that API Armor checks. For other apps, choose **All HTTP listeners**.

A page is listed once it has had 10 successful requests (status 2xx or 3xx), as long
as it was used within the last 30 days. An ID can be:

- a number, UUID or hash in the path, such as `/orders/5012`, or a part of the path
  that has had many different values;
- a query field with such values, or with a number behind a few letters, such as
  `INV-5012`. It must have had at least 5 different values. Fields that usually
  hold something else, such as `page`, `limit` or `year`, are left out.

If one script serves several pages, as in `index.php?page=invoice&id=5012`, each page
is listed on its own. coreX recognizes such scripts by fields such as `page`,
`action` or `route`. For each script and method, it remembers up to 256 pages and
fields. When there are more, those with the fewest different values go first, then
those that have not been used for longest.

Discovery stores the names of these fields and the words that pick the page, but not
the IDs. It does not look for IDs in forms and JSON bodies. Not every page in the
list needs a rule: a product page is meant for everyone.

## Writing a rule

| Field | Meaning |
| --- | --- |
| Rule type | See the table above. |
| Path | The endpoint, without the query string. `:name` is one variable segment; `*` at the end matches everything below. If you paste an address from the browser, coreX keeps the path and asks what the fields behind it are for. |
| Methods | None selected means all except `OPTIONS`. `GET` includes `HEAD`. |
| Only when | Fields that must have a given value, for apps that route by parameter (`index.php?page=invoice`). |
| ID to check | Where the ID is. If the request has several, each must match. |
| Logins | The logins that count. |
| Listeners, Backends | Where the rule applies. **All** includes those that you add later. If you choose both, both must match. |
| JWT claim | `sub`, a custom claim such as `user_id`, or a nested one such as `org.id`. If the claim is a list, any entry may match. |
| When there is no verified claim, or the user is not logged in | A violation by default. If you skip the check instead, leaving out the token or cookie is enough to get past the rule. A login that showed no clear username is always a violation. |
| Ignore upper and lower case | Off by default. Many apps accept any spelling at login, so a user who types `Alice` would be refused, or even banned, when asking for the records of `alice`. Turn it on for such apps. Leave it off if the app treats the two as different users: otherwise someone could register `Alice` to read the records of `alice`. |
| Values that are always allowed | Aliases such as `me` or `self`. |
| Exempt requests | A security-rule expression, such as `auth.claim["role"] = "support"`. Response, `risk.*`, `bola.*` and `sequence.*` fields are not available. |
| Action | Log, Challenge (CAPTCHA) or Block. Only Block protects the record: see below. |
| When Valkey does not answer | See [When Valkey is down](#when-valkey-is-down). |
| Ban the user for | Optional, for blocking rules that check IDs. A user who asked for someone else's record, for too many or for one never shown is kept away from everything the rule's listeners and backends serve, in every session, until the time is up. |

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

#### Suggested limits

coreX notes how many different IDs users ask for in a time window, and how many of
them are refused. Open the rule again to see it below each limit: the number that
99% of the time windows stayed at or below in the last four weeks, and a button
with a limit that leaves room above it, about twice as high.

- One time window of one user counts once. For refused IDs, only windows with at
  least one refusal count.
- A suggestion needs 100 time windows.
- There is none while more than 1% of the windows go over the limit, because coreX
  stops counting there. If that was normal use, raise the limit first.
- What was noted belongs to the settings that were saved. After a change to a limit,
  the time window, the path or anything else that decides what counts, it starts over.
  Name, action, status code and ban make no difference. Time windows that were open
  at the time of the change are left out.

A suggestion shows what was usual, not what was legitimate. If someone was already
collecting records in many windows, that is part of it. Compare it with
**Recent hits**.

Support staff may open hundreds of records a day. Give them a higher limit in a
rule of their own, and exempt them from the general one.

### IDs that were shown to the user

Classic web apps put the IDs a user may open into their pages: a list of orders
links to `/order.php?id=5012`, a form has the ID in a hidden field. A rule of type
**ID must have been shown to the user** remembers them for each user and reports a
request for any other ID at its path.

coreX learns an ID when the app sends the user one of these, with the path of the
rule, all fields listed under **Only when** and the ID field:

- a link in an HTML page. That includes the addresses of frames and images, URLs
  in `onclick` and `data-` attributes, and `<meta http-equiv="refresh">`;
- a form, with its hidden fields, options and buttons;
- a redirect, for example to an order that was just created.

| Field | Meaning |
| --- | --- |
| Logins | Requests without a login are not checked, so make sure that the app itself requires sign-in there. |
| Remember a shown ID for | One minute to one day; one day by default. Counted from the last page that showed the ID, or the last request for it. coreX may remember an ID up to three times as long. |

Some legitimate requests break such a rule:

- IDs that a user types in, has bookmarked, or opens from an email.
- Links that scripts put together, for example from JSON that the page loads. Do
  not use this type for single-page apps.
- Pages over 1 MB. coreX does not read those.

An ID counts as shown wherever it comes from, so mind these ways around the rule:

- A page that accepts any ID and links to the same record elsewhere passes the ID
  on. If `/customer.php?id=7` links to `/invoice.php?id=7`, protect both.
- Text that users write for each other may contain links, for example comments.
  Whoever reads a comment has been shown the links in it, and that includes its
  author.

A link that the request itself brought along does not count, even if the page
repeats it. Otherwise `/login.php?next=/invoice.php?id=1002` would be enough to get
to invoice 1002. This also means that a user who follows such a link from an email
and then logs in breaks the rule. In the same way, a page does not count as showing
the record that was requested: `/invoice.php?id=1002` may link to itself, for
example for printing, but that says nothing about who may open it.

coreX did not see the pages that were open when the rule was applied. Users who
were signed in at that time are checked from their next login, or once the time in
**Remember a shown ID for** has passed. **To test a new rule, log in again first.**
The same happens after a change to the path, the conditions, the IDs, the logins or
the listeners of the rule, after a change of `SECRET_KEY`, and if Valkey loses its
data.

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

The same app, for invoices that users open from a list:

- Rule of type "ID must have been shown to the user", path `/invoice.php`, ID to
  check: query, form or cookie field `id`.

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
as the end of a month, and set the limits above what your users normally need. The
rule then [suggests a limit](#suggested-limits).
For IDs that must have been shown, look for hits from normal use, such as links in
emails. If they are too common to block, leave the rule on Log and add
`bola.flagged` to the risk score.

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

Rate limits, and WAF policies that stop clients after too many hits, can count by **Logged-in user**. This uses
the same logins, so a user with several sessions or addresses has one counter.
Requests without a login are counted by source IP.

## What is stored

Logins, steps, counts and shown IDs are kept in Valkey, where all policy agents
share them. Every entry expires. Session cookies are stored only as hashes, and
usernames are encrypted with a key that is derived from the cookie. Hashes of
usernames, addresses and record IDs use a key that comes from the `SECRET_KEY` of
coreX and is not in Valkey, so a copy of Valkey cannot be searched for known names
either.
Changing `SECRET_KEY` ends bans and starts per-user counts and lists of shown IDs
over. Events in coreX do show the username, for example `login:alice`, and the requested ID.

At most 200 logins per user are kept, the newest ones.

A limit needs memory in Valkey for every user who is active within its time
window. Measured with 100,000 users: 20 MB when each asks for 10 different IDs,
and 100 MB for 100. Sets of more than 512 IDs take far more room, about 4 GB for
100,000 users with 1,000 IDs each, so keep the limit at 500 or below if you have
many users. No more than one ID over the limit is stored.

For the suggested limits, Valkey also keeps how many time windows reached which
number, per rule and day, for 29 days. This holds no users and no IDs.

IDs that were shown to a user take about the same room per ID, in one or two sets
per user and rule. At most 10,000 are kept in each set, which takes about 0.4 MB.

### When Valkey is down

Each agent also remembers the logins, steps and IDs it has seen itself, and adds
them to Valkey when it is back. It cannot look up a login, a step or a shown ID
that only another agent has seen. **When Valkey does not answer** then decides:
let the request through (the default) or treat it as a violation. A request waits
at most about 10 ms for Valkey.

Limits keep working, but each agent counts only what it sees itself. IDs counted
in the meantime are added to the shared count with the user's next requests to
the same agent.

### When the policy agent is down

Nobody checks these rules then. A listener with a rule that challenges or blocks
answers 503, even if its WAF policy says **Let requests through while the policy
agent is down**. With rules that only log, that setting works as usual.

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
app takes larger uploads, serve them from a listener without these features, or
turn on **Let uploads over 1 MB through** in the listener's WAF policy. A policy
that only detects always lets them through. Larger uploads are then refused only
where one of these rules has to read the whole body. A security rule that skips
the WAF (**Skip rules + WAF**, **Skip all** or **Allow**) lets them pass as well,
for the requests that it matches.
A login with a username field and a rule for IDs that were shown have the same
effect on their listeners.

Listeners in scope of a login, of a rule with request steps, of a limit on refused
IDs or of a rule for IDs that were shown hold each response until the agent has
seen it, as they already do for the WAF. The login, refusal or shown ID is
therefore on record before the client can send its next request. Two side effects
matter for downloads: a `Range` request gets the whole file, so interrupted
downloads and video seeking start over, and the response starts a little later.
Responses that declare more than 1 MB start without delay. Streamed responses,
such as server-sent events, are not affected.

## API

| Endpoint | Purpose |
| --- | --- |
| `GET`, `POST /api/v1/business-logic/rules` | List and create rules |
| `PUT`, `DELETE /api/v1/business-logic/rules/{id}` | Replace and delete a rule. `PUT` needs every field. |
| `GET /api/v1/business-logic/rules/{id}/usage` | How many IDs users usually ask for, and suggested limits |
| `GET /api/v1/business-logic/pages` | Pages with an ID and no rule, from API Discovery |
| `GET`, `POST /api/v1/business-logic/logins` | List and create logins |
| `PUT`, `DELETE /api/v1/business-logic/logins/{id}` | Replace and delete a login. Refused with `409` while a rule depends on it. |
| `GET /api/v1/business-logic/events` | Hits, newest first. Filters: `rule_id`, `identity`, `unique_id`, `action`, `since`, `limit` |

The same operations are available as MCP tools, for example
`list_business_logic_rules`.
