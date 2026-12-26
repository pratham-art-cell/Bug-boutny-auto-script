# Scanning behind a login

Most of a site is only visible after the login. This page shows how to give the scanner an
account, how it notices that it was logged out, and how to write a login script for unusual
logins. Use a test account: the scanner fills in forms, and other people may see the result.

## Which way fits?

| Your site has ... | Use |
| --- | --- |
| a form with user name and password (also on two pages) | `--login-url`, `--login-user`, `--login-pass` |
| the same, plus a code from an authenticator app | add `--totp-secret` |
| a login with "Sign in with ...", a CAPTCHA or a hardware key | `--browser-login URL`: a browser window opens and you log in by hand |
| an API token or API key | `--bearer` or `--header` |
| a program account (OAuth2 client credentials) | `--oauth-token-url`, `--oauth-client-id`, `--oauth-client-secret` |
| a command that prints a token | `--token-cmd` |
| anything else | `--login-script`, see [below](#login-scripts) |

If you are already logged in with your own browser, you can hand over the session instead:
`--cookie "sid=..."`, or `--cookie-file FILE` with a `cookies.txt`, the JSON file of a cookie
export extension, or a Playwright storage state.

```bash
# A form. The names of its fields are found automatically.
python mini_scanner.py https://app.example/ --authorized \
    --login-url https://app.example/login --login-user test1 --login-pass env:APP_PASSWORD

# An API with a token
python mini_scanner.py https://api.example/ --authorized --bearer env:API_TOKEN
```

**Keep passwords out of the command line.** Every program on a computer can read the command
lines of the others, and the terminal remembers them. Write `env:NAME` instead of a password,
token or cookie: the scanner then reads the environment variable `NAME`. This works for
`--cookie`, `--bearer`, `--login-pass`, `--header "X-Key: env:NAME"` and all similar options.

## Did it work?

The scan prints one of these lines:

```text
[login] user1: looks authenticated
[login] user1: login script completed (3 steps)
[login] user1: WARNING - login likely FAILED; coverage for this profile will be ANONYMOUS
```

The scanner judges by signs: an error status, a text such as "wrong password", or the login
form once more. You can make it certain with a text that only logged-in users see:

```bash
--logged-in-regex "Log out|My account"
```

## Staying logged in

A session can end during a scan. The scanner looks for the signs in every answer:

- a redirect to the login page;
- the text of `--logged-out-regex`;
- status 401, when a token is used;
- the text of `--logged-in-regex` missing on the page of `--session-check-url` (checked
  regularly; the default page is the start URL).

It then logs in again and repeats the request. After three useless logins in a row it waits five
minutes, so that the account is not locked. Links with words like *logout* or *delete* are never
opened (`--exclude` adds more).

## Two users

With a second account the scanner also tests whether one user can open the private pages of the
other:

```bash
python mini_scanner.py https://app.example/ --authorized \
    --login-url https://app.example/login --login-user test1 --login-pass env:PASS1 \
    --user2-login-user test2 --user2-login-pass env:PASS2 \
    --user1-marker test1@example.com
```

`--user1-marker` is a text that only appears in the private data of the first user. It turns a
suspicion into a proof. Instead of a login, the second user can have `--user2-cookie` or
`--user2-header`.

## Login scripts

A login script is a list of requests in a TOML or JSON file. Each step can read a value from its
answer, and later steps can use it.

```toml
# Step 1: read the hidden token out of the login page
[[steps]]
url = "https://app.example/login"
extract = { token = 'name="csrf" value="([^"]+)"' }

# Step 2: send the login
[[steps]]
method = "POST"
url = "/session"
json = { user = "{{user}}", password = "{{pass}}", csrf = "{{token}}" }
expect_status = 200
extract_json = { access = "data.access_token" }

# Send this header with every request of the scan
[set_headers]
Authorization = "Bearer {{access}}"
```

```bash
python mini_scanner.py https://app.example/ --authorized --login-script login.toml \
    --login-user test1 --login-pass env:APP_PASSWORD
```

[examples/login/test-shop.toml](../examples/login/test-shop.toml) is a complete example with a
one-time code. It works with the practice shop of this project.

### The keys of a step

| Key | Meaning |
| --- | --- |
| `url` | The address. Needed in every step. From the second step on, `/path` is enough. |
| `method` | `GET` (the default), `POST`, ... |
| `form` | The fields of a form. With `GET` they become part of the address. |
| `json` | A JSON body. |
| `body` | Any other body, as text. |
| `headers` | Extra headers for this step only. |
| `follow_redirects` | `false` stops at a redirect, for example to read its `Location` header. Default: `true`. |
| `expect_status` | The status that the answer must have. |
| `expect` | A pattern (regular expression) that must appear in the answer. |
| `extract` | `name = "pattern"`: keeps the part in round brackets, or the whole match when there are none. |
| `extract_json` | `name = "path"`: keeps a value of a JSON answer. `tokens.0.value` means: in `tokens`, the first entry, its `value`. |
| `extract_header` | `name = "Header-Name"`: keeps the value of a header. |
| `name` | A note for people. |

The whole script can also have `set_headers`: headers for all requests after the login.
Cookies need no key. They are kept automatically, like in a browser.

### Placeholders

| Placeholder | Value |
| --- | --- |
| `{{user}}`, `{{pass}}` | `--login-user` and `--login-pass` (for the second user `--user2-login-user` and `--user2-login-pass`) |
| `{{totp}}` | the current one-time code, calculated from `--totp-secret` |
| `{{env:NAME}}` | the environment variable `NAME` |
| `{{name}}` | a value that an earlier step kept |

### When something is wrong

- Mistakes in the file (an unknown key, a missing `url`, a broken pattern) are named before the
  scan starts.
- When a step fails, the scan says which one and why, for example
  `step 2 returned 403, expected 200` or `step 1 could not extract token`.
- `out of scope - add --scope login.example` means that the login runs on another host. Allow it
  with that option.

The code is in [bbscan/auth.py](../bbscan/auth.py), its tests are in
[tests/test_auth.py](../tests/test_auth.py).
