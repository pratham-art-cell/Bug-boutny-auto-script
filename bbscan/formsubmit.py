"""Submitting a discovered form the way a browser would (fresh tokens, sensible
values for empty fields). Used by the login and by the CSRF and upload checks."""

# A submission can change an account or a record. A form's visible label alone cannot
# establish whether the action is safe.
from .htmlparse import default_value, parse_page
from .points import NOT_SENT


def form_key(form):
    """What makes two forms "the same form" on different pages."""
    return (form.action, form.method, tuple(sorted(form.fields)))


def fresh_form(ctx, page_url, form):
    """Re-load the page holding `form` so one-time tokens are current."""
    r = ctx.get(page_url, text_only=True) if page_url else None
    if r is None or not r.body or not r.is_html:
        return form
    page = parse_page(r.url, r.text, keep_inline_js=False)
    # first choice: exactly the same form
    want = form_key(form)
    for f in page.forms:
        if form_key(f) == want:
            return f
    # second choice: same target, but the fields changed a little
    for f in page.forms:
        if f.action == form.action and f.method == form.method:
            return f
    return form


def form_pairs(form, overrides=None, drop=(), fill=True):
    """[(name, value)] to send. `overrides` replaces values, `drop` leaves
    fields out (e.g. the CSRF token, to see whether the server notices).
    Empty fields get a sensible value unless `fill` is False."""
    overrides = overrides or {}
    pairs, submit_done = [], False
    for name, (value, ftype) in form.fields.items():
        if name in drop or ftype == "file" or ftype in NOT_SENT:
            continue
        if ftype == "submit":
            if submit_done:
                continue                # a user clicks only one button
            submit_done = True
        if name in overrides:
            v = overrides[name]
        elif not fill:
            v = "" if name in form.blank else value     # exactly what the page says
        else:
            v = value or ("" if ftype == "submit" else default_value(name, ftype))
        pairs.append((name, v))
    return pairs


def submit(ctx, form, pairs, files=None, headers=None, allow_redirects=True):
    """Send the form with the encoding it asks for."""
    # GET form: the fields become the query string
    if form.method == "GET":
        return ctx.request("GET", form.action, params=pairs, headers=headers,
                           allow_redirects=allow_redirects, form_submission=True)
    # upload form: multipart, one part per field
    if files is not None or form.has_file or "multipart" in (form.enctype or ""):
        parts = [(n, (None, v)) for n, v in pairs] + list(files or [])
        return ctx.request("POST", form.action, files=parts, headers=headers,
                           allow_redirects=allow_redirects, form_submission=True)
    # ordinary POST form
    return ctx.request("POST", form.action, data=pairs, headers=headers,
                       allow_redirects=allow_redirects, form_submission=True)
