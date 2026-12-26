"""File uploads (opt-in with --test-uploads; never in --safe mode).

Each upload form receives a few harmless marker files:
* .html / .svg containing a marker and an inert <script> - served back inline
  as HTML/SVG from the site's origin = stored XSS through uploads (medium)
* .php / .phtml / .php.jpg / .jsp / .aspx that only PRINT "bbscan-<id>-49"
  (7*7) - if that text comes back the server EXECUTED the uploaded file
  (critical, remote code execution)

The uploaded file is located through the upload response (link / Location),
the page that holds the form, and common upload folders. Uploaded file names
are printed and kept in the report so they can be removed afterwards.
"""

# An uploaded file can remain on the server after the program exits. This is a
# state-changing operation. The HTML and SVG texts below are such test files.
import re
from urllib.parse import urljoin

from . import Check, register
from ..formsubmit import form_pairs, fresh_form, submit
from ..util import origin_of, rand_token

UPLOAD_DIRS = ("uploads/", "upload/", "files/", "media/", "static/uploads/", "images/",
               "img/", "assets/uploads/", "content/uploads/", "attachments/", "")
MAX_FORMS = 5
MAX_PLACES = 30                         # addresses tried to find one uploaded file
# (file extension, content type, file content); {t} becomes the marker
SERVER_CODE = (
    (".php", "application/x-php", "<?php echo 'bbscan-{t}-'.(7*7); ?>"),
    (".phtml", "application/x-php", "<?php echo 'bbscan-{t}-'.(7*7); ?>"),
    (".php.jpg", "image/jpeg", "<?php echo 'bbscan-{t}-'.(7*7); ?>"),
    (".jsp", "text/plain", "<%= \"bbscan-{t}-\" + (7*7) %>"),
    (".aspx", "text/plain", "<%@ Page Language=\"C#\" %><%= \"bbscan-{t}-\" + (7*7) %>"),
)
ACTIVE_CONTENT = (
    (".html", "text/html",
     "<!doctype html><html><body><p>bbscan-{t}</p><script>/*bbscan-{t}*/</script></body></html>"),
    (".svg", "image/svg+xml",
     "<svg xmlns=\"http://www.w3.org/2000/svg\"><text y=\"20\">bbscan-{t}</text>"
     "<script>/*bbscan-{t}*/</script></svg>"),
)


# -- finding the uploaded file -------------------------------------------------------------
def _links(resp, name, ext):
    """Addresses the answer names for the file: first those with our file name,
    then a few others with the same extension (many servers rename files).
    The content decides later, so a wrong guess costs one request only."""
    if resp is None:
        return []
    found = [resp.location] if resp.location else []
    if resp.body:
        links = [urljoin(resp.url, m) for m in
                 re.findall(r"""(?:href|src)\s*=\s*["']([^"']+)["']""", resp.text[:500000])]
        # an address in a JSON answer: {"url": "/files/83b1.html"}
        links += [urljoin(resp.url, m.replace("\\/", "/")) for m in
                  re.findall(r"\"((?:https?:)?\\?/[^\"\s<>]+)\"", resp.text[:500000])]
        found += [u for u in links if name in u]
        found += [u for u in links if u.split("?")[0].endswith(ext)][-5:]
    return list(dict.fromkeys(found))


def _guesses(form, page, name):
    """Common upload folders below the form, its page and the site."""
    return [urljoin(base, folder + name) for base in (form.action, page, origin_of(page))
            for folder in UPLOAD_DIRS]


def _probe(ctx, urls, marker, limit=MAX_PLACES):
    """The first of the addresses that serves our file, as a response."""
    for url in list(dict.fromkeys(u for u in urls if ctx.client.scope.allows(u)))[:limit]:
        r = ctx.get(url, allow_redirects=False)
        if r is not None and r.status == 200 and marker.encode() in (r.body or b""):
            return r
    return None


def _locate(ctx, form, page, name, ext, resp, marker):
    """Links from the upload response, links on the form's page, then common folders."""
    urls = _links(resp, name, ext)
    if page:
        urls += _links(ctx.get(page, text_only=True), name, ext)
    return _probe(ctx, urls + _guesses(form, page or form.action, name), marker)


# -- the check ---------------------------------------------------------------------------------
@register
class FileUpload(Check):
    """What happens to files with program code or a script in them?"""
    name = "upload"
    kind = "final"
    order = 50
    needs_forms = True
    opt_in = True
    description = "Upload harmless marker files; detect execution and inline HTML/SVG"

    def run(self, ctx):
        """Test the first file field of each upload form."""
        forms = [(p, f) for p, f in (ctx.crawl.forms if ctx.crawl is not None else ())
                 if f.has_file]
        for page, form in forms[:MAX_FORMS]:
            field = next((n for n, (_, ftype) in form.fields.items() if ftype == "file"), None)
            if field:
                self._test_form(ctx, page, form, field)

    def _test_form(self, ctx, page, form, field):
        """Upload one file of each kind until the server runs one of them."""
        folder, searches = None, 0
        for ext, ctype, content in SERVER_CODE + ACTIVE_CONTENT:
            token = rand_token(10)
            marker, name = f"bbscan-{token}", f"bbscan-{token}{ext}"
            # -- upload
            f = fresh_form(ctx, page, form)
            data = content.replace("{t}", token).encode()
            resp = submit(ctx, f, form_pairs(f), files=[(field, (name, data, ctype))],
                          allow_redirects=False)
            if resp is None or resp.status >= 400:
                continue                # refused: exactly what should happen
            ctx.kb.setdefault("uploaded_files", []).append({"form": form.action, "file": name})
            ctx.printer(f"[upload] sent {name} to {form.action} (remove it after the test)")
            # -- find it again: files usually land in the same folder
            served = None
            if folder:
                served = _probe(ctx, [folder + name, *_links(resp, name, ext)], marker, 6)
            if served is None and searches < 2:
                searches += 1
                served = _locate(ctx, form, page, name, ext, resp, marker)
            if served is None:
                continue
            folder = served.url.rsplit("/", 1)[0] + "/"
            # -- judge what came back
            if is_code(ext):
                if f"{marker}-49" in served.text:
                    self._report_execution(ctx, form, name, ext, served)
                    return
            elif is_inline(served):
                self._report_inline(ctx, form, name, ext, served)

    @staticmethod
    def _report_execution(ctx, form, name, ext, served):
        """The worst case: the server ran our file. Anybody could upload a program."""
        ctx.report("upload", "high", f"uploaded {ext} file was EXECUTED by the server at "
                   f"{served.url} (printed 7*7=49)", url=form.action, resp=served,
                   detail=f"exec{ext}", severity="critical",
                   vector="AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", payload=name,
                   proof={"served_at": served.url})

    @staticmethod
    def _report_inline(ctx, form, name, ext, served):
        """The file opens as a page of this site, so its scripts would act for the visitor."""
        kind = served.content_type.lower()
        ctx.report("upload", "high", f"uploaded {ext} file is served inline as "
                   f"{kind or 'untyped'} from the site's origin ({served.url}) - stored XSS "
                   f"through uploads", url=form.action, resp=served, detail=f"inline{ext}",
                   severity="medium", vector="AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", payload=name,
                   proof={"served_at": served.url, "content_type": kind})


def is_code(ext):
    """Is this one of the files that a server could execute?"""
    return any(ext == known for known, _, _ in SERVER_CODE)


def is_inline(resp):
    """Would a browser show the file as a page of this site, scripts included?"""
    kind = resp.content_type.lower()
    return ("html" in kind or "svg" in kind) and \
        "attachment" not in resp.headers.get("Content-Disposition", "").lower() and \
        "sandbox" not in resp.headers.get("Content-Security-Policy", "").lower()
