"""Check framework and registry.

Built-in checks and user plugins use the same API, so a new check never
needs a change to the engine. A check is a class decorated with
``@register`` that sets:

    name         unique id (used by --checks / --skip-checks)
    kind         "point" - run(ctx, pt, st) per injection point
                 "site"  - run(ctx, origin) once per in-scope origin
                 "page"  - run(ctx, resp, page) on every crawled response (passive)
                 "final" - run(ctx) after active testing (sweeps, comparisons)
    order        run order within its kind (lower first)
    fast         also run in --fast mode
    timing       uses response timing (skipped with --no-time / --fast)
    needs_forms  submits state-changing requests (skipped in --safe mode)
    opt_in       only runs when named in --checks (or its flag is set)
    after_crawl  (site checks) run after discovery, with ctx.crawl available

Report with ``ctx.report(type, confidence, evidence, pt=..., resp=..., ...)``.
"""

# The registry holds Python objects. Loading a plugin runs its code with the current
# user's permissions, so plugin files need to be trusted.
import difflib
import importlib
import importlib.util
import os
import sys
from typing import Any

KINDS = ("point", "site", "page", "final")
REGISTRY: dict[str, "Check"] = {}          # name -> the one instance of each check


# -- the API of a check ------------------------------------------------------------
class Check:
    """Base class. The defaults describe a harmless, ordinary point check."""
    name = ""
    kind = "point"
    order = 100
    fast = False
    timing = False
    needs_forms = False
    opt_in = False
    after_crawl = False
    description = ""

    # The arguments depend on the kind (see the module docstring), so the base
    # class accepts any of them.
    def applies(self, *args: Any, **kwargs: Any) -> bool:
        """Point checks only: is this injection point worth testing?"""
        return True

    def run(self, *args: Any, **kwargs: Any) -> Any:
        """Every check has its own run(); the arguments depend on `kind` (see the module text)."""
        raise NotImplementedError(f"{type(self).__name__} has no run() method")


def register(cls):
    """Class decorator: validates the check and adds one instance of it."""
    if not cls.name:
        raise ValueError(f"{cls.__name__} needs a name")
    if cls.kind not in KINDS:
        raise ValueError(f"{cls.name}: bad kind {cls.kind!r}")
    REGISTRY[cls.name] = cls()
    return cls


# -- loading -----------------------------------------------------------------------
# Modules in this folder that register checks when they are imported.
_BUILTINS = ("compare", "xss", "injection", "passive", "ssrf_xxe", "stored_xss", "csrf",
             "tokens", "tls", "access", "upload", "websocket", "templates", "browser_checks")
_loaded = False


def load_builtins():
    """Import the built-in checks (once; later calls do nothing)."""
    global _loaded
    if _loaded:
        return
    for mod in _BUILTINS:
        importlib.import_module(f"{__name__}.{mod}")
    _loaded = True


def load_plugins(directories, printer=print):
    """Import every *.py in each directory; their @register calls add checks.
    Returns [(file name, [names of the added checks])]."""
    load_builtins()             # first, so that a plugin may replace a built-in check
    loaded = []
    for directory in directories or ():
        if not os.path.isdir(directory):
            raise ValueError(f"plugin directory not found: {directory}")
        for fname in sorted(os.listdir(directory)):
            if not fname.endswith(".py") or fname.startswith("_"):
                continue
            path = os.path.join(directory, fname)
            mod_name = f"bbscan_plugin_{os.path.splitext(fname)[0]}"
            spec = importlib.util.spec_from_file_location(mod_name, path)
            if spec is None or spec.loader is None:
                raise ValueError(f"plugin cannot be loaded: {path}")
            module = importlib.util.module_from_spec(spec)
            sys.modules[mod_name] = module
            before = dict(REGISTRY)
            try:
                spec.loader.exec_module(module)
            except Exception as exc:
                # name the file: a bare "invalid syntax" would not help anybody
                raise ValueError(f"plugin {path} failed to load: "
                                 f"{type(exc).__name__}: {exc}") from exc
            added = sorted(n for n, chk in REGISTRY.items() if before.get(n) is not chk)
            loaded.append((fname, added))
            printer(f"[plugins] {fname}: {', '.join(added) or 'no checks registered'}")
    return loaded


# -- choosing ----------------------------------------------------------------------
def resolve_names(names, option="--checks"):
    """Turn what the user typed into check names.

    A group name stands for all its members: "sqli" means sqli-boolean,
    sqli-error and sqli-time. Unknown names are an error, because a typing
    mistake would otherwise silently test nothing.
    """
    load_builtins()
    out = []
    for name in names or ():
        found = [name] if name in REGISTRY else \
            sorted(n for n in REGISTRY if n.startswith(name + "-"))
        if not found:
            known = {*REGISTRY, *(n.partition("-")[0] for n in REGISTRY)}
            near = difflib.get_close_matches(name, sorted(known), n=3, cutoff=0.5)
            hint = f" - did you mean {', '.join(near)}?" if near else ""
            raise ValueError(f"{option}: there is no check called {name!r}{hint} "
                             f"(--list-checks shows all names)")
        out += [n for n in found if n not in out]
    return out


def selected(kind, opts, after_crawl=None):
    """Checks of `kind` enabled for this run, in order."""
    load_builtins()
    only: set[str] = set(opts.checks or ())
    skip: set[str] = set(opts.skip_checks or ())
    out = []
    for chk in REGISTRY.values():
        if chk.kind != kind or chk.name in skip:
            continue
        if after_crawl is not None and chk.after_crawl != after_crawl:
            continue
        if only and chk.name == "baseline":
            out.append(chk)          # every point check needs the baseline
            continue
        if only and chk.name not in only:
            continue
        # opt-in checks need their name in --checks or their own flag
        enabled = getattr(opts, f"enable_{chk.name.replace('-', '_')}", False)
        if chk.opt_in and chk.name not in only and not enabled:
            continue
        if opts.fast and not chk.fast:
            continue
        if chk.timing and (opts.no_time or opts.fast):
            continue
        if chk.needs_forms and opts.safe:
            continue
        out.append(chk)
    return sorted(out, key=lambda c: (c.order, c.name))
