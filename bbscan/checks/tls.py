"""Weak HTTPS.

* protocols: TLS 1.0 / 1.1 accepted (deprecated, RFC 8996)
* ciphers: NULL, anonymous, RC4, 3DES / no forward secrecy accepted
* certificate: not trusted (self-signed, unknown CA, wrong host name), expired
  or about to expire, RSA key under 2048 bits, MD5/SHA-1 signature
* plain HTTP: the http:// site does not redirect to https://, or a login form
  is served / submitted over plain HTTP

Handshakes count toward the request budget and speed limit and appear in the
request log. Skipped behind --proxy (the proxy terminates TLS).
"""

# TLS protects a connection in transit. A transport finding describes that connection
# and says nothing about a user's account permissions.
import socket
import ssl
import warnings
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from . import Check, register

# -- minimal DER / X.509 reading (no third-party package needed) ---------------------------
# A certificate is a tree of (type, length, value) blocks. The numbers are the official
# names ("OIDs") of algorithms and fields.
RSA_OID = "1.2.840.113549.1.1.1"
EC_OID = "1.2.840.10045.2.1"
CN_OID = "2.5.4.3"
EC_CURVES = {"1.2.840.10045.3.1.7": 256, "1.3.132.0.34": 384, "1.3.132.0.35": 521}
WEAK_SIGS = {"1.2.840.113549.1.1.4": "md5WithRSAEncryption",
             "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
             "1.2.840.10045.4.1": "ecdsa-with-SHA1", "1.2.840.10040.4.3": "dsa-with-sha1"}


def der_read(data, pos):
    """Header of the block at `pos`: (type, start of the value, end of the value)."""
    tag = data[pos]
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    return tag, pos, pos + length


def der_children(data, start, end):
    """The blocks between `start` and `end`, not those inside them."""
    out, pos = [], start
    while pos < end:
        tag, vs, ve = der_read(data, pos)
        out.append((tag, vs, ve))
        pos = ve
    return out


def oid_str(b):
    """An encoded OID as text: 1.2.840.113549.1.1.1"""
    parts = [b[0] // 40, b[0] % 40]
    val = 0
    for byte in b[1:]:
        val = (val << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(val)
            val = 0
    return ".".join(map(str, parts))


def der_time(tag, raw):
    """A certificate date as a datetime."""
    s = raw.decode("ascii")
    if tag == 0x17:                       # UTCTime YYMMDDHHMM[SS]Z
        year = int(s[:2])
        year += 2000 if year < 50 else 1900
        rest = s[2:]
    else:                                 # GeneralizedTime YYYYMMDDHHMM[SS]Z
        year, rest = int(s[:4]), s[4:]
    sec = int(rest[8:10]) if rest[8:10].isdigit() else 0
    return datetime(year, int(rest[0:2]), int(rest[2:4]), int(rest[4:6]), int(rest[6:8]), sec,
                    tzinfo=timezone.utc)


def _name_cn(data, start, end):
    """The common name (CN) inside an issuer or subject block."""
    for _, ss, se in der_children(data, start, end):          # SET
        for _, as_, ae in der_children(data, ss, se):         # SEQUENCE(oid, value)
            kids = der_children(data, as_, ae)
            if len(kids) == 2 and oid_str(data[kids[0][1]:kids[0][2]]) == CN_OID:
                return data[kids[1][1]:kids[1][2]].decode("utf-8", "replace")
    return None


def parse_cert(der):
    """Validity, key type/size, signature algorithm and names of a DER certificate."""
    # -- the outer structure: data to be signed, signature algorithm, signature
    _, cs, ce = der_read(der, 0)
    cert = der_children(der, cs, ce)
    tbs = der_children(der, cert[0][1], cert[0][2])
    i = 1 if tbs[0][0] == 0xA0 else 0
    issuer, validity, subject, spki = tbs[i + 2], tbs[i + 3], tbs[i + 4], tbs[i + 5]
    v = der_children(der, validity[1], validity[2])
    # -- the public key and its size
    spki_kids = der_children(der, spki[1], spki[2])
    alg = der_children(der, spki_kids[0][1], spki_kids[0][2])
    key_oid = oid_str(der[alg[0][1]:alg[0][2]])
    key_type, bits = key_oid, None
    if key_oid == RSA_OID:
        key_type = "RSA"
        inner = der[spki_kids[1][1] + 1: spki_kids[1][2]]      # skip the unused-bits byte
        _, rs, re_ = der_read(inner, 0)
        first = der_children(inner, rs, re_)[0]
        mod = inner[first[1]:first[2]].lstrip(b"\x00")
        bits = (len(mod) - 1) * 8 + mod[0].bit_length() if mod else 0
    elif key_oid == EC_OID:
        key_type = "EC"
        if len(alg) > 1 and alg[1][0] == 0x06:
            bits = EC_CURVES.get(oid_str(der[alg[1][1]:alg[1][2]]))
    # -- signature algorithm and names
    sig = der_children(der, cert[1][1], cert[1][2])
    issuer_cn = _name_cn(der, issuer[1], issuer[2])
    subject_cn = _name_cn(der, subject[1], subject[2])
    return {"not_before": der_time(v[0][0], der[v[0][1]:v[0][2]]),
            "not_after": der_time(v[1][0], der[v[1][1]:v[1][2]]),
            "key_type": key_type, "key_bits": bits,
            "sig_oid": oid_str(der[sig[0][1]:sig[0][2]]),
            "issuer_cn": issuer_cn, "subject_cn": subject_cn,
            "self_signed": der[issuer[1]:issuer[2]] == der[subject[1]:subject[2]]}


# -- handshakes ------------------------------------------------------------------------------
# Errors of our own OpenSSL, not of the server.
CLIENT_SIDE = ("NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE", "NO_CIPHER_MATCH",
               "No cipher can be selected", "UNSUPPORTED_PROTOCOL")


class Untestable(Exception):
    """This Python/OpenSSL build cannot offer what the test needs."""


def handshake(host, port, min_version=None, max_version=None, ciphers=None, verify=False,
              cafile=None, timeout=8.0):
    """One TLS handshake; returns (version, cipher, DER certificate) or None if
    the server refused. With verify=False the certificate is NOT checked: this
    is an audit probe that only completes the handshake to inspect what the
    server offers (no application data is sent); trust is tested separately
    with verify=True."""
    # -- what we offer to the server
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)     # old versions on purpose
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if verify:
            if cafile:
                ctx.load_verify_locations(cafile)
            else:
                ctx.load_default_certs()
        else:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            if min_version is not None:
                ctx.minimum_version = min_version
            if max_version is not None:
                ctx.maximum_version = max_version
            legacy = max_version is not None and max_version < ssl.TLSVersion.TLSv1_2
            if ciphers or legacy:
                # SECLEVEL=0 lets OpenSSL 3 *offer* legacy suites so we can see
                # whether the server accepts them
                ctx.set_ciphers((ciphers or "DEFAULT") + ":@SECLEVEL=0")
        except (ssl.SSLError, ValueError) as exc:
            raise Untestable(str(exc)) from exc
    # -- what the server makes of it
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                return ss.version(), ss.cipher(), ss.getpeercert(binary_form=True)
    except ssl.SSLCertVerificationError:
        raise
    except ssl.SSLError as exc:
        if any(s in str(exc) for s in CLIENT_SIDE) and "ALERT" not in str(exc):
            raise Untestable(str(exc)) from exc
        return None
    except OSError:
        return None


# (description, OpenSSL name of the group, severity)
WEAK_CIPHER_GROUPS = (
    ("NULL (no encryption)", "eNULL", "high"),
    ("anonymous (no authentication)", "aNULL", "high"),
    ("RC4", "RC4", "medium"),
    ("3DES (SWEET32)", "3DES", "low"),
    ("static RSA key exchange (no forward secrecy)", "kRSA", "low"),
)


# -- the checks ----------------------------------------------------------------------------------
@register
class TlsConfig(Check):
    """A few handshakes with different offers; no page is requested."""
    name = "tls"
    kind = "site"
    order = 60
    description = "Protocols, ciphers and certificate of the HTTPS service"

    def run(self, ctx, url):
        p = urlsplit(url)
        if p.scheme != "https":
            return
        if ctx.client.proxies:
            ctx.printer("[tls] skipped: TLS is terminated by the --proxy")
            return
        host, port = p.hostname, p.port or 443
        label = f"{host}:{port}"

        def shake(note, **kw):
            """One counted and logged handshake; None when it was not accepted."""
            ctx.client.account("TLS", f"tls://{label}", note=note)
            try:
                return handshake(host, port, cafile=ctx.opts.ca_bundle, **kw)
            except Untestable:
                return None

        base = shake("certificate")
        if base is None:
            return                      # no TLS service, or nothing we can talk to
        self._trust(ctx, url, host, label, shake)
        self._certificate(ctx, url, label, base[2])
        self._offers(ctx, url, label, shake)

    @staticmethod
    def _trust(ctx, url, host, label, shake):
        """Would a browser accept the certificate?"""
        try:
            shake("verified handshake", verify=True)
        except ssl.SSLCertVerificationError as exc:
            reason = getattr(exc, "verify_message", "") or str(exc)
            ctx.report("tls", "high", f"certificate is not trusted for {host}: {reason}",
                       url=url, detail=f"untrusted:{label}", severity="medium",
                       vector="AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N")

    @staticmethod
    def _certificate(ctx, url, label, der):
        """Dates, key size and signature of the certificate itself."""
        try:
            info = parse_cert(der)
        except (IndexError, ValueError, TypeError):
            return                      # an unusual certificate we cannot read
        now, until = datetime.now(timezone.utc), info["not_after"]
        if until < now:
            ctx.report("tls", "high", f"certificate expired on {until:%Y-%m-%d}", url=url,
                       detail=f"expired:{label}", severity="medium",
                       vector="AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N")
        elif until - now < timedelta(days=14):
            ctx.report("tls", "high", f"certificate expires soon ({until:%Y-%m-%d})", url=url,
                       detail=f"expires-soon:{label}", severity="low")
        bits = info["key_bits"]
        if info["key_type"] == "RSA" and bits and bits < 2048:
            ctx.report("tls", "high", f"certificate RSA key is only {bits} bits", url=url,
                       detail=f"small-key:{label}", severity="medium")
        weak = WEAK_SIGS.get(info["sig_oid"])
        if weak:
            ctx.report("tls", "high", f"certificate is signed with {weak}", url=url,
                       detail=f"weak-sig:{label}", severity="medium")

    @staticmethod
    def _offers(ctx, url, label, shake):
        """Offer old protocols and weak ciphers one at a time: which are accepted?"""
        v10, v11, v12 = (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1, ssl.TLSVersion.TLSv1_2)
        offers = [(f"proto:{name}", f"{name} (deprecated by RFC 8996)", "medium",
                   {"min_version": ver, "max_version": ver})
                  for ver, name in ((v10, "TLS 1.0"), (v11, "TLS 1.1"))]
        # weak ciphers only exist up to TLS 1.2
        offers += [(f"cipher:{group}", f"{what} cipher", severity,
                    {"min_version": v10, "max_version": v12, "ciphers": group})
                   for what, group, severity in WEAK_CIPHER_GROUPS]
        answers = ctx.map(lambda offer: shake(f"offer {offer[0]} only", **offer[3]), offers)
        for (detail, what, severity, _), answer in zip(offers, answers):
            if answer is not None:
                name = f" {answer[1][0]}" if detail.startswith("cipher") and answer[1] else ""
                ctx.report("tls", "high", f"server accepts {what}{name}", url=url,
                           detail=f"{detail}:{label}", severity=severity)


@register
class PlainHttp(Check):
    """Can somebody on the same network read the traffic?"""
    name = "plain-http"
    kind = "site"
    order = 61
    after_crawl = True
    description = "http:// does not redirect to https://; login forms over plain HTTP"

    def run(self, ctx, url):
        p = urlsplit(url)
        # -- the plain-HTTP twin of an https site, on port 80. Without the session:
        #    a cookie must not travel unencrypted because of this test.
        if p.scheme == "https" and url == ctx.opts.target:
            http_url = f"http://{p.hostname}/"
            r = ctx.request("GET", http_url, anonymous=True, allow_redirects=False,
                            text_only=True)
            if r is not None and r.status == 200 and r.body:
                ctx.report("tls", "high", f"{http_url} serves the site over plain HTTP instead "
                           f"of redirecting to HTTPS", url=http_url, resp=r,
                           detail="no-https-redirect", severity="low")
        # -- the first password form that is not encrypted
        for page, form in ctx.crawl.forms if ctx.crawl is not None else ():
            where = next((u for u in (page, form.action or "") if u.startswith("http://")), None)
            if form.has_password and where:
                ctx.report("tls", "high", f"password form is served or submitted over plain "
                           f"HTTP ({where})", url=where, detail=f"cleartext-login:{where}",
                           severity="medium", vector="AV:A/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N")
                break
