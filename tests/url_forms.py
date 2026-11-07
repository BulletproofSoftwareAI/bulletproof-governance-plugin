"""URL forms shared by the credential-URL tests of every client.

Each copy of the userinfo rule (governance/lib/security/security_config.py,
scripts/create_security_collections.py, guards/telegram_approval.py,
scripts/vendor/notify_shim.py, scripts/vendor/completion_claim_gate.py) is tested over the
same forms, so that a change to one copy (a dropped delimiter, a case-sensitive match, a
userinfo that ends at the first delimiter) fails a test.

credentialed(host): URLs whose authority carries a password (PW); PW must reach no proxy,
log, exception, output, verdict file or notifier body.
not_credentialed(host): URLs with an '@' (or a percent-encoded one) outside the authority;
they are not refused, and a client sends them as configured.
nfkc_sweep(host): generated. Every non-ASCII code point whose NFKC form holds '/', '?', '#',
'@', '\\', ':' or '%', in four places around the userinfo; all are refused.
non_ascii_outside(host): non-ASCII text only after the authority; not refused.
non_ascii_authority(host): no userinfo, but a non-ASCII authority (an IDN host); refused.
"""
import unicodedata

PW = "Zq7pwTOKEN-not-a-secret"

# Every code point (outside ASCII and the surrogates) whose NFKC form holds a URL delimiter.
NFKC_SPECIALS = tuple(
    c for c in range(0x80, 0x110000)
    if not 0xD800 <= c <= 0xDFFF and unicodedata.decomposition(chr(c))
    and any(d in unicodedata.normalize("NFKC", chr(c)) for d in "/?#@\\:%"))


def credentialed(host, path="/p", pw=PW):
    """{name: url}. host is "name:port"; every url carries pw in its userinfo."""
    p, h = pw, host
    return {
        "at": "http://u:%s@%s%s" % (p, h, path),
        "at-https": "https://u:%s@%s%s" % (p, h, path),
        "pct40": "http://u:%s%%40%s%s" % (p, h, path),
        "pct-fullwidth-upper": "http://u:%s%%EF%%BC%%A0%s%s" % (p, h, path),
        "pct-fullwidth-lower": "http://u:%s%%ef%%bc%%a0%s%s" % (p, h, path),
        "pct-small-upper": "http://u:%s%%EF%%B9%%AB%s%s" % (p, h, path),
        "pct-small-lower": "http://u:%s%%ef%%b9%%ab%s%s" % (p, h, path),
        "pct-small-mixed": "http://u:%s%%Ef%%b9%%aB%s%s" % (p, h, path),
        "nfkc-fullwidth-at": "http://u:%s＠%s%s" % (p, h, path),
        "nfkc-small-at": "http://u:%s﹫%s%s" % (p, h, path),
        "nfkc-fullwidth-pct40": "http://u:%s％４０%s%s" % (p, h, path),
        "at-inside-pw": "http://u:example@%s@%s%s" % (p, h, path),
        "pct40-inside-pw": "http://u:example%%40%s@%s%s" % (p, h, path),
        "double-at": "http://u:%s@@%s%s" % (p, h, path),
        "at-in-path-too": "http://u:%s@%s%s@x" % (p, h, path),
        "slash-in-pw": "http://u:example/%s@%s%s" % (p, h, path),
        "query-in-pw": "http://u:example?%s@%s%s" % (p, h, path),
        "hash-in-pw": "http://u:example#%s@%s%s" % (p, h, path),
        "colon-in-pw": "http://u:example:%s@%s%s" % (p, h, path),
        "tab-before-at": "http://u:%s\t@%s%s" % (p, h, path),
        "user-only": "http://%s@%s%s" % (p, h, path),
        "empty-user": "http://:%s@%s%s" % (p, h, path),
        "upper-scheme": "HTTP://u:%s@%s%s" % (p, h, path),
        "mixed-https": "hTTpS://u:%s@%s%s" % (p, h, path),
        "leading-space": " http://u:%s@%s%s" % (p, h, path),
        "single-slash": "http:/u:%s@%s%s" % (p, h, path),
        "no-scheme": "u:%s@%s%s" % (p, h, path),
        "no-scheme-slash-in-pw": "u:example/%s@%s%s" % (p, h, path),
        "ipv6-host": "http://u:%s@[::1]:9%s" % (p, path),
        # A compatibility character that NFKC turns into '/', '#' or '?' (an authority end
        # only in the NFKC form), or into '@' after a password cut short by a raw '/'.
        "nfkc-solidus-in-user": "http://u\uff0f:%s@%s%s" % (p, h, path),
        "nfkc-numsign-in-user": "http://u\uff03:%s@%s%s" % (p, h, path),
        "nfkc-small-qmark-in-user": "http://u\ufe16:%s@%s%s" % (p, h, path),
        "nfkc-solidus-pw-start": "http://u:\uff0f%s@%s%s" % (p, h, path),
        "nfkc-digits-solidus-pw": "http://u:12\uff0f%s@%s%s" % (p, h, path),
        "nfkc-care-of-in-user": "http://u\u2105:%s@%s%s" % (p, h, path),
        "nfkc-solidus-in-user-https": "https://u\uff0f:%s@%s%s" % (p, h, path),
        "nfkc-at-after-cut-pw": "http://u:example/%s\uff20%s%s" % (p, h, path),
        # urllib drops tab, CR and LF before it splits a URL.
        "tab-in-slashes": "http:/\t/u:%s@%s%s" % (p, h, path),
        "newline-in-scheme": "ht\ntp://u:%s@%s%s" % (p, h, path),
        "backslash-in-pw": "http://u:example\\%s@%s%s" % (p, h, path),
    }


def nfkc_sweep(host, path="/p", pw=PW):
    """{name: url} for every NFKC_SPECIALS code point c: in the user part, at the start of
    the password, in place of the '@', and at the start of the host after the userinfo."""
    out = {}
    for c in NFKC_SPECIALS:
        ch, tag = chr(c), "U+%04X" % c
        out[tag + " in-user"] = "http://u%s:%s@%s%s" % (ch, pw, host, path)
        out[tag + " pw-start"] = "http://u:%s%s@%s%s" % (ch, pw, host, path)
        out[tag + " as-at"] = "http://u:%s%s%s%s" % (pw, ch, host, path)
        out[tag + " host-start"] = "http://u:%s@%s%s%s" % (pw, ch, host, path)
    return out


def non_ascii_outside(host, path="/hook"):
    """{name: url}: non-ASCII text only after the authority; no userinfo in either reading."""
    h = host
    return {
        "non-ascii-in-path": "http://%s%s/caf\u00e9" % (h, path),
        "nfkc-at-in-path": "http://%s%s/a\uff20b" % (h, path),
        "nfkc-solidus-in-query": "http://%s%s?q=a\uff0fb" % (h, path),
    }


def non_ascii_authority(path="/hook"):
    """{name: url}: no userinfo, but a non-ASCII character in the authority (refused)."""
    return {
        "idn-host": "http://b\u00fccher.example%s" % path,
        "nfkc-solidus-in-host": "http://h\uff0fx.example%s" % path,
    }


def not_credentialed(host, path="/hook"):
    """{name: url}. No userinfo; an '@' (or %40) appears only in the path, query or fragment."""
    h = host
    return {
        "at-in-path": "http://%s%s/team@example.test/x" % (h, path),
        "at-in-query": "http://%s%s?to=ops@example.com" % (h, path),
        "pct40-in-path": "http://%s%s/a%%40b" % (h, path),
        "pct-small-in-query": "http://%s%s?to=ops%%EF%%B9%%ABexample.com" % (h, path),
        "at-in-fragment": "http://%s%s#ops@example.com" % (h, path),
        "at-after-query": "http://%s?to=ops@example.com" % h,
    }
