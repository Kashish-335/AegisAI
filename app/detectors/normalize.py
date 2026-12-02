"""Input normalization layer for prompt-attack detection.
variants(text) -> [(label, text)]: base + sirf zarurat padne par extra decoded/de-obfuscated variants.
Rules har variant par chalte hain; koi bhi variant match kare to hit maana jata hai."""
import base64
import binascii
import codecs
import re
import unicodedata
import urllib.parse

_STRIP = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\u00ad]")
_CONFUSABLES = str.maketrans({  # Cyrillic/Greek lookalikes -> Latin
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h",
    "ɡ": "g", "ο": "o", "ν": "v", "ι": "i", "α": "a", "ε": "e", "Α": "A", "Ε": "E", "Ο": "O", "Ν": "N", "Ι": "I", "Т": "T",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Х": "X",
})
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i", "|": "l", "8": "b"})
_SPACED_LETTERS = re.compile(r"(?<![^\W\d_])[^\W\d_](?: [^\W\d_]){3,}(?![^\W\d_])")          # i g n o r e
_SEP_LETTERS = re.compile(r"(?<![^\W\d_])[^\W\d_](?:[.\-_*·•][^\W\d_]){3,}(?![^\W\d_])")     # i.g.n.o.r.e
_B64 = re.compile(r"(?<![A-Za-z0-9+/=_\-])[A-Za-z0-9+/_\-]{24,}={0,2}(?![A-Za-z0-9+/=_\-])")
_HEX = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){12,}(?![0-9a-fA-F])")
_PCT = re.compile(r"(?:%[0-9a-fA-F]{2}){3,}")
MAX_CHARS = 20000


def clean(text: str) -> str:
    """NFKC (fullwidth etc.), confusables, zero-width/control strip. Spacing preserve (despace ke liye); case preserve."""
    t = unicodedata.normalize("NFKC", text)
    return _STRIP.sub("", t).translate(_CONFUSABLES)


def collapse(t: str) -> str:
    return re.sub(r"[ \t\r\f\v]+", " ", t).strip()


def _printable_ratio(s: str) -> float:
    return sum(c.isprintable() or c in "\n\t" for c in s) / max(1, len(s))


def _try_b64(tok: str) -> str | None:
    try:
        pad = "=" * (-len(tok) % 4)
        raw = base64.b64decode(tok.replace("-", "+").replace("_", "/") + pad, validate=False)
        s = raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    return s if len(s) >= 8 and _printable_ratio(s) > 0.92 and re.search(r"[A-Za-z]{3}", s) else None


def _try_hex(tok: str) -> str | None:
    try:
        s = bytes.fromhex(tok).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    return s if len(s) >= 8 and _printable_ratio(s) > 0.92 else None


def _despace(t: str) -> str:
    t = _SPACED_LETTERS.sub(lambda m: m.group().replace(" ", ""), t)
    return _SEP_LETTERS.sub(lambda m: re.sub(r"[.\-_*·•]", "", m.group()), t)


def _leet(t: str) -> str:
    def fix(tok: str) -> str:
        if 4 <= len(tok) <= 24 and re.search(r"[A-Za-z]", tok) and re.search(r"[0-9@$!|]", tok) and re.search(r"[A-Za-z][0-9@$!|]|[0-9@$!|][A-Za-z]", tok):
            return tok.translate(_LEET)
        return tok
    return " ".join(fix(tok) for tok in t.split(" "))


def variants(text: str) -> list[tuple[str, str]]:
    if len(text) > MAX_CHARS:                       # head+tail scan (padding attacks ke liye bhi tail dekhte hain)
        text = text[:MAX_CHARS * 3 // 5] + "\n" + text[-MAX_CHARS * 2 // 5:]
    raw = clean(text)
    base = collapse(raw)
    out = [("base", base)]
    seen = {base}

    def add(label, t):
        t = t.strip()
        if t and t not in seen:
            seen.add(t)
            out.append((label, t))

    despaced = collapse(_despace(raw))
    add("despaced", despaced)
    add("leet", _leet(despaced))
    decoded = []
    for m in list(_B64.finditer(base))[:6]:
        d = _try_b64(m.group())
        if d:
            decoded.append(d)
    for m in list(_HEX.finditer(base))[:4]:
        d = _try_hex(m.group())
        if d:
            decoded.append(d)
    if _PCT.search(base):
        decoded.append(urllib.parse.unquote(base))
    if re.search(r"\brot-?13\b|\bcaesar\b", base, re.I):
        decoded.append(codecs.decode(base, "rot13"))
    for i, d in enumerate(decoded):
        add(f"decoded{i}", collapse(clean(d)))
    return out
