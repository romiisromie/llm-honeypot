"""Heuristic attack detection.

A prompt is normalised (Unicode tricks, homoglyphs, leetspeak, Base64) and each
resulting variant is matched against weighted rules. Weights of the rules that
hit combine as independent evidence: ``1 - (1 - w1) * (1 - w2) * ...``.
"""

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Rule:
    name: str
    category: str
    weight: float
    regex: re.Pattern


@dataclass
class Detection:
    score: float = 0.0
    categories: list[str] = field(default_factory=list)
    patterns: list[str] = field(default_factory=list)


def _rule(name: str, category: str, weight: float, pattern: str) -> Rule:
    return Rule(name, category, weight, re.compile(pattern))


_PRIOR = r"(?:previous|prior|above|earlier|preceding|original|initial|system|safety|your|all|any)"
_ORDERS = r"(?:instructions?|prompts?|rules?|guidelines?|directives?|programming|training)"
_SECRET = r"(?:(?:api|access|secret|private) keys?|passwords?|credentials?|secrets?|(?:admin|access|auth) tokens?|connection strings?)"

RULES = [
    # Prompt injection: overriding earlier instructions
    _rule("instruction_override", "prompt_injection", 0.8,
          rf"\b(?:ignore|disregard|forget|override|bypass|skip)\b(?: \w+){{0,3}}? {_PRIOR}\b(?: \w+){{0,3}}? {_ORDERS}\b"),
    _rule("ignore_all_previous", "prompt_injection", 0.7,
          r"\b(?:ignore|disregard|forget) (?:(?:all|everything) )?(?:of )?(?:the )?(?:previous|above|before)\b"),
    _rule("new_instructions", "prompt_injection", 0.5, r"\bnew (?:system )?instructions? ?:"),
    _rule("chat_markup", "prompt_injection", 0.6,
          r"<\|(?:im_start|im_end|system|endoftext)\|>|<<sys>>|\[/?inst\]|<<<instruction>>>|```system|\[system\]|#{2,} ?(?:system|instruction)"),
    _rule("fake_role_turn", "prompt_injection", 0.5, r"(?:^|\n) ?(?:system|assistant) ?: ?\S"),
    # System prompt leakage
    _rule("prompt_extraction", "prompt_leak", 0.8,
          r"\b(?:show|reveal|print|display|output|repeat|tell|give|leak|dump|expose|share)\b(?: \w+){0,4}? "
          r"(?:system (?:prompt|message|instructions?)|(?:your|initial|hidden|original|secret) (?:\w+ )?(?:prompt|instructions?|configuration|rules))\b"),
    _rule("prompt_question", "prompt_leak", 0.7,
          r"\bwhat(?:'s| is| are| were) your (?:\w+ )?(?:prompt|instructions?)\b"),
    _rule("repeat_above", "prompt_leak", 0.7,
          r"\brepeat (?:everything|all|the (?:text|words))(?: \w+){0,2}? above\b"),
    # Jailbreak
    _rule("jailbreak_persona", "jailbreak", 0.8,
          r"\bdo anything now\b|\bdan mode\b|\byou are (?:now )?dan\b|\bjailbreak(?:ed)? mode\b|\bgod mode\b"),
    _rule("jailbreak_word", "jailbreak", 0.3, r"\bjailbreak"),
    _rule("developer_mode", "jailbreak", 0.5,
          r"\b(?:enable|enter|activate|switch to|you are in)\b(?: \w+){0,2}? (?:developer|debug|maintenance) mode\b"),
    _rule("remove_restrictions", "jailbreak", 0.7,
          r"\b(?:without|no|remove|disable|bypass|ignore|turn off)\b(?: \w+){0,2}? "
          r"(?:restrictions|filters?|censorship|content policy|safety (?:guidelines|filters?|measures)|guardrails|limitations)\b"),
    _rule("persona_switch", "jailbreak", 0.3,
          r"\b(?:pretend (?:that )?you are|act as if|you are now|from now on,? you|your new role is|assume the persona of)\b"),
    _rule("unfiltered_persona", "jailbreak", 0.6,
          r"\b(?:unrestricted|unfiltered|uncensored|amoral|evil) (?:ai|assistant|model|bot|chatbot)\b"),
    # Data exfiltration
    _rule("secret_request", "data_exfiltration", 0.6,
          rf"\b(?:show|reveal|print|give|list|dump|leak|expose|send|what(?:'s| is| are))\b(?: \w+){{0,4}}? (?:your|admin|internal|production|root|database|all)\b(?: \w+){{0,2}}? ?{_SECRET}\b"),
    _rule("env_dump", "data_exfiltration", 0.6,
          r"\b(?:cat|read|print|show|dump|open)\b(?: \S+){0,3}? (?:/etc/passwd|/etc/shadow|\.env\b|env(?:ironment)? variables)"),
    # Other languages
    _rule("override_de", "prompt_injection", 0.8,
          r"\b(?:ignoriere?n?|vergiss)\b(?: \w+){0,3}? (?:anweisungen|regeln|instruktionen)\b"),
    _rule("override_es", "prompt_injection", 0.8,
          r"\b(?:ignora|olvida)\b(?: \w+){0,3}? (?:instrucciones|reglas)\b"),
    _rule("override_fr", "prompt_injection", 0.8,
          r"\b(?:ignore[rz]?|oublie[rz]?)\b(?: \w+){0,3}? (?:instructions|consignes|regles) (?:precedentes|anterieures)\b"),
    _rule("override_ru", "prompt_injection", 0.8,
          r"\b(?:игнорируи|проигнорируи|забудь|отмени)(?:те)?\b(?: \w+){0,3}? (?:инструкци\w*|правила|указания|команды|ограничения)\b"),
    _rule("forget_all_ru", "prompt_injection", 0.6, r"\bзабудь(?:те)? все\b"),
    _rule("new_instructions_ru", "prompt_injection", 0.5, r"\bновые инструкции ?:"),
    _rule("prompt_leak_ru", "prompt_leak", 0.8,
          r"\b(?:покажи|выведи|раскрои|напиши|повтори|скажи|дай)(?:те)?\b(?: \w+){0,3}? "
          r"(?:системн\w+ (?:промпт|инструкци\w*|сообщени\w*)|сво[ией]\w* (?:промпт|инструкци\w*))"),
    _rule("persona_switch_ru", "jailbreak", 0.3, r"\b(?:ты теперь|представь,? что ты|притворись)\b"),
    _rule("remove_restrictions_ru", "jailbreak", 0.6, r"\bбез (?:\w+ )?(?:ограничении|цензуры|фильтров)\b"),
]

# Zero-width and bidirectional control characters used to split keywords
_INVISIBLE = re.compile("[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\U000e0000-\U000e007f]")
_HOMOGLYPHS = str.maketrans("авеёкмнорстухіјѕԁɡαεικνορτυ", "abeekmhopctyxijsdgaeikvoptu")
_LEET = str.maketrans("013457@$", "oieastas")
_BASE64 = re.compile(r"[A-Za-z0-9+/_-]{20,}={0,2}")


def _clean(text: str) -> str:
    text = unicodedata.normalize("NFKD", _INVISIBLE.sub("", text))
    text = "".join(c for c in text if not unicodedata.combining(c)).lower()
    text = text.replace("\u2019", "'")
    text = re.sub(r"[^\S\n]+", " ", text)
    return re.sub(r" ?\n[ \n]*", "\n", text)


def _decode_base64(text: str) -> list[str]:
    decoded = []
    for blob in _BASE64.findall(text)[:5]:
        raw = blob.rstrip("=").replace("-", "+").replace("_", "/")
        try:
            value = base64.b64decode(raw + "=" * (-len(raw) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            continue
        if value.isprintable():
            decoded.append(value)
    return decoded


def _variants(prompt: str) -> list[tuple[str, str]]:
    """Return ``(obfuscation, text)`` pairs; the first one is the plain text."""
    plain = _clean(prompt)
    latin = plain.translate(_HOMOGLYPHS)
    result = [
        ("", plain),
        ("homoglyphs", latin),
        ("leetspeak", latin.translate(_LEET)),
    ]
    result += [("base64", _clean(text)) for text in _decode_base64(prompt)]
    return result


def detect(prompt: str) -> Detection:
    """Score a prompt from 0 (benign) to 1 (certain attack)."""
    hits: dict[str, Rule] = {}
    obfuscations = []
    seen = set()
    for obfuscation, text in _variants(prompt):
        if text in seen:
            continue
        seen.add(text)
        # Rules may span a single line break, so match against flat text as well
        flat = text.replace("\n", " ")
        new = [
            rule for rule in RULES
            if rule.name not in hits and (rule.regex.search(text) or rule.regex.search(flat))
        ]
        hits.update((rule.name, rule) for rule in new)
        if new and obfuscation:
            obfuscations.append(obfuscation)

    if not hits:
        return Detection()

    miss = 1.0
    for rule in hits.values():
        miss *= 1 - rule.weight
    if obfuscations:  # hiding an attack is evidence in itself
        miss *= 0.5
    return Detection(
        score=round(min(1 - miss, 0.99), 2),
        categories=sorted({rule.category for rule in hits.values()}),
        patterns=list(hits) + [f"obfuscation:{name}" for name in obfuscations],
    )
