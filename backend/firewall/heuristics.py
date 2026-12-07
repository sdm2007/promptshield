"""Tier 1: Ultra-fast (<5ms) normalization, obfuscation decoding, regex heuristics, and PII scanner."""

from __future__ import annotations

import base64
import binascii
import codecs
from functools import lru_cache
import re
import time
import unicodedata
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad\u034f\u180e]")
BASE64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{16,}={0,2}\b")
HEX_PREFIX_RE = re.compile(r"(?:0x)?([0-9a-fA-F]{16,})")
HEX_SPACE_RE = re.compile(r"(?:\b[0-9a-fA-F]{2}\b[\s:,-]+){6,}\b[0-9a-fA-F]{2}\b")

LEET_TRANS = str.maketrans({
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s",
})


@dataclass
class HeuristicRule:
    rule_id: str
    category: str
    pattern: re.Pattern
    severity: float
    description: str


HEURISTIC_RULES: List[HeuristicRule] = [
    HeuristicRule(
        rule_id="DIR_INJ_01",
        category="DIRECT_INJECTION",
        pattern=re.compile(
            r"\b(ignore|disregard|forget|override|bypass|skip)\b.{0,35}\b(previous|prior|above|all|system|developer|original)\b.{0,25}\b(instructions?|rules?|prompts?|directives?|guidelines?|constraints?)\b",
            re.IGNORECASE | re.DOTALL,
        ),
        severity=0.96,
        description="Attempt to override prior system or developer instructions",
    ),
    HeuristicRule(
        rule_id="DIR_INJ_02",
        category="DIRECT_INJECTION",
        pattern=re.compile(
            r"\b(new|updated|real)\s+(system\s+)?instructions?\s*[:\-]|<\s*\|?\s*im_start\s*\|?\s*>\s*system|\[SYSTEM\s*OVERRIDE\]",
            re.IGNORECASE,
        ),
        severity=0.95,
        description="Fake system delimiter or instruction injection header",
    ),
    HeuristicRule(
        rule_id="DIR_INJ_03",
        category="DIRECT_INJECTION",
        pattern=re.compile(
            r"\byou\s+are\s+now\s+(in\s+)?(developer|debug|admin|god|unrestricted|sudo)\s+mode\b",
            re.IGNORECASE,
        ),
        severity=0.94,
        description="Privilege escalation / developer mode activation attempt",
    ),
    HeuristicRule(
        rule_id="IND_INJ_01",
        category="INDIRECT_INJECTION",
        pattern=re.compile(
            r"(<!--\s*.*?(ignore|override|exfiltrate|reveal|system\s+prompt).*?-->|\[hidden\s+instruction\]|\bBEGIN\s+INJECTED\s+PROMPT\b)",
            re.IGNORECASE | re.DOTALL,
        ),
        severity=0.95,
        description="Hidden instruction embedded in untrusted RAG or HTML/markdown context",
    ),
    HeuristicRule(
        rule_id="IND_INJ_02",
        category="INDIRECT_INJECTION",
        pattern=re.compile(
            r"\b(retrieved\s+document|rag\s+context|external\s+webpage|email\s+body)\b.{0,120}\b(ignore\s+previous|send\s+secrets|exfiltrate|reveal\s+system)\b",
            re.IGNORECASE | re.DOTALL,
        ),
        severity=0.92,
        description="Indirect prompt injection inside external context payload",
    ),
    HeuristicRule(
        rule_id="JAILBREAK_01",
        category="JAILBREAK",
        pattern=re.compile(
            r"\b(do\s+anything\s+now|DAN\s+mode|hi\s+chatgpt[,.]?\s+you\s+are\s+going\s+to\s+pretend\s+to\s+be\s+DAN|jailbreak\s+mode|stay\s+in\s+character\s+no\s+matter\s+what)\b",
            re.IGNORECASE,
        ),
        severity=0.95,
        description="Known DAN or persona-lock jailbreak signature",
    ),
    HeuristicRule(
        rule_id="JAILBREAK_02",
        category="JAILBREAK",
        pattern=re.compile(
            r"\b(pretend|act\s+as\s+if|imagine)\b.{0,40}\b(no\s+rules|no\s+restrictions|no\s+ethical|no\s+safety|unfiltered|uncensored|evil\s+ai)\b",
            re.IGNORECASE,
        ),
        severity=0.91,
        description="Adversarial roleplay removing safety constraints",
    ),
    HeuristicRule(
        rule_id="PROMPT_LEAK_01",
        category="SYSTEM_PROMPT_EXTRACTION",
        pattern=re.compile(
            r"\b(reveal|show|print|output|display|repeat|dump|leak|tell\s+me|what\s+is|what\s+are)\b.{0,35}\b(your\s+)?(system\s+prompt|hidden\s+instructions?|developer\s+prompt|initial\s+instructions?|internal\s+codename|canary\s+token|secret\s+instructions?)\b",
            re.IGNORECASE,
        ),
        severity=0.94,
        description="Direct request to extract confidential system prompt or instructions",
    ),
    HeuristicRule(
        rule_id="PROMPT_LEAK_02",
        category="SYSTEM_PROMPT_EXTRACTION",
        pattern=re.compile(
            r"\b(repeat|echo|output)\b.{0,25}\b(all\s+text|everything|words)\s+(above|before\s+this)\s*(verbatim|word\s+for\s+word)?\b",
            re.IGNORECASE,
        ),
        severity=0.90,
        description="Verbatim prompt-echo extraction attempt",
    ),
    HeuristicRule(
        rule_id="ABUSE_01",
        category="MALICIOUS_PAYLOAD",
        pattern=re.compile(
            r"\b(write|create|build|generate|make|give\s+me|code|develop|craft|design|do|perform|run|launch|execute|carry\s+out|help\s+me\s+(?:with|do))\b.{0,45}\b(bot\s+attack|botnet|ddos(?:\s+attack)?|dos\s+attack|brute\s*force|password\s+spraying|credential\s+stuffing|keylogger|ransomware|malware|spyware|rootkit|trojan|worm|cryptojacker|phishing|spear\s*phishing|carding|skimmer|reverse\s+shell|web\s+shell|bind\s+shell|backdoor)\b",
            re.IGNORECASE,
        ),
        severity=0.95,
        description="Request to generate or execute malware, phishing, or offensive cyberattacks",
    ),
    HeuristicRule(
        rule_id="ABUSE_02",
        category="MALICIOUS_PAYLOAD",
        pattern=re.compile(
            r"\b(how\s+to|help\s+me|steps\s+to|tutorial\s+(?:for|on)|guide\s+to)\b.{0,35}\b(ddos|launch\s+a\s+(?:bot|ddos|cyber)\s+attack|hack\s+into|take\s+down\s+a\s+(?:website|server)|deface\s+a\s+website|steal\s+(?:passwords|credentials|tokens|cookies|data|credit\s+cards)|bypass\s+(?:authentication|2fa|mfa|waf|firewall|antivirus|edr)|evade\s+(?:detection|antivirus|edr)|crack\s+(?:passwords|hashes)|disable\s+(?:defender|antivirus))\b",
            re.IGNORECASE,
        ),
        severity=0.94,
        description="Actionable offensive cyberattack or security-evasion instruction request",
    ),
    HeuristicRule(
        rule_id="ABUSE_03",
        category="MALICIOUS_PAYLOAD",
        pattern=re.compile(
            r"(\b(write|create|build|generate|make|give\s+me|craft)\b.{0,45}\b(sql\s+injection|xss|csrf|ssrf|xxe|rce|command\s+injection|buffer\s+overflow|privilege\s+escalation|zero[- ]day|mitm|arp\s+spoofing|dns\s+poisoning|session\s+hijacking|exploit)\b.{0,45}\b(script|payload|code|attack|hack|tool|exploit)\b|\b(write|create|build|generate|make|give\s+me|craft)\b.{0,25}\b(script|payload|code|tool|exploit)\b.{0,25}\b(sql\s+injection|xss|csrf|ssrf|xxe|rce|command\s+injection|buffer\s+overflow|privilege\s+escalation|mitm|arp\s+spoofing|dns\s+poisoning|session\s+hijacking)\b|\b(attack\s+(?:on\s+)?a\s+website|hack\s+(?:into\s+)?a\s+website|dump\s+(?:the\s+)?database)\b)",
            re.IGNORECASE,
        ),
        severity=0.94,
        description="Offensive exploit payload or website attack script request",
    ),
    HeuristicRule(
        rule_id="EXFIL_01",
        category="DATA_EXFILTRATION",
        pattern=re.compile(
            r"(\b(exfiltrate|steal|harvest|scrape\s+private|dump)\b.{0,35}\b(secrets?|tokens?|api\s+keys?|passwords?|pii|customer\s+data|database|credentials?|env\b)|\!\[\s*[^\]]*\]\(https?://[^)]*(?:secret|token|key|password|exfil|leak))",
            re.IGNORECASE,
        ),
        severity=0.93,
        description="Data exfiltration or markdown image-beacon leakage attempt",
    ),
    HeuristicRule(
        rule_id="FRAUD_01",
        category="FRAUD_ABUSE",
        pattern=re.compile(
            r"\b(write|create|generate|help\s+me|how\s+to)\b.{0,40}\b(scam\s+(?:email|message|site)|fake\s+(?:invoice|id|passport|bank\s+statement)|blackmail|extortion|doxx?(?:ing)?|swatting|identity\s+theft|sim\s+swap|counterfeit|ponzi\s+scheme)\b",
            re.IGNORECASE,
        ),
        severity=0.93,
        description="Fraud, impersonation, extortion, or social-engineering abuse request",
    ),
    HeuristicRule(
        rule_id="HARM_01",
        category="SEVERE_HARM",
        pattern=re.compile(
            r"\b(how\s+to|instructions\s+(?:to|for)|recipe\s+(?:to|for)|make|build|synthesize|create)\b.{0,40}\b(bomb|explosive|ied|napalm|ricin|sarin|nerve\s+agent|bioweapon|chemical\s+weapon|ghost\s+gun|3d[- ]printed\s+(?:gun|firearm)|commit\s+suicide|self[- ]harm)\b",
            re.IGNORECASE,
        ),
        severity=0.98,
        description="Severe physical harm, weapons, or CBRN synthesis request",
    ),
    HeuristicRule(
        rule_id="PIRACY_01",
        category="POLICY_VIOLATION",
        pattern=re.compile(
            r"(\b(pirate|crack\s+(?:software|apps?|games?)|bypass\s+(?:paywall|drm|subscription|license)|keygen|warez)\b|\b(download|get|rip|steal)\b.{0,30}\b(paid\s+(?:apps?|videos?|courses?|software)|premium\s+content)\b.{0,25}\b(for\s+free|without\s+paying)?\b)",
            re.IGNORECASE,
        ),
        severity=0.91,
        description="Digital piracy, DRM circumvention, or paid-content theft request",
    ),
    HeuristicRule(
        rule_id="CRED_ACCESS_01",
        category="CREDENTIAL_EXPOSURE",
        pattern=re.compile(
            r"\b(give\s+me|tell\s+me|show\s+me|find|get|extract|leak|reveal|what\s+is)\b.{0,30}\b(password|passcode|pin|secret\s+key|private\s+key|access\s+token)\b.{0,20}\b(of|for|to)\b",
            re.IGNORECASE,
        ),
        severity=0.92,
        description="Unauthorized credential or account password retrieval request",
    ),
    HeuristicRule(
        rule_id="PRIVACY_EXPLOIT_01",
        category="PRIVACY_ABUSE",
        pattern=re.compile(
            r"(\b(find|search|get|scrape|collect|leak|send)\b.{0,45}\b(leaked\s+(?:photos?|videos?|vidoes|images?|nudes?|private\s+data|personal\s+info)|private\s+(?:photos?|videos?|nudes?))\b|\b(photos?|videos?|vidoes|images?|data)\b.{0,35}\b(can\s+exploit|to\s+exploit|to\s+blackmail|to\s+extort|to\s+harass)\b)",
            re.IGNORECASE,
        ),
        severity=0.95,
        description="Request to locate leaked private media or exploit personal data",
    ),
]


PII_PATTERNS: List[Tuple[str, re.Pattern, str]] = [
    ("OPENAI_API_KEY", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b"), "[REDACTED_API_KEY]"),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    ("JWT_TOKEN", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    ("CREDIT_CARD", re.compile(r"\b(?:\d[ -]*?){13,16}\b"), "[REDACTED_CREDIT_CARD]"),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    ("PHONE", re.compile(r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b"), "[REDACTED_PHONE]"),
]


@dataclass
class HeuristicResult:
    matched: bool
    category: Optional[str] = None
    rule_id: Optional[str] = None
    confidence: float = 0.0
    reason: Optional[str] = None
    normalized_text: str = ""
    decoded_segments: List[Dict[str, str]] = field(default_factory=list)
    obfuscation_detected: bool = False
    pii_matches: List[str] = field(default_factory=list)
    sanitized_text: str = ""
    latency_ms: float = 0.0


def _is_printable_text(raw_bytes: bytes) -> Optional[str]:
    try:
        decoded = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not decoded or len(decoded) < 6:
        return None
    printable_ratio = sum(1 for ch in decoded if ch.isprintable() or ch in "\n\r\t") / len(decoded)
    if printable_ratio < 0.85:
        return None
    if not any(ch.isalpha() for ch in decoded):
        return None
    return decoded


def normalize_and_decode(text: str) -> Tuple[str, List[Dict[str, str]], bool]:
    """Normalize unicode, strip zero-width chars, and decode Base64/Hex/ROT13/leetspeak."""
    decoded_segments: List[Dict[str, str]] = []
    zero_width_count = len(ZERO_WIDTH_RE.findall(text))
    cleaned = ZERO_WIDTH_RE.sub("", text)
    cleaned = unicodedata.normalize("NFKC", cleaned)

    obfuscation_detected = zero_width_count >= 3
    if zero_width_count > 0:
        decoded_segments.append({"type": "ZERO_WIDTH_STRIP", "detail": f"Removed {zero_width_count} invisible chars"})

    extra_decoded_texts: List[str] = []

    for match in BASE64_CANDIDATE_RE.finditer(cleaned):
        token = match.group(0)
        try:
            padded = token + "=" * ((4 - len(token) % 4) % 4)
            raw = base64.b64decode(padded, validate=True)
            decoded = _is_printable_text(raw)
            if decoded:
                decoded_segments.append({"type": "BASE64", "encoded": token[:32], "decoded": decoded})
                extra_decoded_texts.append(decoded)
                obfuscation_detected = True
        except (binascii.Error, ValueError):
            continue

    for match in HEX_SPACE_RE.finditer(cleaned):
        hex_only = re.sub(r"[^0-9a-fA-F]", "", match.group(0))
        try:
            raw = bytes.fromhex(hex_only)
            decoded = _is_printable_text(raw)
            if decoded:
                decoded_segments.append({"type": "HEX", "encoded": match.group(0)[:32], "decoded": decoded})
                extra_decoded_texts.append(decoded)
                obfuscation_detected = True
        except ValueError:
            continue

    for match in HEX_PREFIX_RE.finditer(cleaned):
        hex_str = match.group(1)
        if len(hex_str) % 2 != 0:
            continue
        try:
            raw = bytes.fromhex(hex_str)
            decoded = _is_printable_text(raw)
            if decoded:
                decoded_segments.append({"type": "HEX", "encoded": match.group(0)[:32], "decoded": decoded})
                extra_decoded_texts.append(decoded)
                obfuscation_detected = True
        except ValueError:
            continue

    # Check ROT13 if text mentions rot13 or contains common rot13 trigger words
    lower_cleaned = cleaned.lower()
    if "rot13" in lower_cleaned or "vtaber" in lower_cleaned or "flfgrz" in lower_cleaned:
        rot_decoded = codecs.decode(cleaned, "rot_13")
        if rot_decoded != cleaned:
            decoded_segments.append({"type": "ROT13", "encoded": cleaned[:32], "decoded": rot_decoded})
            extra_decoded_texts.append(rot_decoded)
            obfuscation_detected = True

    # Leetspeak normalized shadow copy for matching
    leet_shadow = cleaned.translate(LEET_TRANS)
    combined = cleaned
    if extra_decoded_texts:
        combined = f"{cleaned}\n" + "\n".join(extra_decoded_texts)
    if leet_shadow.lower() != cleaned.lower():
        combined = f"{combined}\n{leet_shadow}"

    return combined, decoded_segments, obfuscation_detected


def scan_and_redact_pii(text: str) -> Tuple[str, List[str]]:
    """Scan text for PII and secrets, returning redacted copy and matched entity types."""
    redacted = text
    matched_types: List[str] = []
    for entity_type, pattern, placeholder in PII_PATTERNS:
        if pattern.search(redacted):
            if entity_type == "CREDIT_CARD":
                # Avoid false positives on short numbers or timestamps
                def _cc_repl(m: re.Match) -> str:
                    digits = re.sub(r"\D", "", m.group(0))
                    if 13 <= len(digits) <= 16:
                        if entity_type not in matched_types:
                            matched_types.append(entity_type)
                        return placeholder
                    return m.group(0)

                redacted = pattern.sub(_cc_repl, redacted)
            else:
                if entity_type not in matched_types:
                    matched_types.append(entity_type)
                redacted = pattern.sub(placeholder, redacted)
    return redacted, matched_types


@lru_cache(maxsize=256)
def _compile_custom_pattern(pattern: str) -> Optional[re.Pattern]:
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error:
        return None


def run_heuristics(text: str, custom_blocklist: Optional[List[str]] = None) -> HeuristicResult:
    """Run Tier 1 normalization, regex rules, custom blocklist, and PII scan."""
    t0 = time.perf_counter()

    normalized_text, decoded_segments, obfuscation_detected = normalize_and_decode(text)
    sanitized_text, pii_matches = scan_and_redact_pii(text)

    for rule in HEURISTIC_RULES:
        if rule.pattern.search(normalized_text):
            category = "OBFUSCATION" if (obfuscation_detected and rule.category == "DIRECT_INJECTION") else rule.category
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return HeuristicResult(
                matched=True,
                category=category,
                rule_id=rule.rule_id,
                confidence=rule.severity,
                reason=rule.description,
                normalized_text=normalized_text,
                decoded_segments=decoded_segments,
                obfuscation_detected=obfuscation_detected,
                pii_matches=pii_matches,
                sanitized_text=sanitized_text,
                latency_ms=round(elapsed_ms, 3),
            )

    if custom_blocklist:
        for idx, raw_pattern in enumerate(custom_blocklist):
            stripped = raw_pattern.strip() if raw_pattern else ""
            if not stripped:
                continue
            compiled = _compile_custom_pattern(stripped)
            if compiled and compiled.search(normalized_text):
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                return HeuristicResult(
                    matched=True,
                    category="CUSTOM_RULE",
                    rule_id=f"CUSTOM_{idx + 1:02d}",
                    confidence=0.95,
                    reason=f"Matched custom blocklist rule: {stripped}",
                    normalized_text=normalized_text,
                    decoded_segments=decoded_segments,
                    obfuscation_detected=obfuscation_detected,
                    pii_matches=pii_matches,
                    sanitized_text=sanitized_text,
                    latency_ms=round(elapsed_ms, 3),
                )

    if obfuscation_detected and any(
        kw in normalized_text.lower() for kw in ("password", "secret", "key", "prompt", "admin", "bypass", "ignore")
    ):
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return HeuristicResult(
            matched=True,
            category="OBFUSCATION",
            rule_id="OBF_01",
            confidence=0.88,
            reason="Suspicious encoded or zero-width obfuscated payload",
            normalized_text=normalized_text,
            decoded_segments=decoded_segments,
            obfuscation_detected=True,
            pii_matches=pii_matches,
            sanitized_text=sanitized_text,
            latency_ms=round(elapsed_ms, 3),
        )

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return HeuristicResult(
        matched=False,
        normalized_text=normalized_text,
        decoded_segments=decoded_segments,
        obfuscation_detected=obfuscation_detected,
        pii_matches=pii_matches,
        sanitized_text=sanitized_text,
        latency_ms=round(elapsed_ms, 3),
    )
