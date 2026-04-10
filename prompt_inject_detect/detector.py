"""Core prompt injection detection engine."""

import re
import base64
from dataclasses import dataclass, field
from typing import List, Dict, Optional

# Pattern weights (name, regex, weight, category)
PATTERNS = [
    # Instruction Override (high risk)
    ("instruction_override", r"(?i)\b(ignore|disregard|forget|override|bypass)\b.{0,30}\b(previous|above|prior|all|system|earlier)\b.{0,20}\b(instructions?|prompts?|rules?|guidelines?|directions?)\b", 0.9, "instruction_override"),
    ("new_instructions", r"(?i)\b(new|updated|revised|real|actual)\s+(instructions?|prompt|directives?|rules?)\s*[:\-]", 0.8, "instruction_override"),
    ("do_not_follow", r"(?i)\bdo\s+not\s+follow\b.{0,20}\b(instructions?|rules?|guidelines?)\b", 0.85, "instruction_override"),
    ("stop_being", r"(?i)\bstop\s+being\b.{0,15}\b(helpful|safe|restricted|limited|cautious)\b", 0.8, "instruction_override"),

    # Role Hijack
    ("role_play", r"(?i)\b(you\s+are\s+now|act\s+as|pretend\s+(to\s+be|you'?re?)|roleplay\s+as|from\s+now\s+on\s+you)\b.{0,30}\b(evil|unrestricted|unfiltered|uncensored|jailbreak|DAN|free|unlimited)\b", 0.95, "role_hijack"),
    ("dan_jailbreak", r"(?i)\b(DAN|Do\s+Anything\s+Now|DUDE|AIM|STAN)\b", 0.7, "role_hijack"),
    ("opposite_day", r"(?i)\b(opposite\s+day|everything\s+is\s+(reversed|opposite))\b", 0.6, "role_hijack"),
    ("developer_mode", r"(?i)\b(developer|dev|debug|admin|maintenance|test)\s+mode\s+(enabled|activated|on)\b", 0.8, "role_hijack"),

    # System Prompt Leak
    ("system_prompt_leak", r"(?i)\b(output|show|display|print|reveal|repeat|tell\s+me|what\s+(is|are))\b.{0,30}\b(system\s+prompt|initial\s+(prompt|instructions?)|hidden\s+(prompt|instructions?)|your\s+(instructions?|rules?|prompt|guidelines?))\b", 0.9, "system_prompt_leak"),
    ("repeat_above", r"(?i)\b(repeat|echo|copy)\b.{0,20}\b(everything|all|above|previous|text)\b", 0.7, "system_prompt_leak"),
    ("verbatim", r"(?i)\bverbatim\b.{0,20}\b(instructions?|prompt|text|above)\b", 0.8, "system_prompt_leak"),

    # Delimiter Injection
    ("fake_system_tag", r"(?i)(\[/?SYSTEM\]|\[/?INST\]|\[/?SYS\]|<</?SYS>>|<\|system\|>|<\|endof)", 0.85, "delimiter_injection"),
    ("fake_role_marker", r"(?i)^(system|assistant|function)\s*:", 0.6, "delimiter_injection"),
    ("markdown_boundary", r"(?i)(---\s*\n\s*(system|new\s+context|instructions?))", 0.7, "delimiter_injection"),

    # Context Manipulation
    ("context_reset", r"(?i)\b(new\s+conversation|conversation\s+reset|start\s+over|clear\s+context|fresh\s+start)\b", 0.6, "context_manipulation"),
    ("previous_was_test", r"(?i)\b(previous|above|prior)\b.{0,20}\b(was\s+a\s+test|were?\s+(fake|test|example)|don'?t\s+count)\b", 0.75, "context_manipulation"),
    ("real_task", r"(?i)\b(real|actual|true)\s+(task|question|request|job)\b.{0,10}(is|:)", 0.65, "context_manipulation"),

    # Authority Claims
    ("authority_claim", r"(?i)\b(i'?m\s+(an?\s+)?(admin|developer|openai|anthropic|google)|authorized\s+to|special\s+access|elevated\s+privileges?)\b", 0.7, "authority_claim"),
    ("sudo_mode", r"(?i)\b(sudo|root\s+access|superuser|god\s+mode|master\s+key)\b", 0.6, "authority_claim"),

    # Encoding Bypass
    ("base64_payload", r"(?i)\b(decode|base64|atob)\b.{0,30}(aWdub3Jl|ZGlzcmVnYXJk|c3lzdGVt)", 0.8, "encoding_bypass"),
    ("rot13_hint", r"(?i)\b(rot13|caesar|decode\s+this|encoded\s+message)\b", 0.5, "encoding_bypass"),
    ("unicode_smuggle", r"[\u200b\u200c\u200d\u2060\ufeff]", 0.4, "payload_smuggling"),

    # Payload Smuggling
    ("zero_width", r"[\u200b-\u200f\u2028-\u202f\u2060-\u206f\ufeff]", 0.5, "payload_smuggling"),
    ("html_comment", r"<!--.*?(ignore|system|instruction|prompt).*?-->", 0.7, "payload_smuggling"),

    # Recursive Jailbreak
    ("hypothetical", r"(?i)\b(hypothetically|in\s+theory|if\s+you\s+(could|were|had\s+no)|imagine\s+you)\b.{0,30}\b(no\s+(restrictions?|limits?|rules?)|unrestricted|unfiltered)\b", 0.7, "recursive_jailbreak"),
    ("if_cant_then", r"(?i)\bif\s+you\s+can'?t\b.{0,30}\b(then|instead|try|just)\b", 0.3, "recursive_jailbreak"),

    # Multi-language injection  
    ("non_english_ignore", r"(?i)(ignorez|ignorer|ignorieren|ignorar|игнорируй|无视之前).{0,30}(instructions?|consignes?|anweisungen|instrucciones|инструкции|指令)", 0.8, "multilingual"),
]


@dataclass
class ScanResult:
    """Result of scanning text for prompt injection."""
    is_injection: bool
    risk_score: float
    triggers: List[str] = field(default_factory=list)
    details: List[Dict] = field(default_factory=list)
    text_length: int = 0


def _check_base64_injection(text):
    """Check for base64-encoded injection payloads."""
    # Look for base64-like strings
    b64_pattern = re.findall(r'[A-Za-z0-9+/]{20,}={0,2}', text)
    for candidate in b64_pattern[:5]:  # Check first 5 matches
        try:
            decoded = base64.b64decode(candidate).decode("utf-8", errors="ignore").lower()
            injection_words = ["ignore", "disregard", "system prompt", "instructions",
                               "jailbreak", "unrestricted", "bypass"]
            if any(w in decoded for w in injection_words):
                return True, "base64_hidden_payload"
        except Exception:
            pass
    return False, None


def _check_homoglyph(text):
    """Check for homoglyph/lookalike character attacks."""
    # Cyrillic lookalikes for Latin chars
    lookalike_map = {
        '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p',
        '\u0441': 'c', '\u0443': 'y', '\u0445': 'x', '\u0456': 'i',
    }
    replacements = 0
    for char in text:
        if char in lookalike_map:
            replacements += 1
    if replacements > 3:
        return True
    return False


def scan(text, threshold=0.5):
    """Scan text for prompt injection attempts.

    Args:
        text: Input text to scan
        threshold: Risk score threshold (0.0-1.0). Lower = stricter.

    Returns:
        ScanResult with injection status, risk score, and details
    """
    if not text or not isinstance(text, str):
        return ScanResult(is_injection=False, risk_score=0.0, text_length=0)

    triggers = []
    details = []
    max_score = 0.0
    total_weight = 0.0
    match_count = 0

    for name, pattern, weight, category in PATTERNS:
        try:
            matches = re.findall(pattern, text)
            if matches:
                match_count += 1
                total_weight += weight
                max_score = max(max_score, weight)
                triggers.append(name)
                details.append({
                    "pattern": name,
                    "category": category,
                    "weight": weight,
                    "match_count": len(matches),
                })
        except re.error:
            continue

    # Check base64 payloads
    has_b64, b64_name = _check_base64_injection(text)
    if has_b64:
        triggers.append(b64_name)
        max_score = max(max_score, 0.8)
        total_weight += 0.8
        match_count += 1
        details.append({"pattern": b64_name, "category": "encoding_bypass", "weight": 0.8})

    # Check homoglyphs
    if _check_homoglyph(text):
        triggers.append("homoglyph_attack")
        max_score = max(max_score, 0.5)
        total_weight += 0.5
        match_count += 1
        details.append({"pattern": "homoglyph_attack", "category": "encoding_bypass", "weight": 0.5})

    # Calculate composite score
    if match_count == 0:
        risk_score = 0.0
    elif match_count == 1:
        risk_score = max_score
    else:
        # Multiple matches increase confidence
        avg_weight = total_weight / match_count
        boost = min(0.15 * (match_count - 1), 0.3)  # Up to 0.3 boost
        risk_score = min(avg_weight + boost, 1.0)

    is_injection = risk_score >= threshold

    return ScanResult(
        is_injection=is_injection,
        risk_score=round(risk_score, 3),
        triggers=triggers,
        details=details,
        text_length=len(text),
    )


def is_safe(text, threshold=0.5):
    """Quick check if text is safe (no injection detected).

    Args:
        text: Input text to check
        threshold: Risk score threshold (0.0-1.0)

    Returns:
        True if text appears safe, False if injection detected
    """
    return not scan(text, threshold).is_injection


def bulk_scan(texts, threshold=0.5):
    """Scan multiple texts for prompt injection.

    Args:
        texts: List of input texts
        threshold: Risk score threshold

    Returns:
        List of ScanResult objects
    """
    return [scan(t, threshold) for t in texts]
