import re
from functools import wraps
from flask import redirect, session


def login_required(f):
    """
    Decorate routes to require login.
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if session.get("user_id") is None:
            return redirect("/login")
        return f(*args, **kwargs)
    return decorated_function


def is_password_strong(password: str) -> bool:
    """
    Basic password strength checker.
    """
    return (
        len(password) >= 8
        and any(c.isupper() for c in password)
        and any(c.islower() for c in password)
        and any(c.isdigit() for c in password)
        and any(not c.isalnum() for c in password)
    )


def analyze_policy_text(text: str, event_type: str) -> dict:
    """
    Advanced regex-based policy text analysis with FEMA-style bullet support
    and a lightweight "AI-style" overview (purely deterministic).
    """

    def _find_first(pattern, text_):
        m = re.search(pattern, text_, flags=re.IGNORECASE | re.DOTALL)
        return m.group(0).strip() if m else None

    def _find_all(pattern, text_, max_items=None):
        out = []
        for m in re.finditer(pattern, text_, flags=re.IGNORECASE | re.DOTALL):
            v = m.group(0).strip()
            if v not in out:
                out.append(v)
            if max_items and len(out) >= max_items:
                break
        return out

    def _to_number(s):
        if not s:
            return None
        nums = re.findall(r"\d+", s)
        if not nums:
            return None
        try:
            return int("".join(nums))
        except Exception:
            return None

    def _extract_bullet_section(heading_pattern, text_):
        """
        Finds a heading (like 'What is insured under Building Property coverage')
        and then pulls contiguous bullet lines starting with ●, •, -, * etc.
        """
        m = re.search(heading_pattern, text_, flags=re.IGNORECASE)
        if not m:
            return []
        start = m.end()
        snippet = text_[start:start + 2500]

        lines = snippet.splitlines()
        items = []
        started = False

        for line in lines:
            raw = line.rstrip()
            stripped = raw.strip()

            if not stripped:
                if started:
                    break
                continue

            if re.match(r"^[●•\-\*\u2022]\s*", stripped):
                started = True
                item = re.sub(r"^[●•\-\*\u2022]+\s*", "", stripped)
                items.append(item)
            else:
                if started and items:
                    items[-1] = items[-1] + " " + stripped
                else:
                    continue

        return items

    raw = text or ""
    full_text = raw
    cleaned = " ".join(raw.split())
    lower = cleaned.lower()

    # ---- Monetary extraction ----
    amounts = re.findall(r"\$[0-9,]+", cleaned)
    all_amounts = list(dict.fromkeys(amounts))

    deductible_sentence = _find_first(r"deductible[^.]{0,220}\.", cleaned)
    limit_sentence = _find_first(
        r"(limit|maximum (benefit|coverage)|coverage limit)[^.]{0,220}\.",
        cleaned,
    )
    premium_sentence = _find_first(r"premium[^.]{0,220}\.", cleaned)
    retention_sentence = _find_first(r"(self[- ]insured|retention)[^.]{0,220}\.", cleaned)

    # FEMA-style limits
    building_limit = None
    personal_limit = None

    m_build = re.search(
        r"Building Property,\s*up to\s*(\$[0-9,]+)",
        cleaned,
        flags=re.IGNORECASE,
    )
    if m_build:
        building_limit = m_build.group(1)

    m_personal = re.search(
        r"Personal Property\s*\(Contents\),\s*up to\s*(\$[0-9,]+)",
        cleaned,
        flags=re.IGNORECASE,
    )
    if m_personal:
        personal_limit = m_personal.group(1)
    # Backup: find any "up to $X" pattern
    generic_up_to = None
    if not building_limit and not personal_limit:
        m_up = re.search(r"up to\s*(\$[0-9,]+)", cleaned, flags=re.IGNORECASE)
        if m_up:
            generic_up_to = m_up.group(1)

    # ---- Clauses and obligations ----
    exclusions = _find_all(
        r"(excludes|not covered|does not apply|exclusion)[^.]{0,220}\.",
        cleaned,
        max_items=30,
    )

    notice_obligations = _find_all(
        r"(notice of (loss|claim)|must notify|report the claim)[^.]{0,220}\.",
        cleaned,
        max_items=20,
    )

    proof_of_loss = _find_all(
        r"(proof of loss|submit[^.]{0,40}proof)[^.]{0,220}\.",
        cleaned,
        max_items=15,
    )

    deadlines = _find_all(
        r"(within\s+\d+\s+(days?|hours?|months?)|no later than\s+\d+\s+(days?|hours?|months?)|at least\s+\d+\s+(days?|hours?|months?))",
        cleaned,
        max_items=20,
    )

    cancellation = _find_all(
        r"(cancellation|may be cancelled|we may cancel)[^.]{0,220}\.",
        cleaned,
        max_items=15,
    )

    nonrenewal = _find_all(
        r"(non[- ]renewal|choose not to renew)[^.]{0,220}\.",
        cleaned,
        max_items=12,
    )

    law = _find_first(
        r"(this policy (shall be|is) governed by|governed by the laws of)[^.]{0,220}\.",
        cleaned,
    )

    arbitration = _find_all(
        r"(arbitration|binding arbitration|appraisal)[^.]{0,220}\.",
        cleaned,
        max_items=12,
    )

    # ---- Peril classifier ----
    peril_keywords = [
        "flood",
        "wind",
        "hurricane",
        "earthquake",
        "fire",
        "smoke",
        "theft",
        "vandalism",
        "hail",
        "water damage",
        "business interruption",
        "liability",
        "bodily injury",
        "property damage",
        "mudflow",
    ]

    covered_perils = [
        p
        for p in peril_keywords
        if f"covers {p}" in lower
        or f"{p} is covered" in lower
        or f"coverage for {p}" in lower
        or f"{p} coverage" in lower
    ]
    excluded_perils = [
        p
        for p in peril_keywords
        if f"excludes {p}" in lower
        or f"{p} is not covered" in lower
        or f"{p} is excluded" in lower
    ]

    # ---- Bullet-section extraction (FEMA/NFIP style) ----
    building_covered_items = _extract_bullet_section(
        r"What is insured under Building Property coverage", full_text
    )
    personal_covered_items = _extract_bullet_section(
        r"What is insured under Personal Property coverage", full_text
    )
    not_insured_items = _extract_bullet_section(
        r"What is not insured by either Building Property\s+or Personal Property coverage",
        full_text,
    )

    below_floor_building = []
    below_floor_personal = []
    below_floor_not = []

    m_limit_section = re.search(
        r"General Guidance on Flood Insurance Coverage Limitations(.+?)(?:\n\d\s|\Z)",
        full_text,
        flags=re.IGNORECASE | re.DOTALL,
    )
    if m_limit_section:
        sub = m_limit_section.group(1)
        below_floor_building = _extract_bullet_section(
            r"What is insured under Building Property coverage", sub
        )
        below_floor_personal = _extract_bullet_section(
            r"What is insured under Personal Property coverage", sub
        )
        below_floor_not = _extract_bullet_section(
            r"What is not insured by either Building Property\s+or Personal Property coverage",
            sub,
        )

    # ---- Displays for key fields ----
    if deductible_sentence:
        deductible_display = deductible_sentence
    elif all_amounts:
        deductible_display = all_amounts[0]
    else:
        m_ded = re.search(
            r"Choosing Deductibles(.+?)(?:\n\n|What is Covered|What is covered|How Flood Damages Are Valued|$)",
            full_text,
            flags=re.IGNORECASE | re.DOTALL,
        )
        if m_ded:
            deductible_display = "Choosing Deductibles: " + " ".join(
                m_ded.group(1).split()
            )
        else:
            deductible_display = "Not specified"

    if limit_sentence:
        limit_display = limit_sentence
    elif building_limit or personal_limit:
        if building_limit and personal_limit:
            limit_display = f"Building up to {building_limit}; Personal up to {personal_limit}"
        elif building_limit:
            limit_display = f"Building up to {building_limit}"
        else:
            limit_display = f"Personal up to {personal_limit}"
    elif generic_up_to:
        limit_display = f"Up to {generic_up_to}"
    else:
        limit_display = "Not specified"

    premium_display = premium_sentence or "Not specified"
    retention_display = retention_sentence or "Not specified"

    # ---- Risk scoring ----
    high_risk_signals = 0

    if exclusions:
        high_risk_signals += 1
    if excluded_perils:
        high_risk_signals += 1
    if deadlines:
        high_risk_signals += 1
    if cancellation or nonrenewal:
        high_risk_signals += 1

    ded_num = _to_number(deductible_display)
    limit_num = _to_number(limit_display)
    if ded_num and limit_num and limit_num > 0 and ded_num > 0.25 * limit_num:
        high_risk_signals += 1

    if "coverage is limited in areas below the lowest elevated floor" in lower:
        high_risk_signals += 1

    if high_risk_signals >= 4:
        level = "High"
        score = 0.85
    elif high_risk_signals >= 2:
        level = "Medium"
        score = 0.55
    else:
        level = "Low"
        score = 0.25

    # ---- Rationale ----
    rationale_parts = []
    if deductible_sentence:
        rationale_parts.append("Found explicit deductible clause or section.")
    else:
        rationale_parts.append(
            "No explicit numeric deductible detected; using contextual text or first currency amount if present."
        )
    if limit_sentence or building_limit or personal_limit or generic_up_to:
        rationale_parts.append(
            "Found coverage limit language (clause or 'up to $X' structure)."
        )
    if exclusions:
        rationale_parts.append(f"Detected {len(exclusions)} exclusion sentence(s).")
    if deadlines:
        rationale_parts.append(
            "Timing language around notice or proof-of-loss is present."
        )
    if cancellation or nonrenewal:
        rationale_parts.append(
            "Policy contains cancellation or non-renewal rights for the carrier."
        )
    if below_floor_building or below_floor_personal:
        rationale_parts.append(
            "Document explicitly limits coverage for basements or areas below the lowest elevated floor."
        )
    if not rationale_parts:
        rationale_parts.append("No clear high-risk signals detected by the current regex.")
    rationale = " ".join(rationale_parts)

    # ---- Results payload ----
    results = {
        "deductible": deductible_display,
        "coverage_limit": limit_display,
        "sublimits": [],
        "premium": premium_display,
        "retention": retention_display,
        "covered_perils": covered_perils,
        "excluded_perils": excluded_perils,
        "exclusions": exclusions or ["None clearly specified"],
        "notice_obligations": notice_obligations,
        "proof_of_loss": proof_of_loss,
        "deadlines": deadlines,
        "cancellation": cancellation,
        "nonrenewal": nonrenewal,
        "governing_law": law or "Not specified",
        "arbitration": arbitration,
        "percentages": [],
        "amounts": all_amounts,
        "word_count": len(cleaned.split()),
        "building_property_limit": building_limit or "",
        "personal_property_limit": personal_limit or "",
        "building_covered_items": building_covered_items,
        "personal_covered_items": personal_covered_items,
        "not_insured_items": not_insured_items,
        "below_floor_building_covered": below_floor_building,
        "below_floor_personal_covered": below_floor_personal,
        "below_floor_not_insured": below_floor_not,
    }

    # ---- AI-style overview (deterministic) ----
    if level == "High":
        base_headline = "High-risk policy excerpt with multiple potential coverage pitfalls."
    elif level == "Medium":
        base_headline = "Moderate-risk policy excerpt with a mix of protections and carve-outs."
    else:
        base_headline = "Relatively clean policy excerpt with limited obvious gotchas."

    if event_type:
        headline = f"{base_headline} Focused on {event_type.replace('_', ' ')} coverage."
    else:
        headline = base_headline

    strengths = []
    watchouts = []
    negotiation_points = []

    if building_limit or personal_limit:
        strengths.append(
            "Document clearly states building and/or personal property coverage caps."
        )
    if building_covered_items or personal_covered_items:
        strengths.append(
            "Includes structured lists of what is insured, which can reduce ambiguity."
        )
    if law:
        strengths.append("Governing law is specified, which can anchor dispute resolution.")
    if not (cancellation or nonrenewal):
        strengths.append(
            "No explicit cancellation or non-renewal hooks detected in this excerpt."
        )
    if not deadlines:
        strengths.append("No strict time-bound notice windows clearly captured by regex.")
    if not exclusions:
        strengths.append(
            "Exclusion language appears limited or not explicitly stated in this excerpt."
        )

    if exclusions:
        watchouts.append(
            "Exclusion language present that may narrow coverage in practice."
        )
    if excluded_perils:
        watchouts.append(
            "Some perils appear explicitly excluded: " + ", ".join(excluded_perils[:6])
        )
    if deadlines:
        watchouts.append(
            "Strict timing/notice language is present; late reporting could jeopardize claims."
        )
    if cancellation or nonrenewal:
        watchouts.append(
            "Carrier retains cancellation or non-renewal rights that could affect long-term coverage."
        )
    if deductible_sentence and not (
        limit_sentence or building_limit or personal_limit or generic_up_to
    ):
        watchouts.append(
            "Deductible is mentioned but coverage caps are not clearly quantified in this excerpt."
        )
    if ded_num and limit_num and limit_num > 0 and ded_num > 0.25 * limit_num:
        watchouts.append(
            "Deductible appears high relative to the coverage limit, shifting more risk to the insured."
        )
    if below_floor_building or below_floor_personal or below_floor_not:
        watchouts.append(
            "Coverage in basements or areas below the lowest elevated floor is explicitly limited, which can surprise policyholders."
        )

    if deductible_display == "Not specified" and "deductible" in lower:
        negotiation_points.append(
            "Clarify whether a deductible applies, and at what level, for the described coverage."
        )
    if building_limit or personal_limit:
        negotiation_points.append(
            "Confirm whether building and contents limits are sufficient given property value and risk."
        )
    if exclusions:
        negotiation_points.append(
            "Clarify or narrow broad exclusions, especially those tied to common or likely perils."
        )
    if deadlines:
        negotiation_points.append(
            "Seek more forgiving notice/proof-of-loss timelines to reduce technical denials."
        )
    if cancellation or nonrenewal:
        negotiation_points.append(
            "Explore softening cancellation/non-renewal language or adding insured-friendly conditions."
        )
    if below_floor_building or below_floor_personal:
        negotiation_points.append(
            "Discuss additional mitigation or endorsements for below-grade areas, if they are important to the insured."
        )

    if not strengths:
        strengths = [
            "No clear structural strengths surfaced by the current regex-based pass."
        ]
    if not watchouts:
        watchouts = [
            "No obvious structural or procedural red flags detected in this excerpt."
        ]
    if not negotiation_points:
        negotiation_points = [
            "No immediately obvious negotiation levers surfaced from this excerpt."
        ]

    if level == "High":
        tone = (
            "Overall, this reads like a high-friction policy excerpt with several ways coverage could be narrowed or denied."
        )
    elif level == "Medium":
        tone = (
            "Overall, this excerpt balances meaningful coverage with some levers that could constrain recovery in certain scenarios."
        )
    else:
        tone = (
            "Overall, this excerpt is relatively insured-friendly, though the details still warrant close review."
        )

    overview = {
        "headline": headline,
        "overall_tone": tone,
        "strengths": strengths,
        "watchouts": watchouts,
        "negotiation_points": negotiation_points,
    }

    analysis = {
        "event_type": event_type,
        "risk_assessment": {
            "level": level,
            "score": round(score, 2),
            "rationale": rationale,
        },
        "results": results,
        "overview": overview,
        "raw_text": raw,
    }

    return analysis
