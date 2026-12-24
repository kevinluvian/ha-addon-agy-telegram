"""
Telegram Bot API 10.5 formatting, sanitization, chunk splitting, rich-message
flattening, and reaction emoji validation utilities.

Zero third-party dependencies (Python 3.11+ stdlib only).
"""

from __future__ import annotations

import re
import urllib.parse
from typing import Any

# Official Telegram Bot API 10.5 standard ReactionTypeEmoji whitelist (73 emojis).
# Note: Telegram stores several emojis WITHOUT variation selector-16 (\uFE0F),
# e.g. "❤", "✍", "🕊", "☃", "❤‍🔥", "🤷‍♂", "🤷‍♀".
VALID_REACTION_EMOJIS: frozenset[str] = frozenset(
    {
        "❤", "👍", "👎", "🔥", "🥰", "👏", "😁", "🤔", "🤯", "😱",
        "🤬", "😢", "🎉", "🤩", "🤮", "💩", "🙏", "👌", "🕊", "🤡",
        "🥱", "🥴", "😍", "🐳", "❤‍🔥", "🌚", "🌭", "💯", "🤣", "⚡",
        "🍌", "🏆", "💔", "🤨", "😐", "🍓", "🍾", "💋", "🖕", "😈",
        "😴", "😭", "🤓", "👻", "👨‍💻", "👀", "🎃", "🙈", "😇", "😨",
        "🤝", "✍", "🤗", "🫡", "🎅", "🎄", "☃", "💅", "🤪", "🗿",
        "🆒", "💘", "🙉", "🦄", "😘", "💊", "🙊", "😎", "👾", "🤷‍♂",
        "🤷", "🤷‍♀", "😡",
    }
)

RECOMMENDED_PROCESSING_EMOJIS: tuple[str, ...] = (
    "👀",
    "🤔",
    "🫡",
    "⚡",
    "👨‍💻",
    "✍",
    "🔥",
)

TELEGRAM_TEXT_MAX_LEN = 4096
TELEGRAM_RICH_MAX_LEN = 32768

_FENCED_CODE_RE = re.compile(
    r"(^|\n)([ \t]{0,3})(`{3,}|~{3,})([^\n]*)\n"
    r"(?:[ \t]{0,3}\3[ \t]*(?=\n|$)|(.*?)(?:\n[ \t]{0,3}\3[ \t]*(?=\n|$)|\Z))",
    re.DOTALL,
)
_INLINE_CODE_RE = re.compile(r"(`+)([^`\n]+?)\1")
_MD_FILE_LINK_RE = re.compile(r"\[([^\]]+)\]\(file://[^)\s]+\)")
_ANGLE_FILE_LINK_RE = re.compile(r"<file://([^>\s]+)>")
_BARE_FILE_LINK_RE = re.compile(r"(?<!`)file://([^\s<>()\[\]\"']+)")
_SAFE_URL_SCHEMES = ("https://", "http://", "tg://", "mailto:")
_LANG_SAFE_RE = re.compile(r"^[A-Za-z0-9_+#.-]{1,40}$")

# Telegram HTML / Rich HTML tags allowed to pass through sanitize_rich_markdown.
_VALID_RICH_HTML_TAG_RE = re.compile(
    r"</?(?:tg-thinking|tg-spoiler|tg-emoji|tg-time|details|summary|"
    r"b|strong|i|em|u|ins|s|strike|del|code|pre|a|blockquote|"
    r"sub|sup|mark|p|h[1-6]|ul|ol|li|table|thead|tbody|tr|th|td|hr|br)\b[^>]*>",
    re.IGNORECASE,
)
_TG_TIME_TAG_RE = re.compile(
    r"<tg-time\s+unix=\"\d+\"(?:\s+format=\"[rRwWdDtT]{1,4}\")?\s*>[^<]*</tg-time>"
)
_DISPLAY_MATH_RE = re.compile(r"\$\$[\s\S]+?\$\$")
_PIPE_TABLE_RE = re.compile(
    r"^\s*\|?.+\|.+\n\s*\|?\s*:?-{3,}:?\s*(?:\|\s*:?-{3,}:?\s*)+\|?\s*$",
    re.MULTILINE,
)
_HEADING_RE = re.compile(r"^[ \t]{0,3}#{1,6}[ \t]+\S", re.MULTILINE)
_TASK_LIST_RE = re.compile(r"^[ \t]*[-*+][ \t]+\[[ xX]\][ \t]+", re.MULTILINE)


def utf16_len(text: str) -> int:
    """Return text length in UTF-16 code units (Telegram Bot API's length unit)."""
    if not text:
        return 0
    return len(text.encode("utf-16-le")) // 2


def truncate_utf16(text: str, max_units: int, *, from_end: bool = False) -> str:
    """
    Truncate `text` to at most `max_units` UTF-16 code units without splitting
    surrogate pairs.
    """
    if max_units <= 0 or not text:
        return ""
    if utf16_len(text) <= max_units:
        return text
    if not from_end:
        # Binary search max Python prefix whose UTF-16 length <= max_units
        lo, hi = 0, len(text)
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if utf16_len(text[:mid]) <= max_units:
                lo = mid
            else:
                hi = mid - 1
        return text[:lo]
    # Take suffix from end with UTF-16 length <= max_units
    lo, hi = 0, len(text)
    while lo < hi:
        mid = (lo + hi) // 2
        if utf16_len(text[mid:]) <= max_units:
            hi = mid
        else:
            lo = mid + 1
    return text[lo:]


def safe_tail_preview(md: str, max_utf16: int) -> str:
    """
    Return a tail preview of streaming Markdown capped to `max_utf16` UTF-16 units
    without cutting inside an open fenced code block and inverting rendering.
    """
    text = (md or "").strip()
    if not text:
        return ""
    if utf16_len(text) <= max_utf16:
        # Close any currently unclosed fence for clean streaming HTML preview
        in_f, f_ch, f_len, _f_hdr = False, "", 0, ""
        for ln in text.split("\n"):
            in_f, f_ch, f_len, _f_hdr = _update_fence_state(ln, in_f, f_ch, f_len, _f_hdr)
        if in_f:
            return f"{text}\n{f_ch * f_len}"
        return text

    budget = max(64, max_utf16 - 40)
    tail = truncate_utf16(text, budget, from_end=True)
    cut_pos = len(text) - len(tail)
    # Determine whether the prefix before `cut_pos` left us inside a fenced code block
    prefix = text[:cut_pos]
    in_f, f_ch, f_len, f_hdr = False, "", 0, ""
    for ln in prefix.split("\n"):
        in_f, f_ch, f_len, f_hdr = _update_fence_state(ln, in_f, f_ch, f_len, f_hdr)
    # Snap tail to next newline when inside a line if possible
    nl = tail.find("\n")
    if nl != -1 and nl < len(tail) // 4:
        in_f, f_ch, f_len, f_hdr = _update_fence_state(tail[:nl], in_f, f_ch, f_len, f_hdr)
        tail = tail[nl + 1 :]
    if in_f:
        preview = f"…\n{f_hdr}\n{tail}"
    else:
        preview = f"…\n{tail}"
    # Close any unclosed fence at the end of preview
    end_in_f, end_ch, end_len, _ = False, "", 0, ""
    for ln in preview.split("\n"):
        end_in_f, end_ch, end_len, _ = _update_fence_state(ln, end_in_f, end_ch, end_len, _)
    if end_in_f:
        preview = f"{preview}\n{end_ch * end_len}"
    return preview


def normalize_reaction_emoji(raw: str | None) -> tuple[str | None, str | None]:
    """
    Validate and normalize a Telegram reaction emoji or custom emoji ID.

    Returns:
      - ("emoji", normalized_emoji) if valid in Telegram's 73-emoji set
      - ("custom_emoji", digits) if raw is an ASCII numeric custom_emoji_id
      - (None, None) if empty or unsupported
    """
    if not raw:
        return (None, None)
    cleaned = raw.strip()
    if not cleaned:
        return (None, None)

    if cleaned in VALID_REACTION_EMOJIS:
        return ("emoji", cleaned)

    stripped = cleaned.replace("\ufe0f", "").replace("\ufe0e", "")
    if stripped in VALID_REACTION_EMOJIS:
        return ("emoji", stripped)

    if cleaned.isascii() and cleaned.isdigit():
        return ("custom_emoji", cleaned)

    return (None, None)


def is_valid_reaction_emoji(raw: str | None) -> bool:
    """Return True if raw normalizes to a valid standard Telegram reaction emoji."""
    kind, _ = normalize_reaction_emoji(raw)
    return kind == "emoji"


def _escape_html(text: str, *, attr: bool = False) -> str:
    """Escape text using only Telegram-supported HTML entities."""
    escaped = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    if attr:
        escaped = escaped.replace('"', "&quot;")
    return escaped


def _split_fenced_segments(text: str) -> list[tuple[bool, str]]:
    """
    Split text into [(is_fenced_code, segment), ...] so sanitizers and detectors
    can operate strictly outside fenced code blocks.
    """
    segments: list[tuple[bool, str]] = []
    pos = 0
    for m in _FENCED_CODE_RE.finditer(text):
        # Include any leading newline outside the code fence in the non-code segment
        fence_start = m.start() + len(m.group(1))
        if fence_start > pos:
            segments.append((False, text[pos:fence_start]))
        segments.append((True, text[fence_start : m.end()]))
        pos = m.end()
    if pos < len(text):
        segments.append((False, text[pos:]))
    return segments


def _sanitize_file_links_prose(segment: str) -> str:
    """Replace markdown and bare file:// links inside a non-fenced text segment."""
    # 1. Replace [label](file:///...) BEFORE protecting inline code, because labels
    #    frequently look like [`SymbolName`](file:///path/to/file.py#L1-L5).
    def _replace_md_link(m: re.Match[str]) -> str:
        label = m.group(1).strip()
        if label.startswith("`") and label.endswith("`") and len(label) >= 2:
            label = label[1:-1].strip()
        return f"`{label}`"

    out = _MD_FILE_LINK_RE.sub(_replace_md_link, segment)

    # 2. Protect remaining inline code spans so literal `file:///...` examples stay intact.
    inline_placeholders: list[str] = []

    def _stash_inline(m: re.Match[str]) -> str:
        idx = len(inline_placeholders)
        inline_placeholders.append(m.group(0))
        return f"\x00FLIC{idx}\x00"

    out = _INLINE_CODE_RE.sub(_stash_inline, out)

    # 3. Replace <file:///...> autolinks.
    out = _ANGLE_FILE_LINK_RE.sub(lambda m: f"`{m.group(1)}`", out)

    # 4. Replace bare file:///... links while preserving trailing sentence punctuation.
    def _replace_bare(m: re.Match[str]) -> str:
        raw_path = m.group(1)
        trailing = ""
        while raw_path and raw_path[-1] in ".,;:!?":
            trailing = raw_path[-1] + trailing
            raw_path = raw_path[:-1]
        if not raw_path:
            return trailing
        return f"`{raw_path}`{trailing}"

    out = _BARE_FILE_LINK_RE.sub(_replace_bare, out)

    for idx, original in enumerate(inline_placeholders):
        out = out.replace(f"\x00FLIC{idx}\x00", original)
    return out


def sanitize_file_links(md: str) -> str:
    """
    Replace `[label](file:///...)` with `` `label` `` and strip bare `file:///...`
    URIs outside fenced code blocks so Telegram never renders broken file links.
    """
    if "file://" not in md:
        return md
    parts: list[str] = []
    for is_fence, seg in _split_fenced_segments(md):
        parts.append(seg if is_fence else _sanitize_file_links_prose(seg))
    return "".join(parts)


def _extract_markdown_links(
    text: str,
    stash_fn: Any,
) -> str:
    """
    Parse `[label](url)` supporting one level of balanced parentheses inside URLs
    (e.g. Wikipedia links) and safe URL schemes only.
    """
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "[" and (i == 0 or text[i - 1] != "!"):
            close_bracket = text.find("]", i + 1)
            if close_bracket != -1 and close_bracket + 1 < n and text[close_bracket + 1] == "(":
                label = text[i + 1 : close_bracket]
                # Avoid spanning across blank lines or nested unclosed brackets
                if "\n\n" not in label and "[" not in label:
                    url_start = close_bracket + 2
                    depth = 1
                    j = url_start
                    while j < n and depth > 0:
                        ch = text[j]
                        if ch in "\n\r":
                            break
                        if ch == "(":
                            depth += 1
                        elif ch == ")":
                            depth -= 1
                            if depth == 0:
                                break
                        j += 1
                    if depth == 0:
                        url = text[url_start:j].strip()
                        if url.startswith("<") and url.endswith(">"):
                            url = url[1:-1].strip()
                        if any(url.lower().startswith(scheme) for scheme in _SAFE_URL_SCHEMES):
                            out.append(stash_fn(label, url))
                            i = j + 1
                            continue
        out.append(text[i])
        i += 1
    return "".join(out)


_INLINE_TAG_RE = re.compile(r"<(/?)(b|i|s|u|tg-spoiler|a|code)\b[^>]*>")


def _has_balanced_inline_tags(text: str) -> bool:
    """Return True iff HTML inline tags inside `text` are properly balanced."""
    stack: list[str] = []
    for m in _INLINE_TAG_RE.finditer(text):
        closing = bool(m.group(1))
        tag = m.group(2).lower()
        if not closing:
            stack.append(tag)
        else:
            if not stack or stack[-1] != tag:
                return False
            stack.pop()
    return not stack


def _sub_balanced(pattern: str, open_tag: str, close_tag: str, text: str) -> str:
    """Substitute inline Markdown only when captured content has balanced HTML tags."""
    def _repl(m: re.Match[str]) -> str:
        inner = m.group(1)
        if not _has_balanced_inline_tags(inner):
            return m.group(0)
        return f"{open_tag}{inner}{close_tag}"

    return re.sub(pattern, _repl, text)


def _replace_bold_stars(text: str) -> str:
    """
    Convert `**...**` to `<b>...</b>` while preserving proper nesting for both
    `**bold *italic***` (odd single `*` inside -> consume 1st `*` of `***`) and
    `*italic **bold***` (even single `*` inside -> leave trailing `*` outside).
    """
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i : i + 2] == "**" and i + 2 < n and not text[i + 2].isspace() and text[i + 2] != "*":
            j = text.find("**", i + 2)
            while j != -1:
                inner = text[i + 2 : j]
                if "\n" in inner:
                    j = -1
                    break
                # If closing ** is immediately followed by a single * (***), check whether
                # inner has an odd count of single * (e.g. `**bold *italic***`).
                if j + 2 < n and text[j + 2] == "*" and (j + 3 >= n or text[j + 3] != "*"):
                    if inner.count("*") % 2 == 1:
                        inner = text[i + 2 : j + 1]
                        end_idx = j + 3
                    else:
                        end_idx = j + 2
                else:
                    end_idx = j + 2
                if inner and not inner[-1].isspace() and _has_balanced_inline_tags(inner):
                    out.append(f"<b>{inner}</b>")
                    i = end_idx
                    break
                j = text.find("**", j + 2)
            else:
                out.append("**")
                i += 2
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


def _format_inline_html(text: str) -> str:
    """Apply inline Markdown formatting to already HTML-escaped text."""
    # Bold + italic (***text***)
    text = _sub_balanced(r"\*\*\*(?=\S)(.+?)(?<=\S)\*\*\*", "<b><i>", "</i></b>", text)
    # Bold (**text** with parity-aware *** boundary handling, and word-boundary __text__)
    text = _replace_bold_stars(text)
    text = _sub_balanced(r"(?<!\w)__(?=\S)([^_\n]+?)(?<=\S)__(?!\w)", "<b>", "</b>", text)
    # Strikethrough
    text = _sub_balanced(r"~~(?=\S)(.+?)(?<=\S)~~", "<s>", "</s>", text)
    # Spoiler
    text = _sub_balanced(r"\|\|(?=\S)(.+?)(?<=\S)\|\|", "<tg-spoiler>", "</tg-spoiler>", text)
    # Italic (*text* and strict word-boundary _text_ so snake_case and 2*3*4 stay untouched)
    text = _sub_balanced(r"(?<![\w*])\*(?!\s|\*)(.+?)(?<!\s|\*)\*(?![\w*])", "<i>", "</i>", text)
    text = _sub_balanced(r"(?<!\w)_(?!\s|_)([^_\n]+?)(?<!\s|_)_(?!\w)", "<i>", "</i>", text)
    return text


def markdown_to_telegram_html(md: str) -> str:
    """
    Convert Markdown to Telegram Bot API HTML (`parse_mode="HTML"`).

    - Strips/converts broken `file://` links first.
    - Preserves fenced code blocks (`<pre><code class="language-...">`) and inline `<code>`.
    - Protects `snake_case` / `a_b_c` identifiers from accidental italicization.
    - Supports headings, blockquotes (auto-expandable when long), lists/task lists,
      bold, italic, strikethrough, spoilers, links, and `<tg-time>` tags.
    """
    if not md:
        return ""

    text = sanitize_file_links(md)

    code_blocks: list[str] = []
    inline_codes: list[str] = []
    tg_times: list[str] = []
    links: list[tuple[str, str]] = []

    # 1. Extract fenced code blocks first.
    def _stash_fence(m: re.Match[str]) -> str:
        prefix = m.group(1)
        raw_lang = m.group(4).strip().split()[0] if m.group(4).strip() else ""
        code = m.group(5) or ""
        esc_code = _escape_html(code)
        if raw_lang and _LANG_SAFE_RE.match(raw_lang):
            rendered = f'<pre><code class="language-{_escape_html(raw_lang, attr=True)}">{esc_code}</code></pre>'
        else:
            rendered = f"<pre>{esc_code}</pre>"
        idx = len(code_blocks)
        code_blocks.append(rendered)
        return f"{prefix}\x00TGCB{idx}\x00"

    text = _FENCED_CODE_RE.sub(_stash_fence, text)

    # 2. Extract inline code spans.
    def _stash_inline(m: re.Match[str]) -> str:
        idx = len(inline_codes)
        inline_codes.append(f"<code>{_escape_html(m.group(2))}</code>")
        return f"\x00TGIC{idx}\x00"

    text = _INLINE_CODE_RE.sub(_stash_inline, text)

    # 3. Preserve explicit <tg-time ...>...</tg-time> tags.
    def _stash_tg_time(m: re.Match[str]) -> str:
        idx = len(tg_times)
        tg_times.append(m.group(0))
        return f"\x00TGDT{idx}\x00"

    text = _TG_TIME_TAG_RE.sub(_stash_tg_time, text)

    # 4. Extract Markdown links before HTML-escaping URLs.
    def _stash_link(label: str, url: str) -> str:
        idx = len(links)
        links.append((label, url))
        return f"\x00TGLK{idx}\x00"

    text = _extract_markdown_links(text, _stash_link)

    # 5. Escape all remaining raw HTML characters.
    text = _escape_html(text)

    # 6. Process block-level structures line-by-line.
    lines = text.split("\n")
    rendered_lines: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]

        # Contiguous blockquote block (`> ...`, already escaped to `&gt;`)
        if re.match(r"^[ \t]*&gt;(?:[ \t]|$)", line):
            quote_lines: list[str] = []
            while i < len(lines) and re.match(r"^[ \t]*&gt;(?:[ \t]|$)", lines[i]):
                q_content = re.sub(r"^[ \t]*&gt;[ \t]?", "", lines[i])
                quote_lines.append(_format_inline_html(q_content))
                i += 1
            joined = "\n".join(quote_lines)
            if len(quote_lines) > 5 or len(joined) > 350:
                rendered_lines.append(f"<blockquote expandable>{joined}</blockquote>")
            else:
                rendered_lines.append(f"<blockquote>{joined}</blockquote>")
            continue

        # Horizontal rules
        if re.match(r"^[ \t]*(?:[-*_][ \t]*){3,}$", line):
            rendered_lines.append("───")
            i += 1
            continue

        # Headings: `# Title` -> `<b>Title</b>`
        hm = re.match(r"^[ \t]{0,3}#{1,6}[ \t]+(.+?)(?:[ \t]+#+)?[ \t]*$", line)
        if hm:
            inner = _format_inline_html(hm.group(1))
            # Avoid redundant nested <b><b>...</b></b>
            inner = re.sub(r"</?b>", "", inner)
            rendered_lines.append(f"<b>{inner}</b>")
            i += 1
            continue

        # Task lists: `- [ ] item` / `- [x] item`
        tm = re.match(r"^([ \t]*)[-*+][ \t]+\[([ xX])\][ \t]+(.+)$", line)
        if tm:
            mark = "☑" if tm.group(2).lower() == "x" else "☐"
            rendered_lines.append(f"{tm.group(1)}{mark} {_format_inline_html(tm.group(3))}")
            i += 1
            continue

        # Unordered list bullets: `- item` / `* item` -> `• item`
        lm = re.match(r"^([ \t]*)[-*+][ \t]+(.+)$", line)
        if lm:
            rendered_lines.append(f"{lm.group(1)}• {_format_inline_html(lm.group(2))}")
            i += 1
            continue

        rendered_lines.append(_format_inline_html(line))
        i += 1

    out = "\n".join(rendered_lines)

    # 7. Restore links (formatted label + escaped href), tg-time, inline code, fenced code.
    for idx, (label, url) in enumerate(links):
        esc_label = _format_inline_html(_escape_html(label))
        esc_url = _escape_html(url, attr=True)
        out = out.replace(f"\x00TGLK{idx}\x00", f'<a href="{esc_url}">{esc_label}</a>')

    for idx, tag in enumerate(tg_times):
        out = out.replace(f"\x00TGDT{idx}\x00", tag)

    for idx, code_html in enumerate(inline_codes):
        out = out.replace(f"\x00TGIC{idx}\x00", code_html)

    for idx, block_html in enumerate(code_blocks):
        out = out.replace(f"\x00TGCB{idx}\x00", block_html)

    return out


def _sanitize_rich_prose(segment: str) -> str:
    """Escape currency `$` and stray `<`/`>` inside non-fenced Rich Markdown prose."""
    placeholders: list[str] = []

    def _stash(m: re.Match[str]) -> str:
        idx = len(placeholders)
        placeholders.append(m.group(0))
        return f"\x00RMST{idx}\x00"

    # Protect inline code, display math $$...$$, and valid Telegram rich HTML tags.
    out = _INLINE_CODE_RE.sub(_stash, segment)
    out = _DISPLAY_MATH_RE.sub(_stash, out)
    out = _VALID_RICH_HTML_TAG_RE.sub(_stash, out)

    # Escape currency `$` followed by digits (e.g. `$100`, `$20.50`, `$1,200`)
    # so two prices in one paragraph don't trigger Rich Markdown LaTeX parsing.
    out = re.sub(r"(?<!\\)\$(?=\d)", r"\\$", out)

    # Escape stray `<` and `>` line-by-line while preserving Markdown blockquotes (`> ...`).
    sanitized_lines: list[str] = []
    for line in out.split("\n"):
        bq = re.match(r"^([ \t]*(?:>[ \t]?)+)(.*)$", line)
        if bq:
            prefix, rest = bq.group(1), bq.group(2)
            rest = rest.replace("<", "&lt;").replace(">", "&gt;")
            sanitized_lines.append(prefix + rest)
        else:
            sanitized_lines.append(line.replace("<", "&lt;").replace(">", "&gt;"))
    out = "\n".join(sanitized_lines)

    for idx, original in enumerate(placeholders):
        out = out.replace(f"\x00RMST{idx}\x00", original)
    return out


def sanitize_rich_markdown(md: str) -> str:
    """
    Prepare Markdown for Telegram Bot API 10.1+ `InputRichMessage.markdown`:
    - Sanitizes `file://` links.
    - Escapes currency `$` (`$100` -> `\\$100`) outside code and `$$...$$` math.
    - Escapes stray raw `<`/`>` outside code blocks, blockquotes, and valid Telegram tags.
    """
    if not md:
        return ""
    text = sanitize_file_links(md)
    parts: list[str] = []
    for is_fence, seg in _split_fenced_segments(text):
        parts.append(seg if is_fence else _sanitize_rich_prose(seg))
    return "".join(parts)


def needs_rich_message(md: str) -> bool:
    """
    Return True when Markdown benefits from Bot API 10.1+ `sendRichMessage`:
    contains pipe tables, `#` headings, task lists `- [ ]`/`- [x]`,
    display LaTeX `$$...$$` (all checked outside fenced code blocks), or utf16_len > 4000.
    """
    if not md:
        return False
    if utf16_len(md) > 4000:
        return True

    prose = "\n".join(seg for is_fence, seg in _split_fenced_segments(md) if not is_fence)
    if _PIPE_TABLE_RE.search(prose):
        return True
    if _HEADING_RE.search(prose):
        return True
    if _TASK_LIST_RE.search(prose):
        return True
    if _DISPLAY_MATH_RE.search(prose):
        return True
    return False


def _update_fence_state(
    line: str,
    in_fence: bool,
    fence_char: str,
    fence_len: int,
    fence_header: str,
) -> tuple[bool, str, int, str]:
    """Track fenced code block opening/closing state for a single Markdown line."""
    stripped = line.lstrip(" \t")
    indent_len = len(line) - len(stripped)
    if indent_len <= 3:
        if not in_fence:
            m = re.match(r"^(`{3,}|~{3,})(.*)$", stripped)
            if m:
                delim = m.group(1)
                info = m.group(2)
                # Backtick fence info strings cannot contain backticks
                if delim[0] == "`" and "`" in info:
                    return (in_fence, fence_char, fence_len, fence_header)
                return (True, delim[0], len(delim), f"{delim}{info}")
        else:
            if re.match(rf"^{re.escape(fence_char)}{{{fence_len},}}[ \t]*$", stripped):
                return (False, "", 0, "")
    return (in_fence, fence_char, fence_len, fence_header)


def _split_raw_markdown_once(md: str, limit: int) -> list[str]:
    """
    Split raw Markdown into chunks of at most `limit` UTF-16 code units at
    paragraph/line/space boundaries, closing any open fenced code block at chunk
    end and reopening it on the next chunk with the original language tag.
    """
    text = md.strip()
    if not text:
        return []
    if utf16_len(text) <= limit:
        return [text]

    lines = text.split("\n")
    chunks: list[str] = []
    cur_lines: list[str] = []
    cur_len = 0

    in_fence = False
    fence_char = ""
    fence_len = 0
    fence_header = ""

    def _lines_u16(ls: list[str]) -> int:
        if not ls:
            return 0
        return sum(utf16_len(x) for x in ls) + (len(ls) - 1)

    def _flush() -> None:
        nonlocal cur_lines, cur_len
        if not cur_lines:
            return
        body = "\n".join(cur_lines)
        if in_fence:
            body = f"{body}\n{fence_char * fence_len}"
        body = body.strip()
        if body:
            chunks.append(body)
        if in_fence:
            cur_lines = [fence_header]
            cur_len = utf16_len(fence_header)
        else:
            cur_lines = []
            cur_len = 0

    for line in lines:
        close_reserve = (fence_len + 1) if in_fence else 0
        header_reserve = (utf16_len(fence_header) + 1) if in_fence else 0
        max_line_len = max(64, limit - close_reserve - header_reserve)
        line_u16 = utf16_len(line)

        if line_u16 > max_line_len:
            if cur_lines and not (in_fence and len(cur_lines) == 1 and cur_lines[0] == fence_header):
                _flush()
            remaining = line
            while utf16_len(remaining) > max_line_len:
                prefix = truncate_utf16(remaining, max_line_len)
                cut = prefix.rfind(" ")
                if cut < len(prefix) // 2:
                    cut = len(prefix)
                if cut <= 0:
                    cut = max(1, len(prefix))
                part = remaining[:cut].rstrip()
                remaining = (
                    remaining[cut:].lstrip()
                    if cut < len(remaining) and remaining[cut] == " "
                    else remaining[cut:]
                )
                cur_lines.append(part)
                cur_len = _lines_u16(cur_lines)
                _flush()
            if remaining:
                cur_lines.append(remaining)
                cur_len = _lines_u16(cur_lines)
            in_fence, fence_char, fence_len, fence_header = _update_fence_state(
                line, in_fence, fence_char, fence_len, fence_header
            )
            continue

        next_in_fence, next_char, next_flen, next_header = _update_fence_state(
            line, in_fence, fence_char, fence_len, fence_header
        )
        projected_close = (next_flen + 1) if next_in_fence else 0
        added_len = line_u16 + (1 if cur_lines else 0)
        if cur_lines and (cur_len + added_len + projected_close) > limit:
            if not in_fence:
                blank_idx = -1
                for idx in range(len(cur_lines) - 1, 0, -1):
                    if cur_lines[idx].strip() == "":
                        blank_idx = idx
                        break
                if blank_idx > 0 and blank_idx >= len(cur_lines) // 2:
                    prefix = "\n".join(cur_lines[:blank_idx]).strip()
                    tail = cur_lines[blank_idx + 1 :]
                    if prefix:
                        chunks.append(prefix)
                    cur_lines = tail
                    cur_len = _lines_u16(cur_lines)
                else:
                    _flush()
            else:
                _flush()

        cur_lines.append(line)
        cur_len = _lines_u16(cur_lines)
        in_fence, fence_char, fence_len, fence_header = (
            next_in_fence,
            next_char,
            next_flen,
            next_header,
        )

    if cur_lines:
        body = "\n".join(cur_lines)
        if in_fence:
            body = f"{body}\n{fence_char * fence_len}"
        body = body.strip()
        if body:
            chunks.append(body)

    return chunks


def split_markdown_chunks(md: str, limit: int = 3800) -> list[str]:
    """
    Split raw Markdown before HTML conversion at paragraph/line/space boundaries,
    closing and reopening fenced code blocks across chunks and verifying that every
    chunk's converted Telegram HTML stays <= 4096 UTF-16 code units.
    """
    text = sanitize_file_links(md).strip()
    if not text:
        return []

    effective_limit = max(256, min(limit, TELEGRAM_TEXT_MAX_LEN))
    initial = _split_raw_markdown_once(text, effective_limit)

    verified: list[str] = []
    queue: list[tuple[str, int]] = [(c, effective_limit) for c in initial]
    while queue:
        chunk, cur_lim = queue.pop(0)
        html_out = markdown_to_telegram_html(chunk)
        html_u16 = utf16_len(html_out)
        if html_u16 <= TELEGRAM_TEXT_MAX_LEN or cur_lim <= 256:
            verified.append(chunk)
        else:
            chunk_u16 = utf16_len(chunk)
            smaller_lim = max(
                256,
                int(cur_lim * (TELEGRAM_TEXT_MAX_LEN - 128) / max(html_u16, 1)),
            )
            if smaller_lim >= chunk_u16:
                smaller_lim = max(256, chunk_u16 // 2)
            sub_chunks = _split_raw_markdown_once(chunk, smaller_lim)
            if len(sub_chunks) <= 1:
                verified.append(chunk)
            else:
                for sub in reversed(sub_chunks):
                    queue.insert(0, (sub, smaller_lim))
    return verified


def _flatten_rich_text(node: Any) -> str:
    """Recursively flatten a Bot API 10.1+ RichText object/list/string to Markdown."""
    if node is None:
        return ""
    if isinstance(node, str):
        return node
    if isinstance(node, list):
        return "".join(_flatten_rich_text(item) for item in node)
    if not isinstance(node, dict):
        return str(node)

    rtype = (node.get("type") or "").lower()
    if "texts" in node:
        inner = _flatten_rich_text(node["texts"])
    elif "text" in node:
        inner = _flatten_rich_text(node["text"])
    else:
        inner = ""

    if rtype == "bold":
        return f"**{inner}**" if inner else ""
    if rtype == "italic":
        return f"*{inner}*" if inner else ""
    if rtype == "strikethrough":
        return f"~~{inner}~~" if inner else ""
    if rtype == "spoiler":
        return f"||{inner}||" if inner else ""
    if rtype == "code":
        return f"`{inner}`" if inner else ""
    if rtype == "mathematical_expression":
        return f"${inner}$" if inner else ""
    if rtype == "url":
        url = node.get("url") or ""
        if url and inner and url != inner:
            return f"[{inner}]({url})"
        return inner or url
    if rtype == "anchor_link":
        return inner
    if rtype == "reference_link":
        return f"[{inner}]" if inner else ""
    if rtype == "button":
        return f"[{inner}]" if inner else ""
    return inner


def _flatten_rich_block(block: dict[str, Any], indent: str = "") -> str:
    """Flatten a single Bot API 10.1+ RichBlock dict into readable Markdown."""
    btype = (block.get("type") or "").lower()

    if btype == "paragraph":
        return _flatten_rich_text(block.get("text"))

    if btype in ("section_heading", "heading"):
        level = block.get("level")
        if not isinstance(level, int) or level < 1 or level > 6:
            level = 2
        heading_text = _flatten_rich_text(block.get("text"))
        return f"{'#' * level} {heading_text}".strip()

    if btype in ("preformatted", "pre"):
        lang = (block.get("language") or "").strip()
        code = _flatten_rich_text(block.get("text"))
        return f"```{lang}\n{code}\n```"

    if btype == "divider":
        return "---"

    if btype == "mathematical_expression":
        expr = _flatten_rich_text(block.get("text"))
        return f"$$\n{expr}\n$$"

    if btype == "footer":
        txt = _flatten_rich_text(block.get("text"))
        return f"_{txt}_" if txt else ""

    if btype in ("blockquote", "block_quotation", "pull_quotation", "pullquote"):
        parts: list[str] = []
        if block.get("blocks"):
            body = _flatten_blocks_list(block["blocks"])
        else:
            body = _flatten_rich_text(block.get("text"))
        for line in body.split("\n"):
            parts.append(f"> {line}" if line else ">")
        credit = _flatten_rich_text(block.get("credit"))
        if credit:
            parts.append(f"> — {credit}")
        return "\n".join(parts)

    if btype in ("expandable_blockquote", "expandable_block_quotation"):
        # Bot API 10.5 replaced `text` with `blocks`; support both for backward compat.
        if block.get("blocks"):
            body = _flatten_blocks_list(block["blocks"])
        else:
            body = _flatten_rich_text(block.get("text"))
        return "\n".join(f"> {line}" if line else ">" for line in body.split("\n"))

    if btype == "details":
        header = _flatten_rich_text(block.get("header") or block.get("summary") or block.get("title"))
        body = _flatten_blocks_list(block.get("blocks") or [])
        if header and body:
            return f"**{header}**\n{body}"
        return header or body

    if btype == "list":
        is_ordered = bool(block.get("is_ordered") or block.get("ordered"))
        start = block.get("start") if isinstance(block.get("start"), int) else 1
        lines: list[str] = []
        for idx, item in enumerate(block.get("items") or []):
            if not isinstance(item, dict):
                item_text = str(item)
                checked = None
            else:
                checked = item.get("is_checked")
                if item.get("blocks"):
                    item_text = _flatten_blocks_list(item["blocks"], indent=indent + "  ")
                else:
                    item_text = _flatten_rich_text(item.get("text"))
            if checked is True:
                marker = "- [x] "
            elif checked is False:
                marker = "- [ ] "
            elif is_ordered:
                marker = f"{start + idx}. "
            else:
                marker = "- "
            sub_lines = item_text.split("\n")
            lines.append(f"{indent}{marker}{sub_lines[0]}")
            for extra in sub_lines[1:]:
                lines.append(f"{indent}  {extra}" if extra else "")
        return "\n".join(lines)

    if btype == "table":
        rows = block.get("rows") or []
        if not rows:
            return ""
        caption = _flatten_rich_text(block.get("caption"))
        rendered_rows: list[list[str]] = []
        max_cols = 0
        for row in rows:
            cells_raw = row.get("cells") if isinstance(row, dict) else row
            if not isinstance(cells_raw, list):
                continue
            row_cells: list[str] = []
            for cell in cells_raw:
                if isinstance(cell, dict):
                    if cell.get("blocks"):
                        cell_txt = _flatten_blocks_list(cell["blocks"]).replace("\n", " ")
                    else:
                        cell_txt = _flatten_rich_text(cell.get("text")).replace("\n", " ")
                else:
                    cell_txt = _flatten_rich_text(cell).replace("\n", " ")
                row_cells.append(cell_txt.replace("|", "\\|").strip())
            max_cols = max(max_cols, len(row_cells))
            rendered_rows.append(row_cells)
        if not rendered_rows or max_cols == 0:
            return caption
        padded = [r + [""] * (max_cols - len(r)) for r in rendered_rows]
        md_lines: list[str] = []
        if caption:
            md_lines.append(f"**{caption}**")
        md_lines.append("| " + " | ".join(padded[0]) + " |")
        md_lines.append("| " + " | ".join("---" for _ in range(max_cols)) + " |")
        for r in padded[1:]:
            md_lines.append("| " + " | ".join(r) + " |")
        return "\n".join(md_lines)

    if btype == "buttons":
        rows = block.get("buttons") or block.get("rows") or []
        labels: list[str] = []
        for row in rows:
            if isinstance(row, list):
                labels.extend(_flatten_rich_text(btn.get("text")) for btn in row if isinstance(btn, dict))
            elif isinstance(row, dict):
                labels.append(_flatten_rich_text(row.get("text")))
        labels = [lbl for lbl in labels if lbl]
        return f"[Buttons: {' | '.join(labels)}]" if labels else ""

    if btype in ("photo", "video", "audio", "document", "animation", "voice_note", "collage", "slideshow", "map"):
        caption = _flatten_rich_text(block.get("caption"))
        if caption:
            return f"[{btype}: {caption}]"
        return f"[{btype}]"

    if btype == "anchor":
        return _flatten_rich_text(block.get("text"))

    # Unknown / future block type fallback so content is never silently dropped
    if block.get("blocks"):
        return _flatten_blocks_list(block["blocks"], indent=indent)
    if block.get("text"):
        return _flatten_rich_text(block["text"])
    if block.get("caption"):
        return _flatten_rich_text(block["caption"])
    return f"[rich block: {btype}]" if btype else ""


def _flatten_blocks_list(blocks: list[Any], indent: str = "") -> str:
    parts: list[str] = []
    for blk in blocks:
        if isinstance(blk, dict):
            rendered = _flatten_rich_block(blk, indent=indent)
            if rendered:
                parts.append(rendered)
        elif blk is not None:
            s = str(blk).strip()
            if s:
                parts.append(s)
    return "\n\n".join(parts)


def flatten_rich_message(rich_msg: dict[str, Any] | None) -> str:
    """
    Recursively flatten an inbound Bot API 10.1+ `Message.rich_message` object
    into readable Markdown so user-sent rich messages (tables, lists, etc.) are
    never silently dropped.
    """
    if not rich_msg or not isinstance(rich_msg, dict):
        return ""
    blocks = rich_msg.get("blocks")
    if isinstance(blocks, list) and blocks:
        return _flatten_blocks_list(blocks).strip()
    if rich_msg.get("markdown"):
        return str(rich_msg["markdown"]).strip()
    if rich_msg.get("text"):
        return _flatten_rich_text(rich_msg["text"]).strip()
    return ""


# ---------------------------------------------------------------------------
# Outbound media directive parsing (`[[send_photo:path | caption]]`, etc.)
# ---------------------------------------------------------------------------

_OUTBOUND_MEDIA_DIRECTIVE_RE = re.compile(
    r"\[\[\s*send_(photo|document|audio|voice|video)\s*:\s*([^\]\n]+?)\s*\]\]",
    re.IGNORECASE,
)
_OUTBOUND_PARTIAL_TAIL_RE = re.compile(
    r"\[\[\s*send_(?:photo|document|audio|voice|video)?[^\]]*$",
    re.IGNORECASE,
)
_LOCAL_MD_IMAGE_RE = re.compile(r"!\[([^\]]*)\]\(([^)\n]+)\)")
_IMAGE_EXTS: frozenset[str] = frozenset({".png", ".jpg", ".jpeg", ".webp", ".gif"})


def _split_fenced_segments(text: str) -> list[tuple[bool, str]]:
    """Split text into `(is_fenced_code, segment)` tuples so code blocks stay untouched."""
    segments: list[tuple[bool, str]] = []
    cur: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in text.splitlines(keepends=True):
        stripped = line.lstrip()
        if not in_fence:
            m = re.match(r"^(`{3,}|~{3,})", stripped)
            if m:
                if cur:
                    segments.append((False, "".join(cur)))
                    cur = []
                in_fence = True
                fence_char = m.group(1)[0]
                fence_len = len(m.group(1))
                cur.append(line)
            else:
                cur.append(line)
        else:
            cur.append(line)
            if re.match(rf"^{re.escape(fence_char)}{{{fence_len},}}\s*$", stripped):
                segments.append((True, "".join(cur)))
                cur = []
                in_fence = False
    if cur:
        segments.append((in_fence, "".join(cur)))
    return segments


def _clean_media_target(raw_target: str) -> str:
    target = raw_target.strip()
    if len(target) >= 2 and target[0] == target[-1] and target[0] in ("'", '"', "`"):
        target = target[1:-1].strip()
    if target.lower().startswith("file://"):
        target = target[7:]
        # Handle file://localhost/path
        if target.lower().startswith("localhost/"):
            target = target[len("localhost") :]
        target = urllib.parse.unquote(target)
    return target.strip()


def extract_outbound_media(markdown: str) -> tuple[str, list[tuple[str, str, str]]]:
    """
    Extract outbound Telegram media directives outside fenced code blocks.

    Supports:
      - `[[send_photo:path/to/file.png]]` or `[[send_photo:path/to/file.png | caption]]`
      - `[[send_document:path | caption]]`, `[[send_audio:...]]`, `[[send_voice:...]]`, `[[send_video:...]]`
      - Local Markdown images `![caption](local/path.png)` (non-HTTP/HTTPS image paths)

    Returns `(cleaned_markdown, items)` where each item is `(kind, path, caption)`.
    """
    if not markdown:
        return ("", [])

    items: list[tuple[str, str, str]] = []
    out_parts: list[str] = []

    for is_fence, seg in _split_fenced_segments(markdown):
        if is_fence:
            out_parts.append(seg)
            continue

        def _replace_directive(m: re.Match[str]) -> str:
            kind = m.group(1).lower()
            body = m.group(2).strip()
            if "|" in body:
                raw_path, raw_cap = body.split("|", 1)
                caption = raw_cap.strip()
            else:
                raw_path, caption = body, ""
            path_str = _clean_media_target(raw_path)
            if path_str:
                items.append((kind, path_str, caption))
            return ""

        cleaned = _OUTBOUND_MEDIA_DIRECTIVE_RE.sub(_replace_directive, seg)

        def _replace_local_img(m: re.Match[str]) -> str:
            alt = m.group(1).strip()
            raw_target = m.group(2).strip()
            # Ignore web/data/tg URLs
            low = raw_target.lower()
            if low.startswith(("http://", "https://", "data:", "tg://")):
                return m.group(0)
            # Strip optional Markdown title: `path "title"`
            if " " in raw_target and not raw_target.lower().startswith("file://"):
                first, rest = raw_target.split(" ", 1)
                if rest.strip().startswith(('"', "'")):
                    raw_target = first
            path_str = _clean_media_target(raw_target)
            ext = ("." + path_str.rsplit(".", 1)[-1].lower()) if "." in path_str else ""
            if path_str and ext in _IMAGE_EXTS:
                items.append(("photo", path_str, alt))
                return ""
            return m.group(0)

        cleaned = _LOCAL_MD_IMAGE_RE.sub(_replace_local_img, cleaned)
        out_parts.append(cleaned)

    cleaned_text = "".join(out_parts)
    # Collapse excessive blank lines left where directives sat on their own lines
    cleaned_text = re.sub(r"\n{3,}", "\n\n", cleaned_text).strip()
    return (cleaned_text, items)


def strip_outbound_media_tags(markdown: str) -> str:
    """Strip completed and in-flight `[[send_...]]` tags for clean streaming previews."""
    if not markdown:
        return ""
    cleaned, _ = extract_outbound_media(markdown)
    # Also hide an incomplete trailing `[[send_photo:...` while streaming tokens
    cleaned = _OUTBOUND_PARTIAL_TAIL_RE.sub("", cleaned)
    return cleaned.strip()


# ---------------------------------------------------------------------------
# Fuzzy group wake-word matching (Damerau-Levenshtein / OSA)
# ---------------------------------------------------------------------------

_WAKE_URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)
_WAKE_EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b")
_WAKE_MENTION_RE = re.compile(r"(?<![\w.])@[A-Za-z0-9_]+")
_WAKE_TOKEN_RE = re.compile(r"[^\W_]+", re.UNICODE)
_CJK_RE = re.compile(r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af]")


def damerau_levenshtein(a: str, b: str, *, max_dist: int | None = None) -> int:
    """
    Compute Optimal String Alignment (restricted Damerau-Levenshtein) distance
    between two strings: insertions, deletions, substitutions, and adjacent
    character transpositions each cost 1.

    If `max_dist` is provided and the true distance exceeds `max_dist`, returns
    `max_dist + 1` early.
    """
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if max_dist is not None and abs(la - lb) > max_dist:
        return max_dist + 1
    if la == 0:
        return lb if max_dist is None or lb <= max_dist else max_dist + 1
    if lb == 0:
        return la if max_dist is None or la <= max_dist else max_dist + 1

    prev2: list[int] | None = None
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        curr = [i] + [0] * lb
        ai = a[i - 1]
        row_min = i
        for j in range(1, lb + 1):
            cost = 0 if ai == b[j - 1] else 1
            best = min(
                prev[j] + 1,          # deletion
                curr[j - 1] + 1,      # insertion
                prev[j - 1] + cost,   # substitution
            )
            if (
                prev2 is not None
                and i > 1
                and j > 1
                and ai == b[j - 2]
                and a[i - 2] == b[j - 1]
            ):
                trans = prev2[j - 2] + 1
                if trans < best:
                    best = trans
            curr[j] = best
            if best < row_min:
                row_min = best
        if max_dist is not None and row_min > max_dist:
            return max_dist + 1
        prev2 = prev
        prev = curr
    dist = prev[lb]
    if max_dist is not None and dist > max_dist:
        return max_dist + 1
    return dist


def parse_wake_words(raw: str | None) -> list[str]:
    """
    Parse a comma-, semicolon-, or newline-separated list of group wake words/phrases.
    Normalizes internal whitespace and case, preserves order, and deduplicates.
    """
    if not raw:
        return []
    seen: set[str] = set()
    result: list[str] = []
    for part in re.split(r"[,\n;]+", str(raw)):
        cleaned = " ".join(part.strip().split()).lower()
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)
        result.append(cleaned)
    return result


def _wake_word_typo_limit(word: str, max_typos: int) -> int:
    """Length-safe edit-distance cap to prevent short-word false positives."""
    if max_typos <= 0:
        return 0
    n = len(word)
    if n <= 3:
        return 0
    if n <= 5:
        return min(max_typos, 1)
    return max_typos


def _tokenize_for_wake_words(text: str) -> tuple[str, list[str]]:
    """Strip URLs, email addresses, and @mentions; return (cleaned_lower, word_tokens)."""
    cleaned = _WAKE_URL_RE.sub(" ", text)
    cleaned = _WAKE_EMAIL_RE.sub(" ", cleaned)
    cleaned = _WAKE_MENTION_RE.sub(" ", cleaned)
    low = cleaned.lower()
    return (low, _WAKE_TOKEN_RE.findall(low))


def matches_wake_word(
    text: str,
    wake_words: list[str],
    *,
    max_typos: int = 1,
) -> str | None:
    """
    Return the first matching wake word/phrase from `wake_words` found in `text`
    using length-safe fuzzy Damerau-Levenshtein matching, or None.

    - Ignores URLs, email addresses, and `@username` mentions.
    - Exact match only for words of length <= 3 (e.g. "bot" never matches "not").
    - At most 1 typo for 4–5 char words, and up to `max_typos` (clamped 0..2)
      for 6+ char words (e.g. "helper" matches "helpr", "hlper", "hepler",
      "hellper", "helpet" at max_typos=1, while rejecting "help" and "hello").
    - Supports multi-word wake phrases (sliding window) and CJK wake words.
    """
    if not text or not wake_words:
        return None
    clamped_typos = max(0, min(2, int(max_typos)))
    cleaned_low, tokens = _tokenize_for_wake_words(text)
    if not tokens and not cleaned_low.strip():
        return None

    for wake in wake_words:
        norm = " ".join(str(wake).strip().split()).lower()
        if not norm:
            continue
        if _CJK_RE.search(norm):
            if norm in cleaned_low:
                return wake
            continue
        w_tokens = _WAKE_TOKEN_RE.findall(norm)
        if not w_tokens or len(tokens) < len(w_tokens):
            continue
        if len(w_tokens) == 1:
            target = w_tokens[0]
            lim = _wake_word_typo_limit(target, clamped_typos)
            tlen = len(target)
            for tok in tokens:
                if abs(len(tok) - tlen) > lim:
                    continue
                if lim == 0:
                    if tok == target:
                        return wake
                elif damerau_levenshtein(tok, target, max_dist=lim) <= lim:
                    return wake
        else:
            k = len(w_tokens)
            lims = [_wake_word_typo_limit(w, clamped_typos) for w in w_tokens]
            for start in range(len(tokens) - k + 1):
                total_dist = 0
                ok = True
                for offset in range(k):
                    tok = tokens[start + offset]
                    w = w_tokens[offset]
                    lim = lims[offset]
                    if abs(len(tok) - len(w)) > lim:
                        ok = False
                        break
                    d = 0 if tok == w else damerau_levenshtein(tok, w, max_dist=lim)
                    if d > lim:
                        ok = False
                        break
                    total_dist += d
                    if total_dist > clamped_typos:
                        ok = False
                        break
                if ok:
                    return wake
    return None


# ---------------------------------------------------------------------------
# Vault credential request directives: [[request_credential: slug | Label | domains]]
# ---------------------------------------------------------------------------

_VAULT_REQUEST_RE = re.compile(
    r"\[\[\s*request_credential\s*:\s*([^\]]+?)\s*\]\]",
    re.IGNORECASE,
)
_OTP_REQUEST_RE = re.compile(
    r"\[\[\s*request_otp\s*:\s*([^\]]+?)\s*\]\]",
    re.IGNORECASE,
)
_BROWSER_ACTION_RE = re.compile(
    r"\[\[\s*request_browser_action\s*:\s*([^\]]+?)\s*\]\]",
    re.IGNORECASE,
)
_VAULT_REQUEST_PARTIAL_TAIL_RE = re.compile(
    r"\[\[\s*request_(?:credential|otp|browser_action)\b[^\]]*\Z",
    re.IGNORECASE,
)


def extract_vault_requests(markdown: str) -> tuple[str, list[tuple[str, str, list[str]]]]:
    """
    Extract `[[request_credential: slug | Label | domain1, domain2]]` directives
    outside fenced code blocks.

    Returns `(cleaned_markdown, requests)` where each entry is `(slug, label, domains)`.
    """
    if not markdown:
        return ("", [])
    requests: list[tuple[str, str, list[str]]] = []
    out_parts: list[str] = []

    for is_fence, seg in _split_fenced_segments(markdown):
        if is_fence:
            out_parts.append(seg)
            continue

        def _replace(m: re.Match[str]) -> str:
            body = m.group(1).strip()
            parts = [p.strip() for p in body.split("|")]
            slug = parts[0] if len(parts) >= 1 else ""
            label = parts[1] if len(parts) >= 2 and parts[1] else slug
            dom_raw = parts[2] if len(parts) >= 3 else ""
            domains = [d.strip() for d in re.split(r"[,\s;]+", dom_raw) if d.strip()]
            if slug or label:
                requests.append((slug, label, domains))
            return ""

        out_parts.append(_VAULT_REQUEST_RE.sub(_replace, seg))

    cleaned = "".join(out_parts)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
    return (cleaned, requests)


def extract_otp_requests(markdown: str) -> tuple[str, list[tuple[str, list[str]]]]:
    """
    Extract `[[request_otp: Label | domain1, domain2]]` directives outside fenced code blocks.

    Returns `(cleaned_markdown, requests)` where each entry is `(label, domains)`.
    """
    if not markdown:
        return ("", [])
    requests: list[tuple[str, list[str]]] = []
    out_parts: list[str] = []

    for is_fence, seg in _split_fenced_segments(markdown):
        if is_fence:
            out_parts.append(seg)
            continue

        def _replace(m: re.Match[str]) -> str:
            body = m.group(1).strip()
            parts = [p.strip() for p in body.split("|")]
            label = parts[0] if len(parts) >= 1 and parts[0] else "One-Time Code"
            dom_raw = parts[1] if len(parts) >= 2 else ""
            domains = [d.strip() for d in re.split(r"[,\s;]+", dom_raw) if d.strip()]
            requests.append((label, domains))
            return ""

        out_parts.append(_OTP_REQUEST_RE.sub(_replace, seg))

    cleaned = "".join(out_parts)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
    return (cleaned, requests)


def extract_browser_action_requests(markdown: str) -> tuple[str, list[tuple[str, str]]]:
    """
    Extract `[[request_browser_action: reason | optional_domain]]` directives outside fenced code blocks.

    Returns `(cleaned_markdown, actions)` where each entry is `(reason, domain)`.
    """
    if not markdown:
        return ("", [])
    actions: list[tuple[str, str]] = []
    out_parts: list[str] = []

    for is_fence, seg in _split_fenced_segments(markdown):
        if is_fence:
            out_parts.append(seg)
            continue

        def _replace(m: re.Match[str]) -> str:
            body = m.group(1).strip()
            parts = [p.strip() for p in body.split("|")]
            reason = parts[0] if len(parts) >= 1 and parts[0] else "Complete the manual verification step in Chromium"
            domain = parts[1] if len(parts) >= 2 else ""
            actions.append((reason, domain))
            return ""

        out_parts.append(_BROWSER_ACTION_RE.sub(_replace, seg))

    cleaned = "".join(out_parts)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
    return (cleaned, actions)


def strip_vault_request_tags(markdown: str) -> str:
    """Strip completed and in-flight vault/OTP/browser-handoff tags for streaming previews."""
    if not markdown:
        return ""
    cleaned, _ = extract_vault_requests(markdown)
    cleaned, _ = extract_otp_requests(cleaned)
    cleaned, _ = extract_browser_action_requests(cleaned)
    cleaned = _VAULT_REQUEST_PARTIAL_TAIL_RE.sub("", cleaned)
    return cleaned.strip()



