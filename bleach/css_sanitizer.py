import tinycss2


ALLOWED_CSS_PROPERTIES = frozenset(
    (
        "azimuth",
        "background-color",
        "border-bottom-color",
        "border-collapse",
        "border-color",
        "border-left-color",
        "border-right-color",
        "border-top-color",
        "clear",
        "color",
        "cursor",
        "direction",
        "display",
        "elevation",
        "float",
        "font",
        "font-family",
        "font-size",
        "font-style",
        "font-variant",
        "font-weight",
        "height",
        "letter-spacing",
        "line-height",
        "overflow",
        "pause",
        "pause-after",
        "pause-before",
        "pitch",
        "pitch-range",
        "richness",
        "speak",
        "speak-header",
        "speak-numeral",
        "speak-punctuation",
        "speech-rate",
        "stress",
        "text-align",
        "text-decoration",
        "text-indent",
        "unicode-bidi",
        "vertical-align",
        "voice-family",
        "volume",
        "white-space",
        "width",
    )
)


ALLOWED_SVG_PROPERTIES = frozenset(
    (
        "fill",
        "fill-opacity",
        "fill-rule",
        "stroke",
        "stroke-width",
        "stroke-linecap",
        "stroke-linejoin",
        "stroke-opacity",
    )
)


# Audit decision strings returned by ``CSSSanitizer.style_summary``.
# A declaration whose name is on the CSS property whitelist is kept.
STYLE_KEPT_CSS = "kept-css"
# A declaration whose name is on the SVG property whitelist is kept.
STYLE_KEPT_SVG = "kept-svg"
# A comment token--it only separates declarations and is never a property.
STYLE_COMMENT = "comment"
# A declaration that is not on either whitelist, or an at-rule/parse error
# that the sanitizer cannot recognize; all of these are dropped.
STYLE_DROPPED = "dropped"


class CSSSanitizer:
    def __init__(
        self,
        allowed_css_properties=ALLOWED_CSS_PROPERTIES,
        allowed_svg_properties=ALLOWED_SVG_PROPERTIES,
    ):
        self.allowed_css_properties = allowed_css_properties
        self.allowed_svg_properties = allowed_svg_properties

    def _parse(self, style):
        """Parses a style value into tinycss2 tokens.

        Returns an empty list when there is nothing to inspect.

        :arg str style: the value of a CSS style attribute

        :returns: list of tinycss2 tokens

        """
        return tinycss2.parse_declaration_list(style) or []

    def sanitize_css(self, style):
        """Sanitizes css in style tags"""
        parsed = self._parse(style)

        if not parsed:
            return ""

        new_tokens = []
        for token in parsed:
            if token.type == "declaration":
                if (
                    token.lower_name in self.allowed_css_properties
                    or token.lower_name in self.allowed_svg_properties
                ):
                    new_tokens.append(token)
            elif token.type in ("comment", "whitespace"):
                if new_tokens and new_tokens[-1].type != token.type:
                    new_tokens.append(token)

            # NOTE(willkg): We currently don't handle AtRule or ParseError and
            # so both get silently thrown out

        if not new_tokens:
            return ""

        return tinycss2.serialize(new_tokens).strip()

    def style_summary(self, style):
        """Builds an auditable summary of a style attribute value.

        Unlike :meth:`sanitize_css`, which only returns the cleaned style
        text, this explains why every declaration was kept or dropped so that
        content moderation decisions can be reviewed afterwards.

        Only the property name and the decision are returned--declaration
        values are deliberately left out. The result is a list of
        ``(name, decision)`` tuples. The entries are in source order and the
        kept entries appear in the same order as the declarations retained by
        :meth:`sanitize_css`.

        ``decision`` is one of:

        * :data:`STYLE_KEPT_CSS` -- the property name is in
          ``allowed_css_properties`` and the declaration is kept
        * :data:`STYLE_KEPT_SVG` -- the property name is in
          ``allowed_svg_properties`` and the declaration is kept
        * :data:`STYLE_COMMENT` -- a CSS comment that separates
          declarations; ``name`` is ``None`` because a comment has no
          property name
        * :data:`STYLE_DROPPED` -- a declaration whose name is on neither
          whitelist, or an unrecognized at-rule/parse error; these are
          removed by :meth:`sanitize_css`. For at-rules and parse errors
          ``name`` is ``None`` because no property name could be determined.

        Whitespace tokens are not part of the summary.

        :arg str style: the value of a CSS style attribute

        :returns: list of ``(name, decision)`` tuples in source order

        .. versionadded:: 6.5.0

        """
        summary = []

        for token in self._parse(style):
            if token.type == "declaration":
                name = token.lower_name
                if name in self.allowed_css_properties:
                    decision = STYLE_KEPT_CSS
                elif name in self.allowed_svg_properties:
                    decision = STYLE_KEPT_SVG
                else:
                    decision = STYLE_DROPPED
                summary.append((name, decision))

            elif token.type == "comment":
                # Comments separate declarations rather than naming a
                # property, so there is no property name to report.
                summary.append((None, STYLE_COMMENT))

            elif token.type == "whitespace":
                # Whitespace carries no auditing information.
                continue

            else:
                # AtRule and ParseError tokens cannot be recognized as
                # declarations and are silently dropped during sanitizing.
                summary.append((None, STYLE_DROPPED))

        return summary
