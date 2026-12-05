"""Tests that entity encoding hierarchy survives cleaning.

When a fragment is rendered in a preview, the user intent is carried by two
things:

* the visible text (what a reader sees)
* the ``href`` target (what a click does)

Both are encoded in markup, so both go through the tokenizer, the sanitizer
filter, and the serializer.  Those steps must not add an extra layer of
escaping (``&`` -> ``&amp;`` -> ``&amp;amp;``) and they must not decode a
layer either, otherwise the preview shows or links to something different
than what the author wrote.  These tests check the encoding *level* by
decoding a rendered attribute exactly once and comparing the result to the
intended value; a double-escaped attribute fails that comparison.

They also check that the parse -> filter -> serialize round trip is
idempotent and leaves entity semantics alone.
"""

import html
import re

import pytest

from bleach import clean, linkify
from bleach.sanitizer import Cleaner


HREF_RE = re.compile(r'href="([^"]*)"')


def parse_fragment(text):
    """Parse a fragment the way a browser would.

    This deliberately uses the standard library rather than bleach's vendored
    parser: the point is to verify what a rendered preview means, not what a
    specific parser implementation produced.

    Returns ``(visible_text, [(tag, attrs), ...])``.
    """
    from html.parser import HTMLParser

    class CollectingParser(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.text = []
            self.elements = []

        def handle_starttag(self, tag, attrs):
            self.elements.append((tag, dict(attrs)))

        def handle_data(self, data):
            self.text.append(data)

    parser = CollectingParser()
    parser.feed(text)
    parser.close()
    return "".join(parser.text), parser.elements


def href_of(text):
    """Return the raw (still encoded) href attribute of the first link."""
    match = HREF_RE.search(text)
    assert match is not None, f"no href found in {text!r}"
    return match.group(1)


def assert_no_double_escape(dirty, cleaned):
    """Fail if cleaning added a second encoding layer that wasn't in the input."""
    if "&amp;amp;" in cleaned:
        assert "&amp;amp;" in dirty, (
            f"double-escaped an ampersand during cleaning: {dirty!r} -> {cleaned!r}"
        )


AMP_SPELLINGS = ["&", "&amp;", "&#38;", "&#x26;"]


@pytest.mark.parametrize("spelling", AMP_SPELLINGS)
@pytest.mark.parametrize(
    "template",
    [
        "http://example.com/?a=1{0}b=2",
        "https://example.com/search?a=1{0}b=2",
        "/search?a=1{0}b=2",
        "?a=1{0}b=2",
    ],
)
def test_query_param_ampersand_href_has_single_encoding_layer(spelling, template):
    """An ampersand in a query string is rendered at one encoding level."""
    intended_href = template.format("&")
    dirty = f'<a href="{template.format(spelling)}">a=1 &amp; b=2</a>'

    cleaned = clean(dirty)

    # The raw attribute must decode, in exactly one step, to the URL the
    # author meant.  If two layers were emitted this yields "...&amp;b=2".
    assert html.unescape(href_of(cleaned)) == intended_href

    # A bare "&" is canonicalized to exactly one "&amp;", never to a bare
    # ampersand (which would be ambiguous markup) or to "&amp;amp;".
    if spelling == "&":
        assert href_of(cleaned) == template.format("&amp;")


@pytest.mark.parametrize("spelling", ["&amp;", "&#38;", "&#x26;"])
@pytest.mark.parametrize("template", ["http://example.com/?a=1{0}b=2", "?a=1{0}b=2"])
def test_query_param_entity_spelling_is_preserved(spelling, template):
    """An already-encoded ampersand is not decoded and re-encoded."""
    dirty = f'<a href="{template.format(spelling)}">a=1 &amp; b=2</a>'

    cleaned = clean(dirty)
    assert cleaned == dirty

    # Same spelling, same encoding level, same meaning.
    assert html.unescape(href_of(cleaned)) == template.format("&")


@pytest.mark.parametrize("spelling", AMP_SPELLINGS)
def test_visible_text_and_href_agree_after_cleaning(spelling):
    """Text and href carry the same decoded URL for a link whose label is it."""
    url = f"http://example.com/?a=1{spelling}b=2"
    dirty = f'<a href="{url}">{url}</a>'

    cleaned = clean(dirty)
    assert_no_double_escape(dirty, cleaned)

    visible_text, elements = parse_fragment(cleaned)
    hrefs = [attrs["href"] for tag, attrs in elements if "href" in attrs]

    intended = "http://example.com/?a=1&b=2"
    assert visible_text == intended
    assert hrefs == [intended]

    # Both carriers decode to the same target: the visible text shows a
    # literal "&", the attribute holds it encoded in one single entity.
    assert visible_text == html.unescape(href_of(cleaned)) == intended
    assert href_of(cleaned).count("&") == 1


@pytest.mark.parametrize(
    "text, expected",
    [
        ("&amp;", "&amp;"),
        ("&nbsp;", "&nbsp;"),
        ("&lt;em&gt;strong&lt;/em&gt;", "&lt;em&gt;strong&lt;/em&gt;"),
        ("&#39;", "&#39;"),
        ("&#x0007b;", "&#x0007b;"),
        ("&amp;, &amp; and &amp;", "&amp;, &amp; and &amp;"),
        # Bare ampersands in visible text are escaped exactly once.
        ("an & entity", "an &amp; entity"),
        ("&&amp; is cool", "&amp;&amp; is cool"),
        ("&amp; is cool &amp;&", "&amp; is cool &amp;&amp;"),
        (
            "bare & ampersands & get & escaped",
            "bare &amp; ampersands &amp; get &amp; escaped",
        ),
    ],
)
def test_body_entities_rendered_at_single_encoding_layer(text, expected):
    """Body text keeps well-formed entities and escapes bare ampersands once."""
    cleaned = clean(text)
    assert cleaned == expected
    assert_no_double_escape(text, cleaned)

    # The visible characters are the ones the entity denotes.
    visible_text, _ = parse_fragment(cleaned)
    expected_visible, _ = parse_fragment(text)
    assert visible_text == expected_visible


def test_literal_double_encoded_text_stays_literal():
    """Text that really means "&amp;" keeps both layers; nothing collapses it."""
    dirty = "a=1 &amp;amp; b=2"
    cleaned = clean(dirty)
    assert cleaned == dirty

    visible_text, _ = parse_fragment(cleaned)
    assert visible_text == "a=1 &amp; b=2"


def test_literal_double_encoded_href_stays_literal():
    """A URL whose query value is literally "&amp;" keeps that meaning."""
    dirty = '<a href="http://example.com/?a=1&amp;amp;b=2">a=1 &amp;amp; b=2</a>'
    cleaned = clean(dirty)
    assert cleaned == dirty

    # Exactly one decode leaves the literal ampersand entity in the value.
    assert html.unescape(href_of(cleaned)) == "http://example.com/?a=1&amp;b=2"


ROUNDTRIP_FRAGMENTS = [
    '<a href="http://example.com/?a=1&b=2">a=1 &amp; b=2</a>',
    '<a href="http://example.com/?a=1&amp;b=2">a=1 &amp; b=2</a>',
    '<a href="http://example.com/?a=1&#38;b=2">a=1 &#38; b=2</a>',
    '<a href="http://example.com/?a=1&#x26;b=2">a=1 &#x26; b=2</a>',
    '<a href="/search?a=1&amp;b=2#frag">a=1 &amp; b=2</a>',
    '<a href="mailto:x@y.com?subject=a&amp;body=b">contact</a>',
    '<a href="http://example.com/?q=a%26b">q=a%26b</a>',
    '<a href="http://example.com/?q=&quot;x&quot;">&quot;x&quot;</a>',
    '<a href="http://example.com/?q=&#39;x&#39;">&#39;x&#39;</a>',
    '<a href="http://example.com/?q=&lt;x&gt;">&lt;x&gt;</a>',
    "text &amp; more &amp; text",
    "bare & ampersands & get & escaped",
]


@pytest.mark.parametrize("dirty", ROUNDTRIP_FRAGMENTS)
def test_parse_filter_serialize_roundtrip_is_semantics_preserving(dirty):
    """Cleaning preserves what the fragment means and is stable on rerun."""
    cleaner = Cleaner()

    cleaned = cleaner.clean(dirty)

    # Same visible text and same decoded attributes as the original markup.
    assert parse_fragment(cleaned) == parse_fragment(dirty)
    assert_no_double_escape(dirty, cleaned)

    # Cleaning the output again changes neither bytes nor meaning.
    assert cleaner.clean(cleaned) == cleaned


@pytest.mark.parametrize("spelling", AMP_SPELLINGS)
def test_linkify_then_clean_preview_keeps_one_layer(spelling):
    """The linkify -> clean preview pipeline does not re-escape query params."""
    url = f"http://example.com/?a=1{spelling}b=2"

    preview = clean(linkify(url))
    assert_no_double_escape(url, preview)
    assert clean(preview) == preview

    intended = "http://example.com/?a=1&b=2"
    visible_text, elements = parse_fragment(preview)
    hrefs = [attrs["href"] for tag, attrs in elements if "href" in attrs]

    assert visible_text == intended
    assert hrefs == [intended]


def test_linkify_then_clean_leaves_surrounding_text_alone():
    """The link target is encoded once while the rest of the text is intact."""
    dirty = "see http://example.com/?a=1&b=2 and a &amp; b"

    preview = clean(linkify(dirty))

    assert parse_fragment(preview)[0] == "see http://example.com/?a=1&b=2 and a & b"
    assert href_of(preview) == "http://example.com/?a=1&amp;b=2"
    assert "&amp;amp;" not in preview
