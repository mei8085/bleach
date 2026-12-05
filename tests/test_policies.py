"""Tests for configurable link publishing policies."""

import pytest

from bleach import ExternalLinkPolicy, linkify
from bleach.linkifier import Linker, LinkifyFilter
from bleach.policies import (
    DEFAULT_EXTERNAL_REL,
    DEFAULT_EXTERNAL_SCHEMES,
    merge_rel_tokens,
)
from bleach.sanitizer import Cleaner
from urllib.parse import quote_plus


class TestMergeRelTokens:
    def test_empty_existing(self):
        assert merge_rel_tokens(None, ["noopener"]) == "noopener"
        assert merge_rel_tokens("", ["noopener"]) == "noopener"

    def test_preserves_existing_order_and_casing(self):
        assert (
            merge_rel_tokens("License Tag", ["noopener", "noreferrer"])
            == "License Tag noopener noreferrer"
        )

    def test_case_insensitive_dedup(self):
        assert merge_rel_tokens("NOOPENER", ["noopener", "noreferrer"]) == (
            "NOOPENER noreferrer"
        )

    def test_drops_blank_tokens(self):
        assert merge_rel_tokens("tag   tag", []) == "tag tag"

    def test_no_required_tokens_and_no_existing(self):
        assert merge_rel_tokens(None, []) is None

    def test_idempotent(self):
        once = merge_rel_tokens("tag", ["noopener", "noreferrer"])
        twice = merge_rel_tokens(once, ["noopener", "noreferrer"])
        assert once == twice == "tag noopener noreferrer"


class TestExternalLinkPolicy:
    def test_defaults(self):
        policy = ExternalLinkPolicy()
        assert policy.rel == tuple(DEFAULT_EXTERNAL_REL)
        assert policy.schemes == frozenset(DEFAULT_EXTERNAL_SCHEMES)

    @pytest.mark.parametrize(
        "href, expected",
        [
            ("http://example.com", True),
            ("https://example.com/path?x=1#f", True),
            ("HTTP://EXAMPLE.COM", True),
            ("/relative/path", False),
            ("#anchor", False),
            ("mailto:joe@example.com", False),
            ("ftp://ftp.example.org/file", False),
            ("javascript:alert(1)", False),
            ("//example.com/protocol-relative", False),
            ("", False),
        ],
    )
    def test_is_external(self, href, expected):
        policy = ExternalLinkPolicy()
        assert policy.is_external(href) is expected

    def test_custom_schemes(self):
        policy = ExternalLinkPolicy(schemes=["ftp"])
        assert policy.is_external("ftp://files.example.org/a") is True
        assert policy.is_external("http://example.org") is False

    @pytest.mark.parametrize(
        "href",
        [
            "http://example.com",
            "http://www.example.com",
            "https://sub.domain.example.com/path",
            "http://EXAMPLE.COM",
            "http://example.com.:8000/x",
        ],
    )
    def test_internal_hosts_match_exact_and_subdomains(self, href):
        policy = ExternalLinkPolicy(internal_hosts=["example.com"])
        assert policy.is_external(href) is False

    def test_similar_internal_host_not_matched(self):
        policy = ExternalLinkPolicy(internal_hosts=["example.com"])
        assert policy.is_external("http://notexample.com") is True
        assert policy.is_external("http://example.com.evil.org") is True

    def test_malformed_href_does_not_raise(self):
        # An invalid IPv6 URL makes urlsplit raise ValueError; the policy
        # should treat that as non-external rather than break linkify.
        policy = ExternalLinkPolicy()
        assert policy.is_external("http://[invalid") is False
        assert policy.apply({(None, "href"): "http://[invalid"}) == {
            (None, "href"): "http://[invalid"
        }


class TestLinkifyWithPolicy:
    def test_policy_applies_to_new_link(self):
        policy = ExternalLinkPolicy()
        assert (
            linkify("see http://example.com now", link_policy=policy)
            == 'see <a href="http://example.com" rel="nofollow noopener noreferrer">'
            "http://example.com</a> now"
        )

    def test_policy_applies_to_existing_link(self):
        policy = ExternalLinkPolicy()
        html = '<a href="http://example.com">example</a>'
        assert linkify(html, link_policy=policy) == (
            '<a href="http://example.com" rel="nofollow noopener noreferrer">example</a>'
        )

    def test_new_and_existing_links_get_same_constraint(self):
        policy = ExternalLinkPolicy()
        html = 'http://a.example.com <a href="http://b.example.com">b</a>'
        out = linkify(html, link_policy=policy)
        assert out.count('rel="nofollow noopener noreferrer"') == 2

    def test_author_rel_tokens_are_preserved(self):
        policy = ExternalLinkPolicy()
        html = '<a href="http://example.com" rel="license tag">ex</a>'
        assert linkify(html, link_policy=policy) == (
            '<a href="http://example.com" rel="license tag nofollow noopener noreferrer">ex</a>'
        )

    def test_existing_rel_token_matching_case_insensitively(self):
        policy = ExternalLinkPolicy()
        html = '<a href="http://example.com" rel="NOOPENER">ex</a>'
        assert linkify(html, link_policy=policy) == (
            '<a href="http://example.com" rel="NOOPENER nofollow noreferrer">ex</a>'
        )

    def test_idempotent_on_reprocessing(self):
        policy = ExternalLinkPolicy()
        html = (
            "see http://example.com "
            '<a href="https://other.example.org" rel="tag">other</a>'
        )
        once = linkify(html, link_policy=policy)
        twice = linkify(once, link_policy=policy)
        assert once == twice

    def test_mailto_links_keep_mailto_semantics(self):
        policy = ExternalLinkPolicy()
        out = linkify("mail jim@example.com", parse_email=True, link_policy=policy)
        assert out == 'mail <a href="mailto:jim@example.com">jim@example.com</a>'

    def test_relative_links_not_treated_as_external(self):
        policy = ExternalLinkPolicy()
        assert linkify('<a href="/local">local</a>', link_policy=policy) == (
            '<a href="/local" rel="nofollow">local</a>'
        )

    def test_non_linkified_content_unchanged(self):
        policy = ExternalLinkPolicy()
        text = "just plain text and document.vulnerable"
        assert linkify(text, link_policy=policy) == text

    def test_javascript_url_not_linkified(self):
        policy = ExternalLinkPolicy()
        text = "javascript:document.vulnerable"
        assert linkify(text, link_policy=policy) == text

    def test_policy_uses_final_href_after_callback_rewrite(self):
        def bouncer(attrs, new=False):
            attrs[(None, "href")] = "http://bn.ce/?u=" + quote_plus(
                attrs[(None, "href")]
            )
            return attrs

        policy = ExternalLinkPolicy()
        out = linkify("http://example.com", callbacks=[bouncer], link_policy=policy)
        assert out == (
            '<a href="http://bn.ce/?u=http%3A%2F%2Fexample.com" '
            'rel="noopener noreferrer">http://example.com</a>'
        )

    def test_callback_rejecting_new_link_is_not_revived(self):
        def reject(attrs, new=False):
            return None

        policy = ExternalLinkPolicy()
        text = "a http://example.com b"
        assert linkify(text, callbacks=[reject], link_policy=policy) == text

    def test_callback_rejecting_existing_link_is_not_revived(self):
        def reject(attrs, new=False):
            return None

        policy = ExternalLinkPolicy()
        html = '<a href="http://example.com">ex</a>'
        assert linkify(html, callbacks=[reject], link_policy=policy) == "ex"

    def test_policy_runs_after_all_callbacks(self):
        seen = []

        def recorder(attrs, new=False):
            seen.append(dict(attrs))
            return attrs

        policy = ExternalLinkPolicy()
        linkify("http://example.com", callbacks=[recorder], link_policy=policy)
        # The callback saw the attrs before the policy touched rel
        assert (None, "rel") not in seen[0]

    def test_disabled_policy_keeps_legacy_output(self):
        text = 'ex.mp <a href="http://example.com" rel="tag">x</a>'
        assert linkify(text) == linkify(text, link_policy=None)

    def test_custom_rel_tokens(self):
        policy = ExternalLinkPolicy(rel=["nofollow", "ugc", "sponsored"])
        out = linkify("http://example.com", link_policy=policy)
        assert 'rel="nofollow ugc sponsored"' in out

    def test_internal_hosts_exempt(self):
        policy = ExternalLinkPolicy(internal_hosts=["example.com"])
        out = linkify("http://example.com http://other.org", link_policy=policy)
        assert (
            '<a href="http://example.com" rel="nofollow">http://example.com</a>' in out
        )
        assert "noopener noreferrer" in out

    def test_linker_class_accepts_policy(self):
        linker = Linker(link_policy=ExternalLinkPolicy())
        assert (
            linker.linkify("http://example.com")
            == '<a href="http://example.com" rel="nofollow noopener noreferrer">'
            "http://example.com</a>"
        )

    def test_policy_as_callback_still_works(self):
        # The policy is callable with the (attrs, new) signature, so using it
        # as a regular callback remains supported.
        policy = ExternalLinkPolicy()
        out = linkify("http://example.com", callbacks=[policy])
        assert 'rel="noopener noreferrer"' in out

    def test_linkify_filter_accepts_policy(self):
        cleaner = Cleaner(
            filters=[
                lambda source: LinkifyFilter(source, link_policy=ExternalLinkPolicy())
            ]
        )
        out = cleaner.clean("see http://example.com")
        assert 'rel="nofollow noopener noreferrer"' in out

    def test_policy_with_skip_tags(self):
        policy = ExternalLinkPolicy()
        html = "<pre>http://example.com</pre> http://example.org"
        out = linkify(html, skip_tags={"pre"}, link_policy=policy)
        assert out == (
            "<pre>http://example.com</pre> "
            '<a href="http://example.org" rel="nofollow noopener noreferrer">'
            "http://example.org</a>"
        )

    def test_email_rejected_by_callback_stays_rejected(self):
        def no_email(attrs, new=False):
            if attrs[(None, "href")].startswith("mailto:"):
                return None
            return attrs

        policy = ExternalLinkPolicy()
        text = "do not link jim@example.com"
        assert (
            linkify(text, parse_email=True, callbacks=[no_email], link_policy=policy)
            == text
        )
