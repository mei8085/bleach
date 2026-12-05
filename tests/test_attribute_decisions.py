"""Tests for the explainable attribute allow-rules

These tests pin down two things:

1. The order in which wildcard ``"*"`` rules, per-element rules and callables
   decide whether an attribute is kept or dropped.
2. The rule that actually decided the outcome for benign markup is reported,
   without changing what ``clean()`` returns.
"""

from dataclasses import FrozenInstanceError

import pytest

from bleach import clean
from bleach.sanitizer import (
    ALLOWED_PROTOCOLS,
    AttributeDecision,
    AttributePolicy,
    Cleaner,
)


def _rules(report):
    """Return {attribute: rule} for decisions on a single ``a`` tag"""
    return {
        decision.attribute: decision.rule
        for decision in report.attribute_decisions
        if decision.tag == "a"
    }


def _reasons(report):
    """Return {attribute: reason} for decisions on a single ``a`` tag"""
    return {
        decision.attribute: decision.reason
        for decision in report.attribute_decisions
        if decision.tag == "a"
    }


def _tag_text(report, tag):
    """Return the attribute string that actually made it into the output"""
    start = report.cleaned.index(f"<{tag}")
    end = report.cleaned.index(">", start)
    return report.cleaned[start:end]


class TestWildcardRules:
    def test_wildcard_list_allows_attribute_on_any_tag(self):
        report = Cleaner(tags={"a"}, attributes={"*": ["class"]}).clean_with_report(
            '<a class="benign">text</a>'
        )

        assert _tag_text(report, "a") == '<a class="benign"'
        decision = report.decision_for("a", "class")
        assert decision.allowed is True
        assert decision.rule == "wildcard-list"
        assert "wildcard rule allows 'class'" in decision.reason

    def test_wildcard_list_drops_unlisted_attribute(self):
        report = Cleaner(tags={"a"}, attributes={"*": ["class"]}).clean_with_report(
            '<a title="t">text</a>'
        )

        assert _tag_text(report, "a") == "<a"
        decision = report.decision_for("a", "title")
        assert decision.allowed is False
        assert decision.rule == "wildcard-list"
        assert "wildcard rule does not allow 'title'" in decision.reason

    def test_wildcard_callable_reason_names_the_callable(self):
        def allow_class(tag, name, value):
            return name == "class"

        report = Cleaner(
            tags={"a", "em"}, attributes={"*": allow_class}
        ).clean_with_report('<a class="benign" title="t">text</a>')

        decisions = _rules(report)
        assert decisions == {"class": "wildcard-callable", "title": "wildcard-callable"}

        class_decision = report.decision_for("a", "class")
        assert class_decision.allowed is True
        assert "wildcard callable returned True for 'class' on <a>" in (
            class_decision.reason
        )

        title_decision = report.decision_for("a", "title")
        assert title_decision.allowed is False
        assert "wildcard callable returned False for 'title' on <a>" in (
            title_decision.reason
        )


class TestElementRules:
    def test_element_list_allows_only_listed_attributes(self):
        report = Cleaner(
            tags={"a", "img"},
            attributes={"a": ["href", "title"], "img": ["src"]},
        ).clean_with_report('<a href="/local" title="t" id="i">text</a>')

        assert _tag_text(report, "a") == '<a href="/local" title="t"'
        # "id" is not listed by the element rule and there is no wildcard rule,
        # so the element rule itself records the drop.
        id_decision = report.decision_for("a", "id")
        assert id_decision.allowed is False
        assert id_decision.rule == "tag-list"
        assert (
            "element rule for <a> does not allow 'id' and no wildcard rule matched"
            in id_decision.reason
        )

    def test_element_rule_does_not_leak_to_other_tags(self):
        report = Cleaner(
            tags={"a", "img"},
            attributes={"a": ["href"], "img": ["src"]},
        ).clean_with_report('<a href="/local">a</a><img src="/local" alt="x">')

        assert _tag_text(report, "img") == '<img src="/local"'
        alt_decision = report.decision_for("img", "alt")
        assert alt_decision.allowed is False
        assert alt_decision.rule == "tag-list"
        assert "element rule for <img> does not allow 'alt'" in alt_decision.reason

    def test_element_callable_is_reported_even_when_it_denies(self):
        def allow_href(tag, name, value):
            return name == "href" and value.startswith("/")

        report = Cleaner(tags={"a"}, attributes={"a": allow_href}).clean_with_report(
            '<a href="/local" title="t">text</a>'
        )

        assert _tag_text(report, "a") == '<a href="/local"'
        href_decision = report.decision_for("a", "href")
        assert href_decision.allowed is True
        assert href_decision.rule == "tag-callable"
        assert (
            "element callable for <a> returned True for 'href'" in href_decision.reason
        )

        title_decision = report.decision_for("a", "title")
        assert title_decision.allowed is False
        assert title_decision.rule == "tag-callable"
        assert "element callable for <a> returned False for 'title'" in (
            title_decision.reason
        )


class TestWholeValueRules:
    def test_attributes_list_is_terminal(self):
        report = Cleaner(tags={"a"}, attributes=["title"]).clean_with_report(
            '<a href="/local" title="t">text</a>'
        )

        assert _tag_text(report, "a") == '<a title="t"'
        decisions = _rules(report)
        assert decisions == {"href": "list", "title": "list"}
        assert "attributes list does not allow 'href'" in (
            report.decision_for("a", "href").reason
        )

    def test_attributes_callable_is_terminal(self):
        def allow_title(tag, name, value):
            return name == "title"

        report = Cleaner(tags={"a"}, attributes=allow_title).clean_with_report(
            '<a href="/local" title="t">text</a>'
        )

        assert _tag_text(report, "a") == '<a title="t"'
        decisions = _rules(report)
        assert decisions == {"href": "callable", "title": "callable"}
        assert "attributes callable returned False for 'href' on <a>" in (
            report.decision_for("a", "href").reason
        )


class TestAuthorizationOrder:
    """The ordering that wildcard, element and callable rules all share."""

    def test_element_list_wins_over_wildcard_list(self):
        attrs = {"a": ["href"], "*": ["class"]}
        report = Cleaner(tags={"a"}, attributes=attrs).clean_with_report(
            '<a href="/local" class="c">text</a>'
        )

        assert _tag_text(report, "a") == '<a href="/local" class="c"'
        # The element rule decides "href".
        assert report.decision_for("a", "href").rule == "tag-list"
        # The wildcard rule decides "class".
        assert report.decision_for("a", "class").rule == "wildcard-list"

    def test_element_list_falls_through_to_wildcard_list_for_unlisted_attribute(self):
        attrs = {"a": ["href"], "*": ["class"]}
        report = Cleaner(tags={"a"}, attributes=attrs).clean_with_report(
            '<a href="/local" class="c" title="t">text</a>'
        )

        assert _tag_text(report, "a") == '<a href="/local" class="c"'
        class_decision = report.decision_for("a", "class")
        assert class_decision.allowed is True
        assert class_decision.rule == "wildcard-list"
        assert "not listed by element rule for <a>" in class_decision.reason

        title_decision = report.decision_for("a", "title")
        assert title_decision.allowed is False
        assert title_decision.rule == "wildcard-list"

    def test_element_callable_is_terminal_and_never_falls_through(self):
        def allow_href(tag, name, value):
            return name == "href"

        attrs = {"a": allow_href, "*": ["class", "title"]}
        report = Cleaner(tags={"a"}, attributes=attrs).clean_with_report(
            '<a href="/local" class="c" title="t">text</a>'
        )

        # "class" and "title" are allowed by the wildcard rule, but the element
        # callable runs first and is terminal, so they are dropped.
        assert _tag_text(report, "a") == '<a href="/local"'
        assert _rules(report) == {
            "href": "tag-callable",
            "class": "tag-callable",
            "title": "tag-callable",
        }
        class_decision = report.decision_for("a", "class")
        assert class_decision.allowed is False
        assert "element callable for <a> returned False for 'class'" in (
            class_decision.reason
        )

    def test_wildcard_callable_decides_unlisted_attribute_for_element_list(self):
        def allow_title(tag, name, value):
            return name == "title"

        attrs = {"a": ["href"], "*": allow_title}
        report = Cleaner(tags={"a"}, attributes=attrs).clean_with_report(
            '<a href="/local" title="t" class="c">text</a>'
        )

        assert _tag_text(report, "a") == '<a href="/local" title="t"'
        assert report.decision_for("a", "href").rule == "tag-list"
        assert report.decision_for("a", "title").rule == "wildcard-callable"
        assert report.decision_for("a", "class").rule == "wildcard-callable"
        assert "wildcard callable returned False for 'class' on <a>" in (
            report.decision_for("a", "class").reason
        )

    def test_no_rule_means_dropped_with_default_reason(self):
        report = Cleaner(tags={"a"}, attributes={"img": ["src"]}).clean_with_report(
            '<a href="/local">text</a>'
        )

        decision = report.decision_for("a", "href")
        assert decision.allowed is False
        assert decision.rule == "default"
        assert "no attribute rule allows 'href' on <a>" in decision.reason


class TestCheckOrderAfterAllowRules:
    """Checks after the allow-rules (URI, SVG, CSS) are attributed precisely."""

    def test_protocol_check_overrides_allow_rule_reason(self):
        report = Cleaner(tags={"a"}, attributes={"a": ["href"]}).clean_with_report(
            '<a href="javascript:alert(1)">text</a>'
        )

        assert _tag_text(report, "a") == "<a"
        decision = report.decision_for("a", "href")
        assert decision.allowed is False
        assert decision.rule == "uri-protocol"
        assert "'href' value uses a disallowed protocol" in decision.reason

    def test_allowed_protocol_still_attributes_the_element_rule(self):
        report = Cleaner(
            tags={"a"},
            attributes={"a": ["href"]},
            protocols=ALLOWED_PROTOCOLS | {"sms"},
        ).clean_with_report('<a href="sms:+15551212">text</a>')

        assert _tag_text(report, "a") == '<a href="sms:+15551212"'
        decision = report.decision_for("a", "href")
        assert decision.allowed is True
        assert decision.rule == "tag-list"
        assert "element rule for <a> allows 'href'" in decision.reason


class TestReportKeepsExistingApiSemantics:
    def test_cleaned_matches_clean_for_benign_markup(self):
        attrs = {"*": ["class"], "a": ["href", "title"]}
        text = '<a href="http://example.com" title="t" class="c">text</a>'

        cleaner = Cleaner(tags={"a"}, attributes=attrs)
        report = cleaner.clean_with_report(text)

        assert report.cleaned == cleaner.clean(text)
        assert report.cleaned == clean(text, tags={"a"}, attributes=attrs)
        assert report.cleaned == text

    def test_clean_does_not_leak_reasons_into_output(self):
        attrs = {"*": ["class"], "a": ["href", "title"]}
        text = '<a href="http://example.com" title="t" class="c">text</a>'

        output = clean(text, tags={"a"}, attributes=attrs)

        assert output == text
        for marker in ("rule", "reason", "allows", "wildcard"):
            assert marker not in output

    def test_empty_input_has_no_decisions(self):
        report = Cleaner(tags={"a"}, attributes={"a": ["href"]}).clean_with_report("")

        assert report.cleaned == ""
        assert report.attribute_decisions == ()

    def test_disallowed_tag_attributes_are_not_report_entries(self):
        # Attributes of a disallowed tag are encoded as text, not sanitized, so
        # they never become attribute decisions.
        report = Cleaner(tags={"a"}, attributes={"a": ["href"]}).clean_with_report(
            '<img src="/local">'
        )

        assert report.attribute_decisions == ()
        assert report.cleaned == '&lt;img src="/local"&gt;'


class TestPolicyRuleNames:
    """Unit-level checks for the rule names the report exposes."""

    @pytest.mark.parametrize(
        "attributes, tag, attribute, expected_rule, expected_allowed",
        [
            (lambda tag, name, value: True, "a", "href", "callable", True),
            (["title"], "a", "href", "list", False),
            ({"a": ["href"]}, "a", "href", "tag-list", True),
            ({"a": ["href"]}, "a", "title", "tag-list", False),
            ({"a": lambda t, n, v: False}, "a", "href", "tag-callable", False),
            ({"*": ["class"]}, "a", "class", "wildcard-list", True),
            ({"*": ["class"]}, "a", "href", "wildcard-list", False),
            ({"*": lambda t, n, v: True}, "a", "href", "wildcard-callable", True),
            ({"a": ["href"], "*": ["class"]}, "a", "class", "wildcard-list", True),
            ({"b": ["src"]}, "a", "href", "default", False),
        ],
    )
    def test_decide_matches_rule_precedence(
        self, attributes, tag, attribute, expected_rule, expected_allowed
    ):
        decision = AttributePolicy(attributes).decide(tag, attribute, "value")

        assert isinstance(decision, AttributeDecision)
        assert decision.rule == expected_rule
        assert decision.allowed is expected_allowed
        assert bool(decision) is expected_allowed

    def test_decisions_are_immutable(self):
        decision = AttributePolicy(["title"]).decide("a", "href", "value")

        with pytest.raises(FrozenInstanceError):
            decision.allowed = True

    def test_decision_for_returns_none_for_unknown_attribute(self):
        report = Cleaner(tags={"a"}, attributes={"a": ["href"]}).clean_with_report(
            '<a href="/local">text</a>'
        )

        assert report.decision_for("a", "missing") is None
