"""Configurable publishing policies for links emitted by :mod:`bleach.linkifier`.

A link policy enforces a uniform, security-oriented constraint on every
``<a>`` tag that actually gets published--both links that were already in the
author's text and links that linkify recognized automatically.

Policies run *after* the regular linkify callbacks have had their say. Because
of that:

* the policy sees the final publishing target (``href``), including any
  rewriting done by callbacks;
* a link a callback rejected (by returning ``None``) never reaches the policy
  and stays rejected--a policy can only add constraints, never undo a stricter
  decision;
* email links (``mailto:``) and content that is not published as a link keep
  their existing semantics.

Policies never remove or reorder the ``rel`` tokens an author or a callback
already set; they only add the tokens the policy requires and so are safe to
run repeatedly.
"""

from urllib.parse import urlsplit


#: The ``rel`` tokens applied to external links unless overridden.
DEFAULT_EXTERNAL_REL = ("noopener", "noreferrer")

#: The URL schemes considered publishable external links unless overridden.
DEFAULT_EXTERNAL_SCHEMES = ("http", "https")

HREF_KEY = (None, "href")
REL_KEY = (None, "rel")


def merge_rel_tokens(existing, required):
    """Merge required ``rel`` tokens into an existing ``rel`` value.

    Token comparison is case-insensitive (per the HTML specification,
    ``rel`` tokens are ASCII case-insensitive), but the original casing and
    order of ``existing`` tokens is preserved. Required tokens that are not
    already present are appended in their given order.

    Applying this twice to the same value yields the same result.

    :arg str existing: the current ``rel`` attribute value, or ``None``
    :arg iterable required: tokens that must be present

    :returns: the merged ``rel`` value, or ``None`` when nothing was added and
        there was no value to begin with

    """
    rel_values = [val for val in (existing or "").split(" ") if val]
    present = {val.lower() for val in rel_values}

    for token in required:
        if token and token.lower() not in present:
            rel_values.append(token)
            present.add(token.lower())

    if not rel_values:
        return None
    return " ".join(rel_values)


class ExternalLinkPolicy:
    """Apply a uniform ``rel`` policy to external links before publishing.

    Every published link whose final ``href`` is an external URL gets the
    configured ``rel`` tokens merged into its existing ``rel`` attribute.
    Links to internal hosts and links using other schemes (notably
    ``mailto:`` and relative links) are left untouched, as are links that a
    callback rejected.

    Instances are callable and use the same ``(attrs, new)`` signature as
    linkify callbacks, so they can also be used in a callback list when
    desired::

        linker = Linker(link_policy=ExternalLinkPolicy())

    :arg iterable rel: the ``rel`` tokens that external links must carry;
        defaults to :data:`DEFAULT_EXTERNAL_REL` (``noopener noreferrer``)
    :arg iterable schemes: URL schemes the policy applies to; defaults to
        :data:`DEFAULT_EXTERNAL_SCHEMES` (``http`` and ``https``)
    :arg iterable internal_hosts: host names that count as internal; links to
        these hosts (including sub-domains) are not treated as external. Host
        matching is case-insensitive.

    """

    def __init__(
        self,
        rel=DEFAULT_EXTERNAL_REL,
        schemes=DEFAULT_EXTERNAL_SCHEMES,
        internal_hosts=None,
    ):
        self.rel = tuple(rel)
        self.schemes = frozenset(scheme.lower() for scheme in schemes)
        self.internal_hosts = frozenset(
            host.lower().rstrip(".") for host in (internal_hosts or [])
        )

    def is_external(self, href):
        """Return whether ``href`` points at an external publishing target.

        Only absolute URLs using one of the configured schemes and carrying a
        host name are considered. Relative links, ``mailto:`` links and other
        schemes are not external, and links to a configured internal host (or
        one of its sub-domains) are internal.

        :arg str href: the final ``href`` value after callbacks ran

        :returns: bool

        """
        if not href:
            return False

        try:
            parsed = urlsplit(href)
        except ValueError:
            return False

        if parsed.scheme.lower() not in self.schemes:
            return False

        hostname = parsed.hostname
        if not hostname:
            return False
        hostname = hostname.lower().rstrip(".")

        if self.internal_hosts:
            for internal_host in self.internal_hosts:
                if hostname == internal_host or hostname.endswith("." + internal_host):
                    return False

        return True

    def apply(self, attrs):
        """Merge the required ``rel`` tokens into an external link's attrs.

        This never drops the link or changes anything but the ``rel``
        attribute.

        :arg dict attrs: map of ``(namespace, name)`` -> ``value``

        :returns: the adjusted attrs dict

        """
        href = attrs.get(HREF_KEY)
        if not self.is_external(href):
            return attrs

        rel_value = merge_rel_tokens(attrs.get(REL_KEY), self.rel)
        if rel_value is not None:
            attrs[REL_KEY] = rel_value
        return attrs

    def __call__(self, attrs, new=False):
        # ``new`` is accepted so the policy shares the callback signature, but
        # the policy applies equally to existing and newly recognized links.
        return self.apply(attrs)
