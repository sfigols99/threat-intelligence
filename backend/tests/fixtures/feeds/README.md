# Feed fixtures

Synthetic RSS 2.0 (`rss2.xml`, modelled on the Node.js vulnerability feed format verified on
2026-12-15), Atom (`atom.xml`) and RSS 1.0/RDF (`rss1.xml`) documents. Hosts use the
reserved `.example` domains, identifiers use CVE-2099 and all content is fictional. They
include hostile constructs on purpose: a script tag, a `javascript:` link, an item without
a title and a relative link.
