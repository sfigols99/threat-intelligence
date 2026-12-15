# KEV fixtures

Synthetic catalog in the format of the CISA KEV JSON feed
(https://github.com/cisagov/kev-data, `known_exploited_vulnerabilities_schema.json`):
`title`, `catalogVersion`, `dateReleased`, `count` and `vulnerabilities`, whose entries
carry `cveID`, `vendorProject`, `product`, `vulnerabilityName`, `dateAdded`,
`shortDescription`, `requiredAction`, `dueDate`, `knownRansomwareCampaignUse`,
`forensicTriage`, `notes` and `cwes`.

Identifiers use the CVE-2098 and CVE-2099 years so they can never be confused with real
records. Vendors and products are fictional.
