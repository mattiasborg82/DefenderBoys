# MITRE ATT&CK catalog sync

The workflow checks every Monday at 05:23 UTC. You can also run **Sync MITRE
ATT&CK catalogs** from GitHub Actions.

## What gets updated

The workflow resolves one commit in the official MITRE STIX repository, then
uses the versioned Enterprise and ICS files listed in the index at that commit.
It converts both using the same converter and analytic hint rules as the
Workbench. It checks the domain, release, unique IDs, tactic references,
cross-domain overlap, and catalog size before writing either catalog.
Technique IDs removed upstream are retained with a retirement flag.

The review PR updates only these files in `Schemas/`:

- `EnterpriseATTACK.json`
- `ICSATTACK.json`

Once the PR is merged, launched copies of the Workbench can pick up the
catalogs through their startup sync. The local offline copies in earlier
downloaded ZIPs get updated when a new release is packaged.

The converter files `catalog.js` and `attack-hints.js` mirror the Workbench
source. Update them together if the app's catalog format or analytic hint rules
change.
