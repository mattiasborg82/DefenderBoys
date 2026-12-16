# Defender Boys Threat Hunt Workbench 1.7.1


## Credits
We would like to give credits to:
- Rene Feldhoff @ SR Labs for the idea - https://srlabs.de
- Nima Statius @ OffSec Ambassador for supporting ideas - https://www.offsec.com



## Start the workbench

1. Extract the entire folder to a location you can write to, preferably outside your Git checkout.
2. Double-click `Start-Workbench.bat`. Keep the launcher window open while you work.

The launcher opens the app in your browser and saves edits to the workspace JSON in this folder. The included `Threat-Hunting-Workspace.json` is a fresh workspace for new users. If you already have a workspace, extract the update into a new folder and copy your existing workspace over the fresh template there. You can also drag a workspace JSON onto `Start-Workbench.bat` to open that file. Keep any workspace with investigation data outside the public repository.

## Repository layout

Publish this folder under `KQL` on the `main` branch of `mattiasborg82/DefenderBoys`.

```text
KQL/
  DB Threat Hunting Workbench/
    Start-Workbench.bat
    Start-Workbench.ps1
    README.md
    Threat-Hunt-Workbench.html
    Threat-Hunting-Workspace.json
    Schemas/
      EnterpriseATTACK.json
      HuntingTables.json
      Hunts.json
      ICSATTACK.json
```

Check whether the existing `KQL/DefenderSchema/HuntingTables.json` contains newer table definitions before publishing. If it does, carry that file into the new `Schemas` folder.

## Startup sync

The launcher first serves the four local JSON files from `Schemas`. At startup, the app then checks the corresponding files in the public GitHub folder. It uses the packaged copy for any repo file it cannot load or validate. **Workspace files → Startup catalogs** shows the source for each file.

- `HuntingTables.json` provides the Defender XDR table and column catalog. It uses the `defender-boys-workbench-schema` manifest format.
- `EnterpriseATTACK.json` and `ICSATTACK.json` contain the workbench's normalized ATT&CK catalogs with stable technique IDs, tactics, and analytic hints. A future GitHub Action can regenerate these from pinned upstream MITRE STIX releases.
- `Hunts.json` holds the built-in starter and vulnerability hunt definitions. Repo starters update defaults by ID. Saved hunt revisions take precedence.

The workspace JSON is a local data file. Startup sync reads catalog files only.

## Working with queries

Open **AI query prompt** on a saved query or while editing a draft. Use **Suggest tables** to refresh the suggested schemas, then review and copy the prompt.

Use **Schema browser → Sync tables with Defender Boys repo** to preview a manual schema update or specify a custom public schema manifest.

## Using a Windows share

Two analysts can launch from the same share. Coordinate one editor at a time for a shared workspace JSON and reload before taking over. For independent editing, launch with separate workspace JSON files.
