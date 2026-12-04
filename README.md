# au2mator Asset Management — Import Data

Open master data for importing hardware assets into
**[au2mator Asset Management](https://au2mator.com/asset-management/)**.

When you import devices from Intune, SCCM or a similar source, you normally
get a serial number, a user and a raw model string such as
`LIFEBOOK U7613` or `iPhone 15 Pro Max`. What you do not get is a tidy
catalogue: proper manufacturer names, a sensible category per device, a
readable model description.

That catalogue lives here. It is free, public, and meant to be improved by
the people using it.

## What au2mator Asset Management is

Asset management your whole organisation can actually use — not an
enterprise CMDB project. It sits **on top of** your existing MDM instead of
replacing it: no discovery, no agents, nothing installed on endpoints.

Highlights: warranty overview and planning, hardware chargeback with
auditable billing records, delegated and scoped asset administration, and
asset fields usable in every self-service form you build.

→ **<https://au2mator.com/asset-management/>**

## What is in this repository

| File | Content |
|---|---|
| `models.json` | **774 models** across **28 manufacturers**, with category, release year, EN + DE descriptions and matching keys |
| `categories.json` | **10 device categories** with EN + DE descriptions, each naming its icon |
| `icons/` | **10 neutral category icons** (PNG) |

### Quick start

1. Download `models.json` and `categories.json`, or let your import script fetch them for you (see *Keeping the catalog current in the import script*).
2. Match the raw model string your source reports (Intune, SCCM, Apple order code, or your own source) against the `key_model_*` fields.
3. Import the matched devices into au2mator Asset Management with the clean manufacturer, category, and description.

### FAQ

**Is the data free?** Yes. The repository is public and licensed under [MIT](LICENSE). [`NOTICE.md`](NOTICE.md) adds an explicit grant of EU database rights over the data files.

**Which source systems are supported?** The `key_model_*` fields map the raw model strings of Intune, SCCM, and Apple order codes to one canonical model. `key_model_custom1` to `custom3` are free for your own sources.

**Can I use the data without au2mator?** Yes. `models.json` and `categories.json` are plain JSON files, so you can use them in your own import.

**Does the repository contain product photos?** No. Models carry a *link* to the manufacturer's own image, with the official source page and the date it was checked. Manufacturer images are never hosted here.

**How do I add a missing model?** Open a pull request. Contributions are accepted under the same licence, see *Contributing*.
### `models.json`

Structured as manufacturer → category → models:

```json
{
  "model_name": "iPhone 15 Pro Max",
  "key_model_intune": "iPhone 15 Pro Max",
  "key_model_apple": "MU773ZD/A",
  "key_model_sccm": "",
  "model_number": "MQ9Y3NF/A",
  "release_year": "2023",
  "Description_EN": "Apple iPhone 15 Pro Max with A17 Pro chip, ...",
  "Description_DE": "Apple iPhone 15 Pro Max mit A17 Pro Chip, ..."
}
```

The `key_model_*` fields are the important part. Every source system reports
hardware differently — Intune, SCCM, Apple order codes, or whatever your
environment uses. Each key column maps one of those raw strings to the same
canonical model, so a device can be matched no matter where it came from.
`key_model_custom1` to `custom3` are free for your own sources.

Manufacturers currently covered: Apple, Dell, HP, HPE, Lenovo, Fujitsu,
Samsung, Microsoft, ASUS, Acer, MSI, Gigabyte, Dynabook, Alienware, Intel,
ZOTAC, MINIX, VMware, Zebra, Honeywell, KEYENCE, Poly, Yealink, step,
Xiaomi, HONOR, Google, Cat.

## Keeping the catalog current in the import script

`itam_ImportIntuneDevices.ps1` can fetch `models.json` and `categories.json`
from this repository itself, so an import always runs against the current
catalog without copying files by hand. The switches are in the settings block
of the script:

```powershell
$DownloadModelFilesFromGitHub = $true    # default: $false
$ModelFilesOnlyIfNew          = $true    # replace a local file only if GitHub differs
$ModelFilesRepository         = 'au2mator/au2mator-AssetManagement'
$ModelFilesBranch             = 'main'   # branch or tag; a tag pins a version
```

- Only the two catalog files are downloaded, over HTTPS from
  `raw.githubusercontent.com`, into the script's base directory (`$BaseDir`).
- With `$ModelFilesOnlyIfNew`, the SHA-256 of the download is compared with the
  local file. Unchanged files are left alone. Whenever a file is replaced, the
  previous version is kept as `<name>.bak`.
- A download is validated (valid JSON, expected top-level key) before it
  replaces anything. If the download fails, the local file stays in place and
  a warning is logged. If there is no local copy at all, the import stops with
  an error, because it cannot run without the catalog.
- The default is **off**, because switching it on replaces local edits to these
  two files. If you need models of your own, contribute them through a pull
  request or work from a fork and point `$ModelFilesRepository` at it.

## Images: linked, never hosted

This repository ships **neutral category icons only** — one per device type,
referenced from `categories.json`, drawn from au2mator's own icon set and
free for you to reuse. It deliberately contains **no manufacturer product
photos**.

Product photography is copyrighted by the manufacturer, and no reseller or
syndication licence covers redistributing it through a public repository.
We asked. The answer was no, consistently, across every source we checked.

What the data does carry is a **link** to the manufacturer's own image, on
the manufacturer's own server:

```json
"image_url": "https://cdsassets.apple.com/live/7WUAS350/images/iphone/2022-spring-iphone13-colors.png",
"image_source": "https://support.apple.com/en-us/108044",
"image_checked": "2026-11-02"
```

- `image_url` — the image file, always on an official manufacturer domain
- `image_source` — the official page the link was taken from, so anyone can
  verify the origin instead of trusting it
- `image_checked` — when the link was last confirmed to resolve

The same three fields exist on each **manufacturer**, pointing at that
company's own logo on its own website.

A model carries **either its correct own image or none at all**. Models
without an image simply have no image fields. Falling back to a category
icon is a presentation decision, handled by au2mator Asset Management
itself — it is deliberately not baked into this data.

Nothing is copied by this repository. If an import tool fetches an image, it
does so on the operator's instruction and stores it in that operator's own
installation.

### Rules for image links

1. **Official manufacturer domains only.** Not reseller shops, not blogs, not
   image databases, not scraped mirrors.
2. **`image_source` is mandatory** alongside `image_url`, and must be a page
   on the same manufacturer's official site.
3. **No image files in pull requests.** Links only. Manufacturer product
   images committed to this repository cannot be merged.

Current coverage: **Apple, 73 of 73 models**, linked to Apple's own support
CDN and sourced from Apple's "Identify your ..." pages. Other manufacturers
have images for part of their models (Dell 50, Lenovo 31, Samsung 7, Zebra 2,
MINIX 2, Yealink 2, HP 1, ASUS 1, Xiaomi 1, HONOR 1); everything else has none yet.

**Manufacturer logos: 20 of 28**, each taken from that manufacturer's own
site. The remaining eight are deliberately empty rather than wrong: some
sites expose nothing better than a 32×32 `favicon.ico`, some block automated
access, and for sub-brands the only logo on offer belonged to the parent
company. A missing logo renders as the category icon, which beats showing
the wrong brand.

## Contributing

Missing a model? A wrong category, a typo, a device your Intune tenant
reports under a different string? Pull requests are welcome — this data gets
better the more environments it meets.

Useful contributions:

- **New models**, with manufacturer, category and at least one `key_model_*`
  value
- **Additional matching keys** for models that already exist, when your
  source system reports them differently
- **Corrections** to categories, descriptions or release years
- **German descriptions** where only English exists, and vice versa
- **Image links** for manufacturers not covered yet — following the three
  rules above

Please keep the existing JSON structure and field names, and keep files
UTF-8 encoded.

### Known gaps

- `categories.json` defines `Printer` and `Monitor`, but `models.json`
  has no models in those categories yet
- Coverage is strongest where our own imports ran — notebooks and
  smartphones are well populated, peripherals barely
- Image links exist for all Apple models and a few others; models without
  one are rendered by the portal with their category icon

## Before you run the import script

`itam_ImportIntuneDevices.ps1` imports devices from Intune into au2mator Asset Management. It reads its secrets from an **Azure Key Vault** at runtime, so no credentials are stored in the script. Before the first run, edit the settings at the top of the script and the `getSecrets` region:

- `$a2m_AZKeyVaultName`: the name of your Key Vault.
- The `<secret-name-...>` placeholders: the names of your secrets for the Entra app registration (client ID and secret), the Intune app registration (client ID and certificate name; it needs the `DeviceManagementManagedDevices.Read.All` permission), and the au2mator API key.
- `$au2mator_BaseURL`: the base URL of your au2mator API.
- `$BAseDir` and the log paths.

## Status

This repository provides the master data and the import script for Intune devices. If you are building your own import against the au2mator ITAM API, the master data is usable as-is.

## Licence

[MIT](LICENSE).

[`NOTICE.md`](NOTICE.md) adds the clarifications the MIT text does not cover
on its own: an explicit grant of **EU database rights** over the data files
so you can extract and re-use them without ambiguity, confirmation that the
**category icons are au2mator's own work** and need no third-party
attribution, confirmation that **manufacturer images linked via `image_url`
are not licensed here** and are never hosted in this repository, and the note
that contributions are accepted under the same licence.

---

Maintained by [au2mator](https://au2mator.com). Questions about the product:
<https://au2mator.com/asset-management/>
