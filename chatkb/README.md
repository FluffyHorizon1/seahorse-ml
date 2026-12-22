# Triton Chat knowledge pack

This directory is the committed knowledge pack for Triton Chat. It is advisory. Chat may quote it. Chat does not act on an alert.

## Load

```python
from pathlib import Path

from triton_triage.attack import AttackIndex
from triton_triage.chatkb import load_pack, sigma_titles, technique_cards

pack = load_pack(Path("chatkb"))
cards = technique_cards(AttackIndex.from_json("data/attack_index.json"))
titles = sigma_titles(Path("/path/to/a/local/sigma/rules/checkout"))
```

`load_pack` checks each document's sha256 against `manifest.json` and refuses a path that leaves the pack. The committed documents are first-party product text under Apache-2.0.

`technique_cards` returns a technique ID, its name, and its tactics from an index the caller already built. It does not copy technique descriptions, and this pack does not contain the ATT&CK STIX bundle. Build the index with `scripts/fetch_attack.py` (the download stays out of git).

`sigma_titles` reads a local Sigma checkout. A rule is kept only when it has a title, an author, and the Detection Rule License notice. The detection body is not returned. No SigmaHQ rule is committed here.

## Not in this pack

No secrets, no credentials, no customer or live alerts, and no held-out evaluation rows. Production Chat, and any change to who can use Chat, still needs the owner's approval.
