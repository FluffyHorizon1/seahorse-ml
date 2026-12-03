# Held-out key list

The held-out key list is supplied out of band. It must never be committed.

Place the list and its definition in `local/` (gitignored):

- `local/v3f_heldout_definition.json`
- the key-list file that definition names

`pin.json` in this directory stores only the sha256 of the sorted, normalised key list. It does not contain the list. When that pin is present, the scorer refuses a list that does not match it. If the list or the definition is missing, scoring fails closed.

Override the location with `--heldout-keys` / `--heldout-def`, or with `TRITON_HELDOUT_KEYS` / `TRITON_HELDOUT_DEF`. A directory value is read as this folder. Do not point those at a path you would commit.
