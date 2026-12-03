# Held-out key list

The held-out key list is supplied out of band. It must never be committed.

Place the list and its definition in `local/` (gitignored):

- `local/v3f_heldout_definition.json`
- the key-list file that definition names

`pin.json` stores the sha256 of the sorted, normalised key list and the sha256 of the definition's canonical JSON. It does not contain the list. Every load path checks that pin, including an explicit definition or key file. A missing pin, a list that does not match, or a changed definition fails closed. A missing list or definition also fails closed.

Override the location with `--heldout-keys` / `--heldout-def`, or with `TRITON_HELDOUT_KEYS` / `TRITON_HELDOUT_DEF`. A directory value is read as this folder. Do not point those at a path you would commit.
