# Held-out key list

The v3f held-out definition is retired. The pin stays so the exposed list can be checked by hash and count. Old rows are retired, never deleted. The list is a permanent exclusion from every split, including scoring. It is not the held-out definition for a later split.

The held-out key list is supplied out of band. It must never be committed.

Place the list and its definition in `local/` (gitignored):

- `local/v3f_heldout_definition.json`
- the key-list file that definition names

`pin.json` `keys_sha256` is the sha256 of the sorted, normalised key list. `n_keys` is the count. `definition_sha256` is the canonical JSON form of the retired definition (sorted keys, compact separators, trailing newline). `definition_file_sha256` is the raw file bytes, the same value as the retired registry row, and a different value from `definition_sha256`. `status` is `retired`. The pin does not contain the list. Every load path checks that pin, including an explicit definition or key file. A missing pin, a list that does not match, or a changed definition fails closed. A missing list or definition also fails closed.

Override the location with `--heldout-keys` / `--heldout-def`, or with `TRITON_HELDOUT_KEYS` / `TRITON_HELDOUT_DEF`. A directory value is read as this folder. Do not point those at a path you would commit.
