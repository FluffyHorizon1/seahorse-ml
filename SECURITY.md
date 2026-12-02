# Security policy

Please report suspected vulnerabilities privately, through GitHub's "Report a vulnerability" (private security advisory)
on this repository, rather than in a public issue.

We aim to acknowledge reports within 5 working days.

## Supported versions

Only the latest 0.1.x on main is supported while Triton is pre-1.0.

Design notes:
- Alert content is treated as untrusted input to the model. Triton's output is advisory only and never triggers actions.
- Run the model server on localhost or a private network. Triton sends alert data only to the configured base URL.
