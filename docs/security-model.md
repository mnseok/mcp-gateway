# Security model

- New servers are disabled until explicitly enabled; search and execution require an enabled server, connected account, and usable tool catalog.
- The public Gateway exposes `search` and `run`. It does not forward incoming client authentication headers to upstream servers.
- The HTTP runtime binds to loopback and requires an external OAuth issuer configuration; the private admin interface has a separate access boundary. Auth0 is supported by the existing configuration format.
- Connection credentials are stored encrypted; the master key is held in Windows Credential Manager. Local processes with access to the key and data are within the trust boundary.
- Monty execution has memory, time, call-count and upstream result-size limits. Upstream tools may include writes, and their authorization and business rules remain the responsibility of the provider.
- A failed run reports observed call statuses. `NOT_EXECUTED` means no business request was sent; `UNKNOWN` can mean the request was sent without a confirmed result. There is no automatic replay or rollback.
- Known credential echoes in upstream results are blocked. This is not a general guarantee against transformed or independently returned secrets.
- The run audit records tool, connection, success, duration and timestamp, without arguments or result bodies. It is retained for 30 days.
