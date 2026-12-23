# Thirsty-Lang GraphQL API

A governed local catalog. [GraphQL-core](https://graphql-core-3.readthedocs.io/en/stable/)
provides schema and execution; Thirsty-Lang 0.9.25 enforces the access rules.
The CLI and a loopback WebSocket expose the same core schema. This fixture
does not expose an explorer or use real identity-provider credentials.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install .
tl-graphql --db catalog.db --role editor init
printf '%s\n' '{"query":"{ books { id title author { name } } }"}' |
  tl-graphql --db catalog.db --role reader query
tl-graphql --db catalog.db --role editor serve
```

The CLI role is a local fixture control. The WebSocket uses ephemeral fixture
tokens. External JWT/OIDC integration and other limitations are tracked.
MIT.
