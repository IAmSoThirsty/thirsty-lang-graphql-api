# Local catalog GraphQL contract

The schema is `src/tl_graphql/catalog.graphql`. Query books using first/after
limits; books resolve authors from one batched lookup, with the count of
SQL selects reported in extensions. Mutations insert one record and its
audit row in the same SQLite transaction. The reader cannot request internal
notes or mutate the database. The native gate evaluates every operation
and private field, and the grant is rechecked before SQLite effects.

There is one operation per bounded document. Fragments, aliases, directives,
introspection and a playground are deliberately not supported. The parser
has token, depth, field, message and page limits. Errors omit raw SQLite or
guest messages. The CLI role exists purely for local fixture use.

`serve` starts a loopback WebSocket endpoint and prints its address/port and
two ephemeral fixture tokens to stdout. Keep those tokens local. Use
`graphql-transport-ws`, send connection_init with payload token, then one
subscribe request with an ID and payload query. Query and mutation replies
end with complete. Subscription `bookAdded(after: Int)` polls the local
catalog for increasing IDs, emits at most 20 records, and ends on expiry
or after 20 seconds. This implementation supports one operation per
connection and terminates its grant on a wall-clock TTL. Real external JWT,
remote identity-provider integration and full transport protocol parity
are not claimed.
