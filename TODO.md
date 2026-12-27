# burp2api TODO

Open work only. Completed items are recorded in [`CHANGELOG.md`](CHANGELOG.md).

- [ ] Add focused Java unit tests for pure services and utilities.
- [ ] Add a mocked Montoya integration test for extension initialization.
- [ ] After each Montoya API upgrade, load the shaded JAR in the supported Burp Suite Professional version and run `python tests/smoke_live.py` against it.
- [ ] Exercise active scan and crawl in Burp Suite Professional with the `1.2.0` jar against a lab target: the in-Burp smoke test covered every other route group but sent no scan traffic.
- [ ] Fix saved-query timestamps: `created_at`/`updated_at` default to SQLite `CURRENT_TIMESTAMP` (UTC text) and `SavedQueryStore` reads them with `getTimestamp`, which parses them as local time, so `/proxy/query/load` reports them shifted by the host's UTC offset. Check the other `CURRENT_TIMESTAMP` columns read the same way.
- [ ] Migrate off Javalin 5 (current upstream is 7.x). Route registration changed upstream and the access manager that `ApiAccessGuard` uses for the WebSocket upgrade was replaced, so it needs its own pass with an in-Burp check.
- [ ] Split the route groups still inline in `RouteHandler.registerRoutes` (`/proxy/replay`, saved queries, WebSocket routes) and the capture-write half of `DatabaseService`.
