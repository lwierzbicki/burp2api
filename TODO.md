# burp2api TODO

Open work only. Completed items are recorded in [`CHANGELOG.md`](CHANGELOG.md).

- [ ] Add focused Java unit tests for pure services and utilities.
- [ ] Add a mocked Montoya integration test for extension initialization.
- [ ] Verify the shaded JAR manually in the supported Burp Suite Professional version after each Montoya API upgrade.
- [ ] Load the `1.2.0` jar in Burp Suite Professional and smoke-test it: the route split, the access guard and the dependency bumps are covered by offline tests only.
- [ ] Migrate off Javalin 5 (current upstream is 7.x). Route registration changed upstream and the access manager that `ApiAccessGuard` uses for the WebSocket upgrade was replaced, so it needs its own pass with an in-Burp check.
- [ ] Split the route groups still inline in `RouteHandler.registerRoutes` (`/proxy/replay`, saved queries, WebSocket routes) and the capture-write half of `DatabaseService`.
