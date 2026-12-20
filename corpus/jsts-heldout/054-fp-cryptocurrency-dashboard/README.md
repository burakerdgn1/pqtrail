# 054-fp-cryptocurrency-dashboard

Category: false-positive. "Crypto" means cryptocurrency: a local default import named `crypto` shadows the global object, with `subtle.digest`, `hash`, `sign` and `getRandomValues` members. In `ticker` a parameter shadows it. Expected: no components.
