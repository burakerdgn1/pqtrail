# 065-context-lookalike-paths

Trap: `latest/`, `contest.js`, `testing/` and `attest.js` only contain the letters "test". They are production code, so no occurrence is marked.
A wrong mark would lower the criticality of a real MD5 use.
