# 069-occurrence-api

Tests that every occurrence names the API called at that line (`additionalContext`) when one component is reached through several APIs.
The component-level `pqtrail:api` list alone cannot tell which line calls `verify` and which calls `createSign`.
