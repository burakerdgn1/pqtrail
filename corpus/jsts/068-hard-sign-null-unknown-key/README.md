# 068-hard-sign-null-unknown-key

Tests that `sign(null, ...)` stays UNRESOLVED when the key type is not certain: function parameter, PEM from the environment, reassigned binding, and an RSA key with a padding override.
The two key generation calls themselves are resolved.
