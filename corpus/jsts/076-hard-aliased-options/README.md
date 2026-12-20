# 076-hard-aliased-options

Options objects that are changed through an alias or handed to foreign code are UNRESOLVED, also for the HS256 default.
Logging, copying and passing them to the library itself are read-only uses.
