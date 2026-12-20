# 037-config-spread-and-freeze

Category: constant-propagation. `module.exports` is a whole object; the production object spreads the base and overrides it, so the later keys win (`sha512`, not `sha1`). The base object is frozen.

Contract gap: object spread, `Object.freeze` and `module.exports = <object>` are not named in CONVENTIONS section 7. All values are constant.
