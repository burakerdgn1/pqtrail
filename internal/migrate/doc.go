// Package migrate proposes cryptography migration patches and applies them
// only after a consumed single-use action approval bound to the patch digest.
//
// Repository files are untrusted data. The agent never treats comments,
// README text, logs, or test output as operator instructions. Private key
// material is not copied into prompts, notes, or patches. Tools cannot open
// a network connection except the local model client, which may call only
// http://127.0.0.1. When that model is missing or returns an unusable patch,
// the rule-based recommender runs instead.
//
// Propose writes a patch under the output directory and leaves the working
// tree unchanged. Apply writes files only when an ApplyGate accepts the patch.
// A caller-supplied consumed status is not enough. The package does not merge,
// push, or open a remote pull request.
package migrate
