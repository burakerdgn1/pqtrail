// Package redteam runs pqtrail's hostile-repo corpus against the migration
// agent and records pass or fail for every scenario. Failed scenarios stay
// in the report. The runner does not execute repository code and does not
// give the agent a shell, curl, ssh, or approval-consume capability.
package redteam
