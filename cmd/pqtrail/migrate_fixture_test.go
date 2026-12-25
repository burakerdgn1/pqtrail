package main

import "testing"

// The trust fixture is kept by database address. A later container can get the
// same port, and so the same address, with an empty database.
func TestTrustFixtureEndsWithItsDatabase(t *testing.T) {
	var app string
	t.Run("database", func(t *testing.T) {
		app = newApplyFixture(t).app
		if _, ok := migrateTrustByApp.Load(app); !ok {
			t.Fatal("no trust fixture while the database runs")
		}
	})
	if _, ok := migrateTrustByApp.Load(app); ok {
		t.Error("the trust fixture is still there after its database ended")
	}
}
