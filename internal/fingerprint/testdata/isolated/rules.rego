package example

helper(x) := "HELPER_BODY"

findings contains f if {
	data.keep.n == helper(1)
	f := finding("RULE-A", "msg")
}

unrelated if {
	"UNRELATED" == "UNRELATED"
}
